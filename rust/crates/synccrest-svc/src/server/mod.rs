pub mod indexer;

use crate::platform::{filetime_unix_ms, set_file_mtime_unix_ms};
use crate::server::indexer::{ServerIndexer, ShareStatus, join_local_path};
use crate::tls::{build_quinn_server_config, load_or_generate_server_tls};
use serde::Serialize;
use std::io::SeekFrom;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use synccrest_core::codec::{
    CompressionCodec, blake3_hash, compress_chunk, decompress_chunk, should_skip_compression,
};
use synccrest_core::config::{ServerConfig, expand_share_path_for_user, verify_server_token};
use synccrest_core::protocol::{
    AuthErrMsg, AuthOkMsg, AuthSspiMsg, AuthTokenMsg, DownloadReqMsg, ErrorMsg, EventNotifyMsg,
    GetTreeDeltaMsg, HelloAckMsg, MsgType, PROTOCOL_VERSION, PingPongMsg, ShareSummary,
    SharesListMsg, TransferDoneMsg, TreeDeltaMsg, UploadReqMsg, decode_data_chunk,
    encode_data_chunk, is_safe_relative_path, read_frame, write_frame, write_json_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::TlsAcceptor;

const MAX_CONCURRENT_CLIENTS: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct ServerMetrics {
    pub running: bool,
    pub listen_port: u16,
    pub tls_fingerprint: String,
    pub connected_clients: usize,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub share_statuses: Vec<ShareStatus>,
}

struct SharedState {
    cfg: RwLock<ServerConfig>,
    indexer: ServerIndexer,
    tls_fingerprint: RwLock<String>,
    listen_port: AtomicUsize,
    running: AtomicBool,
    connected_clients: AtomicUsize,
    bytes_sent: AtomicU64,
    bytes_recv: AtomicU64,
    client_sem: Arc<Semaphore>,
}

#[derive(Clone)]
pub struct SyncServer {
    state: Arc<SharedState>,
    stop: Arc<RwLock<Option<Arc<Notify>>>>,
}

impl Default for SyncServer {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncServer {
    pub fn new() -> Self {
        Self {
            state: Arc::new(SharedState {
                cfg: RwLock::new(ServerConfig::default()),
                indexer: ServerIndexer::new(),
                tls_fingerprint: RwLock::new(String::new()),
                listen_port: AtomicUsize::new(9443),
                running: AtomicBool::new(false),
                connected_clients: AtomicUsize::new(0),
                bytes_sent: AtomicU64::new(0),
                bytes_recv: AtomicU64::new(0),
                client_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS)),
            }),
            stop: Arc::new(RwLock::new(None)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.state.running.load(Ordering::Relaxed)
    }

    pub fn trigger_reindex(&self) {
        self.state.indexer.trigger_reindex_all();
    }

    pub fn metrics(&self) -> ServerMetrics {
        let fp = self
            .state
            .tls_fingerprint
            .read()
            .map(|s| s.clone())
            .unwrap_or_default();
        ServerMetrics {
            running: self.is_running(),
            listen_port: self.state.listen_port.load(Ordering::Relaxed) as u16,
            tls_fingerprint: fp,
            connected_clients: self.state.connected_clients.load(Ordering::Relaxed),
            bytes_sent: self.state.bytes_sent.load(Ordering::Relaxed),
            bytes_recv: self.state.bytes_recv.load(Ordering::Relaxed),
            share_statuses: self.state.indexer.statuses(),
        }
    }

    pub fn reload_config(&self, cfg: ServerConfig, data_dir: Option<&Path>) -> Result<(), String> {
        let old_port = self.state.listen_port.load(Ordering::Relaxed) as u16;
        let new_port = cfg.listen_port;
        if let Ok(mut g) = self.state.cfg.write() {
            *g = cfg.clone();
        }
        if self.is_running() && old_port != new_port {
            self.stop();
            return self.start_with_data_dir(cfg, data_dir);
        }
        self.state.indexer.start(&cfg.shares);
        Ok(())
    }

    pub fn start(&self, cfg: ServerConfig) -> Result<(), String> {
        self.start_with_data_dir(cfg, None)
    }

    pub fn start_with_data_dir(
        &self,
        mut cfg: ServerConfig,
        data_dir: Option<&Path>,
    ) -> Result<(), String> {
        self.stop();
        let tls = load_or_generate_server_tls(data_dir)?;
        if cfg.tls_cert_thumbprint != tls.fingerprint {
            cfg.tls_cert_thumbprint = tls.fingerprint.clone();
            if data_dir.is_none() {
                let _ = crate::platform::save_server_config(&cfg);
            }
        }

        if let Ok(mut fp) = self.state.tls_fingerprint.write() {
            *fp = tls.fingerprint.clone();
        }
        if let Ok(mut g) = self.state.cfg.write() {
            *g = cfg.clone();
        }
        self.state
            .listen_port
            .store(cfg.listen_port as usize, Ordering::Relaxed);
        self.state.indexer.start(&cfg.shares);

        let quic_cfg = build_quinn_server_config(&tls)?;
        let port = cfg.listen_port;

        // Try dual-stack IPv6 bind first, fall back to IPv4
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
        let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);

        let endpoint = quinn::Endpoint::server(quic_cfg.clone(), v6_addr)
            .or_else(|_| quinn::Endpoint::server(quic_cfg, v4_addr))
            .map_err(|e| format!("QUIC bind port {port}: {e}"))?;
        let local_port = endpoint
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(port);
        self.state
            .listen_port
            .store(local_port as usize, Ordering::Relaxed);

        let tcp_addr_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port);
        let tcp_addr_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port);
        let tls_acceptor = TlsAcceptor::from(tls.server_config.clone());

        let stop = Arc::new(Notify::new());
        if let Ok(mut sg) = self.stop.write() {
            *sg = Some(stop.clone());
        }
        self.state.running.store(true, Ordering::Relaxed);

        // QUIC accept loop
        let st_q = self.state.clone();
        let stop_q = stop.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_q.notified() => {
                        endpoint.close(0u32.into(), b"shutdown");
                        break;
                    }
                    incoming = endpoint.accept() => {
                        let Some(inc) = incoming else { break };
                        let st_c = st_q.clone();
                        tokio::spawn(async move {
                            let Ok(permit) = st_c.client_sem.clone().try_acquire_owned() else {
                                return;
                            };
                            let Ok(conn) = inc.await else { return };
                            st_c.connected_clients.fetch_add(1, Ordering::Relaxed);
                            let _ = handle_quic_connection(st_c.clone(), conn).await;
                            st_c.connected_clients.fetch_sub(1, Ordering::Relaxed);
                            drop(permit);
                        });
                    }
                }
            }
        });

        // TCP + TLS 1.3 accept loop (fallback for UDP-blocked networks)
        let st_t = self.state.clone();
        let stop_t = stop;
        tokio::spawn(async move {
            let listener = match TcpListener::bind(tcp_addr_v6).await {
                Ok(l) => l,
                Err(_) => match TcpListener::bind(tcp_addr_v4).await {
                    Ok(l) => l,
                    Err(_) => return,
                },
            };
            loop {
                tokio::select! {
                    _ = stop_t.notified() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { continue };
                        let _ = tcp.set_nodelay(true);
                        let acc = tls_acceptor.clone();
                        let st_c = st_t.clone();
                        tokio::spawn(async move {
                            let Ok(permit) = st_c.client_sem.clone().try_acquire_owned() else {
                                return;
                            };
                            let Ok(tls_stream) = acc.accept(tcp).await else { return };
                            st_c.connected_clients.fetch_add(1, Ordering::Relaxed);
                            let (mut rd, mut wr) = tokio::io::split(tls_stream);
                            let _ = handle_control_stream(st_c.clone(), &mut rd, &mut wr, true).await;
                            st_c.connected_clients.fetch_sub(1, Ordering::Relaxed);
                            drop(permit);
                        });
                    }
                }
            }
        });

        Ok(())
    }

    pub fn stop(&self) {
        self.state.running.store(false, Ordering::Relaxed);
        if let Ok(mut sg) = self.stop.write()
            && let Some(notify) = sg.take()
        {
            notify.notify_waiters();
        }
        self.state.indexer.stop();
    }
}

async fn handle_quic_connection(
    state: Arc<SharedState>,
    conn: quinn::Connection,
) -> Result<(), String> {
    let authed_user = Arc::new(RwLock::new(None::<String>));
    let mut first = true;

    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };
        let st = state.clone();
        let user_slot = authed_user.clone();
        if first {
            first = false;
            tokio::spawn(async move {
                let _ = handle_quic_control_stream(st, &mut recv, &mut send, user_slot).await;
            });
        } else {
            tokio::spawn(async move {
                let _ = handle_quic_data_stream(st, &mut recv, &mut send, user_slot).await;
            });
        }
    }
    Ok(())
}

fn build_hello_ack(state: &SharedState) -> HelloAckMsg {
    let (auth_mode, max_chunk_kb, max_streams, comp) = state
        .cfg
        .read()
        .map(|c| {
            (
                c.auth_mode.clone(),
                c.max_chunk_size_kb,
                c.max_streams_per_client,
                c.compression_enabled,
            )
        })
        .unwrap_or_else(|_| ("both".into(), 1024, 8, true));
    let fp = state
        .tls_fingerprint
        .read()
        .map(|s| s.clone())
        .unwrap_or_default();

    let mut caps = vec!["quic", "tls", "lz4", "zstd", "blake3", "events"];
    if cfg!(windows) && auth_mode != "token" {
        caps.push("sspi");
    }
    if auth_mode != "sspi" {
        caps.push("token");
    }

    HelloAckMsg {
        protocol_version: PROTOCOL_VERSION,
        server_version: crate::APP_VERSION.to_string(),
        tls_fingerprint: fp,
        auth_mode,
        max_chunk_size_kb: max_chunk_kb,
        max_streams,
        compression_enabled: comp,
        capabilities: caps.into_iter().map(ToString::to_string).collect(),
    }
}

async fn handle_quic_control_stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    state: Arc<SharedState>,
    rd: &mut R,
    wr: &mut W,
    user_slot: Arc<RwLock<Option<String>>>,
) -> Result<(), String> {
    let mut username: Option<String> = None;
    #[cfg(windows)]
    let mut sspi_ctx: Option<crate::sspi_win::SspiServerContext> = None;
    let mut ev_rx = state.indexer.subscribe();

    loop {
        tokio::select! {
            ev = ev_rx.recv(), if username.is_some() => {
                if let Ok(change) = ev {
                    let msg = EventNotifyMsg {
                        share_id: change.share_id,
                        current_seq: change.current_seq,
                    };
                    let _ = write_json_frame(wr, MsgType::EventNotify, &msg).await;
                }
            }
            frame = read_frame(rd) => {
                let Ok((ty, _flags, payload)) = frame else {
                    break;
                };
                match ty {
                    MsgType::Hello => {
                        let ack = build_hello_ack(&state);
                        let _ = write_json_frame(wr, MsgType::HelloAck, &ack).await;
                    }
                    MsgType::Ping => {
                        if let Ok(p) = serde_json::from_slice::<PingPongMsg>(&payload) {
                            let _ = write_json_frame(wr, MsgType::Pong, &p).await;
                        }
                    }
                    MsgType::AuthToken => {
                        let req: AuthTokenMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                        let allowed = state
                            .cfg
                            .read()
                            .ok()
                            .and_then(|c| {
                                if c.auth_mode == "sspi" {
                                    None
                                } else {
                                    verify_server_token(&c, &req.token)
                                }
                            });
                        if let Some(u) = allowed {
                            if let Ok(mut slot) = user_slot.write() {
                                *slot = Some(u.clone());
                            }
                            username = Some(u.clone());
                            let _ = write_json_frame(wr, MsgType::AuthOk, &AuthOkMsg {
                                username: u,
                                server_token_hex: String::new(),
                            }).await;
                        } else {
                            let _ = write_json_frame(wr, MsgType::AuthErr, &AuthErrMsg {
                                message: "Invalid enrollment token".into(),
                            }).await;
                        }
                    }
                    MsgType::AuthSspi => {
                        #[cfg(windows)]
                        {
                            let mode_ok = state
                                .cfg
                                .read()
                                .map(|c| c.auth_mode != "token")
                                .unwrap_or(false);
                            if !mode_ok {
                                let _ = write_json_frame(wr, MsgType::AuthErr, &AuthErrMsg {
                                    message: "SSPI authentication disabled".into(),
                                }).await;
                                continue;
                            }
                            let req: AuthSspiMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                            let in_bytes = hex::decode(&req.token_hex).unwrap_or_default();
                            if sspi_ctx.is_none() {
                                sspi_ctx = crate::sspi_win::SspiServerContext::new().ok();
                            }
                            if let Some(ctx) = sspi_ctx.as_mut() {
                                match ctx.step(&in_bytes) {
                                    Ok((out_tok, done, user_opt)) => {
                                        let out_hex = hex::encode(out_tok);
                                        if done {
                                            let u = user_opt.unwrap_or_else(|| "unknown".into());
                                            if let Ok(mut slot) = user_slot.write() {
                                                *slot = Some(u.clone());
                                            }
                                            username = Some(u.clone());
                                            let _ = write_json_frame(wr, MsgType::AuthOk, &AuthOkMsg {
                                                username: u,
                                                server_token_hex: out_hex,
                                            }).await;
                                            sspi_ctx = None;
                                        } else {
                                            let _ = write_json_frame(wr, MsgType::AuthSspi, &AuthSspiMsg {
                                                token_hex: out_hex,
                                            }).await;
                                        }
                                    }
                                    Err(e) => {
                                        sspi_ctx = None;
                                        let _ = write_json_frame(wr, MsgType::AuthErr, &AuthErrMsg { message: e }).await;
                                    }
                                }
                            } else {
                                let _ = write_json_frame(wr, MsgType::AuthErr, &AuthErrMsg {
                                    message: "Failed to acquire SSPI server credentials".into(),
                                }).await;
                            }
                        }
                        #[cfg(not(windows))]
                        {
                            let _ = payload;
                            let _ = AuthSspiMsg { token_hex: String::new() };
                            let _ = write_json_frame(wr, MsgType::AuthErr, &AuthErrMsg {
                                message: "SSPI is only supported on Windows servers".into(),
                            }).await;
                        }
                    }
                    MsgType::ListShares => {
                        let Some(_u) = &username else {
                            let _ = write_json_frame(wr, MsgType::Error, &ErrorMsg {
                                code: "unauthorized".into(),
                                message: "Authentication required".into(),
                            }).await;
                            continue;
                        };
                        let shares = state
                            .cfg
                            .read()
                            .map(|c| {
                                c.shares
                                    .iter()
                                    .map(|s| ShareSummary {
                                        id: s.id.clone(),
                                        name: s.name.clone(),
                                        indexing_enabled: s.indexing_enabled,
                                        read_only: s.read_only,
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let _ = write_json_frame(wr, MsgType::SharesList, &SharesListMsg { shares }).await;
                    }
                    MsgType::GetTreeDelta => {
                        let Some(u) = username.clone() else {
                            let _ = write_json_frame(wr, MsgType::Error, &ErrorMsg {
                                code: "unauthorized".into(),
                                message: "Authentication required".into(),
                            }).await;
                            continue;
                        };
                        let req: GetTreeDeltaMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                        let share_opt = state
                            .cfg
                            .read()
                            .ok()
                            .and_then(|c| c.shares.iter().find(|s| s.id == req.share_id).cloned());
                        let Some(share) = share_opt else {
                            let _ = write_json_frame(wr, MsgType::Error, &ErrorMsg {
                                code: "not_found".into(),
                                message: "Share not found".into(),
                            }).await;
                            continue;
                        };
                        let is_tmpl = share.local_path.contains("{username}");
                        let Some(resolved) = expand_share_path_for_user(&share.local_path, &u) else {
                            let _ = write_json_frame(wr, MsgType::Error, &ErrorMsg {
                                code: "access_denied".into(),
                                message: "Invalid username for share template".into(),
                            }).await;
                            continue;
                        };
                        let (seq, full, entries) = state.indexer.get_tree_delta(
                            &share.id,
                            &resolved,
                            is_tmpl,
                            req.since_seq,
                        );
                        let _ = write_json_frame(wr, MsgType::TreeDelta, &TreeDeltaMsg {
                            share_id: share.id,
                            current_seq: seq,
                            full_snapshot: full,
                            entries,
                        }).await;
                    }
                    MsgType::DownloadReq => {
                        let Some(u) = username.clone() else {
                            let _ = write_json_frame(wr, MsgType::Error, &ErrorMsg {
                                code: "unauthorized".into(),
                                message: "Authentication required".into(),
                            }).await;
                            continue;
                        };
                        let req: DownloadReqMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                        handle_download(&state, &u, req, wr).await?;
                    }
                    MsgType::UploadReq => {
                        let Some(u) = username.clone() else {
                            let _ = write_json_frame(wr, MsgType::Error, &ErrorMsg {
                                code: "unauthorized".into(),
                                message: "Authentication required".into(),
                            }).await;
                            continue;
                        };
                        let req: UploadReqMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                        handle_upload(&state, &u, req, rd, wr).await?;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

async fn handle_quic_data_stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    state: Arc<SharedState>,
    rd: &mut R,
    wr: &mut W,
    user_slot: Arc<RwLock<Option<String>>>,
) -> Result<(), String> {
    let username = user_slot.read().ok().and_then(|g| g.clone());
    let Some(u) = username else {
        let _ = write_json_frame(
            wr,
            MsgType::Error,
            &ErrorMsg {
                code: "unauthorized".into(),
                message: "Authenticate on control stream first".into(),
            },
        )
        .await;
        return Ok(());
    };

    let (ty, _flags, payload) = read_frame(rd).await.map_err(|e| e.to_string())?;
    match ty {
        MsgType::DownloadReq => {
            let req: DownloadReqMsg =
                serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
            handle_download(&state, &u, req, wr).await
        }
        MsgType::UploadReq => {
            let req: UploadReqMsg =
                serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
            handle_upload(&state, &u, req, rd, wr).await
        }
        MsgType::Ping => {
            let p: PingPongMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
            write_json_frame(wr, MsgType::Pong, &p)
                .await
                .map_err(|e| e.to_string())
        }
        _ => Ok(()),
    }
}

async fn handle_control_stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    state: Arc<SharedState>,
    rd: &mut R,
    wr: &mut W,
    _is_tls: bool,
) -> Result<(), String> {
    let slot = Arc::new(RwLock::new(None));
    handle_quic_control_stream(state, rd, wr, slot).await
}

async fn handle_download<W: AsyncWrite + Unpin>(
    state: &Arc<SharedState>,
    username: &str,
    req: DownloadReqMsg,
    wr: &mut W,
) -> Result<(), String> {
    if !is_safe_relative_path(&req.rel_path) {
        let _ = write_json_frame(
            wr,
            MsgType::Error,
            &ErrorMsg {
                code: "bad_path".into(),
                message: "Unsafe relative path".into(),
            },
        )
        .await;
        return Ok(());
    }

    let (share_opt, server_comp, chunk_kb) = state
        .cfg
        .read()
        .map(|c| {
            (
                c.shares.iter().find(|s| s.id == req.share_id).cloned(),
                c.compression_enabled,
                c.max_chunk_size_kb,
            )
        })
        .unwrap_or((None, true, 1024));

    let Some(share) = share_opt else {
        let _ = write_json_frame(
            wr,
            MsgType::Error,
            &ErrorMsg {
                code: "not_found".into(),
                message: "Share not found".into(),
            },
        )
        .await;
        return Ok(());
    };
    let Some(resolved_root) = expand_share_path_for_user(&share.local_path, username) else {
        let _ = write_json_frame(
            wr,
            MsgType::Error,
            &ErrorMsg {
                code: "access_denied".into(),
                message: "Access denied".into(),
            },
        )
        .await;
        return Ok(());
    };
    let full = join_local_path(&resolved_root, &req.rel_path);
    let mut file = match tokio::fs::File::open(&full).await {
        Ok(f) => f,
        Err(e) => {
            let _ = write_json_frame(
                wr,
                MsgType::Error,
                &ErrorMsg {
                    code: "io_error".into(),
                    message: e.to_string(),
                },
            )
            .await;
            return Ok(());
        }
    };

    let meta = file.metadata().await.map_err(|e| e.to_string())?;
    let mtime_ms = filetime_unix_ms(&meta);
    let file_len = meta.len();
    if req.offset > file_len {
        let _ = write_json_frame(
            wr,
            MsgType::TransferDone,
            &TransferDoneMsg {
                total_bytes: 0,
                file_blake3_hex: String::new(),
                mtime_unix_ms: mtime_ms,
                conflict: false,
                remote_mtime_unix_ms: mtime_ms,
                new_rev: 0,
            },
        )
        .await;
        return Ok(());
    }

    file.seek(SeekFrom::Start(req.offset))
        .await
        .map_err(|e| e.to_string())?;
    let to_send = if req.length == 0 {
        file_len - req.offset
    } else {
        req.length.min(file_len - req.offset)
    };

    let codec = if server_comp && !should_skip_compression(&req.rel_path) {
        CompressionCodec::from_u8(req.preferred_codec).unwrap_or(CompressionCodec::Lz4)
    } else {
        CompressionCodec::None
    };

    let chunk_size = ((chunk_kb.clamp(64, 8192)) as usize) * 1024;
    let mut buf = vec![0u8; chunk_size.min(to_send.max(1) as usize)];
    let mut remaining = to_send;
    let mut cur_offset = req.offset;
    let mut total_hasher = blake3::Hasher::new();

    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = file
            .read(&mut buf[..want])
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let raw = &buf[..n];
        total_hasher.update(raw);
        let chunk_hash = blake3_hash(raw);
        let (used_codec, out_bytes) = compress_chunk(raw, codec);
        let frame_payload =
            encode_data_chunk(cur_offset, n as u32, used_codec, &chunk_hash, &out_bytes);
        write_frame(wr, MsgType::DataChunk, 0, &frame_payload)
            .await
            .map_err(|e| e.to_string())?;
        state
            .bytes_sent
            .fetch_add(frame_payload.len() as u64, Ordering::Relaxed);
        cur_offset += n as u64;
        remaining -= n as u64;
    }

    let sent_total = cur_offset - req.offset;
    let _ = write_json_frame(
        wr,
        MsgType::TransferDone,
        &TransferDoneMsg {
            total_bytes: sent_total,
            file_blake3_hex: total_hasher.finalize().to_hex().to_string(),
            mtime_unix_ms: mtime_ms,
            conflict: false,
            remote_mtime_unix_ms: mtime_ms,
            new_rev: 0,
        },
    )
    .await;
    Ok(())
}

async fn handle_upload<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    state: &Arc<SharedState>,
    username: &str,
    req: UploadReqMsg,
    rd: &mut R,
    wr: &mut W,
) -> Result<(), String> {
    if !is_safe_relative_path(&req.rel_path) {
        let _ = write_json_frame(
            wr,
            MsgType::Error,
            &ErrorMsg {
                code: "bad_path".into(),
                message: "Unsafe relative path".into(),
            },
        )
        .await;
        return Ok(());
    }

    let share_opt = state
        .cfg
        .read()
        .ok()
        .and_then(|c| c.shares.iter().find(|s| s.id == req.share_id).cloned());
    let Some(share) = share_opt else {
        let _ = write_json_frame(
            wr,
            MsgType::Error,
            &ErrorMsg {
                code: "not_found".into(),
                message: "Share not found".into(),
            },
        )
        .await;
        return Ok(());
    };
    if share.read_only {
        let _ = write_json_frame(
            wr,
            MsgType::Error,
            &ErrorMsg {
                code: "read_only".into(),
                message: "Share is read-only".into(),
            },
        )
        .await;
        return Ok(());
    }
    let Some(resolved_root) = expand_share_path_for_user(&share.local_path, username) else {
        let _ = write_json_frame(
            wr,
            MsgType::Error,
            &ErrorMsg {
                code: "access_denied".into(),
                message: "Access denied".into(),
            },
        )
        .await;
        return Ok(());
    };

    let full = join_local_path(&resolved_root, &req.rel_path);
    if req.expected_base_mtime_ms > 0
        && let Ok(meta) = std::fs::metadata(&full)
    {
        let existing_ms = filetime_unix_ms(&meta);
        if (existing_ms - req.expected_base_mtime_ms).abs() > 2000 {
            let _ = write_json_frame(
                wr,
                MsgType::TransferDone,
                &TransferDoneMsg {
                    total_bytes: 0,
                    file_blake3_hex: String::new(),
                    mtime_unix_ms: existing_ms,
                    conflict: true,
                    remote_mtime_unix_ms: existing_ms,
                    new_rev: 0,
                },
            )
            .await;
            return Ok(());
        }
    }

    if let Some(parent) = full.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let tmp_path = full.with_file_name(format!(
        "{}.synccrest.tmp",
        full.file_name().unwrap_or_default().to_string_lossy()
    ));
    let mut out_file = tokio::fs::File::create(&tmp_path)
        .await
        .map_err(|e| e.to_string())?;
    let mut total_hasher = blake3::Hasher::new();
    let mut total_written = 0u64;

    loop {
        let (ty, _flags, payload) = read_frame(rd).await.map_err(|e| e.to_string())?;
        match ty {
            MsgType::DataChunk => {
                state
                    .bytes_recv
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                let chunk = decode_data_chunk(&payload).map_err(|e| e.to_string())?;
                let raw = decompress_chunk(chunk.data, chunk.codec, chunk.raw_len as usize)
                    .map_err(|e| e.to_string())?;
                if blake3_hash(&raw) != chunk.blake3 {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    let _ = write_json_frame(
                        wr,
                        MsgType::Error,
                        &ErrorMsg {
                            code: "hash_mismatch".into(),
                            message: "Chunk BLAKE3 verification failed".into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                total_hasher.update(&raw);
                out_file.write_all(&raw).await.map_err(|e| e.to_string())?;
                total_written += raw.len() as u64;
            }
            MsgType::TransferDone => {
                break;
            }
            _ => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err("Unexpected frame during upload".into());
            }
        }
    }

    out_file.flush().await.map_err(|e| e.to_string())?;
    drop(out_file);

    if req.mtime_unix_ms > 0 {
        set_file_mtime_unix_ms(&tmp_path, req.mtime_unix_ms);
    }
    tokio::fs::rename(&tmp_path, &full)
        .await
        .map_err(|e| e.to_string())?;
    state.indexer.notify_file_changed(&share.id, &req.rel_path);

    let _ = write_json_frame(
        wr,
        MsgType::TransferDone,
        &TransferDoneMsg {
            total_bytes: total_written,
            file_blake3_hex: total_hasher.finalize().to_hex().to_string(),
            mtime_unix_ms: req.mtime_unix_ms,
            conflict: false,
            remote_mtime_unix_ms: req.mtime_unix_ms,
            new_rev: 0,
        },
    )
    .await;
    Ok(())
}
