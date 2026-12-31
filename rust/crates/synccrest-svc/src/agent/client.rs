use crate::platform::{filetime_unix_ms, set_file_mtime_unix_ms};
use crate::tls::{build_client_tls_config, build_quinn_client_config};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use synccrest_core::codec::{
    CompressionCodec, blake3_hash, compress_chunk, decompress_chunk, should_skip_compression,
};
use synccrest_core::protocol::{
    AuthErrMsg, AuthOkMsg, AuthTokenMsg, DownloadReqMsg, ErrorMsg, GetTreeDeltaMsg,
    HelloAckMsg, HelloMsg, MsgType, PROTOCOL_VERSION, PingPongMsg, ShareSummary, SharesListMsg,
    TransferDoneMsg, TreeDeltaMsg, UploadReqMsg, decode_data_chunk, encode_data_chunk,
    read_frame, write_frame, write_json_frame,
};
#[cfg(windows)]
use synccrest_core::protocol::AuthSspiMsg;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerDiscoveryInfo {
    pub ok: bool,
    pub version: String,
    pub auth_mode: String,
    pub tls_fingerprint: String,
    pub transport: String,
    pub error: String,
    pub shares: Vec<ShareSummary>,
}

enum ControlTransport {
    Quic {
        conn: quinn::Connection,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    Tls {
        stream: Box<TlsStream<TcpStream>>,
    },
}

pub struct SyncClient {
    transport: Mutex<Option<ControlTransport>>,
    active_transport_name: std::sync::RwLock<String>,
    pub server_info: std::sync::RwLock<Option<HelloAckMsg>>,
}

impl Default for SyncClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncClient {
    pub fn new() -> Self {
        Self {
            transport: Mutex::new(None),
            active_transport_name: std::sync::RwLock::new(String::new()),
            server_info: std::sync::RwLock::new(None),
        }
    }

    pub async fn is_connected(&self) -> bool {
        self.transport.lock().await.is_some()
    }

    pub fn active_transport(&self) -> String {
        self.active_transport_name
            .read()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub async fn disconnect(&self) {
        if let Some(t) = self.transport.lock().await.take()
            && let ControlTransport::Quic { conn, .. } = t
        {
            conn.close(0u32.into(), b"bye");
        }
        if let Ok(mut name) = self.active_transport_name.write() {
            name.clear();
        }
    }

    /// Connects explicitly over TLS 1.3/TCP (useful for verifying TCP fallback directly).
    pub async fn connect_and_auth_tls_only(
        &self,
        host: &str,
        port: u16,
        expected_fingerprint: Option<&str>,
        token: &str,
    ) -> Result<String, String> {
        self.disconnect().await;
        let (tls_cfg, _observed) = build_client_tls_config(expected_fingerprint, false)?;
        let addr = resolve_first_addr(host, port)?;
        let stream = try_connect_tls(host, addr, tls_cfg).await?;
        if let Ok(mut n) = self.active_transport_name.write() {
            *n = "tls".into();
        }
        let mut transport = ControlTransport::Tls { stream: Box::new(stream) };
        let hello = HelloMsg {
            protocol_version: PROTOCOL_VERSION,
            client_version: crate::APP_VERSION.to_string(),
            capabilities: vec!["tls", "lz4", "zstd", "blake3"]
                .into_iter()
                .map(ToString::to_string)
                .collect(),
        };
        let ack = match &mut transport {
            ControlTransport::Tls { stream } => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                send_hello_and_recv(&mut wr, &mut rd, &hello).await?
            }
            _ => unreachable!(),
        };
        let username = match &mut transport {
            ControlTransport::Tls { stream } => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                perform_auth(host, &mut wr, &mut rd, &ack, token).await?
            }
            _ => unreachable!(),
        };
        if let Ok(mut si) = self.server_info.write() {
            *si = Some(ack);
        }
        *self.transport.lock().await = Some(transport);
        Ok(username)
    }

    /// Connects using QUIC first (1.5s timeout), falling back cleanly to TLS 1.3 over TCP.
    pub async fn connect_and_auth(
        &self,
        host: &str,
        port: u16,
        expected_fingerprint: Option<&str>,
        token: &str,
    ) -> Result<String, String> {
        self.disconnect().await;
        let (tls_cfg, _observed) = build_client_tls_config(expected_fingerprint, false)?;

        let addr = resolve_first_addr(host, port)?;

        // 1) Try QUIC first
        let mut transport = match try_connect_quic(host, addr, tls_cfg.clone()).await {
            Ok((conn, send, recv)) => {
                if let Ok(mut n) = self.active_transport_name.write() {
                    *n = "quic".into();
                }
                ControlTransport::Quic { conn, send, recv }
            }
            Err(_) => {
                // 2) Fallback to TLS 1.3 over TCP
                let stream = try_connect_tls(host, addr, tls_cfg).await?;
                if let Ok(mut n) = self.active_transport_name.write() {
                    *n = "tls".into();
                }
                ControlTransport::Tls { stream: Box::new(stream) }
            }
        };

        // Send Hello
        let hello = HelloMsg {
            protocol_version: PROTOCOL_VERSION,
            client_version: crate::APP_VERSION.to_string(),
            capabilities: vec!["quic", "tls", "lz4", "zstd", "blake3"]
                .into_iter()
                .map(ToString::to_string)
                .collect(),
        };
        let ack: HelloAckMsg = match &mut transport {
            ControlTransport::Quic { send, recv, .. } => {
                send_hello_and_recv(send, recv, &hello).await?
            }
            ControlTransport::Tls { stream } => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                send_hello_and_recv(&mut wr, &mut rd, &hello).await?
            }
        };

        // Authenticate
        let username = match &mut transport {
            ControlTransport::Quic { send, recv, .. } => {
                perform_auth(host, send, recv, &ack, token).await?
            }
            ControlTransport::Tls { stream } => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                perform_auth(host, &mut wr, &mut rd, &ack, token).await?
            }
        };

        if let Ok(mut si) = self.server_info.write() {
            *si = Some(ack);
        }
        *self.transport.lock().await = Some(transport);
        Ok(username)
    }

    pub async fn ping(&self) -> Result<f64, String> {
        let mut g = self.transport.lock().await;
        let t = g.as_mut().ok_or_else(|| "not connected".to_string())?;
        let t0 = Instant::now();
        let req = PingPongMsg { nonce: 1 };
        match t {
            ControlTransport::Quic { send, recv, .. } => {
                write_json_frame(send, MsgType::Ping, &req)
                    .await
                    .map_err(|e| e.to_string())?;
                let (ty, _, _) = read_frame(recv).await.map_err(|e| e.to_string())?;
                if ty != MsgType::Pong {
                    return Err("expected pong".into());
                }
            }
            ControlTransport::Tls { stream } => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                write_json_frame(&mut wr, MsgType::Ping, &req)
                    .await
                    .map_err(|e| e.to_string())?;
                let (ty, _, _) = read_frame(&mut rd).await.map_err(|e| e.to_string())?;
                if ty != MsgType::Pong {
                    return Err("expected pong".into());
                }
            }
        }
        Ok(t0.elapsed().as_secs_f64() * 1000.0)
    }

    pub async fn list_shares(&self) -> Result<Vec<ShareSummary>, String> {
        let mut g = self.transport.lock().await;
        let t = g.as_mut().ok_or_else(|| "not connected".to_string())?;
        let payload = match t {
            ControlTransport::Quic { send, recv, .. } => {
                write_frame(send, MsgType::ListShares, 0, &[])
                    .await
                    .map_err(|e| e.to_string())?;
                read_until_type(recv, MsgType::SharesList).await?
            }
            ControlTransport::Tls { stream } => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                write_frame(&mut wr, MsgType::ListShares, 0, &[])
                    .await
                    .map_err(|e| e.to_string())?;
                read_until_type(&mut rd, MsgType::SharesList).await?
            }
        };
        let list: SharesListMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
        Ok(list.shares)
    }

    pub async fn get_tree_delta(
        &self,
        share_id: &str,
        since_seq: u64,
    ) -> Result<TreeDeltaMsg, String> {
        let req = GetTreeDeltaMsg {
            share_id: share_id.to_string(),
            since_seq,
        };
        let mut g = self.transport.lock().await;
        let t = g.as_mut().ok_or_else(|| "not connected".to_string())?;
        let payload = match t {
            ControlTransport::Quic { send, recv, .. } => {
                write_json_frame(send, MsgType::GetTreeDelta, &req)
                    .await
                    .map_err(|e| e.to_string())?;
                read_until_type(recv, MsgType::TreeDelta).await?
            }
            ControlTransport::Tls { stream } => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                write_json_frame(&mut wr, MsgType::GetTreeDelta, &req)
                    .await
                    .map_err(|e| e.to_string())?;
                read_until_type(&mut rd, MsgType::TreeDelta).await?
            }
        };
        serde_json::from_slice(&payload).map_err(|e| e.to_string())
    }

    /// Fetches a byte range (used by CfApi on-demand hydration). Uses a dedicated QUIC stream
    /// when on QUIC so it doesn't block the control stream.
    pub async fn fetch_chunk_bytes(
        &self,
        share_id: &str,
        rel_path: &str,
        offset: u64,
        length: u64,
        codec: CompressionCodec,
    ) -> Result<Vec<u8>, String> {
        let req = DownloadReqMsg {
            share_id: share_id.to_string(),
            rel_path: rel_path.to_string(),
            offset,
            length,
            preferred_codec: codec as u8,
        };

        let quic_conn = {
            let g = self.transport.lock().await;
            match g.as_ref() {
                Some(ControlTransport::Quic { conn, .. }) => Some(conn.clone()),
                _ => None,
            }
        };

        if let Some(conn) = quic_conn {
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            return download_bytes_on_stream(&mut send, &mut recv, &req).await;
        }

        let mut g = self.transport.lock().await;
        match g.as_mut() {
            Some(ControlTransport::Tls { stream }) => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                download_bytes_on_stream(&mut wr, &mut rd, &req).await
            }
            _ => Err("not connected".into()),
        }
    }

    pub async fn download_file(
        &self,
        share_id: &str,
        rel_path: &str,
        local_path: &Path,
        codec: CompressionCodec,
    ) -> Result<(u64, i64), String> {
        let req = DownloadReqMsg {
            share_id: share_id.to_string(),
            rel_path: rel_path.to_string(),
            offset: 0,
            length: 0,
            preferred_codec: codec as u8,
        };

        let quic_conn = {
            let g = self.transport.lock().await;
            match g.as_ref() {
                Some(ControlTransport::Quic { conn, .. }) => Some(conn.clone()),
                _ => None,
            }
        };

        if let Some(conn) = quic_conn {
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            return download_file_on_stream(&mut send, &mut recv, &req, local_path).await;
        }

        let mut g = self.transport.lock().await;
        match g.as_mut() {
            Some(ControlTransport::Tls { stream }) => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                download_file_on_stream(&mut wr, &mut rd, &req, local_path).await
            }
            _ => Err("not connected".into()),
        }
    }

    pub async fn upload_file(
        &self,
        share_id: &str,
        rel_path: &str,
        local_path: &Path,
        expected_base_mtime_ms: i64,
        chunk_size_bytes: usize,
        codec: CompressionCodec,
    ) -> Result<TransferDoneMsg, String> {
        let quic_conn = {
            let g = self.transport.lock().await;
            match g.as_ref() {
                Some(ControlTransport::Quic { conn, .. }) => Some(conn.clone()),
                _ => None,
            }
        };

        if let Some(conn) = quic_conn {
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            return upload_file_on_stream(
                &mut send,
                &mut recv,
                share_id,
                rel_path,
                local_path,
                expected_base_mtime_ms,
                chunk_size_bytes,
                codec,
            )
            .await;
        }

        let mut g = self.transport.lock().await;
        match g.as_mut() {
            Some(ControlTransport::Tls { stream }) => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                upload_file_on_stream(
                    &mut wr,
                    &mut rd,
                    share_id,
                    rel_path,
                    local_path,
                    expected_base_mtime_ms,
                    chunk_size_bytes,
                    codec,
                )
                .await
            }
            _ => Err("not connected".into()),
        }
    }
}

pub async fn probe_server_info(host: &str, port: u16, token: &str) -> ServerDiscoveryInfo {
    let mut info = ServerDiscoveryInfo::default();
    let Ok((tls_cfg, observed)) = build_client_tls_config(None, true) else {
        info.error = "TLS init failed".into();
        return info;
    };
    let addr = match resolve_first_addr(host, port) {
        Ok(a) => a,
        Err(e) => {
            info.error = e;
            return info;
        }
    };

    let hello = HelloMsg {
        protocol_version: PROTOCOL_VERSION,
        client_version: crate::APP_VERSION.to_string(),
        capabilities: vec!["quic", "tls", "lz4", "zstd", "blake3"]
            .into_iter()
            .map(ToString::to_string)
            .collect(),
    };

    let mut transport = match try_connect_quic(host, addr, tls_cfg.clone()).await {
        Ok((conn, send, recv)) => {
            info.transport = "quic".into();
            ControlTransport::Quic { conn, send, recv }
        }
        Err(_) => match try_connect_tls(host, addr, tls_cfg).await {
            Ok(stream) => {
                info.transport = "tls".into();
                ControlTransport::Tls { stream: Box::new(stream) }
            }
            Err(e) => {
                info.error = e;
                return info;
            }
        },
    };

    let ack_res = match &mut transport {
        ControlTransport::Quic { send, recv, .. } => send_hello_and_recv(send, recv, &hello).await,
        ControlTransport::Tls { stream } => {
            let (mut rd, mut wr) = tokio::io::split(stream);
            send_hello_and_recv(&mut wr, &mut rd, &hello).await
        }
    };
    let ack = match ack_res {
        Ok(a) => a,
        Err(e) => {
            info.error = e;
            return info;
        }
    };

    info.ok = true;
    info.version = ack.server_version.clone();
    info.auth_mode = ack.auth_mode.clone();
    info.tls_fingerprint = observed
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| ack.tls_fingerprint.clone());

    if !token.is_empty() || cfg!(windows) {
        let auth_ok = match &mut transport {
            ControlTransport::Quic { send, recv, .. } => {
                perform_auth(host, send, recv, &ack, token).await.is_ok()
            }
            ControlTransport::Tls { stream } => {
                let (mut rd, mut wr) = tokio::io::split(stream);
                perform_auth(host, &mut wr, &mut rd, &ack, token).await.is_ok()
            }
        };
        if auth_ok {
            let payload_res = match &mut transport {
                ControlTransport::Quic { send, recv, .. } => {
                    let _ = write_frame(send, MsgType::ListShares, 0, &[]).await;
                    read_until_type(recv, MsgType::SharesList).await
                }
                ControlTransport::Tls { stream } => {
                    let (mut rd, mut wr) = tokio::io::split(stream);
                    let _ = write_frame(&mut wr, MsgType::ListShares, 0, &[]).await;
                    read_until_type(&mut rd, MsgType::SharesList).await
                }
            };
            if let Ok(bytes) = payload_res
                && let Ok(list) = serde_json::from_slice::<SharesListMsg>(&bytes)
            {
                info.shares = list.shares;
            }
        }
    }

    if let ControlTransport::Quic { conn, .. } = transport {
        conn.close(0u32.into(), b"probe_done");
    }
    info
}

fn resolve_first_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolve failed for {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("No addresses resolved for {host}:{port}"))
}

async fn try_connect_quic(
    host: &str,
    addr: SocketAddr,
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<(quinn::Connection, quinn::SendStream, quinn::RecvStream), String> {
    let bind_addr = if addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let mut endpoint = quinn::Endpoint::client(bind_addr).map_err(|e| e.to_string())?;
    let quic_cfg = build_quinn_client_config(tls_cfg)?;
    endpoint.set_default_client_config(quic_cfg);

    let connecting = endpoint
        .connect(addr, host)
        .map_err(|e| format!("QUIC connect: {e}"))?;
    let conn = tokio::time::timeout(Duration::from_millis(1500), connecting)
        .await
        .map_err(|_| "QUIC timeout".to_string())?
        .map_err(|e| format!("QUIC handshake: {e}"))?;
    let (send, recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    Ok((conn, send, recv))
}

async fn try_connect_tls(
    host: &str,
    addr: SocketAddr,
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<TlsStream<TcpStream>, String> {
    let tcp = tokio::time::timeout(Duration::from_millis(3500), TcpStream::connect(addr))
        .await
        .map_err(|_| "TCP connect timeout".to_string())?
        .map_err(|e| format!("TCP connect: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("Invalid TLS server name: {host}"))?;
    let connector = TlsConnector::from(tls_cfg);
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake: {e}"))
}

async fn send_hello_and_recv<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    wr: &mut W,
    rd: &mut R,
    hello: &HelloMsg,
) -> Result<HelloAckMsg, String> {
    write_json_frame(wr, MsgType::Hello, hello)
        .await
        .map_err(|e| e.to_string())?;
    let payload = read_until_type(rd, MsgType::HelloAck).await?;
    serde_json::from_slice(&payload).map_err(|e| e.to_string())
}

async fn perform_auth<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    host: &str,
    wr: &mut W,
    rd: &mut R,
    ack: &HelloAckMsg,
    token: &str,
) -> Result<String, String> {
    if !token.is_empty() && ack.auth_mode != "sspi" {
        write_json_frame(
            wr,
            MsgType::AuthToken,
            &AuthTokenMsg {
                token: token.to_string(),
            },
        )
        .await
        .map_err(|e| e.to_string())?;
        let (ty, _, payload) = read_frame(rd).await.map_err(|e| e.to_string())?;
        return match ty {
            MsgType::AuthOk => {
                let ok: AuthOkMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                Ok(ok.username)
            }
            MsgType::AuthErr => {
                let err: AuthErrMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                Err(err.message)
            }
            _ => Err("Unexpected auth response".into()),
        };
    }

    #[cfg(windows)]
    {
        if ack.auth_mode != "token" {
            let mut sspi = crate::sspi_win::SspiClientContext::new(host)?;
            let mut server_tok: Option<Vec<u8>> = None;
            loop {
                let (out_tok, _done) = sspi.step(server_tok.as_deref())?;
                if !out_tok.is_empty() {
                    write_json_frame(
                        wr,
                        MsgType::AuthSspi,
                        &AuthSspiMsg {
                            token_hex: hex::encode(out_tok),
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                }
                let (ty, _, payload) = read_frame(rd).await.map_err(|e| e.to_string())?;
                match ty {
                    MsgType::AuthOk => {
                        let ok: AuthOkMsg =
                            serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                        return Ok(ok.username);
                    }
                    MsgType::AuthSspi => {
                        let cont: AuthSspiMsg =
                            serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                        server_tok = Some(hex::decode(&cont.token_hex).unwrap_or_default());
                    }
                    MsgType::AuthErr => {
                        let err: AuthErrMsg =
                            serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                        return Err(err.message);
                    }
                    _ => return Err("Unexpected SSPI auth response".into()),
                }
            }
        }
    }

    let _ = host;
    Err("No compatible authentication method available".into())
}

async fn read_until_type<R: AsyncRead + Unpin>(
    rd: &mut R,
    expected: MsgType,
) -> Result<Vec<u8>, String> {
    loop {
        let (ty, _, payload) = read_frame(rd).await.map_err(|e| e.to_string())?;
        if ty == MsgType::EventNotify {
            continue;
        }
        if ty == expected {
            return Ok(payload);
        }
        if ty == MsgType::Error {
            let err: ErrorMsg = serde_json::from_slice(&payload).unwrap_or(ErrorMsg {
                code: "error".into(),
                message: "server error".into(),
            });
            return Err(format!("{}: {}", err.code, err.message));
        }
        return Err(format!("Expected {expected:?}, got {ty:?}"));
    }
}

async fn download_bytes_on_stream<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    wr: &mut W,
    rd: &mut R,
    req: &DownloadReqMsg,
) -> Result<Vec<u8>, String> {
    write_json_frame(wr, MsgType::DownloadReq, req)
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    loop {
        let (ty, _, payload) = read_frame(rd).await.map_err(|e| e.to_string())?;
        match ty {
            MsgType::EventNotify => continue,
            MsgType::DataChunk => {
                let chunk = decode_data_chunk(&payload).map_err(|e| e.to_string())?;
                let raw = decompress_chunk(chunk.data, chunk.codec, chunk.raw_len as usize)
                    .map_err(|e| e.to_string())?;
                if blake3_hash(&raw) != chunk.blake3 {
                    return Err("Chunk BLAKE3 mismatch".into());
                }
                out.extend_from_slice(&raw);
            }
            MsgType::TransferDone => break,
            MsgType::Error => {
                let err: ErrorMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                return Err(err.message);
            }
            _ => return Err("Unexpected frame during range download".into()),
        }
    }
    Ok(out)
}

async fn download_file_on_stream<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    wr: &mut W,
    rd: &mut R,
    req: &DownloadReqMsg,
    local_path: &Path,
) -> Result<(u64, i64), String> {
    if let Some(parent) = local_path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    write_json_frame(wr, MsgType::DownloadReq, req)
        .await
        .map_err(|e| e.to_string())?;

    let tmp_path = local_path.with_file_name(format!(
        "{}.synccrest.tmp",
        local_path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let mut f = tokio::fs::File::create(&tmp_path)
        .await
        .map_err(|e| e.to_string())?;
    let mut total_hasher = blake3::Hasher::new();
    let mut total_bytes = 0u64;
    let mtime_ms;

    loop {
        let (ty, _, payload) = read_frame(rd).await.map_err(|e| e.to_string())?;
        match ty {
            MsgType::EventNotify => continue,
            MsgType::DataChunk => {
                let chunk = decode_data_chunk(&payload).map_err(|e| e.to_string())?;
                let raw = decompress_chunk(chunk.data, chunk.codec, chunk.raw_len as usize)
                    .map_err(|e| e.to_string())?;
                if blake3_hash(&raw) != chunk.blake3 {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err("Chunk BLAKE3 mismatch".into());
                }
                total_hasher.update(&raw);
                f.write_all(&raw).await.map_err(|e| e.to_string())?;
                total_bytes += raw.len() as u64;
            }
            MsgType::TransferDone => {
                let done: TransferDoneMsg =
                    serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                if !done.file_blake3_hex.is_empty()
                    && total_hasher.finalize().to_hex().as_str() != done.file_blake3_hex
                {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err("Whole-file BLAKE3 mismatch".into());
                }
                mtime_ms = done.mtime_unix_ms;
                break;
            }
            MsgType::Error => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                let err: ErrorMsg = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                return Err(err.message);
            }
            _ => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err("Unexpected frame during download".into());
            }
        }
    }

    f.flush().await.map_err(|e| e.to_string())?;
    drop(f);
    if mtime_ms > 0 {
        set_file_mtime_unix_ms(&tmp_path, mtime_ms);
    }
    tokio::fs::rename(&tmp_path, local_path)
        .await
        .map_err(|e| e.to_string())?;
    Ok((total_bytes, mtime_ms))
}

#[allow(clippy::too_many_arguments)]
async fn upload_file_on_stream<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    wr: &mut W,
    rd: &mut R,
    share_id: &str,
    rel_path: &str,
    local_path: &Path,
    expected_base_mtime_ms: i64,
    chunk_size_bytes: usize,
    codec: CompressionCodec,
) -> Result<TransferDoneMsg, String> {
    let mut f = tokio::fs::File::open(local_path)
        .await
        .map_err(|e| e.to_string())?;
    let meta = f.metadata().await.map_err(|e| e.to_string())?;
    let total_size = meta.len();
    let mtime_ms = filetime_unix_ms(&meta);

    write_json_frame(
        wr,
        MsgType::UploadReq,
        &UploadReqMsg {
            share_id: share_id.to_string(),
            rel_path: rel_path.to_string(),
            total_size,
            mtime_unix_ms: mtime_ms,
            expected_base_mtime_ms,
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    let eff_codec = if should_skip_compression(rel_path) {
        CompressionCodec::None
    } else {
        codec
    };
    let mut buf = vec![0u8; chunk_size_bytes.clamp(64 * 1024, 8 * 1024 * 1024)];
    let mut offset = 0u64;
    let mut total_hasher = blake3::Hasher::new();

    let mut send_stopped = false;
    loop {
        let n = f.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let raw = &buf[..n];
        total_hasher.update(raw);
        let h = blake3_hash(raw);
        let (used_codec, payload) = compress_chunk(raw, eff_codec);
        let chunk_frame = encode_data_chunk(offset, n as u32, used_codec, &h, &payload);
        if write_frame(wr, MsgType::DataChunk, 0, &chunk_frame)
            .await
            .is_err()
        {
            send_stopped = true;
            break;
        }
        offset += n as u64;
    }

    if !send_stopped {
        let _ = write_json_frame(
            wr,
            MsgType::TransferDone,
            &TransferDoneMsg {
                total_bytes: offset,
                file_blake3_hex: total_hasher.finalize().to_hex().to_string(),
                mtime_unix_ms: mtime_ms,
                conflict: false,
                remote_mtime_unix_ms: 0,
                new_rev: 0,
            },
        )
        .await;
    }

    let resp = read_until_type(rd, MsgType::TransferDone).await?;
    serde_json::from_slice(&resp).map_err(|e| e.to_string())
}
