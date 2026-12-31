use std::sync::{Arc, RwLock};
use synccrest_core::turnbuckle::{
    TURNBUCKLE_DEFAULT_PIPE, TURNBUCKLE_DEFAULT_UNIX_SOCKET, TbMsgKind, TurnBuckleSnapshot,
    TurnBuckleState, build_hello_request, build_simple_request, parse_message_line,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Notify;

#[derive(Clone)]
pub struct TurnBuckleClient {
    inner: Arc<Inner>,
}

struct Inner {
    snapshot: RwLock<TurnBuckleSnapshot>,
    config: RwLock<TbConfig>,
    notify: Notify,
    changed: Notify,
}

#[derive(Clone)]
struct TbConfig {
    enabled: bool,
    endpoint: String,
}

impl Default for TurnBuckleClient {
    fn default() -> Self {
        Self::new()
    }
}

impl TurnBuckleClient {
    pub fn new() -> Self {
        let default_ep = if cfg!(windows) {
            TURNBUCKLE_DEFAULT_PIPE.to_string()
        } else {
            TURNBUCKLE_DEFAULT_UNIX_SOCKET.to_string()
        };
        Self {
            inner: Arc::new(Inner {
                snapshot: RwLock::new(TurnBuckleSnapshot::default()),
                config: RwLock::new(TbConfig {
                    enabled: true,
                    endpoint: default_ep,
                }),
                notify: Notify::new(),
                changed: Notify::new(),
            }),
        }
    }

    pub fn update_config(&self, enabled: bool, endpoint: &str) {
        let ep = if endpoint.trim().is_empty() {
            if cfg!(windows) {
                TURNBUCKLE_DEFAULT_PIPE.to_string()
            } else {
                TURNBUCKLE_DEFAULT_UNIX_SOCKET.to_string()
            }
        } else {
            endpoint.trim().to_string()
        };
        if let Ok(mut cfg) = self.inner.config.write() {
            cfg.enabled = enabled;
            cfg.endpoint = ep;
        }
        if !enabled {
            self.set_state(TurnBuckleState::Disabled);
        }
        self.inner.notify.notify_waiters();
    }

    pub fn snapshot(&self) -> TurnBuckleSnapshot {
        self.inner
            .snapshot
            .read()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub fn spawn(&self, shutdown: Arc<Notify>) {
        let me = self.clone();
        tokio::spawn(async move {
            me.run_loop(shutdown).await;
        });
    }

    fn set_state(&self, state: TurnBuckleState) {
        if let Ok(mut snap) = self.inner.snapshot.write() {
            snap.state = state;
        }
        self.inner.changed.notify_waiters();
    }

    async fn run_loop(&self, shutdown: Arc<Notify>) {
        let mut backoff_ms = 1000u64;
        loop {
            let cfg = self
                .inner
                .config
                .read()
                .map(|c| c.clone())
                .unwrap_or(TbConfig {
                    enabled: false,
                    endpoint: String::new(),
                });

            if !cfg.enabled {
                self.set_state(TurnBuckleState::Disabled);
                tokio::select! {
                    _ = shutdown.notified() => return,
                    _ = self.inner.notify.notified() => continue,
                }
            }

            let res = self.run_session(&cfg.endpoint, &shutdown).await;
            if let Err(ShutdownOrRetry::Shutdown) = res {
                return;
            }
            if matches!(res, Ok(())) {
                backoff_ms = 1000;
            } else {
                self.set_state(TurnBuckleState::NotInstalled);
                backoff_ms = (backoff_ms * 2).min(15_000);
            }

            tokio::select! {
                _ = shutdown.notified() => return,
                _ = self.inner.notify.notified() => { backoff_ms = 500; }
                _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
            }
        }
    }

    async fn run_session(
        &self,
        endpoint: &str,
        shutdown: &Arc<Notify>,
    ) -> Result<(), ShutdownOrRetry> {
        #[cfg(windows)]
        let stream = {
            use tokio::net::windows::named_pipe::ClientOptions;
            ClientOptions::new()
                .open(endpoint)
                .map_err(|_| ShutdownOrRetry::Retry)?
        };
        #[cfg(unix)]
        let stream = {
            tokio::net::UnixStream::connect(endpoint)
                .await
                .map_err(|_| ShutdownOrRetry::Retry)?
        };

        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = BufReader::new(rd);

        let hello = build_hello_request(1, "SyncCrestSvc", crate::APP_VERSION);
        wr.write_all(hello.as_bytes())
            .await
            .map_err(|_| ShutdownOrRetry::Retry)?;
        let st_req = build_simple_request(2, "get_status");
        wr.write_all(st_req.as_bytes())
            .await
            .map_err(|_| ShutdownOrRetry::Retry)?;
        let sub_req = build_simple_request(3, "subscribe");
        wr.write_all(sub_req.as_bytes())
            .await
            .map_err(|_| ShutdownOrRetry::Retry)?;
        wr.flush().await.map_err(|_| ShutdownOrRetry::Retry)?;

        let mut next_id = 4i32;
        let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(20));
        ping_interval.tick().await;
        let mut line = String::new();

        loop {
            line.clear();
            tokio::select! {
                _ = shutdown.notified() => return Err(ShutdownOrRetry::Shutdown),
                _ = self.inner.notify.notified() => return Ok(()),
                _ = ping_interval.tick() => {
                    let ping = build_simple_request(next_id, "ping");
                    next_id = next_id.wrapping_add(1).max(1);
                    if wr.write_all(ping.as_bytes()).await.is_err() || wr.flush().await.is_err() {
                        return Err(ShutdownOrRetry::Retry);
                    }
                }
                res = reader.read_line(&mut line) => {
                    let n = res.map_err(|_| ShutdownOrRetry::Retry)?;
                    if n == 0 {
                        return Err(ShutdownOrRetry::Retry);
                    }
                    if let Some(msg) = parse_message_line(line.trim()) {
                        match msg.kind {
                            TbMsgKind::HelloOk | TbMsgKind::Status | TbMsgKind::Event => {
                                if let Ok(mut snap) = self.inner.snapshot.write() {
                                    snap.apply_fields(&msg.raw);
                                }
                                self.inner.changed.notify_waiters();
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

enum ShutdownOrRetry {
    Shutdown,
    Retry,
}
