use std::path::PathBuf;
use std::sync::Arc;
use synccrest_svc::platform::load_server_config_from;
use synccrest_svc::server::SyncServer;
use synccrest_svc::turnbuckle_ipc::TurnBuckleClient;
use tokio::sync::Notify;

#[tokio::main]
async fn main() {
    let mut cfg_path: Option<PathBuf> = None;
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--config" && i + 1 < args.len() {
            cfg_path = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }

    let cfg = match cfg_path {
        Some(p) => load_server_config_from(&p),
        None => synccrest_svc::platform::load_server_config(),
    };

    let shutdown = Arc::new(Notify::new());
    let tb = TurnBuckleClient::new();
    tb.update_config(cfg.turnbuckle_enabled, "");
    tb.spawn(shutdown.clone());

    let server = SyncServer::new();
    let port = cfg.listen_port;
    if let Err(e) = server.start(cfg) {
        eprintln!("synccrestd failed to start: {e}");
        std::process::exit(1);
    }
    eprintln!("synccrestd v{} listening on port {port} (QUIC + TLS 1.3)", synccrest_svc::APP_VERSION);

    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    shutdown.notify_waiters();
    server.stop();
}
