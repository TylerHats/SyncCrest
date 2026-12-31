#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::io::{self, BufRead, Write};

fn main() {
    #[cfg(windows)]
    synccrest_svc::platform::harden_dll_search_path();

    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a.eq_ignore_ascii_case("--probe-server")) {
        let mut line = String::new();
        let _ = io::stdin().lock().read_line(&mut line);
        let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or_default();
        let host = req.get("host").and_then(|v| v.as_str()).unwrap_or("");
        let port = req.get("port").and_then(|v| v.as_u64()).unwrap_or(9443) as u16;
        let token = req.get("token").and_then(|v| v.as_str()).unwrap_or("");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let info = rt.block_on(synccrest_svc::agent::client::probe_server_info(host, port, token));
        let out = serde_json::to_string(&info).unwrap_or_else(|_| "{\"ok\":false}".into());
        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{out}");
        let _ = stdout.flush();
        std::process::exit(if info.ok { 0 } else { 1 });
    }

    #[cfg(windows)]
    {
        if args.iter().any(|a| a.eq_ignore_ascii_case("--register-root")) {
            let mut line = String::new();
            let _ = io::stdin().lock().read_line(&mut line);
            let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or_default();
            let root = req.get("root_path").and_then(|v| v.as_str()).unwrap_or("");
            let name = req
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or("SyncCrest");
            let cf = synccrest_svc::agent::cfapi_win::CfApiProvider::new();
            let resp = match cf.register_sync_root(root, name) {
                Ok(id) => serde_json::json!({ "ok": true, "sync_root_id": id }),
                Err(e) => serde_json::json!({ "ok": false, "error": e }),
            };
            let mut stdout = io::stdout().lock();
            let _ = writeln!(stdout, "{resp}");
            let _ = stdout.flush();
            std::process::exit(if resp["ok"].as_bool() == Some(true) { 0 } else { 1 });
        }

        if args.iter().any(|a| a.eq_ignore_ascii_case("--user-agent")) {
            let mut parent_pid: Option<u32> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case("--parent-pid") && i + 1 < args.len() {
                    parent_pid = args[i + 1].parse().ok();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let code = synccrest_svc::agent::run_user_agent(parent_pid);
            std::process::exit(code);
        }

        if args.iter().any(|a| a.eq_ignore_ascii_case("--status")) {
            std::process::exit(synccrest_svc::service_win::print_status_cli());
        }

        if args.iter().any(|a| a.eq_ignore_ascii_case("--console")) {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(async {
                let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    sd.notify_waiters();
                });
                synccrest_svc::service_win::run_service_runtime(shutdown).await;
            });
            std::process::exit(0);
        }

        std::process::exit(synccrest_svc::service_win::run_service_dispatcher());
    }

    #[cfg(not(windows))]
    {
        eprintln!("SyncCrestSvc is the Windows service binary; use synccrestd on Linux.");
        std::process::exit(1);
    }
}
