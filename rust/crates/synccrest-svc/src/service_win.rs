use crate::platform::{from_wide_ptr, load_server_config, wide_null};
use crate::server::SyncServer;
use crate::turnbuckle_ipc::TurnBuckleClient;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;
use synccrest_core::turnbuckle::TURNBUCKLE_DEFAULT_PIPE;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::sync::Notify;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CheckTokenMembership, FreeSid, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, SECURITY_NT_AUTHORITY,
};
use windows_sys::Win32::System::SystemServices::{
    DOMAIN_ALIAS_RID_ADMINS, SECURITY_BUILTIN_DOMAIN_RID, SECURITY_LOCAL_SYSTEM_RID,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
};

pub const SVC_NAME: &str = "SyncCrestSvc";
pub const SVC_PIPE_NAME: &str = r"\\.\pipe\SyncCrest\v1\svc";
pub const MODE_SERVER: i32 = 2;

#[derive(Debug, Clone)]
pub struct AdminSvcSettings {
    pub operating_mode: i32,
    pub server_headless: bool,
    pub turnbuckle_enabled: bool,
    pub turnbuckle_pipe_name: String,
}

pub fn load_admin_settings() -> AdminSvcSettings {
    let key = wide_null(r"Software\SyncCrest");
    let mode = read_reg_dword(&key, "OperatingMode").unwrap_or(0) as i32;
    let headless = read_reg_dword(&key, "ServerHeadless").unwrap_or(0) != 0;
    let tb_en = read_reg_dword(&key, "TurnBuckleEnabled").unwrap_or(1) != 0;
    let tb_pipe = read_reg_string(&key, "TurnBucklePipeName")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| TURNBUCKLE_DEFAULT_PIPE.to_string());
    AdminSvcSettings {
        operating_mode: mode,
        server_headless: headless,
        turnbuckle_enabled: tb_en,
        turnbuckle_pipe_name: tb_pipe,
    }
}

fn read_reg_dword(subkey: &[u16], name: &str) -> Option<u32> {
    let val_name = wide_null(name);
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            val_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    if rc == 0 { Some(data) } else { None }
}

fn read_reg_string(subkey: &[u16], name: &str) -> Option<String> {
    let val_name = wide_null(name);
    let mut size: u32 = 0;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            val_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc != 0 || size < 2 {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    let rc2 = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            val_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc2 == 0 {
        Some(unsafe { from_wide_ptr(buf.as_ptr()) })
    } else {
        None
    }
}

fn is_pipe_client_admin(raw_handle: std::os::windows::io::RawHandle) -> bool {
    unsafe {
        if ImpersonateNamedPipeClient(raw_handle) == 0 {
            return false;
        }
        let mut is_admin = 0i32;
        let mut is_sys = 0i32;
        let nt_auth = SECURITY_NT_AUTHORITY;

        let mut admin_sid = std::ptr::null_mut();
        if AllocateAndInitializeSid(
            &nt_auth,
            2,
            SECURITY_BUILTIN_DOMAIN_RID as u32,
            DOMAIN_ALIAS_RID_ADMINS as u32,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut admin_sid,
        ) != 0
        {
            CheckTokenMembership(std::ptr::null_mut(), admin_sid, &mut is_admin);
            FreeSid(admin_sid);
        }

        let mut sys_sid = std::ptr::null_mut();
        if AllocateAndInitializeSid(
            &nt_auth,
            1,
            SECURITY_LOCAL_SYSTEM_RID as u32,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut sys_sid,
        ) != 0
        {
            CheckTokenMembership(std::ptr::null_mut(), sys_sid, &mut is_sys);
            FreeSid(sys_sid);
        }

        windows_sys::Win32::Security::RevertToSelf();
        is_admin != 0 || is_sys != 0
    }
}

pub fn create_svc_pipe_with_sddl(
    pipe_name: &str,
    sddl_str: &str,
    first_instance: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let sddl = wide_null(sddl_str);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .in_buffer_size(65536)
            .out_buffer_size(65536);
        let res = opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
        );
        LocalFree(sd);
        res
    }
}

pub async fn run_service_runtime(shutdown: Arc<Notify>) {
    let adm = load_admin_settings();
    let tb = TurnBuckleClient::new();
    tb.update_config(adm.turnbuckle_enabled, &adm.turnbuckle_pipe_name);
    tb.spawn(shutdown.clone());

    let server = SyncServer::new();
    if adm.operating_mode == MODE_SERVER {
        let _ = server.start(load_server_config());
    }

    let mut first = true;
    loop {
        let pipe = match create_svc_pipe_with_sddl(
            SVC_PIPE_NAME,
            "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
            first,
        ) {
            Ok(p) => {
                first = false;
                p
            }
            Err(_) => {
                first = false;
                tokio::select! {
                    _ = shutdown.notified() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => continue,
                }
            }
        };

        tokio::select! {
            _ = shutdown.notified() => break,
            res = pipe.connect() => {
                if res.is_err() {
                    continue;
                }
                let tb_c = tb.clone();
                let srv_c = server.clone();
                tokio::spawn(async move {
                    use std::os::windows::io::AsRawHandle;
                    let raw = pipe.as_raw_handle();
                    let caller_admin = is_pipe_client_admin(raw);
                    let (rd, mut wr) = tokio::io::split(pipe);
                    let mut reader = BufReader::new(rd);
                    let mut line = String::new();
                    if let Ok(n) = tokio::time::timeout(
                        Duration::from_secs(3),
                        reader.read_line(&mut line),
                    ).await.unwrap_or(Ok(0))
                        && n > 0
                    {
                        let reply = handle_pipe_command(line.trim(), caller_admin, &tb_c, &srv_c);
                        let _ = wr.write_all(reply.as_bytes()).await;
                        let _ = wr.flush().await;
                    }
                });
            }
        }
    }

    server.stop();
}

fn handle_pipe_command(
    line: &str,
    caller_admin: bool,
    tb: &TurnBuckleClient,
    server: &SyncServer,
) -> String {
    let Ok(req) = serde_json::from_str::<Value>(line) else {
        return format!("{}\n", json!({ "ok": false, "error": "invalid_json" }));
    };
    let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
    let resp = match cmd {
        "get_service_status" => {
            let adm = load_admin_settings();
            let snap = tb.snapshot();
            json!({
                "ok": true,
                "version": crate::APP_VERSION,
                "operating_mode": adm.operating_mode,
                "server_headless": adm.server_headless,
                "turnbuckle_state": snap.state.as_str(),
                "turnbuckle_profile": snap.profile_name,
                "turnbuckle_transport": snap.transport_mode,
                "turnbuckle_rtt_ms": snap.rtt_ms,
                "turnbuckle_metered": snap.is_metered,
            })
        }
        "get_turnbuckle_status" => {
            let snap = tb.snapshot();
            json!({
                "ok": true,
                "state": snap.state.as_str(),
                "profile_name": snap.profile_name,
                "transport_mode": snap.transport_mode,
                "rtt_ms": snap.rtt_ms,
                "is_metered": snap.is_metered,
            })
        }
        "reload_server_config" => {
            if !caller_admin {
                json!({ "ok": false, "error": "access_denied" })
            } else {
                let adm = load_admin_settings();
                tb.update_config(adm.turnbuckle_enabled, &adm.turnbuckle_pipe_name);
                if adm.operating_mode == MODE_SERVER {
                    let sc = load_server_config();
                    if server.is_running() {
                        let _ = server.reload_config(sc, None);
                    } else {
                        let _ = server.start(sc);
                    }
                } else if server.is_running() {
                    server.stop();
                }
                json!({ "ok": true, "reloaded": true })
            }
        }
        "trigger_reindex" => {
            if !caller_admin {
                json!({ "ok": false, "error": "access_denied" })
            } else {
                server.trigger_reindex();
                json!({ "ok": true, "reindexing": true })
            }
        }
        "get_server_metrics" => {
            let m = server.metrics();
            json!({
                "ok": true,
                "running": m.running,
                "listen_port": m.listen_port,
                "tls_fingerprint": m.tls_fingerprint,
                "connected_clients": m.connected_clients,
                "bytes_sent": m.bytes_sent,
                "bytes_recv": m.bytes_recv,
                "share_statuses": m.share_statuses,
            })
        }
        _ => json!({ "ok": false, "error": "unknown_cmd" }),
    };
    format!("{resp}\n")
}

pub fn print_status_cli() -> i32 {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let ok = rt.block_on(async {
        use tokio::net::windows::named_pipe::ClientOptions;
        let Ok(stream) = ClientOptions::new().open(SVC_PIPE_NAME) else {
            return Err(());
        };
        let (rd, mut wr) = tokio::io::split(stream);
        wr.write_all(b"{\"cmd\":\"get_service_status\"}\n")
            .await
            .map_err(|_| ())?;
        wr.flush().await.map_err(|_| ())?;
        let mut reader = BufReader::new(rd);
        let mut line = String::new();
        reader.read_line(&mut line).await.map_err(|_| ())?;
        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or(line));
            Ok(())
        } else {
            Err(())
        }
    });
    if ok.is_ok() {
        0
    } else {
        println!("{{\"running\":false,\"error\":\"service_pipe_unreachable\"}}");
        1
    }
}

define_windows_service!(ffi_service_main, my_service_main);

fn my_service_main(_args: Vec<OsString>) {
    let shutdown = Arc::new(Notify::new());
    let shutdown_ctrl = shutdown.clone();

    let status_handle = match service_control_handler::register(SVC_NAME, move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            shutdown_ctrl.notify_waiters();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) {
        Ok(h) => h,
        Err(_) => return,
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(3),
        process_id: None,
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    rt.block_on(run_service_runtime(shutdown));

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

pub fn run_service_dispatcher() -> i32 {
    match service_dispatcher::start(SVC_NAME, ffi_service_main) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
