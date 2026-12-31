use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use synccrest_core::codec::CompressionCodec;
use synccrest_core::config::{ServerConfig, ServerShareConfig, ServerTokenEntry, hash_token_with_salt};
use synccrest_core::turnbuckle::TurnBuckleState;
use synccrest_svc::agent::client::{SyncClient, probe_server_info};
use synccrest_svc::server::SyncServer;
use synccrest_svc::turnbuckle_ipc::TurnBuckleClient;
use tokio::sync::Notify;

fn make_temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "synccrest_rs_test_{name}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[tokio::test]
async fn quic_and_tls_roundtrip_security_and_indexer() {
    let base = make_temp_dir("comprehensive");
    let data_dir = base.join("srv_data");
    let share_dir = base.join("share");
    let ro_dir = base.join("readonly");
    let homes_dir = base.join("homes");
    let alice_dir = homes_dir.join("alice");
    let bob_dir = homes_dir.join("bob");
    let client_dir = base.join("client");
    for d in [
        &data_dir,
        &share_dir,
        &ro_dir,
        &alice_dir,
        &bob_dir,
        &client_dir,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }

    let payload = b"SyncCrest Rust QUIC + TLS 1.3 + Zstd + BLAKE3 test data! ".repeat(2000);
    std::fs::write(share_dir.join("hello.txt"), &payload).unwrap();
    std::fs::write(ro_dir.join("locked.txt"), b"read only content").unwrap();
    std::fs::write(alice_dir.join("alice_secret.txt"), b"alice only").unwrap();
    std::fs::write(bob_dir.join("bob_secret.txt"), b"bob only").unwrap();

    let salt = "aabbccddeeff0011";
    let alice_tok = "sc2_alice_token";
    let bob_tok = "sc2_bob_token";
    let cfg = ServerConfig {
        listen_port: 0,
        auth_mode: "token".into(),
        compression_enabled: true,
        shares: vec![
            ServerShareConfig {
                id: "share_1".into(),
                name: "Docs".into(),
                local_path: share_dir.to_string_lossy().to_string(),
                indexing_enabled: true,
                read_only: false,
            },
            ServerShareConfig {
                id: "share_ro".into(),
                name: "ReadOnly".into(),
                local_path: ro_dir.to_string_lossy().to_string(),
                indexing_enabled: true,
                read_only: true,
            },
            ServerShareConfig {
                id: "homes".into(),
                name: "UserHomes".into(),
                local_path: format!("{}/{{username}}", homes_dir.to_string_lossy()),
                indexing_enabled: true,
                read_only: false,
            },
        ],
        tokens: vec![
            ServerTokenEntry {
                id: "tok1".into(),
                label: "Alice".into(),
                username: "alice".into(),
                salt_hex: salt.into(),
                hash_hex: hash_token_with_salt(salt, alice_tok),
            },
            ServerTokenEntry {
                id: "tok2".into(),
                label: "Bob".into(),
                username: "bob".into(),
                salt_hex: salt.into(),
                hash_hex: hash_token_with_salt(salt, bob_tok),
            },
        ],
        ..Default::default()
    };

    let srv = SyncServer::new();
    srv.start_with_data_dir(cfg, Some(&data_dir)).unwrap();
    let metrics = srv.metrics();
    assert!(metrics.running);
    assert!(metrics.listen_port > 0);
    let port = metrics.listen_port;
    let fp = metrics.tls_fingerprint;

    // 1) TOFU Probe over QUIC
    let probe = probe_server_info("127.0.0.1", port, alice_tok).await;
    assert!(probe.ok, "probe failed: {}", probe.error);
    assert_eq!(probe.transport, "quic");
    assert_eq!(probe.tls_fingerprint, fp);
    assert_eq!(probe.shares.len(), 3);

    // 2) Negative: wrong TLS fingerprint must be rejected
    let bad_fp = "0".repeat(64);
    let bad_cli = SyncClient::new();
    assert!(
        bad_cli
            .connect_and_auth("127.0.0.1", port, Some(&bad_fp), alice_tok)
            .await
            .is_err()
    );

    // 3) Negative: wrong auth token must be rejected
    assert!(
        bad_cli
            .connect_and_auth("127.0.0.1", port, Some(&fp), "sc2_wrong_token")
            .await
            .is_err()
    );

    // 4) Connect over QUIC with pinned fingerprint + Alice token
    let cli = SyncClient::new();
    let user = cli
        .connect_and_auth("127.0.0.1", port, Some(&fp), alice_tok)
        .await
        .unwrap();
    assert_eq!(user, "alice");
    assert_eq!(cli.active_transport(), "quic");

    let rtt = cli.ping().await.unwrap();
    assert!(rtt >= 0.0);

    // 5) Initial tree delta
    let delta = cli.get_tree_delta("share_1", 0).await.unwrap();
    assert!(delta.full_snapshot);
    let prev_seq = delta.current_seq;
    assert!(delta.entries.iter().any(|e| e.rel_path == "hello.txt"));

    // 6) Range hydration fetch (LZ4)
    let slice = cli
        .fetch_chunk_bytes("share_1", "hello.txt", 10, 128, CompressionCodec::Lz4)
        .await
        .unwrap();
    assert_eq!(slice, &payload[10..138]);

    // 7) Full file download (Zstd + BLAKE3)
    let dst = client_dir.join("hello.txt");
    let (bytes, remote_mtime) = cli
        .download_file("share_1", "hello.txt", &dst, CompressionCodec::Zstd)
        .await
        .unwrap();
    assert_eq!(bytes as usize, payload.len());
    assert_eq!(std::fs::read(&dst).unwrap(), payload);

    // 8) Upload new file (Zstd + BLAKE3) & verify incremental delta
    let up_src = client_dir.join("uploaded.txt");
    let up_data = b"Uploaded over QUIC! ".repeat(500);
    std::fs::write(&up_src, &up_data).unwrap();
    let done = cli
        .upload_file("share_1", "uploaded.txt", &up_src, 0, 256 * 1024, CompressionCodec::Zstd)
        .await
        .unwrap();
    assert!(!done.conflict);
    assert_eq!(std::fs::read(share_dir.join("uploaded.txt")).unwrap(), up_data);

    let inc_delta = cli.get_tree_delta("share_1", prev_seq).await.unwrap();
    assert!(!inc_delta.full_snapshot);
    assert!(inc_delta.entries.iter().any(|e| e.rel_path == "uploaded.txt"));

    // 9) Conflict detection when expected_base_mtime_ms doesn't match server
    let stale_base = if remote_mtime > 10_000 { remote_mtime - 10_000 } else { 1 };
    let conf = cli
        .upload_file("share_1", "hello.txt", &up_src, stale_base, 256 * 1024, CompressionCodec::Lz4)
        .await
        .unwrap();
    assert!(conf.conflict);

    // 10) Security: path traversal & reserved names rejected cleanly
    for bad_path in ["../escape.txt", "/etc/passwd", r"C:\Windows\win.ini", "CON.txt"] {
        assert!(
            cli.fetch_chunk_bytes("share_1", bad_path, 0, 64, CompressionCodec::None)
                .await
                .is_err(),
            "expected error for bad path {bad_path}"
        );
    }

    // 11) Security: read-only share upload rejected
    assert!(
        cli.upload_file("share_ro", "attempt.txt", &up_src, 0, 64 * 1024, CompressionCodec::None)
            .await
            .is_err()
    );

    // 12) Security: {username} template share isolates Alice from Bob
    let alice_home = cli.get_tree_delta("homes", 0).await.unwrap();
    assert!(alice_home.entries.iter().any(|e| e.rel_path == "alice_secret.txt"));
    assert!(!alice_home.entries.iter().any(|e| e.rel_path == "bob_secret.txt"));
    cli.disconnect().await;

    // 13) TLS 1.3/TCP fallback roundtrip with Bob token
    let tls_cli = SyncClient::new();
    let bob_user = tls_cli
        .connect_and_auth_tls_only("127.0.0.1", port, Some(&fp), bob_tok)
        .await
        .unwrap();
    assert_eq!(bob_user, "bob");
    assert_eq!(tls_cli.active_transport(), "tls");
    assert!(tls_cli.list_shares().await.unwrap().len() == 3);
    let bob_home = tls_cli.get_tree_delta("homes", 0).await.unwrap();
    assert!(bob_home.entries.iter().any(|e| e.rel_path == "bob_secret.txt"));
    assert!(!bob_home.entries.iter().any(|e| e.rel_path == "alice_secret.txt"));
    let tls_dst = client_dir.join("hello_tls.txt");
    let (tls_bytes, _) = tls_cli
        .download_file("share_1", "hello.txt", &tls_dst, CompressionCodec::Zstd)
        .await
        .unwrap();
    assert_eq!(tls_bytes as usize, payload.len());
    assert_eq!(std::fs::read(&tls_dst).unwrap(), payload);
    let tls_up = tls_cli
        .upload_file("share_1", "uploaded_tls.txt", &up_src, 0, 128 * 1024, CompressionCodec::Lz4)
        .await
        .unwrap();
    assert!(!tls_up.conflict);
    assert_eq!(std::fs::read(share_dir.join("uploaded_tls.txt")).unwrap(), up_data);
    tls_cli.disconnect().await;

    srv.stop();
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[tokio::test]
async fn turnbuckle_unix_socket_live_events() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let base = make_temp_dir("turnbuckle_ipc");
    let sock_path = base.join("ipc.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = BufReader::new(rd);
        let mut line = String::new();

        // hello
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.contains("\"hello\""));
        wr.write_all(
            b"{\"id\":1,\"type\":\"hello_ok\",\"protocol_version\":1,\"turnbuckle_version\":\"1.0.0\"}\n",
        )
        .await
        .unwrap();

        // get_status
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.contains("\"get_status\""));
        wr.write_all(
            b"{\"id\":2,\"type\":\"status\",\"state\":\"disconnected\",\"profile_name\":\"Corp\"}\n",
        )
        .await
        .unwrap();

        // subscribe
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.contains("\"subscribe\""));

        // push live event
        tokio::time::sleep(Duration::from_millis(50)).await;
        wr.write_all(
            b"{\"type\":\"event\",\"event\":\"state_changed\",\"state\":\"connected\",\"profile_name\":\"Corp\",\"transport_mode\":\"relay\",\"rtt_ms\":38.5,\"is_metered\":false}\n",
        )
        .await
        .unwrap();
        wr.flush().await.unwrap();

        tokio::time::sleep(Duration::from_millis(250)).await;
    });

    let shutdown = Arc::new(Notify::new());
    let tb = TurnBuckleClient::new();
    tb.update_config(true, &sock_path.to_string_lossy());
    tb.spawn(shutdown.clone());

    let mut ok = false;
    for _ in 0..40 {
        let snap = tb.snapshot();
        if snap.state == TurnBuckleState::Connected
            && snap.transport_mode == "relay"
            && (snap.rtt_ms - 38.5).abs() < 0.01
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    shutdown.notify_waiters();
    let _ = server_task.await;
    let _ = std::fs::remove_dir_all(&base);
    assert!(ok, "TurnBuckleClient did not receive live connected relay event");
}
