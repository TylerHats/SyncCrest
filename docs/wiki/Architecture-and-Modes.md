# Architecture & Operating Modes

SyncCrest v2.0.0 ships **three operating modes** from the exact same `SyncCrest-Setup-2.0.0.exe` installer, combining a lightweight native C++17 Win32 frontend with a memory-safe **Rust 2024** sync/service engine:

| Mode | Installer Switch | Service (`SyncCrestSvc.exe`) | Best For |
| :--- | :--- | :--- | :--- |
| **Standard Client (CSC)** *(Default)* | `/MODE=CSC` | Not installed / idle | WinGet installs & teams staying on Windows Offline Files (CSC). |
| **Enhanced Client** | `/MODE=ENHANCED` | Installed + per-user `--user-agent` | Replacing CSC with OneDrive-style `CfApi` cloud placeholders + QUIC/TLS 1.3 sync from SyncCrest Server. |
| **SyncCrest Server** | `/MODE=SERVER` | Installed (QUIC + TLS 1.3 host + indexer) | Hosting shares with opt-in per-share indexing, SSPI/Token auth, adaptive Zstd/LZ4 streaming, and BLAKE3 verification. |

## Process Split
- **`SyncCrestSvc.exe` (Multi-Call Rust 2024 Binary — static CRT, zero external DLLs)**:
  - **Windows Service (`LocalSystem`)**: Runs at boot in Enhanced Client and Server modes. Exposes control-plane Named Pipe `\\.\pipe\SyncCrest\v1\svc` (SYSTEM/Admins full control, Authenticated Users read-only status), bridges TurnBuckle IPC, and in Server mode runs the dual **QUIC (`quinn`) + TLS 1.3/TCP (`tokio-rustls`)** server (`ALPN synccrest/3`) with live filesystem indexing.
  - **Per-User Enhanced Agent (`--user-agent --parent-pid <pid>`)**: Launched by `SyncCrest.exe` in Enhanced Client mode with a strict SID-scoped pipe `\\.\pipe\SyncCrest\v1\agent-<SID>`. Owns the lazy-loaded `cldapi.dll` (`CfApi`) sync root connection, QUIC-first sync engine, local watcher, conflict detection, and live snapshot streaming back to the UI.
  - **Helper Subcommands (`--probe-server`, `--register-root`)**: Receive JSON requests over stdin (never passing auth tokens on command lines) for the Setup Wizard.
- **`synccrestd` (Linux Rust Server Binary)**:
  - Compiled from the same `rust/` workspace for hosting SyncCrest shares natively on Linux servers with the identical SC3 wire protocol (QUIC + TLS 1.3, Zstd/LZ4, BLAKE3, token auth, TurnBuckle Unix socket).
- **`SyncCrest.exe` (Per-User Win32 C++17 Frontend)**:
  - Runs only for users with startup enabled (disable in **User Settings → Sync & Folders** or Task Manager → Startup).
  - Owns the Desktop Arc Widget, System Tray Icon, User/Admin Settings dialogs, legacy CSC monitor, Setup Wizard, and (in Server non-headless mode) the static `--server-ui` tray icon.

## Platform-Agnostic Core (`rust/crates/synccrest-core`)
All SC3 wire protocol framing, path safety validation, LZ4/Zstd compression codecs, BLAKE3 hashing, Adaptive Tunnel Tuning, pinned-path deduplication, `server_config.json` token verification, and TurnBuckle NDJSON IPC live in `synccrest-core` with zero OS dependencies.
