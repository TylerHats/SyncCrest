# Architecture & Operating Modes

SyncCrest v2.0.0 ships **three operating modes** from the exact same `SyncCrest-Setup-2.0.0.exe` installer:

| Mode | Installer Switch | Service (`SyncCrestSvc.exe`) | Best For |
| :--- | :--- | :--- | :--- |
| **Standard Client (CSC)** *(Default)* | `/MODE=CSC` | Not installed / idle | WinGet installs & teams staying on Windows Offline Files (CSC). |
| **Enhanced Client** | `/MODE=ENHANCED` | Installed (control plane) | Replacing CSC with OneDrive-style `CfApi` cloud placeholders + streaming SyncCrest Server sync. |
| **SyncCrest Server** | `/MODE=SERVER` | Installed (TLS host + indexer) | Hosting shares with opt-in per-share indexing, SSPI/Token auth, and LZ4 streaming. |

## Process Split
- **`SyncCrestSvc.exe` (LocalSystem Windows Service)**:
  - Runs at boot in Enhanced Client and Server modes.
  - Exposes local control-plane Named Pipe `\\.\pipe\SyncCrest\v1\svc` (SYSTEM/Admins full control, Authenticated Users read-only status).
  - Bridges TurnBuckle IPC and (in Server mode) runs `SyncServer` + `ServerIndexer`.
- **`SyncCrest.exe` (Per-User Frontend)**:
  - Runs only for users with startup enabled (disable in **User Settings → Sync & Folders** or Task Manager → Startup).
  - Owns the Desktop Arc Widget, System Tray Icon, User/Admin Settings dialogs, Setup Wizard (user context so file pickers see mapped drives), and `CfApi` sync root connection.
  - In Server mode (non-headless), runs with `--server-ui` as a static tray icon opening Server Configuration.

## Platform-Agnostic Core (`src/core/`)
All wire protocol, JSON, LZ4 codec, Adaptive Tunnel Tuning, path deduplication, and TurnBuckle IPC protocol code lives in `src/core/` with **zero `<windows.h>` dependencies**, so future Linux/macOS clients or servers can share it directly.
