# Server Setup & Headless Operation

Install **SyncCrest Server** from the same installer:
- Interactive: choose **SyncCrest Server** (check **Headless / Backend Only** for Windows Server Core or background-only installs).
- Silent / Headless:
  ```powershell
  SyncCrest-Setup-2.0.0.exe /S /MODE=SERVER /HEADLESS /PORT=9443 /AUTH=BOTH
  ```

## Server Manager GUI (`--server-ui`)
On non-headless server installs, `SyncCrest.exe --server-ui` runs as a static tray icon. Click it to open **SyncCrest Server Configuration**:
- Add/remove shares (supports `{username}` path templates with traversal validation).
- Toggle **Indexing** per share (`Enabled` uses live `ReadDirectoryChangesW` + NTFS USN detection; `Off` serves live directory walks on demand).
- Configure Auth Mode: **Windows Integrated (SSPI / Kerberos / NTLM)**, **Enrollment Tokens**, or **Both**.
- Generate enrollment tokens (stored as salted SHA-256 hashes in `%ProgramData%\SyncCrest\server_config.json`).
- Configure listen port (`9443`) and LZ4 wire compression.

## Headless Configuration
Edit `%ProgramData%\SyncCrest\server_config.json` directly and reload the service:
```powershell
Restart-Service SyncCrestSvc
```
Query live status from `SyncCrestSvc.exe`:
```powershell
"C:\Program Files\SyncCrest\SyncCrestSvc.exe" --status
```

## Security Notes
- On first start, SyncCrest Server auto-provisions a self-signed X.509 TLS certificate in `LocalMachine\My` and exports its SHA-256 fingerprint for client pinning.
- In SSPI mode, SyncCrest Server impersonates the authenticated Windows user (`ImpersonateSecurityContext`) so native NTFS ACLs apply automatically.
- All client-supplied relative paths are validated against `..`, drive letters, UNC prefixes, and NTFS alternate data streams (`:`).
