# SyncCrest Wiki (v2.0.0)

Welcome to the **SyncCrest** documentation wiki.

SyncCrest is a native Windows 10/11 C++17 sync indicator, Shutdown Upload Guard, and optional CSC replacement platform shipped from a single self-contained installer with zero external runtime dependencies.

## Guides
- **[Architecture & Operating Modes](Architecture-and-Modes.md)** — Standard Client (CSC), Enhanced Client, and SyncCrest Server; control-plane service vs per-user frontend; platform-agnostic `src/core/`.
- **[Enhanced Client Setup](Enhanced-Client-Setup.md)** — Setup Wizard, Known Folder Redirection, Keep Local vs On-Demand, Explorer pinning & deduplicated offline list.
- **[Server Setup & Headless Operation](Server-Setup-and-Headless.md)** — Static tray Server Manager GUI, headless/Server Core deployment, per-share indexing, SSPI vs Token auth, TLS certificate pinning.
- **[CLI & Enterprise Deployment](CLI-and-Enterprise-Deployment.md)** — Silent installer/uninstaller switches, WinGet defaults, ADMX/GPO precedence, and `--status-json` telemetry.
- **[Mode Switching & Rollback](Mode-Switching-and-Rollback.md)** — Pre-change manifest, safe rollback of Known Folders and CSC state, and AD GPO interaction.
- **[TurnBuckle VPN/zTNA Integration](TurnBuckle-Integration.md)** — Live tunnel status events, Adaptive Tunnel Tuning, and pointer to the full IPC spec.
