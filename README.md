# SyncCrest

<div align="center">
  <img src="assets/logo.png" alt="SyncCrest Logo" width="160" />

  <h3>Native Windows 10/11 Sync Indicator, Shutdown Upload Guard, and Optional CSC Replacement</h3>

  <p>
    <a href="https://github.com/TylerHats/SyncCrest/releases/latest"><img src="https://img.shields.io/github/v/release/TylerHats/SyncCrest?style=flat-square&labelColor=11161F&label=Release&color=10B981&logo=github" alt="Latest release" /></a>
    <img src="https://img.shields.io/badge/WinGet-TylerHats.SyncCrest-0078D4?style=flat-square&labelColor=11161F&logo=windows" alt="WinGet TylerHats.SyncCrest" />
    <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-38BDF8?style=flat-square&labelColor=11161F&logo=windows" alt="Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Engine-Rust%202024%20%7C%20QUIC%20%7C%20TLS%201.3%20%7C%20C%2B%2B17-818CF8?style=flat-square&labelColor=11161F" alt="Rust 2024 and C++17" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-F59E0B?style=flat-square&labelColor=11161F" alt="License GPL-3.0-or-later" /></a>
  </p>
</div>

---

## Install via WinGet

```powershell
winget install TylerHats.SyncCrest
```

WinGet installs the default **Standard Client (CSC)** mode, preserving existing behavior cleanly. Upgrade anytime with `winget upgrade TylerHats.SyncCrest`.

---

## Three Modes, One Installer (`SyncCrest-Setup-2.0.0.exe`)

| Mode | Silent Flag | Purpose |
| :--- | :--- | :--- |
| **Standard Client (CSC)** *(Default)* | `/MODE=CSC` | Lightweight desktop & tray sync arc + Shutdown Upload Guard for Windows Offline Files (CSC). |
| **Enhanced Client** | `/MODE=ENHANCED` | Replaces CSC with OneDrive-style Windows **Cloud Files API (`CfApi`)** placeholders, Known Folder Redirection Setup Wizard, and high-speed streaming from SyncCrest Server. |
| **SyncCrest Server** | `/MODE=SERVER` *(+ optional `/HEADLESS`)* | Always-on Rust service (Windows `SyncCrestSvc.exe` or Linux `synccrestd`) hosting shares with opt-in per-share indexing, QUIC + TLS 1.3 (`rustls`), SSPI/Token auth, Zstd/LZ4 compression, and BLAKE3 integrity. |

Operating mode can be changed later in **Administrator Settings...** with pre-change rollback tracking (`rollback_manifest.json`).

---

## Visual States in Action

| Desktop Widget (`Scale = 120%`) | System Tray Mini-Arc (`3x` zoom) | Optional Speed &amp; ETA Tag (`Desktop Only`) |
| :---: | :---: | :---: |
| ![SyncCrest Desktop Arc Animation](docs/media/desktop-arc.gif) | ![SyncCrest System Tray Animation](docs/media/tray-arc.gif) | ![Desktop Transfer Speed and ETA](docs/media/desktop-transfer-tag.png) |

| State | Arc Behavior | Meaning |
| :--- | :--- | :--- |
| **Synced** | Full emerald-green (`#2ECC71`) | Local cache and server are up to date. |
| **Catching Up** | Amber-yellow (`#F1C40F`), left fills center → left | Pulling remote updates. |
| **Uploading / Offline** | Coral-red (`#E74C3C`), right fills to completion | Local changes queued or uploading (backed by Shutdown Upload Guard). |
| **Conflict** | Amber badge (`!`) below arc | Version conflict awaiting review. |
| **Paused** | Slate (`#94A3B8`) with pause bars | Automatic sync temporarily paused. |

---

## What's New in v2.0.0

* **Split User &amp; Admin Settings**: Tabbed User Settings with a spacious full-width synced folders list (no more cut-off paths!), deduplicated *"Always available offline"* pinned locations list, and UAC-protected Administrator Settings for mode switching, server/tunnel settings, and Windows `NetCache` CSC policies.
* **Enhanced Client + `CfApi` Cloud Placeholders**: Setup Wizard for Desktop, Documents, Downloads, Music, Pictures, Videos, and custom **Others** pairs — per-folder **Always Keep Local** or **On-Demand (Cloud-First)** policies, live copy progress, Explorer refresh, and safe rollback.
* **SyncCrest Server (`SyncCrestSvc.exe`)**: Native Schannel TLS + SSPI (Kerberos/NTLM impersonation) and salted SHA-256 Enrollment Tokens, opt-in per-share indexing, static tray GUI (`--server-ui`), or `/HEADLESS` Server Core operation.
* **Adaptive Tunnel Tuning &amp; LZ4 Wire Compression**: Pure C++17 `src/core/` auto-tunes chunk sizes (`256 KB`–`4 MB`) and parallel streams from live RTT and link state, skipping already-compressed media/archives automatically.
* **TurnBuckle VPN / zTNA Connector**: Opt-in read-only local Named Pipe IPC (`\\.\pipe\TurnBuckle\v1\ipc`) for instant tunnel connect/disconnect reaction and relay/metered tuning — see [`docs/turnbuckle-ipc-spec.md`](docs/turnbuckle-ipc-spec.md).

---

## Documentation &amp; Wiki

Detailed guides live in [`docs/wiki/`](docs/wiki/Home.md):

* [Architecture &amp; Operating Modes](docs/wiki/Architecture-and-Modes.md)
* [Enhanced Client Setup Wizard](docs/wiki/Enhanced-Client-Setup.md)
* [Server Setup &amp; Headless Operation](docs/wiki/Server-Setup-and-Headless.md)
* [CLI Switches, WinGet &amp; Enterprise ADMX/GPO](docs/wiki/CLI-and-Enterprise-Deployment.md)
* [Mode Switching &amp; Rollback](docs/wiki/Mode-Switching-and-Rollback.md)
* [TurnBuckle Integration](docs/wiki/TurnBuckle-Integration.md) &amp; [IPC Specification](docs/turnbuckle-ipc-spec.md)

---

## Building from Source (Linux / WSL Cross-Compile)

```bash
./build.sh
```

Requires `x86_64-w64-mingw32-g++`, `x86_64-w64-mingw32-windres`, host `g++`, Rust (`cargo` + `cargo-xwin` for `x86_64-pc-windows-msvc`), Python 3 (`pillow`), and `cabextract`. Builds, audits PE32+ headers/imports/resources, and verifies `dist/SyncCrest.exe`, `dist/SyncCrestSvc.exe`, `dist/Uninstall.exe`, `dist/SyncCrest-Setup-2.0.0.exe` (zero external runtime DLLs), and Linux `dist/synccrestd`. Pass `--sign-url <URL>` (or set `SIGN_URL`) to Authenticode-sign all internal EXEs and the final installer.

---

## License

Copyright (C) 2026 Tyler Hatfield.

Released under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** — see [LICENSE](LICENSE).

---

### How this project is built:
_I'm not a classically trained developer. I'm more of a project architect and manager. I work with several AI agents to build out code bases, fix bugs and maintain my projects. I take great care in their design, testing and hardening, though my lack of a traditional software background may show from time to time, so I appreciate all feedback! Everything I post in issues, PRs, emails or chat messages is written directly by me, never an agent._
