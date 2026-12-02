# SyncCrest

<div align="center">
  <img src="assets/logo.png" alt="SyncCrest Logo" width="160" />

  <h3>Native Windows 10/11 Desktop &amp; System Tray Sync Arc Indicator and Shutdown Guard for Windows Offline Files (CSC)</h3>

  <p>
    <a href="https://github.com/TylerHats/SyncCrest/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/Release-v1.0.0-10B981?style=flat-square&labelColor=11161F&logo=github" alt="Release v1.0.0" /></a>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-38BDF8?style=flat-square&labelColor=11161F&logo=windows" alt="Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Native-C%2B%2B17%20%7C%20Win32%20%7C%20CSC%20COM-818CF8?style=flat-square&labelColor=11161F" alt="Native C++17 Win32 CSC COM" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-F59E0B?style=flat-square&labelColor=11161F" alt="License GPL-3.0" /></a>
  </p>
</div>

---

## Overview

**SyncCrest** gives Windows Offline Files (**Client-Side Caching / CSC**) and Folder Redirection users clear, real-time visibility into background synchronization without Desktop Explorer icon flicker or third-party runtime dependencies.

When working over VPNs, Windows automatically shifts redirected folders into **Slow-Link Mode** (~80 ms default threshold) so opening cached files stays instantaneous while uploads and downloads run asynchronously in the background. SyncCrest sits unobtrusively on your desktop and system tray so you can immediately tell:

1. **After boot, wake, or VPN connect** — whether background catch-up downloads from the file server have finished.
2. **During offline edits & before shutdown** — whether locally modified files (`Dirty`) are still queued or uploading, backed by an active Windows **Shutdown Upload Guard** that warns before power-off or sign-out until edits reach the server.

---

## Visual States in Action

| Desktop Widget (`Scale = 120%`) | System Tray Mini-Arc (`3x` zoom) |
| :---: | :---: |
| ![SyncCrest Desktop Arc Animation](docs/media/desktop-arc.gif) | ![SyncCrest System Tray Animation](docs/media/tray-arc.gif) |

| Visual State | Arc &amp; Cue Behavior | Meaning |
| :--- | :--- | :--- |
| **Synced** | Full emerald-green arc (`#2ECC71`) | Local cache and file server are up to date (`0` pending uploads or downloads). |
| **Catching Up** | Amber-yellow (`#F1C40F`), right half full, left fills center &rarr; left | Background logon, wake, or reconnect catch-up sync is pulling remote updates. |
| **Uploading / Offline** | Coral-red (`#E74C3C`), left half full, right partially emptied &rarr; fills right | Local offline modifications are pending upload or actively uploading to the server. |
| **Conflict** | Amber badge (`!`) centered below the arc | One or more version conflicts require review in Pending &amp; Conflicts or Sync Center. |
| **Paused** | Slate arc (`#94A3B8`) with pause bars (`\|\|`) | Automatic logon/reconnect catch-up syncs are temporarily paused by the user. |

---

## Screenshots

| Dark System Theme (`Auto`) | Light System Theme (`Auto`) |
| :---: | :---: |
| ![Dark Theme Widget](docs/media/desktop-dark.png) | ![Light Theme Widget](docs/media/desktop-light.png) |

| Pending &amp; Conflicted Files Popover | Live-Preview Settings Dialog |
| :---: | :---: |
| ![Pending and Conflicted Files](docs/media/details-popover.png) | ![Settings Dialog](docs/media/settings-dialog.png) |

<p align="center">
  <img src="docs/media/installer.png" alt="SyncCrest Setup Installer" width="440" />
</p>

---

## Key Features

* **Direct Windows CSC COM Integration**: Subscribes directly to `IOfflineFilesEvents` via `IConnectionPointContainer` and drives `IOfflineFilesCache::Synchronize` with native `IOfflineFilesSyncProgress` item callbacks and `IOfflineFilesSyncConflictHandler` policies (with `Win32_OfflineFilesCache` / `Win32_OfflineFilesItem` WMI fallback).
* **Synchronized Desktop &amp; System Tray Indicators**: Run **Both Desktop Widget &amp; System Tray** (default), **Desktop Widget Only**, or **System Tray Icon Only**, complete with optional tray balloon transition alerts for catch-ups, completed uploads, and sync conflicts.
* **Shutdown &amp; Logoff Upload Guard (Default On)**: Uses `ShutdownBlockReasonCreate` and `WM_QUERYENDSESSION` when pending local edits (`dirtyCount > 0`) exist, nudging an immediate upload if the server is reachable and blocking accidental shutdown data loss.
* **Click-Through Inspection &amp; Pause Control**: Left-clicking either indicator opens the **Pending &amp; Conflicted Files** popover (`Sync Now`, `Pause Sync` / `Resume Sync` with real-time `QueryAbort` cancellation, `Open Folder`, and `Open Sync Center`). Double-clicking opens `mobsync.exe` directly.
* **Wake, VPN &amp; Startup Sync Triggers**: Automatically triggers catch-up sync at logon, system resume (`WM_POWERBROADCAST`), and IP interface transitions (`NotifyIpInterfaceChange`).
* **Follow System Theme &amp; Desktop Pinning**: Dynamically follows Windows `AppsUseLightTheme` / `SystemUsesLightTheme` (`WM_SETTINGCHANGE` `ImmersiveColorSet`), remains visible across **Show Desktop (`Win+D`)** without covering normal application windows, and supports Ctrl+Drag / position locking.
* **Zero Runtime Dependencies**: Self-contained statically linked x64 C++17 / Win32 / GDI+ binaries (`SyncCrest.exe`, `Uninstall.exe`, `SyncCrest-Setup-1.0.0.exe`).

---

## Enterprise Deployment &amp; Silent Installation

`SyncCrest-Setup-1.0.0.exe` supports unattended RMM/Intune/GPO deployment via silent CLI switches that configure machine-wide defaults under `HKLM\Software\SyncCrest` (and current user settings under `HKCU\Software\SyncCrest`):

### Silent Installer Switches

| Switch | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `/S` \| `/SILENT` \| `/VERYSILENT` | — | Interactive | Runs unattended without GUI prompts; returns `0` or `3010` (CSC reboot required). |
| `/DISPLAY=` | `BOTH` \| `DESKTOP` \| `TRAY` | `BOTH` | Sets active indicator visibility mode (desktop widget, tray icon, or both). |
| `/BG=` | `AUTO` \| `NONE` \| `DARK` \| `LIGHT` | `AUTO` | Sets widget background style (`AUTO` follows Windows system theme). |
| `/OPACITY=` | `0`–`100` | `62` | Sets backdrop pill opacity percentage. |
| `/SCALE=` | `50`–`250` | `100` | Sets desktop widget scale percentage. |
| `/LOCK` \| `/UNLOCK` | — | Unlocked | Locks or unlocks desktop widget dragging position. |
| `/SHUTDOWNGUARD=` | `ON` \| `OFF` | `ON` | Enables or disables shutdown/logoff blocking while local files remain dirty. |
| `/NOTIFICATIONS=` | `ON` \| `OFF` | `ON` | Enables or disables tray transition toast notifications. |
| `/PATH=` | `<UNC Prefix>` | Auto-detect | Restricts monitoring to a specific UNC root (supports `%USERNAME%`, etc.). |
| `/POLL=` | `2`–`60` | `3` | Sets idle WMI poll interval in seconds. |
| `/CONFLICT=` | `LOG` \| `LATEST` \| `LOCAL` \| `REMOTE` | `LOG` | Sets COM sync conflict resolution policy (`LOG` defers to Sync Center). |
| `/DIR=` | `<Directory Path>` | `C:\Program Files\SyncCrest` | Overrides installation destination folder. |
| `/NOSTARTUP` | — | Enabled | Skips adding the all-users `HKLM\...\Run` logon startup entry. |
| `/NOSHORTCUT` | — | Enabled | Skips creating Start Menu shortcuts under `All Users`. |
| `/NOCSC` \| `/NOENABLECSC` | — | Enabled | Leaves disabled Windows Offline Files service unchanged instead of enabling it. |
| `/NORUN` \| `/NOLAUNCH` | — | Launch | Installs files and configuration without launching SyncCrest immediately. |

**Example unattended enterprise install:**

```powershell
SyncCrest-Setup-1.0.0.exe /S /DISPLAY=BOTH /BG=AUTO /SHUTDOWNGUARD=ON /NOTIFICATIONS=ON /CONFLICT=LATEST /POLL=3
```

---

### Registry &amp; Group Policy Precedence (`ADMX` / `ADML`)

SyncCrest loads configuration with a 4-tier enterprise cascade (later tiers override earlier tiers):

```text
1. HKLM\Software\SyncCrest              (Machine defaults set by admin / installer)
2. HKCU\Software\SyncCrest              (Per-user overrides from Settings UI)
3. HKLM\Software\Policies\SyncCrest     (Machine GPO enforcement)
4. HKCU\Software\Policies\SyncCrest     (User GPO enforcement)
```

Ready-to-import Group Policy templates are included in [`deploy/admx/`](deploy/admx/):

* [`deploy/admx/SyncCrest.admx`](deploy/admx/SyncCrest.admx)
* [`deploy/admx/en-US/SyncCrest.adml`](deploy/admx/en-US/SyncCrest.adml)

Copy both into `%SystemRoot%\PolicyDefinitions\` (or your domain Central Store `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\`) to configure Display Mode, Theme Style, Opacity/Radius/Scale/Thickness, Lock Position, UNC Filter Path, Poll Interval, Auto-Sync/Shutdown Guard/Notifications, and Conflict Policy centrally.

---

### RMM &amp; Script Telemetry (`--status-json`)

Query live Offline Files state directly from automation scripts, Intune remediations, or RMM checks:

```powershell
& "C:\Program Files\SyncCrest\SyncCrest.exe" --status-json
```

**Sample output:**

```json
{
  "app": "SyncCrest",
  "version": "1.0.0",
  "state": "synced",
  "statusText": "Synced",
  "cscEnabled": true,
  "cscActive": true,
  "connectMode": "online",
  "serverReachable": true,
  "totalItems": 10,
  "dirtyCount": 0,
  "sparseCount": 0,
  "conflictCount": 0,
  "localDirtyBytes": 0,
  "remoteDirtyBytes": 0,
  "shutdownBlocked": false,
  "monitoredShares": [
    "\\\\fileserver\\RedirectedFolders\\alex"
  ],
  "pendingItems": []
}
```

---

## Building from Source (Linux / WSL Cross-Compile)

SyncCrest builds deterministically from Linux/WSL targeting Windows x64 (`PE32+`) with zero external Windows runtime dependencies.

### Prerequisites

* `x86_64-w64-mingw32-g++` (`mingw-w64`) and `x86_64-w64-mingw32-windres`
* Host `g++` (to compile and run host C++ unit tests in `tests/test_logic.cpp`)
* Python 3 with `pillow` and `pefile`
* *(Optional)* `osslsigncode` + an Authenticode signing endpoint if producing signed binaries

### Compile &amp; Package

```bash
# Standard unsigned build + C++ unit tests + PE/RCDATA verification
./build.sh

# Optional: pass a signing service endpoint via environment variable or flag
SIGN_URL="https://your-signing-endpoint.example/sign" ./build.sh
# or
./build.sh --sign-url "https://your-signing-endpoint.example/sign"
```

Outputs are generated into `dist/`:

* `dist/SyncCrest.exe` — Main desktop &amp; tray monitor executable
* `dist/Uninstall.exe` — Standalone GUI/silent uninstaller (`/S` supported)
* `dist/SyncCrest-Setup-1.0.0.exe` — Self-contained installer embedding both payloads as `RCDATA` resources

---

## WinGet Distribution Note

To publish SyncCrest on the Windows Package Manager community repository (`microsoft/winget-pkgs`), generate three manifest YAML files (`TylerHats.SyncCrest.yaml`, `TylerHats.SyncCrest.installer.yaml`, and `TylerHats.SyncCrest.locale.en-US.yaml`) referencing the tagged `SyncCrest-Setup-1.0.0.exe` release asset URL, its SHA-256 hash (`dist/SHA256SUMS.txt`), and silent switches (`/S`), validate with `wingetcreate` / `winget validate`, and submit a pull request to `microsoft/winget-pkgs`.

---

## License

Released under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](LICENSE) for full terms.
