# SyncCrest

<div align="center">
  <img src="assets/logo.png" alt="SyncCrest Logo" width="160" />

  <h3>Native Windows 10/11 Desktop &amp; System Tray Sync Arc Indicator and Shutdown Guard for Windows Offline Files (CSC)</h3>

  <p>
    <a href="https://github.com/TylerHats/SyncCrest/releases/latest"><img src="https://img.shields.io/github/v/release/TylerHats/SyncCrest?style=flat-square&labelColor=11161F&label=Release&color=10B981&logo=github" alt="Latest release" /></a>
    <img src="https://img.shields.io/badge/WinGet-TylerHats.SyncCrest-0078D4?style=flat-square&labelColor=11161F&logo=windows" alt="WinGet TylerHats.SyncCrest" />
    <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-38BDF8?style=flat-square&labelColor=11161F&logo=windows" alt="Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Native-C%2B%2B17%20%7C%20Win32%20%7C%20CSC%20COM-818CF8?style=flat-square&labelColor=11161F" alt="Native C++17 Win32 CSC COM" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-F59E0B?style=flat-square&labelColor=11161F" alt="License GPL-3.0" /></a>
  </p>
</div>

---

## Install via WinGet

```powershell
winget install TylerHats.SyncCrest
```

Upgrade an existing install anytime with:

```powershell
winget upgrade TylerHats.SyncCrest
```

---

## Overview

**SyncCrest** gives Windows Offline Files (**Client-Side Caching / CSC**) and Folder Redirection users clear, real-time visibility into background synchronization without Desktop Explorer icon flicker or third-party runtime dependencies.

When working over VPNs, Windows automatically shifts redirected folders into **Slow-Link Mode** (~80 ms default threshold) so opening cached files stays instantaneous while uploads and downloads run asynchronously in the background. SyncCrest sits unobtrusively on your desktop and system tray so you can immediately tell:

1. **After boot, wake, or VPN connect** — whether background catch-up downloads from the file server have finished.
2. **During offline edits &amp; before shutdown** — whether locally modified files (`Dirty`) are still queued or uploading, backed by an active Windows **Shutdown Upload Guard** that warns before power-off or sign-out until edits reach the server.

---

## Visual States in Action

| Desktop Widget (`Scale = 120%`) | System Tray Mini-Arc (`3x` zoom) | Optional Speed &amp; ETA Tag (`Desktop Only`) |
| :---: | :---: | :---: |
| ![SyncCrest Desktop Arc Animation](docs/media/desktop-arc.gif) | ![SyncCrest System Tray Animation](docs/media/tray-arc.gif) | ![Desktop Transfer Speed and ETA](docs/media/desktop-transfer-tag.png) |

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

| Pending &amp; Conflicted Files (Dark Theme + Safe Conflict Menu) | Live-Preview Settings Dialog (Dark Theme) |
| :---: | :---: |
| ![Pending and Conflicted Files](docs/media/details-popover.png) | ![Settings Dialog](docs/media/settings-dialog.png) |

<p align="center">
  <img src="docs/media/installer.png" alt="SyncCrest Setup Installer" width="440" />
</p>

---

## Key Features

* **Direct Windows CSC COM & Sync Center Integration**: Subscribes to `IOfflineFilesEvents` via `IConnectionPointContainer`, aligns timestamps with Windows Sync Center (`SyncMgr`), routes manual **Sync Now** through `ISyncMgrControl::StartHandlerSync` (with direct `IOfflineFilesCache::Synchronize` fallback), and surfaces clear human-readable errors in Pending &amp; Conflicts.
* **Near-Instant Debounced Local Upload Watcher**: Combines `ReadDirectoryChangesW` with `IOfflineFilesEvents` to detect local saves (filtering temporary/Office lock files) and flush only changed items via targeted `SC_SYNC_OUT` after a configurable debounce (`1`–`30` s, default `2` s) — keeping Slow-Link VPN browsing instantaneous while edits reach the server promptly.
* **Built-In Windows CSC / VPN Policy &amp; Metered Override**: Manage Microsoft `NetCache` Group Policy settings directly from Settings with UAC elevation — configure **Slow-Link Latency Threshold** (`Windows Default`, `Always Offline / Fast Local (1 ms)`, `Custom ms`, or `Disabled`), tighten **Slow-Link Background Sync Interval** (`1`–`1440` min), override **Metered / Hotspot Network Blocking** (`SyncEnabledForCostedNetwork`), and view **Live SMB RTT (`ms`)** updated every `2` seconds while Settings is open.
* **Synchronized Desktop &amp; System Tray Indicators**: Run **Both Desktop Widget &amp; System Tray** (default), **Desktop Widget Only**, or **System Tray Icon Only**, complete with optional tray balloon transition alerts for catch-ups, completed uploads, and sync conflicts.
* **System Dark &amp; Light Mode Throughout**: Automatically follows Windows `AppsUseLightTheme` / `SystemUsesLightTheme` (`WM_SETTINGCHANGE` `ImmersiveColorSet`) across the desktop card, tray arc, Settings, Pending &amp; Conflicted Files, Setup/Uninstall wizards, and native Win32 right-click popup menus.
* **Per-Item &amp; Mixed-Type Conflict Resolution**: Filter lists (`All Pending`, `Conflicts Only`, `Pending Uploads`, `Pending Downloads`), click column headers to group conflict subtypes (`Modified Both`, `Deleted on Server`, `Deleted Locally`, `File vs Folder`), multi-select (`Ctrl+A` or **Select Same Conflict Type**), and batch-resolve via **Keep Local**, **Keep Server**, **Keep Newer** (automatically guarding against delete and file-vs-folder overwrites), or **Keep Both** (renamed conflict copy). Supports up to 2,000 displayed items with total overflow tracking.
* **Desktop-Only Transfer Speed &amp; ETA (Default On)**: Enable **Show transfer speed (`MB/s`)** and/or **Show transfer ETA** (`s`, `m s`, `h m s`) independently for active uploads/downloads on the desktop widget without cluttering the simplified system tray icon.
* **Zero-Bloat Automatic Corner &amp; Edge Anchoring**: Dragging the desktop widget automatically anchors it relative to the nearest monitor corner/edge across resolution or DPI changes, widget scaling, and transfer-tag height shifts.
* **Auto-Proceeding Shutdown &amp; Logoff Upload Guard (Default On)**: Uses `ShutdownBlockReasonCreate` and `WM_QUERYENDSESSION` when pending local edits (`dirtyCount > 0`) exist, triggers an immediate `SC_SYNC_OUT` upload, shows live progress on the Windows shutdown screen, and automatically lifts the block and exits so Windows proceeds with shutdown as soon as uploads complete (while staying alive if you click Cancel).
* **Instant Optimistic Pause/Resume &amp; Click-Through Controls**: Left-clicking opens **Pending &amp; Conflicted Files**; toggling **Pause Sync** / **Resume Sync** updates UI state immediately even when SMB port `445` is unreachable and aborts active COM sync via `QueryAbort`. Double-clicking opens `mobsync.exe` directly.
* **Sync Activity Log &amp; One-Click Diagnostics**: Inspect up to 100 recent sync events (trigger, duration, result, error/details) in **Activity Log**, copy or export them to `.txt`, or click **Copy Diagnostics** to copy a complete live state + SMB RTT + `NetCache` policy snapshot to the clipboard.
* **On-Demand Update Check**: Click **Check for Updates** in Settings or the tray/widget menu to check GitHub Releases manually over WinHTTP (zero background phoning home).
* **Hardened Native Binaries**: Enforces `LOAD_LIBRARY_SEARCH_SYSTEM32` DLL search paths across all three EXEs, PIDL-based `SHOpenFolderAndSelectItems` folder reveal, MSZIP `.cab` payload extraction via built-in `Cabinet.dll`, environment-variable-safe uninstaller cleanup, and zero external runtime dependencies.

---

## Enterprise Deployment &amp; Silent Installation

`SyncCrest-Setup-1.4.1.exe` supports unattended RMM/Intune/GPO deployment via silent CLI switches. By default, silent CLI switches configure machine-wide defaults under `HKLM\Software\SyncCrest` **without** overwriting existing per-user preferences in `HKCU\Software\SyncCrest` (pass `/USERPREFS` to write the current user key as well):

### Silent Installer Switches

| Switch | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `/S` \| `/SILENT` \| `/VERYSILENT` | — | Interactive | Runs unattended without GUI prompts; returns `0` or `3010` (CSC reboot required). |
| `/USERPREFS` | — | Off | Also writes specified CLI configuration flags into `HKCU\Software\SyncCrest`. |
| `/DISPLAY=` | `BOTH` \| `DESKTOP` \| `TRAY` | `BOTH` | Sets active indicator visibility mode (desktop widget, tray icon, or both). |
| `/BG=` | `AUTO` \| `NONE` \| `DARK` \| `LIGHT` | `AUTO` | Sets widget background style (`AUTO` follows Windows system theme). |
| `/OPACITY=` | `0`–`100` | `62` | Sets backdrop pill opacity percentage. |
| `/SCALE=` | `50`–`250` | `100` | Sets desktop widget scale percentage. |
| `/LOCK` \| `/UNLOCK` | — | Unlocked | Locks or unlocks desktop widget dragging position. |
| `/SHOWSPEED=` | `ON` \| `OFF` | `ON` | Shows live transfer speed (`MB/s`) beneath the desktop widget label during sync. |
| `/SHOWETA=` | `ON` \| `OFF` | `ON` | Shows dynamic transfer ETA beneath the desktop widget label during sync. |
| `/SHUTDOWNGUARD=` | `ON` \| `OFF` | `ON` | Enables or disables shutdown/logoff blocking while local files remain dirty. |
| `/NOTIFICATIONS=` | `ON` \| `OFF` | `ON` | Enables or disables tray transition toast notifications. |
| `/PATH=` | `<UNC Prefix>` | Auto-detect | Restricts monitoring to a specific UNC root (supports `%USERNAME%`, etc.). |
| `/POLL=` | `2`–`60` | `5` | Sets base WMI poll interval in seconds (backs off automatically to `15`–`30s` when idle with COM events). |
| `/CONFLICT=` | `LOG` \| `LATEST` \| `LOCAL` \| `REMOTE` \| `KEEPALL` | `LOG` | Sets COM sync conflict resolution policy (`LOG` defers to Sync Center). |
| `/INSTANT-UPLOAD=` | `ON` \| `OFF` | `ON` | Enables real-time debounced local upload watcher (`SC_SYNC_OUT`). |
| `/UPLOAD-DEBOUNCE=` | `1`–`30` | `2` | Wait window (seconds) after local file writes settle before uploading. |
| `/SYNC-CENTER-MANUAL=` | `ON` \| `OFF` | `ON` | Routes **Sync Now** through Windows Sync Center handler (`ISyncMgrControl`). |
| `/CSC-SLOWLINK=` | `DEFAULT` \| `ALWAYS-OFFLINE` \| `DISABLED` \| `1`–`5000` | — | Configures `HKLM\...\NetCache\SlowLinkParams\*` latency threshold (`ms`). |
| `/CSC-BGSYNC=` | `DEFAULT` \| `1`–`1440` | — | Configures `HKLM\...\NetCache\BackgroundSyncPeriodMin` interval (`min`). |
| `/CSC-METERED=` | `ALLOW` \| `DEFAULT` | — | Sets `SyncEnabledForCostedNetwork` (`ALLOW` syncs even on metered hotspots). |
| `/DIR=` | `<Directory Path>` | `C:\Program Files\SyncCrest` | Overrides installation destination folder. |
| `/NOSTARTUP` | — | Enabled | Skips adding the all-users `HKLM\...\Run` logon startup entry. |
| `/NOSHORTCUT` | — | Enabled | Skips creating Start Menu shortcuts under `All Users`. |
| `/NOCSC` \| `/NOENABLECSC` | — | Enabled | Leaves disabled Windows Offline Files service unchanged instead of enabling it. |
| `/NORUN` \| `/NOLAUNCH` | — | Launch | Installs files and configuration without launching SyncCrest immediately. |

**Example unattended enterprise install:**

```powershell
SyncCrest-Setup-1.4.1.exe /S /DISPLAY=BOTH /BG=AUTO /SHUTDOWNGUARD=ON /NOTIFICATIONS=ON /CONFLICT=LATEST /POLL=5 /CSC-SLOWLINK=ALWAYS-OFFLINE /CSC-BGSYNC=5 /CSC-METERED=ALLOW
```

### Silent Uninstaller Switches (`Uninstall.exe`)

| Switch | Description |
| :--- | :--- |
| `/S` \| `/SILENT` \| `/VERYSILENT` | Runs silent uninstallation without GUI prompts. |
| `/PURGE` \| `/PURGESETTINGS` | Also deletes saved `HKCU\Software\SyncCrest` and `HKLM\Software\SyncCrest` settings. |
| `/RESETCSCPOLICY` | Resets `HKLM\SOFTWARE\Policies\Microsoft\Windows\NetCache` Slow-Link, Background Sync, and Metered policies back to Windows defaults. |

---

### Registry &amp; Group Policy Precedence (`ADMX` / `ADML`)

SyncCrest loads configuration with a 4-tier enterprise cascade (later tiers override earlier tiers):

```text
1. HKLM\Software\SyncCrest              (Machine defaults set by admin / installer)
2. HKCU\Software\SyncCrest              (Per-user overrides from Settings UI or /USERPREFS)
3. HKLM\Software\Policies\SyncCrest     (Machine GPO enforcement)
4. HKCU\Software\Policies\SyncCrest     (User GPO enforcement)
```

Ready-to-import Group Policy templates are included in [`deploy/admx/`](deploy/admx/):

* [`deploy/admx/SyncCrest.admx`](deploy/admx/SyncCrest.admx)
* [`deploy/admx/en-US/SyncCrest.adml`](deploy/admx/en-US/SyncCrest.adml)

Copy both into `%SystemRoot%\PolicyDefinitions\` (or your domain Central Store `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\`) to configure Display Mode, Theme Style, Opacity/Radius/Scale/Thickness, Desktop Speed/ETA Tags, Lock Position, UNC Filter Path, Poll Interval, Auto-Sync/Shutdown Guard/Notifications, and Conflict Policy centrally.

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
  "version": "1.4.1",
  "state": "synced",
  "statusText": "Synced",
  "cscEnabled": true,
  "cscActive": true,
  "connectMode": "online",
  "serverReachable": true,
  "totalItems": 10,
  "totalPendingCount": 0,
  "dirtyCount": 0,
  "sparseCount": 0,
  "conflictCount": 0,
  "localDirtyBytes": 0,
  "remoteDirtyBytes": 0,
  "transferBytesPerSec": 0,
  "transferEtaSeconds": -1,
  "shutdownBlocked": false,
  "lastSyncTimeIso": "2026-12-06T21:45:10",
  "lastSyncError": 0,
  "lastSyncErrorText": "",
  "smbHost": "fileserver",
  "smbRttMs": 14.2,
  "instantUploadOnEdit": true,
  "uploadDebounceSeconds": 2,
  "useSyncCenterForManualSync": true,
  "cscPolicy": {
    "slowLinkMode": "always_offline",
    "slowLinkLatencyMs": 150,
    "bgSyncMode": "custom",
    "bgSyncIntervalMin": 5,
    "allowMeteredSync": true
  },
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
* `cabextract` (used by `scripts/make_cab.py` &amp; `scripts/verify_payloads.py` to test/verify the MSZIP `.cab` payload)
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
* `dist/Uninstall.exe` — Standalone GUI/silent uninstaller (`/S`, `/PURGE`, `/RESETCSCPOLICY`)
* `dist/SyncCrest-Setup-1.4.1.exe` — Self-contained installer embedding a compressed MSZIP `.cab` payload extracted via `Cabinet.dll`

---

## WinGet Distribution &amp; Automated Releases

This repository includes [`.github/workflows/winget-release.yml`](.github/workflows/winget-release.yml), using `Komac` (with enforced `InstallerType: exe` and `ProductCode: SyncCrest` checks) to open pull requests to `microsoft/winget-pkgs` for `TylerHats.SyncCrest` whenever a full non-draft release is published (or via manual **Run workflow** dispatch):

1. Create a classic GitHub Personal Access Token (`public_repo` scope) and store it as repository secret **`WINGET_TOKEN`**.
2. Publish a full GitHub Release attaching `SyncCrest-Setup-<version>.exe` (or trigger the **Publish WinGet Package** workflow manually with a release tag such as `v1.4.1`).

*(If `WINGET_TOKEN` is not configured, the workflow logs a notice and exits cleanly without failing the release.)*

---

## License

Released under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](LICENSE) for full terms.

---

### How this project is built:
_I'm not a classically trained developer. I'm more of a project architect and manager. I work with several AI agents to build out code bases, fix bugs and maintain my projects. I take great care in their design, testing and hardening, though my lack of a traditional software background may show from time to time, so I appreciate all feedback! Everything I post in issues, PRs, emails or chat messages is written directly by me, never an agent._
