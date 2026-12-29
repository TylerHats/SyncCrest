# Mode Switching & Rollback

Operating mode can be changed at any time via **Administrator Settings...** (accessible from User Settings → Network & Integrations or the tray menu; requires UAC elevation).

## Pre-Change Rollback Manifest
Before Enhanced Client redirects any Known Folder or disables CSC, it records the exact original state in:
```text
%LOCALAPPDATA%\SyncCrest\rollback_manifest.json
```
Tracked fields:
- Original paths for Desktop, Documents, Downloads, Music, Pictures, Videos.
- Registered `CfApi` sync root path & `SyncRootManager` ID.
- Whether SyncCrest itself disabled Windows Offline Files (`csc_disabled_by_synccrest`).

## Switching Away from Enhanced Client
1. SyncCrest prompts to confirm rollback of redirected Known Folders.
2. Restores each recorded Known Folder via `SHSetKnownFolderPath` and broadcasts `SHChangeNotify`.
3. Removes `SyncRootManager` registration.
4. Re-enables Windows Offline Files (CSC) **only** if `csc_disabled_by_synccrest` is `true`.
5. Stops and sets `SyncCrestSvc` to manual when switching back to `Standard Client (CSC)`.
6. Clears `rollback_manifest.json`.

## Uninstalling
`Uninstall.exe` stops and deletes `SyncCrestSvc` if present, runs the rollback cleanup, and removes `SyncCrest.exe`, `SyncCrestSvc.exe`, shortcuts, and startup entries.
