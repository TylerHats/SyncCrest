# CLI & Enterprise Deployment

## Silent Installer Switches (`SyncCrest-Setup-2.0.0.exe`)

All existing v1.4.x switches continue to work unchanged. **Default `/MODE=CSC`** preserves WinGet behavior.

| Switch | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `/S` \| `/SILENT` \| `/VERYSILENT` | — | Interactive | Unattended install (`0` = OK, `3010` = reboot required). |
| `/MODE=` | `CSC` \| `ENHANCED` \| `SERVER` | `CSC` | Operating mode installed on this machine. |
| `/HEADLESS` | — | Off | Server mode without tray GUI or logon startup entry. |
| `/SERVER=` | `<host[:port]>` | — | Enhanced Client target server address. |
| `/PORT=` | `1`–`65535` | `9443` | Server listen port / Enhanced Client target port. |
| `/AUTH=` | `SSPI` \| `TOKEN` \| `BOTH` | `BOTH` | Authentication mode. |
| `/TOKEN=` | `<token>` | — | Optional enrollment token for Enhanced Client. |
| `/DISABLECSC` | — | Off | Opt-in CSC disable flag for Enhanced Client installs. |
| `/USERPREFS` | — | Off | Also write visual CLI defaults into `HKCU\Software\SyncCrest`. |
| `/DISPLAY=` | `BOTH` \| `DESKTOP` \| `TRAY` | `BOTH` | Indicator visibility mode. |
| `/BG=` | `AUTO` \| `NONE` \| `DARK` \| `LIGHT` | `AUTO` | Widget backdrop style. |
| `/OPACITY=` | `0`–`100` | `62` | Backdrop opacity %. |
| `/SCALE=` | `50`–`250` | `100` | Widget scale %. |
| `/LOCK` \| `/UNLOCK` | — | Unlocked | Lock or unlock widget dragging. |
| `/SHOWSPEED=` / `/SHOWETA=` | `ON` \| `OFF` | `ON` | Desktop-only transfer speed & ETA tags. |
| `/SHUTDOWNGUARD=` | `ON` \| `OFF` | `ON` | Block shutdown while local edits await upload. |
| `/NOTIFICATIONS=` | `ON` \| `OFF` | `ON` | Tray transition alerts. |
| `/PATH=` | `<UNC Prefix>` | Auto-detect | CSC UNC filter path. |
| `/POLL=` | `2`–`60` | `5` | Poll interval (seconds). |
| `/CONFLICT=` | `LOG` \| `LATEST` \| `LOCAL` \| `REMOTE` \| `KEEPALL` | `LOG` | Conflict policy. |
| `/CSC-SLOWLINK=` | `DEFAULT` \| `ALWAYS-OFFLINE` \| `DISABLED` \| `1`–`5000` | — | NetCache slow-link threshold (ms). |
| `/CSC-BGSYNC=` | `DEFAULT` \| `1`–`1440` | — | NetCache background sync interval (min). |
| `/CSC-METERED=` | `ALLOW` \| `DEFAULT` | — | Allow CSC sync over metered hotspots. |
| `/DIR=` | `<Path>` | `C:\Program Files\SyncCrest` | Install directory override. |
| `/NOSTARTUP` / `/NOSHORTCUT` / `/NOCSC` / `/NORUN` | — | — | Skip startup entry, shortcuts, CSC enable, or immediate launch. |

## Silent Uninstaller Switches (`Uninstall.exe`)
- `/S` \| `/SILENT` \| `/VERYSILENT` — Unattended uninstall (stops/removes `SyncCrestSvc` and runs Enhanced Client rollback cleanup).
- `/PURGE` — Remove `HKCU` and `HKLM` SyncCrest settings.
- `/RESETCSCPOLICY` — Reset Microsoft `NetCache` Slow-Link / Background Sync / Metered policies.

## Registry & Group Policy Precedence
```text
1. HKLM\Software\SyncCrest           (Machine / Admin defaults)
2. HKCU\Software\SyncCrest           (Per-user preferences)
3. HKLM\Software\Policies\SyncCrest  (Machine GPO)
4. HKCU\Software\Policies\SyncCrest  (User GPO)
```
ADMX/ADML templates are in `deploy/admx/`.
