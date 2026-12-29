# Enhanced Client Setup

Enhanced Client mode replaces Windows Offline Files (CSC) with native Windows **Cloud Files API (`cldapi.dll`)** placeholders and a persistent TLS multiplexed stream to **SyncCrest Server**.

## Running the Setup Wizard
Launch from the installer after selecting **Enhanced Client**, from **User Settings → Sync & Folders → Setup / Redirect Wizard...**, or via:
```powershell
"C:\Program Files\SyncCrest\SyncCrest.exe" --setup-wizard
```

## Steps
1. **Server Connection**: Enter the SyncCrest Server host and port (`9443` default), click **Test** to verify TLS fingerprint and auto-discover the server's auth mode (`sspi`, `token`, or `both`), and enter an enrollment token if required.
2. **Choose Folders & Hydration Policy**:
   - Select any combination of **Desktop**, **Documents**, **Downloads**, **Music**, **Pictures**, **Videos**.
   - Click **Others (Add Pair)...** to add unlimited custom local folders in user context (sees your user files and mapped network drives).
   - Use **Set All Local** / **Set All Cloud** or choose **Always Keep Local** vs **On-Demand (Cloud-First)**.
3. **Migration & CSC Options**:
   - Optionally copy current files from selected user folders into `C:\Users\<username>\SyncCrest\...`.
   - Optionally disable Windows Offline Files (CSC) on this PC (recorded in `rollback_manifest.json` so rollback restores it only if SyncCrest disabled it).
4. **Apply**: Writes `rollback_manifest.json`, registers the `CfApi` sync root, copies files, calls `SHSetKnownFolderPath`, saves `sync_pairs.json`, and refreshes Explorer.

## Always Available Offline (Explorer Pinning)
When a folder is set to **On-Demand (Cloud-First)**, you can mark specific subfolders or files in Windows Explorer as *"Always keep on this device"*. SyncCrest lists all pinned locations deduplicated by parent folder under **User Settings → Sync & Folders** with a one-click **Remove / Free Space** button.

## Group Policy Folder Redirection Note
If your AD domain actively applies Group Policy Folder Redirection to a user, GP refresh will overwrite `User Shell Folders` at next logon unless GP Folder Redirection is removed for that user.
