#pragma once

#include <windows.h>
#include <functional>
#include <string>
#include <vector>

namespace synccrest {

struct SavedKnownFolder {
    std::wstring name;         // "Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos"
    std::wstring originalPath;
    std::wstring redirectedPath;
};

struct RollbackManifest {
    int version = 1;
    std::wstring syncRootPath;
    std::wstring syncRootId;
    bool cscDisabledBySyncCrest = false;
    std::vector<SavedKnownFolder> folders;
};

struct RollbackOptions {
    bool restoreKnownFolders = true;
    bool moveFilesBack = false;
    bool reenableCscIfWeDisabled = true;
};

using RollbackProgressCb = std::function<void(int percent, const std::wstring &status)>;

std::wstring GetRollbackManifestPath();
bool LoadRollbackManifest(RollbackManifest &out);
bool SaveRollbackManifest(const RollbackManifest &m);
bool ClearRollbackManifest();

// Queries current path of a named Known Folder ("Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos").
bool QueryKnownFolderPathByName(const std::wstring &name, std::wstring &outPath);

// Sets a named Known Folder path using SHSetKnownFolderPath and broadcasts SHChangeNotify.
bool RedirectKnownFolderByName(const std::wstring &name, const std::wstring &newPath,
                               HRESULT *outHr = nullptr);

// Executes safe rollback from Enhanced Client back to original system folder layout.
bool ExecuteEnhancedRollback(const RollbackOptions &opts, RollbackProgressCb cb,
                             std::wstring &outError);

}  // namespace synccrest
