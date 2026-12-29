#include "rollback_manager.h"

#include <knownfolders.h>
#include <shlobj.h>

#include <string>

#include "app_info.h"
#include "csc_helper.h"
#include "../core/json_lite.h"

namespace synccrest {

namespace {

std::string WideToUtf8Rb(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWideRb(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

bool KnownFolderIdFromName(const std::wstring &name, KNOWNFOLDERID &outId) {
    if (_wcsicmp(name.c_str(), L"Desktop") == 0) { outId = FOLDERID_Desktop; return true; }
    if (_wcsicmp(name.c_str(), L"Documents") == 0) { outId = FOLDERID_Documents; return true; }
    if (_wcsicmp(name.c_str(), L"Downloads") == 0) { outId = FOLDERID_Downloads; return true; }
    if (_wcsicmp(name.c_str(), L"Music") == 0) { outId = FOLDERID_Music; return true; }
    if (_wcsicmp(name.c_str(), L"Pictures") == 0) { outId = FOLDERID_Pictures; return true; }
    if (_wcsicmp(name.c_str(), L"Videos") == 0) { outId = FOLDERID_Videos; return true; }
    return false;
}

}  // namespace

std::wstring GetRollbackManifestPath() {
    PWSTR localApp = nullptr;
    std::wstring base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localApp)) && localApp) {
        base = localApp;
        CoTaskMemFree(localApp);
    }
    if (base.empty()) return L"";
    return base + L"\\SyncCrest\\rollback_manifest.json";
}

bool LoadRollbackManifest(RollbackManifest &out) {
    out = RollbackManifest{};
    std::wstring path = GetRollbackManifestPath();
    if (path.empty()) return false;

    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD sz = GetFileSize(h, nullptr);
    if (sz == INVALID_FILE_SIZE || sz == 0 || sz > 2u * 1024u * 1024u) {
        CloseHandle(h);
        return false;
    }
    std::string raw(sz, '\0');
    DWORD rd = 0;
    bool ok = ReadFile(h, &raw[0], sz, &rd, nullptr) != FALSE;
    CloseHandle(h);
    if (!ok) return false;
    raw.resize(rd);

    core::JsonValue j;
    if (!core::ParseJson(raw, j) || !j.IsObject()) return false;
    out.version = static_cast<int>(j.GetInt("version", 1));
    out.syncRootPath = Utf8ToWideRb(j.GetString("sync_root_path"));
    out.syncRootId = Utf8ToWideRb(j.GetString("sync_root_id"));
    out.cscDisabledBySyncCrest = j.GetBool("csc_disabled_by_synccrest", false);
    if (const auto *arr = j.Get("folders"); arr && arr->IsArray()) {
        for (const auto &it : arr->arrayVal) {
            if (!it.IsObject()) continue;
            SavedKnownFolder kf;
            kf.name = Utf8ToWideRb(it.GetString("name"));
            kf.originalPath = Utf8ToWideRb(it.GetString("original_path"));
            kf.redirectedPath = Utf8ToWideRb(it.GetString("redirected_path"));
            if (!kf.name.empty() && !kf.originalPath.empty()) {
                out.folders.push_back(std::move(kf));
            }
        }
    }
    return true;
}

bool SaveRollbackManifest(const RollbackManifest &m) {
    std::wstring path = GetRollbackManifestPath();
    if (path.empty()) return false;
    size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        CreateDirectoryW(path.substr(0, slash).c_str(), nullptr);
    }

    core::JsonValue j = core::JsonValue::MakeObject();
    j["version"] = m.version;
    j["sync_root_path"] = WideToUtf8Rb(m.syncRootPath);
    j["sync_root_id"] = WideToUtf8Rb(m.syncRootId);
    j["csc_disabled_by_synccrest"] = m.cscDisabledBySyncCrest;

    core::JsonValue arr = core::JsonValue::MakeArray();
    for (const auto &kf : m.folders) {
        core::JsonValue item = core::JsonValue::MakeObject();
        item["name"] = WideToUtf8Rb(kf.name);
        item["original_path"] = WideToUtf8Rb(kf.originalPath);
        item["redirected_path"] = WideToUtf8Rb(kf.redirectedPath);
        arr.arrayVal.push_back(std::move(item));
    }
    j["folders"] = std::move(arr);

    std::string text = core::SerializeJson(j, true);
    std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &wr, nullptr);
    CloseHandle(h);
    if (!ok || wr != static_cast<DWORD>(text.size())) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
}

bool ClearRollbackManifest() {
    std::wstring path = GetRollbackManifestPath();
    if (path.empty()) return true;
    return DeleteFileW(path.c_str()) != FALSE || GetLastError() == ERROR_FILE_NOT_FOUND;
}

bool QueryKnownFolderPathByName(const std::wstring &name, std::wstring &outPath) {
    outPath.clear();
    KNOWNFOLDERID id{};
    if (!KnownFolderIdFromName(name, id)) return false;
    PWSTR p = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &p)) || !p) return false;
    outPath = p;
    CoTaskMemFree(p);
    return true;
}

bool RedirectKnownFolderByName(const std::wstring &name, const std::wstring &newPath,
                               HRESULT *outHr) {
    KNOWNFOLDERID id{};
    if (!KnownFolderIdFromName(name, id)) {
        if (outHr) *outHr = E_INVALIDARG;
        return false;
    }
    HRESULT hr = SHSetKnownFolderPath(id, 0, nullptr, newPath.c_str());
    if (outHr) *outHr = hr;
    if (SUCCEEDED(hr)) {
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW | SHCNF_FLUSH, newPath.c_str(), nullptr);
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
        return true;
    }
    return false;
}

bool ExecuteEnhancedRollback(const RollbackOptions &opts, RollbackProgressCb cb,
                             std::wstring &outError) {
    outError.clear();
    RollbackManifest m;
    if (!LoadRollbackManifest(m)) {
        if (cb) cb(100, L"No rollback manifest found.");
        return true;
    }

    if (opts.restoreKnownFolders && !m.folders.empty()) {
        int total = static_cast<int>(m.folders.size());
        for (int i = 0; i < total; ++i) {
            const auto &kf = m.folders[static_cast<size_t>(i)];
            if (cb) {
                cb(10 + (i * 60) / total, L"Restoring folder " + kf.name + L"...");
            }
            if (!kf.originalPath.empty()) {
                CreateDirectoryW(kf.originalPath.c_str(), nullptr);
                HRESULT hr = S_OK;
                if (!RedirectKnownFolderByName(kf.name, kf.originalPath, &hr)) {
                    outError = L"Failed to restore " + kf.name + L" (HRESULT " +
                               std::to_wstring(static_cast<long>(hr)) + L")";
                }
            }
        }
    }

    if (!m.syncRootPath.empty()) {
        if (cb) cb(75, L"Unregistering Cloud Files sync root...");
        HMODULE hCld = LoadLibraryExW(L"cldapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!hCld) {
            hCld = LoadLibraryW(L"cldapi.dll");
        }
        if (hCld) {
            typedef HRESULT(WINAPI *PFN_CfUnregisterSyncRoot)(LPCWSTR);
            PFN_CfUnregisterSyncRoot pUnreg = nullptr;
            if (ResolveProc(hCld, "CfUnregisterSyncRoot", pUnreg) && pUnreg) {
                pUnreg(m.syncRootPath.c_str());
            }
            FreeLibrary(hCld);
        }
    }

    if (!m.syncRootId.empty()) {
        if (cb) cb(82, L"Removing SyncRootManager registration...");
        std::wstring regKey =
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager\\" +
            m.syncRootId;
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, regKey.c_str());
    }

    if (opts.reenableCscIfWeDisabled && m.cscDisabledBySyncCrest) {
        if (cb) cb(90, L"Re-enabling Windows Offline Files (CSC)...");
        bool reboot = false;
        EnableOfflineFiles(true, &reboot);
    }

    ClearRollbackManifest();
    if (cb) cb(100, L"Rollback complete.");
    return outError.empty();
}

}  // namespace synccrest
