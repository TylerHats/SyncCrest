#include "cfapi_provider.h"

#include <sddl.h>

#include "../common/app_info.h"
#include "../core/pin_dedup.h"

namespace synccrest::enhanced {

namespace {

// {A24F6D18-7F4B-4E1A-9D55-51A6C7308D12}
constexpr GUID kSyncCrestProviderId = {
    0xA24F6D18, 0x7F4B, 0x4E1A, {0x9D, 0x55, 0x51, 0xA6, 0xC7, 0x30, 0x8D, 0x12}};

LARGE_INTEGER UnixMsToFileTimeLi(int64_t unixMs) {
    LARGE_INTEGER li{};
    if (unixMs <= 0) return li;
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    li.QuadPart = static_cast<LONGLONG>(static_cast<uint64_t>(unixMs) * 10000ULL + kEpochDiff);
    return li;
}

std::wstring GetCurrentUserSidString() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return L"S-1-5-18";
    DWORD sz = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &sz);
    std::vector<BYTE> buf(sz);
    std::wstring res = L"S-1-5-18";
    if (sz > 0 && GetTokenInformation(tok, TokenUser, buf.data(), sz, &sz)) {
        auto *tu = reinterpret_cast<TOKEN_USER *>(buf.data());
        LPWSTR sidStr = nullptr;
        if (ConvertSidToStringSidW(tu->User.Sid, &sidStr) && sidStr) {
            res = sidStr;
            LocalFree(sidStr);
        }
    }
    CloseHandle(tok);
    return res;
}

constexpr DWORD kAttrPinned = 0x00080000u;
constexpr DWORD kReparseTagMountPoint = 0xA0000003u;
constexpr DWORD kReparseTagSymlink = 0xA000000Cu;

void ScanPinnedRecursive(const std::wstring &dir, int depth, std::vector<std::wstring> &out) {
    if (depth > 32 || dir.empty()) return;
    std::wstring pat = dir;
    if (pat.back() != L'\\' && pat.back() != L'/') pat.push_back(L'\\');
    pat.push_back(L'*');

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pat.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir;
        if (full.back() != L'\\' && full.back() != L'/') full.push_back(L'\\');
        full += fd.cFileName;

        bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        bool isReparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if (isDir && isReparse &&
            (fd.dwReserved0 == kReparseTagMountPoint || fd.dwReserved0 == kReparseTagSymlink)) {
            continue;
        }
        if ((fd.dwFileAttributes & kAttrPinned) != 0) {
            out.push_back(full);
            continue;
        }
        if (isDir) {
            ScanPinnedRecursive(full, depth + 1, out);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool DehydrateSingleFile(CfApiLoader &api, const std::wstring &path) {
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_DATA | FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER zero{};
    LARGE_INTEGER negOne{};
    negOne.QuadPart = -1;
    HRESULT hr = api.pCfDehydratePlaceholder(h, zero, negOne, 0, nullptr);
    CloseHandle(h);
    return SUCCEEDED(hr);
}

bool DehydrateDirRecursive(CfApiLoader &api, const std::wstring &dir, int depth, int &okCount,
                           int &fileCount) {
    if (depth > 32 || dir.empty()) return false;
    std::wstring pat = dir;
    if (pat.back() != L'\\' && pat.back() != L'/') pat.push_back(L'\\');
    pat.push_back(L'*');

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pat.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir;
        if (full.back() != L'\\' && full.back() != L'/') full.push_back(L'\\');
        full += fd.cFileName;

        bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        bool isReparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if (isDir) {
            if (isReparse &&
                (fd.dwReserved0 == kReparseTagMountPoint || fd.dwReserved0 == kReparseTagSymlink)) {
                continue;
            }
            DehydrateDirRecursive(api, full, depth + 1, okCount, fileCount);
        } else {
            ++fileCount;
            if (DehydrateSingleFile(api, full)) ++okCount;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return true;
}

}  // namespace

CfApiProvider::CfApiProvider() {
    InitializeCriticalSection(&cs_);
}

CfApiProvider::~CfApiProvider() {
    DisconnectSyncRoot();
    DeleteCriticalSection(&cs_);
}

void CALLBACK CfApiProvider::OnFetchDataThunk(const CF_CALLBACK_INFO *info,
                                                const CF_CALLBACK_PARAMETERS *params) {
    if (!info || !params || !info->CallbackContext) return;
    auto *self = reinterpret_cast<CfApiProvider *>(info->CallbackContext);
    std::string id;
    if (info->FileIdentity && info->FileIdentityLength > 0) {
        id.assign(static_cast<const char *>(info->FileIdentity), info->FileIdentityLength);
    }

    auto sendTransfer = [&](uint64_t offset, const void *buf, uint64_t len, LONG ntStatus) -> bool {
        if (!self->api_.pCfExecute) return false;
        CF_OPERATION_INFO opInfo{};
        opInfo.StructSize = sizeof(opInfo);
        opInfo.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
        opInfo.ConnectionKey = info->ConnectionKey;
        opInfo.TransferKey = info->TransferKey;
        opInfo.RequestKey = info->RequestKey;

        CF_OPERATION_PARAMETERS opParams{};
        opParams.ParamSize = sizeof(opParams);
        opParams.TransferData.Flags = CF_OPERATION_TRANSFER_DATA_FLAG_NONE;
        opParams.TransferData.CompletionStatus = ntStatus;
        opParams.TransferData.Buffer = buf;
        opParams.TransferData.Offset.QuadPart = static_cast<LONGLONG>(offset);
        opParams.TransferData.Length.QuadPart = static_cast<LONGLONG>(len);
        return SUCCEEDED(self->api_.pCfExecute(&opInfo, &opParams));
    };

    FetchDataCallback cb;
    EnterCriticalSection(&self->cs_);
    cb = self->fetchCb_;
    LeaveCriticalSection(&self->cs_);

    uint64_t reqOff = static_cast<uint64_t>(
        params->FetchData.RequiredFileOffset.QuadPart > 0 ? params->FetchData.RequiredFileOffset.QuadPart : 0);
    uint64_t reqLen = static_cast<uint64_t>(
        params->FetchData.RequiredLength.QuadPart > 0 ? params->FetchData.RequiredLength.QuadPart : 0);

    if (!cb || id.empty() || reqLen == 0) {
        sendTransfer(reqOff, nullptr, reqLen, static_cast<LONG>(0xC0000001u));  // STATUS_UNSUCCESSFUL
        return;
    }

    constexpr uint64_t kStep = 1024u * 1024u;
    uint64_t done = 0;
    while (done < reqLen) {
        uint64_t chunkLen = (reqLen - done < kStep) ? (reqLen - done) : kStep;
        std::vector<uint8_t> data;
        if (!cb(id, reqOff + done, chunkLen, data) || data.empty()) {
            sendTransfer(reqOff + done, nullptr, reqLen - done, static_cast<LONG>(0xC0000001u));
            return;
        }
        if (!sendTransfer(reqOff + done, data.data(), data.size(), 0)) {
            return;
        }
        done += data.size();
        if (self->api_.pCfReportProviderProgress) {
            LARGE_INTEGER totalLi{}, doneLi{};
            totalLi.QuadPart = static_cast<LONGLONG>(reqLen);
            doneLi.QuadPart = static_cast<LONGLONG>(done);
            self->api_.pCfReportProviderProgress(info->ConnectionKey, info->TransferKey, totalLi, doneLi);
        }
    }
}

bool CfApiProvider::ConnectSyncRoot(const std::wstring &rootPath, FetchDataCallback onFetch) {
    DisconnectSyncRoot();
    if (!api_.Load() || !api_.pCfConnectSyncRoot || rootPath.empty()) return false;
    EnterCriticalSection(&cs_);
    rootPath_ = rootPath;
    fetchCb_ = std::move(onFetch);
    LeaveCriticalSection(&cs_);

    CF_CALLBACK_REGISTRATION table[2] = {
        {CF_CALLBACK_TYPE_FETCH_DATA, OnFetchDataThunk},
        CF_CALLBACK_REGISTRATION_END
    };
    CF_CONNECTION_KEY key = 0;
    HRESULT hr = api_.pCfConnectSyncRoot(
        rootPath.c_str(), table, this,
        CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH, &key);
    if (SUCCEEDED(hr)) {
        connKey_ = key;
        return true;
    }
    return false;
}

void CfApiProvider::DisconnectSyncRoot() {
    if (connKey_ != 0 && api_.mod && api_.pCfDisconnectSyncRoot) {
        api_.pCfDisconnectSyncRoot(connKey_);
        connKey_ = 0;
    }
}

bool CfApiProvider::IsAvailable() {
    return api_.Load();
}

bool CfApiProvider::RegisterSyncRoot(const std::wstring &rootPath,
                                     const std::wstring &displayName,
                                     std::wstring &outSyncRootId,
                                     HRESULT *outHr) {
    outSyncRootId.clear();
    if (!api_.Load() || !api_.pCfRegisterSyncRoot) {
        if (outHr) *outHr = E_NOTIMPL;
        return false;
    }

    CreateDirectoryW(rootPath.c_str(), nullptr);

    CF_SYNC_REGISTRATION reg{};
    reg.StructSize = sizeof(reg);
    reg.ProviderName = APP_NAME;
    reg.ProviderVersion = APP_VERSION_STR;
    reg.ProviderId = kSyncCrestProviderId;

    CF_SYNC_POLICIES pol{};
    pol.StructSize = sizeof(pol);
    pol.Hydration.Primary = CF_HYDRATION_POLICY_PROGRESSIVE;
    pol.Hydration.Modifier = CF_HYDRATION_MODIFIER_STREAMING_ALLOWED;
    pol.Population.Primary = CF_POPULATION_POLICY_FULL;
    pol.InSync = CF_INSYNC_POLICY_TRACK_FILE_LAST_WRITE_TIME;
    pol.HardLink = CF_HARDLINK_POLICY_NONE;

    HRESULT hr = api_.pCfRegisterSyncRoot(rootPath.c_str(), &reg, &pol, 0);
    if (outHr) *outHr = hr;

    // Register Explorer navigation pane / SyncRootManager entry (best effort).
    std::wstring sid = GetCurrentUserSidString();
    outSyncRootId = L"SyncCrest!" + sid + L"!Enhanced";
    std::wstring keyPath =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager\\" +
        outSyncRootId;
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, keyPath.c_str(), 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_WRITE | KEY_WOW64_64KEY,
                        nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
        std::wstring dName = displayName.empty() ? L"SyncCrest" : displayName;
        RegSetValueExW(hKey, L"DisplayNameResource", 0, REG_SZ,
                       reinterpret_cast<const BYTE *>(dName.c_str()),
                       static_cast<DWORD>((dName.size() + 1) * sizeof(wchar_t)));
        HKEY hUserKey = nullptr;
        if (RegCreateKeyExW(hKey, L"UserSyncRoots", 0, nullptr, REG_OPTION_NON_VOLATILE,
                            KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hUserKey, nullptr) == ERROR_SUCCESS) {
            RegSetValueExW(hUserKey, sid.c_str(), 0, REG_SZ,
                           reinterpret_cast<const BYTE *>(rootPath.c_str()),
                           static_cast<DWORD>((rootPath.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(hUserKey);
        }
        RegCloseKey(hKey);
    }

    return SUCCEEDED(hr);
}

bool CfApiProvider::UnregisterSyncRoot(const std::wstring &rootPath,
                                       const std::wstring &syncRootId) {
    bool ok = true;
    if (api_.Load() && api_.pCfUnregisterSyncRoot && !rootPath.empty()) {
        ok = SUCCEEDED(api_.pCfUnregisterSyncRoot(rootPath.c_str()));
    }
    if (!syncRootId.empty()) {
        std::wstring keyPath =
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SyncRootManager\\" +
            syncRootId;
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, keyPath.c_str());
    }
    return ok;
}

bool CfApiProvider::CreatePlaceholderFile(const std::wstring &baseDir,
                                          const std::wstring &relativeName,
                                          uint64_t fileSize,
                                          int64_t mtimeUnixMs,
                                          bool isDir,
                                          const std::string &identityUtf8) {
    if (!api_.Load() || !api_.pCfCreatePlaceholders) return false;

    CF_PLACEHOLDER_CREATE_INFO info{};
    info.RelativeFileName = relativeName.c_str();
    LARGE_INTEGER ft = UnixMsToFileTimeLi(mtimeUnixMs);
    info.FsMetadata.BasicInfo.CreationTime = ft;
    info.FsMetadata.BasicInfo.LastWriteTime = ft;
    info.FsMetadata.BasicInfo.LastAccessTime = ft;
    info.FsMetadata.BasicInfo.ChangeTime = ft;
    info.FsMetadata.BasicInfo.FileAttributes = isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    info.FsMetadata.FileSize.QuadPart = isDir ? 0 : static_cast<LONGLONG>(fileSize);
    info.FileIdentity = identityUtf8.empty() ? nullptr : identityUtf8.data();
    info.FileIdentityLength = static_cast<DWORD>(identityUtf8.size());
    info.Flags = static_cast<CF_PLACEHOLDER_CREATE_FLAGS>(
        CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC | CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE);

    DWORD entries = 0;
    HRESULT hr = api_.pCfCreatePlaceholders(baseDir.c_str(), &info, 1, 0, &entries);
    return SUCCEEDED(hr) && SUCCEEDED(info.Result);
}

bool CfApiProvider::SetPinState(const std::wstring &path, bool pinned, bool recurse) {
    if (!api_.Load() || !api_.pCfSetPinState) return false;
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CF_SET_PIN_FLAGS flags = recurse ? CF_SET_PIN_FLAG_RECURSE : CF_SET_PIN_FLAG_NONE;
    HRESULT hr = api_.pCfSetPinState(
        h, pinned ? CF_PIN_STATE_PINNED : CF_PIN_STATE_UNSPECIFIED, flags, nullptr);
    CloseHandle(h);
    if (SUCCEEDED(hr)) {
        if (pinned) RecordPinnedPath(path);
        else RemovePinnedPath(path);
        return true;
    }
    return false;
}

bool CfApiProvider::MarkInSync(const std::wstring &path) {
    if (!api_.Load() || !api_.pCfSetInSyncState) return false;
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    HRESULT hr = api_.pCfSetInSyncState(h, CF_IN_SYNC_STATE_IN_SYNC, CF_SET_IN_SYNC_FLAG_NONE, nullptr);
    CloseHandle(h);
    return SUCCEEDED(hr);
}

bool CfApiProvider::DehydrateFile(const std::wstring &path) {
    if (!api_.Load() || !api_.pCfDehydratePlaceholder) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        int okCount = 0;
        int fileCount = 0;
        DehydrateDirRecursive(api_, path, 0, okCount, fileCount);
        return (fileCount == 0) || (okCount > 0);
    }
    return DehydrateSingleFile(api_, path);
}

void CfApiProvider::SetRootPath(const std::wstring &rootPath) {
    EnterCriticalSection(&cs_);
    rootPath_ = rootPath;
    LeaveCriticalSection(&cs_);
}

std::vector<std::wstring> CfApiProvider::GetDeduplicatedPinnedPaths() const {
    std::vector<std::wstring> merged;
    std::wstring root;
    EnterCriticalSection(&cs_);
    merged = pinnedPaths_;
    root = rootPath_;
    LeaveCriticalSection(&cs_);

    if (!root.empty() && GetFileAttributesW(root.c_str()) != INVALID_FILE_ATTRIBUTES) {
        ScanPinnedRecursive(root, 0, merged);
    }
    return core::DeduplicatePinnedPaths(merged);
}

void CfApiProvider::RecordPinnedPath(const std::wstring &path) {
    EnterCriticalSection(&cs_);
    pinnedPaths_.push_back(path);
    pinnedPaths_ = core::DeduplicatePinnedPaths(pinnedPaths_);
    LeaveCriticalSection(&cs_);
}

void CfApiProvider::RemovePinnedPath(const std::wstring &path) {
    EnterCriticalSection(&cs_);
    for (auto it = pinnedPaths_.begin(); it != pinnedPaths_.end(); ) {
        if (_wcsicmp(it->c_str(), path.c_str()) == 0) {
            it = pinnedPaths_.erase(it);
        } else {
            ++it;
        }
    }
    LeaveCriticalSection(&cs_);
}

}  // namespace synccrest::enhanced
