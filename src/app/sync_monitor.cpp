#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "sync_monitor.h"

#include <knownfolders.h>
#include <oleauto.h>
#include <shlobj.h>
#include <wbemidl.h>
#include <wchar.h>

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "../common/app_info.h"
#include "../common/csc_com.h"
#include "../common/csc_helper.h"

namespace synccrest {

namespace {

constexpr size_t kMaxPendingItemsListed = 2000;

template <typename T>
void SafeRelease(T *&ptr) {
    if (ptr) {
        ptr->Release();
        ptr = nullptr;
    }
}

std::wstring ExpandEnvStrings(const std::wstring &input) {
    if (input.empty()) {
        return L"";
    }
    DWORD needed = ExpandEnvironmentStringsW(input.c_str(), nullptr, 0);
    if (needed == 0) {
        return input;
    }
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(input.c_str(), &out[0], needed);
    if (written == 0) {
        return input;
    }
    size_t nul = out.find(L'\0');
    if (nul != std::wstring::npos) {
        out.resize(nul);
    }
    return out;
}

bool GetBoolProp(IWbemClassObject *obj, LPCWSTR name, bool defVal = false) {
    if (!obj) {
        return defVal;
    }
    VARIANT v;
    VariantInit(&v);
    if (SUCCEEDED(obj->Get(name, 0, &v, nullptr, nullptr))) {
        if (v.vt == VT_BOOL) {
            defVal = (v.boolVal != VARIANT_FALSE);
        } else if (v.vt == VT_I4 || v.vt == VT_UI4 || v.vt == VT_I2) {
            defVal = (v.lVal != 0);
        }
    }
    VariantClear(&v);
    return defVal;
}

uint32_t GetUInt32Prop(IWbemClassObject *obj, LPCWSTR name, uint32_t defVal = 0) {
    if (!obj) {
        return defVal;
    }
    VARIANT v;
    VariantInit(&v);
    if (SUCCEEDED(obj->Get(name, 0, &v, nullptr, nullptr))) {
        switch (v.vt) {
            case VT_I4:
                defVal = static_cast<uint32_t>(v.lVal);
                break;
            case VT_UI4:
                defVal = v.ulVal;
                break;
            case VT_I2:
                defVal = static_cast<uint32_t>(v.iVal);
                break;
            case VT_UI2:
                defVal = v.uiVal;
                break;
            case VT_BSTR:
                if (v.bstrVal) {
                    defVal = static_cast<uint32_t>(wcstoul(v.bstrVal, nullptr, 10));
                }
                break;
            default:
                break;
        }
    }
    VariantClear(&v);
    return defVal;
}

int64_t GetInt64Prop(IWbemClassObject *obj, LPCWSTR name, int64_t defVal = 0) {
    if (!obj) {
        return defVal;
    }
    VARIANT v;
    VariantInit(&v);
    if (SUCCEEDED(obj->Get(name, 0, &v, nullptr, nullptr))) {
        switch (v.vt) {
            case VT_I8:
                defVal = v.llVal;
                break;
            case VT_UI8:
                defVal = static_cast<int64_t>(v.ullVal);
                break;
            case VT_I4:
                defVal = static_cast<int64_t>(v.lVal);
                break;
            case VT_UI4:
                defVal = static_cast<int64_t>(v.ulVal);
                break;
            case VT_BSTR:
                if (v.bstrVal) {
                    defVal = _wcstoi64(v.bstrVal, nullptr, 10);
                }
                break;
            default:
                break;
        }
    }
    VariantClear(&v);
    return defVal;
}

std::wstring GetStringProp(IWbemClassObject *obj, LPCWSTR name) {
    std::wstring out;
    if (!obj) {
        return out;
    }
    VARIANT v;
    VariantInit(&v);
    if (SUCCEEDED(obj->Get(name, 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) {
        out = v.bstrVal;
    }
    VariantClear(&v);
    return out;
}

IWbemClassObject *GetEmbeddedObj(IWbemClassObject *obj, LPCWSTR name) {
    if (!obj) {
        return nullptr;
    }
    VARIANT v;
    VariantInit(&v);
    IWbemClassObject *sub = nullptr;
    if (SUCCEEDED(obj->Get(name, 0, &v, nullptr, nullptr)) &&
        (v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) && v.punkVal) {
        v.punkVal->QueryInterface(IID_IWbemClassObject, reinterpret_cast<void **>(&sub));
    }
    VariantClear(&v);
    return sub;
}

void AddUniquePath(std::vector<std::wstring> &paths, const std::wstring &candidateRaw) {
    std::wstring norm = NormalizeUncPath(candidateRaw);
    if (norm.size() < 3 || norm[0] != L'\\' || norm[1] != L'\\') {
        return;
    }
    for (const auto &existing : paths) {
        if (EqualsInsensitive(existing, norm)) {
            return;
        }
    }
    paths.push_back(norm);
}

std::vector<std::wstring> DiscoverRedirectedKnownFolders() {
    std::vector<std::wstring> result;
    const KNOWNFOLDERID *folders[] = {
        &FOLDERID_Desktop,
        &FOLDERID_Documents,
        &FOLDERID_Downloads,
        &FOLDERID_Pictures,
        &FOLDERID_Music,
        &FOLDERID_Videos,
        &FOLDERID_Favorites,
        &FOLDERID_Links,
    };
    for (const KNOWNFOLDERID *id : folders) {
        PWSTR path = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(*id, KF_FLAG_DONT_VERIFY, nullptr, &path)) && path) {
            AddUniquePath(result, path);
            CoTaskMemFree(path);
        }
    }
    return result;
}

bool ProbeSmbPort445(const std::wstring &host, DWORD timeoutMs) {
    if (host.empty()) {
        return false;
    }
    ADDRINFOW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    ADDRINFOW *res = nullptr;
    if (GetAddrInfoW(host.c_str(), L"445", &hints, &res) != 0 || !res) {
        return false;
    }

    bool connected = false;
    for (ADDRINFOW *ptr = res; ptr != nullptr && !connected; ptr = ptr->ai_next) {
        SOCKET sock = socket(ptr->ai_family, ptr->ai_socktype, ptr->ai_protocol);
        if (sock == INVALID_SOCKET) {
            continue;
        }

        u_long nonBlocking = 1;
        ioctlsocket(sock, FIONBIO, &nonBlocking);

        int rc = connect(sock, ptr->ai_addr, static_cast<int>(ptr->ai_addrlen));
        if (rc == 0) {
            connected = true;
        } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set writeSet;
            fd_set errSet;
            FD_ZERO(&writeSet);
            FD_ZERO(&errSet);
            FD_SET(sock, &writeSet);
            FD_SET(sock, &errSet);

            timeval tv{};
            tv.tv_sec = static_cast<long>(timeoutMs / 1000);
            tv.tv_usec = static_cast<long>((timeoutMs % 1000) * 1000);

            if (select(0, nullptr, &writeSet, &errSet, &tv) > 0 && FD_ISSET(sock, &writeSet)) {
                int soErr = 0;
                int optLen = sizeof(soErr);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&soErr),
                               &optLen) == 0 &&
                    soErr == 0) {
                    connected = true;
                }
            }
        }
        closesocket(sock);
    }

    FreeAddrInfoW(res);
    return connected;
}

bool ConnectWmiRootCimv2(IWbemLocator *&locator, IWbemServices *&services) {
    SafeRelease(services);
    if (!locator) {
        HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                      IID_IWbemLocator, reinterpret_cast<void **>(&locator));
        if (FAILED(hr) || !locator) {
            return false;
        }
    }

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    if (!ns) {
        return false;
    }
    HRESULT hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(ns);

    if (FAILED(hr) || !services) {
        SafeRelease(services);
        return false;
    }

    CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                      RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    return true;
}

std::wstring FormatBytesFriendly(int64_t bytes) {
    if (bytes <= 0) {
        return L"0 B";
    }
    wchar_t buf[64]{};
    if (bytes < 1024) {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%lld B", static_cast<long long>(bytes));
    } else if (bytes < 1024LL * 1024LL) {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%.1f KB", bytes / 1024.0);
    } else if (bytes < 1024LL * 1024LL * 1024LL) {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%.1f MB", bytes / (1024.0 * 1024.0));
    } else {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

std::wstring FormatLastSyncLine(const SyncSnapshot &snap) {
    if (!snap.hasCompletedSync) {
        return L"Last sync: Pending";
    }
    wchar_t timeBuf[64]{};
    GetTimeFormatW(LOCALE_USER_DEFAULT, TIME_NOSECONDS, &snap.lastSyncTime, nullptr, timeBuf,
                   ARRAYSIZE(timeBuf));
    wchar_t out[128]{};
    if (snap.lastSyncError == 0 || snap.lastSyncError == static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_CANCELLED))) {
        _snwprintf_s(out, ARRAYSIZE(out), _TRUNCATE, L"Last sync: %s", timeBuf);
    } else {
        _snwprintf_s(out, ARRAYSIZE(out), _TRUNCATE, L"Last sync: %s (code 0x%08lX)", timeBuf,
                     snap.lastSyncError);
    }
    return out;
}

std::wstring ConnectModeLabel(ConnectMode mode) {
    switch (mode) {
        case ConnectMode::Online:
            return L"Online";
        case ConnectMode::SlowLink:
            return L"Slow-Link (VPN Cached)";
        case ConnectMode::Offline:
            return L"Offline";
        default:
            return L"Unknown";
    }
}

std::wstring BuildTooltip(const SyncSnapshot &snap) {
    wchar_t buf[1024]{};
    if (!snap.cscEnabled || !snap.cscActive) {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                     L"%s\n"
                     L"Status: Windows Offline Files is %s\n"
                     L"Click for details or right-click for options.",
                     APP_NAME, snap.cscEnabled ? L"enabled (reboot required)" : L"disabled");
        return buf;
    }

    std::wstring syncLine = FormatLastSyncLine(snap);
    std::wstring connLabel = ConnectModeLabel(snap.connectMode);
    std::wstring byteInfo;
    if (snap.localDirtyBytes > 0) {
        byteInfo = L" (" + FormatBytesFriendly(snap.localDirtyBytes) + L" pending upload)";
    } else if (snap.remoteDirtyBytes > 0) {
        byteInfo = L" (" + FormatBytesFriendly(snap.remoteDirtyBytes) + L" pending download)";
    }

    std::wstring stateLine = snap.statusText;
    if (snap.paused) {
        stateLine += L" [Auto-sync paused]";
    }

    std::wstring xferLine;
    if (!snap.paused &&
        (snap.transferBytesPerSec > 0.0 || snap.transferEtaSeconds >= 0.0)) {
        std::wstring tag = BuildTransferTagText(snap.transferBytesPerSec > 0.0,
                                                snap.transferEtaSeconds >= 0.0,
                                                snap.transferBytesPerSec,
                                                snap.transferEtaSeconds);
        if (!tag.empty()) {
            xferLine = L"\nTransfer: " + tag;
        }
    }

    _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                 L"%s: %s\n"
                 L"Connection: %s | Cached items: %d\n"
                 L"Uploads: %d%s | Downloads: %d | Conflicts: %d%s\n"
                 L"%s\n"
                 L"Click: Details | Drag: Move | Right-click: Menu",
                 APP_NAME, stateLine.c_str(), connLabel.c_str(), snap.totalItems, snap.dirtyCount,
                 byteInfo.c_str(), snap.sparseCount, snap.conflictCount, xferLine.c_str(),
                 syncLine.c_str());
    return buf;
}

DWORD WmiConflictFlagsFromPolicy(int policy) {
    switch (policy) {
        case CONFLICT_KEEP_LOCAL:
            return 0x10000000u;
        case CONFLICT_KEEP_REMOTE:
            return 0x20000000u;
        case CONFLICT_KEEP_LATEST:
            return 0x30000000u;
        case CONFLICT_KEEP_ALL:
        default:
            return 0u;
    }
}

DWORD InvokeWmiCacheSynchronize(IWbemServices *services, const std::vector<std::wstring> &paths,
                                DWORD flags) {
    if (!services || paths.empty()) {
        return ERROR_INVALID_PARAMETER;
    }

    BSTR className = SysAllocString(L"Win32_OfflineFilesCache");
    BSTR methodName = SysAllocString(L"Synchronize");
    if (!className || !methodName) {
        if (className) SysFreeString(className);
        if (methodName) SysFreeString(methodName);
        return ERROR_OUTOFMEMORY;
    }

    IWbemClassObject *clsObj = nullptr;
    HRESULT hr = services->GetObject(className, 0, nullptr, &clsObj, nullptr);
    if (FAILED(hr) || !clsObj) {
        SysFreeString(className);
        SysFreeString(methodName);
        return static_cast<DWORD>(hr);
    }

    IWbemClassObject *inParamsDef = nullptr;
    hr = clsObj->GetMethod(methodName, 0, &inParamsDef, nullptr);
    SafeRelease(clsObj);
    if (FAILED(hr) || !inParamsDef) {
        SysFreeString(className);
        SysFreeString(methodName);
        return static_cast<DWORD>(hr);
    }

    IWbemClassObject *inParams = nullptr;
    hr = inParamsDef->SpawnInstance(0, &inParams);
    SafeRelease(inParamsDef);
    if (FAILED(hr) || !inParams) {
        SysFreeString(className);
        SysFreeString(methodName);
        return static_cast<DWORD>(hr);
    }

    SAFEARRAYBOUND bound{};
    bound.lLbound = 0;
    bound.cElements = static_cast<ULONG>(paths.size());
    SAFEARRAY *sa = SafeArrayCreate(VT_BSTR, 1, &bound);
    if (!sa) {
        SafeRelease(inParams);
        SysFreeString(className);
        SysFreeString(methodName);
        return ERROR_OUTOFMEMORY;
    }

    for (LONG i = 0; i < static_cast<LONG>(paths.size()); ++i) {
        BSTR b = SysAllocString(paths[i].c_str());
        if (b) {
            SafeArrayPutElement(sa, &i, b);
            SysFreeString(b);
        }
    }

    VARIANT vPaths;
    VariantInit(&vPaths);
    vPaths.vt = VT_ARRAY | VT_BSTR;
    vPaths.parray = sa;
    hr = inParams->Put(L"Paths", 0, &vPaths, 0);
    VariantClear(&vPaths);

    if (SUCCEEDED(hr)) {
        VARIANT vFlags;
        VariantInit(&vFlags);
        vFlags.vt = VT_I4;
        vFlags.lVal = static_cast<LONG>(flags);
        hr = inParams->Put(L"Flags", 0, &vFlags, 0);
        VariantClear(&vFlags);
    }

    DWORD resultCode = 0;
    if (SUCCEEDED(hr)) {
        IWbemClassObject *outParams = nullptr;
        hr = services->ExecMethod(className, methodName, 0, nullptr, inParams, &outParams, nullptr);
        if (SUCCEEDED(hr) && outParams) {
            resultCode = GetUInt32Prop(outParams, L"ReturnValue", 0);
        } else {
            resultCode = static_cast<DWORD>(hr);
        }
        SafeRelease(outParams);
    } else {
        resultCode = static_cast<DWORD>(hr);
    }

    SafeRelease(inParams);
    SysFreeString(className);
    SysFreeString(methodName);
    return resultCode;
}

struct WmiPollScanResult {
    SyncRawMetrics raw;
    std::vector<std::wstring> discoveredShares;
    std::vector<std::wstring> targets;
    std::vector<PendingFileItem> pendingItems;
    std::wstring sharesDesc;
    bool seenOffline = false;
    bool wmiQueryOk = false;
    int totalPendingFound = 0;
};

void AppendPendingItemCapped(std::vector<PendingFileItem> &items, int &totalPendingFound,
                             const std::wstring &path, PendingItemKind kind, int64_t bytes,
                             int syncState, const std::wstring &detail) {
    for (auto &existing : items) {
        if (EqualsInsensitive(existing.path, path)) {
            if (static_cast<int>(kind) < static_cast<int>(existing.kind)) {
                existing.kind = kind;
            }
            if (bytes > existing.bytes) {
                existing.bytes = bytes;
            }
            if (syncState != 0 && existing.syncState == 0) {
                existing.syncState = syncState;
                existing.detail = detail;
            } else if (existing.detail.empty() && !detail.empty()) {
                existing.detail = detail;
            }
            return;
        }
    }
    ++totalPendingFound;
    if (items.size() < kMaxPendingItemsListed) {
        items.push_back(PendingFileItem{path, kind, bytes, detail, syncState});
    }
}

struct ServerProbeCache {
    bool valid = false;
    ULONGLONG tick = 0;
    bool reachable = false;
    bool forceRefresh = true;
};

WmiPollScanResult ScanOfflineFilesOnce(IWbemLocator *&locator, IWbemServices *&services,
                                       const AppSettings &cfg, const CscStatus &csc,
                                       const std::vector<EventConflictEntry> &eventConflicts,
                                       HANDLE stopEvent, ServerProbeCache *probeCache = nullptr) {
    WmiPollScanResult out;
    std::vector<std::wstring> redirected = DiscoverRedirectedKnownFolders();
    std::wstring filterPath = NormalizeUncPath(ExpandEnvStrings(cfg.monitoredPath));

    out.raw.cscEnabled = csc.enabled;
    out.raw.cscActive = csc.active;
    out.raw.showCount = cfg.showCount;

    std::vector<std::wstring> discoveredPinnedRoots;
    std::vector<std::wstring> candidateHosts;

    if (!filterPath.empty()) {
        AddUniquePath(out.discoveredShares, filterPath);
        std::wstring host = ExtractUncHost(filterPath);
        if (!host.empty()) {
            candidateHosts.push_back(host);
        }
    }
    for (const auto &rf : redirected) {
        if (filterPath.empty() || IsUncPathUnderPrefix(rf, filterPath)) {
            AddUniquePath(discoveredPinnedRoots, rf);
            std::wstring shareRoot = ExtractUncShareRoot(rf);
            if (!shareRoot.empty()) {
                AddUniquePath(out.discoveredShares, shareRoot);
            }
            std::wstring host = ExtractUncHost(rf);
            if (!host.empty() &&
                std::find_if(candidateHosts.begin(), candidateHosts.end(),
                             [&](const std::wstring &h) { return EqualsInsensitive(h, host); }) ==
                    candidateHosts.end()) {
                candidateHosts.push_back(host);
            }
        }
    }

    bool seenOnline = false;
    bool seenSlowLink = false;

    if (csc.enabled && csc.active) {
        if (!services && !ConnectWmiRootCimv2(locator, services)) {
            SafeRelease(services);
        }

        if (services) {
            BSTR lang = SysAllocString(L"WQL");
            BSTR query = SysAllocString(
                L"SELECT ItemPath, ItemType, Sparse, ChangeInfo, DirtyInfo, ConnectionInfo, PinInfo "
                L"FROM Win32_OfflineFilesItem");
            IEnumWbemClassObject *enumerator = nullptr;
            HRESULT qhr = WBEM_E_FAILED;
            if (lang && query) {
                qhr = services->ExecQuery(
                    lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                    nullptr, &enumerator);
            }
            if (lang) SysFreeString(lang);
            if (query) SysFreeString(query);

            if (FAILED(qhr)) {
                SafeRelease(services);
            } else if (enumerator) {
                out.wmiQueryOk = true;
                IWbemClassObject *batch[32]{};
                ULONG returned = 0;
                while (!stopEvent || WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
                    HRESULT nhr =
                        enumerator->Next(WBEM_INFINITE, ARRAYSIZE(batch), batch, &returned);
                    if (returned == 0) {
                        break;
                    }
                    for (ULONG i = 0; i < returned; ++i) {
                        IWbemClassObject *item = batch[i];
                        std::wstring itemPath = GetStringProp(item, L"ItemPath");
                        uint32_t itemType = GetUInt32Prop(item, L"ItemType", 0);

                        if (!filterPath.empty() && !IsUncPathUnderPrefix(itemPath, filterPath)) {
                            SafeRelease(batch[i]);
                            continue;
                        }

                        ++out.raw.totalItems;

                        if (itemType == 2) {
                            AddUniquePath(out.discoveredShares, itemPath);
                        } else if (itemType <= 2) {
                            std::wstring sr = ExtractUncShareRoot(itemPath);
                            if (!sr.empty()) {
                                AddUniquePath(out.discoveredShares, sr);
                            }
                        }
                        std::wstring host = ExtractUncHost(itemPath);
                        if (!host.empty() &&
                            std::find_if(candidateHosts.begin(), candidateHosts.end(),
                                         [&](const std::wstring &h) {
                                             return EqualsInsensitive(h, host);
                                         }) == candidateHosts.end()) {
                            candidateHosts.push_back(host);
                        }

                        if (itemType == 1 || itemType == 2) {
                            IWbemClassObject *pinInfo = GetEmbeddedObj(item, L"PinInfo");
                            if (pinInfo) {
                                bool pinned = GetBoolProp(pinInfo, L"Pinned") ||
                                              GetBoolProp(pinInfo, L"PinnedForUser") ||
                                              GetBoolProp(pinInfo, L"PinnedForUserByPolicy");
                                if (pinned && itemType == 2) {
                                    AddUniquePath(discoveredPinnedRoots, itemPath);
                                }
                                SafeRelease(pinInfo);
                            }
                        }

                        bool isSparse = GetBoolProp(item, L"Sparse");
                        if (isSparse) {
                            ++out.raw.sparseCount;
                        }

                        bool isDirty = false;
                        IWbemClassObject *changeInfo = GetEmbeddedObj(item, L"ChangeInfo");
                        if (changeInfo) {
                            isDirty = GetBoolProp(changeInfo, L"Dirty");
                            if (isDirty) {
                                ++out.raw.dirtyCount;
                            }
                            SafeRelease(changeInfo);
                        }

                        int64_t lBytes = 0;
                        int64_t rBytes = 0;
                        IWbemClassObject *dirtyInfo = GetEmbeddedObj(item, L"DirtyInfo");
                        if (dirtyInfo) {
                            lBytes = GetInt64Prop(dirtyInfo, L"LocalDirtyByteCount", 0);
                            rBytes = GetInt64Prop(dirtyInfo, L"RemoteDirtyByteCount", 0);
                            if (lBytes > 0) out.raw.localDirtyBytes += lBytes;
                            if (rBytes > 0) out.raw.remoteDirtyBytes += rBytes;
                            SafeRelease(dirtyInfo);
                        }

                        bool isConflict = false;
                        IWbemClassObject *connInfo = GetEmbeddedObj(item, L"ConnectionInfo");
                        if (connInfo) {
                            uint32_t cs = GetUInt32Prop(connInfo, L"ConnectState", 0);
                            uint32_t reason = GetUInt32Prop(connInfo, L"OfflineReason", 1);
                            if (cs == 2) {
                                seenOnline = true;
                            } else if (cs == 1) {
                                if (reason == 3) {
                                    seenSlowLink = true;
                                } else if (reason == 5) {
                                    isConflict = true;
                                    ++out.raw.conflictCount;
                                } else {
                                    out.seenOffline = true;
                                }
                            }
                            SafeRelease(connInfo);
                        }

                        if (isConflict) {
                            int cSyncState = 0;
                            for (const auto &ev : eventConflicts) {
                                if (EqualsInsensitive(ev.path, itemPath)) {
                                    cSyncState = ev.syncState;
                                    break;
                                }
                            }
                            AppendPendingItemCapped(out.pendingItems, out.totalPendingFound,
                                                    itemPath, PendingItemKind::Conflict,
                                                    (std::max)(lBytes, rBytes), cSyncState,
                                                    DescribeConflictSyncState(cSyncState));
                        } else if (isDirty || lBytes > 0) {
                            AppendPendingItemCapped(out.pendingItems, out.totalPendingFound,
                                                    itemPath, PendingItemKind::PendingUpload,
                                                    lBytes, 0, L"");
                        } else if (isSparse || rBytes > 0) {
                            AppendPendingItemCapped(out.pendingItems, out.totalPendingFound,
                                                    itemPath, PendingItemKind::PendingDownload,
                                                    rBytes, 0, L"");
                        }

                        SafeRelease(batch[i]);
                    }
                    if (nhr == WBEM_S_FALSE) {
                        break;
                    }
                }
                SafeRelease(enumerator);
            }
        }
    }

    // Merge live COM event-reported conflicts if any weren't surfaced in ConnectionInfo
    for (const auto &ev : eventConflicts) {
        if (!filterPath.empty() && !IsUncPathUnderPrefix(ev.path, filterPath)) {
            continue;
        }
        bool already = false;
        for (auto &p : out.pendingItems) {
            if (p.kind == PendingItemKind::Conflict && EqualsInsensitive(p.path, ev.path)) {
                already = true;
                if (p.syncState == 0 && ev.syncState != 0) {
                    p.syncState = ev.syncState;
                    p.detail = DescribeConflictSyncState(ev.syncState);
                }
                break;
            }
        }
        if (!already) {
            ++out.raw.conflictCount;
            AppendPendingItemCapped(out.pendingItems, out.totalPendingFound, ev.path,
                                    PendingItemKind::Conflict, 0, ev.syncState,
                                    DescribeConflictSyncState(ev.syncState));
        }
    }

    std::sort(out.pendingItems.begin(), out.pendingItems.end(),
              [](const PendingFileItem &a, const PendingFileItem &b) {
                  if (a.kind != b.kind) {
                      return static_cast<int>(a.kind) < static_cast<int>(b.kind);
                  }
                  return _wcsicmp(a.path.c_str(), b.path.c_str()) < 0;
              });

    bool hostReachable = false;
    ULONGLONG probeNow = GetTickCount64();
    if (seenOnline) {
        out.raw.connectMode = ConnectMode::Online;
        hostReachable = true;
        if (probeCache) {
            probeCache->valid = true;
            probeCache->tick = probeNow;
            probeCache->reachable = true;
            probeCache->forceRefresh = false;
        }
    } else if (seenSlowLink) {
        out.raw.connectMode = ConnectMode::SlowLink;
        hostReachable = true;
        if (probeCache) {
            probeCache->valid = true;
            probeCache->tick = probeNow;
            probeCache->reachable = true;
            probeCache->forceRefresh = false;
        }
    } else if (out.seenOffline || !candidateHosts.empty()) {
        if (probeCache && probeCache->valid && !probeCache->forceRefresh &&
            (probeNow - probeCache->tick) < 5000ULL) {
            hostReachable = probeCache->reachable;
        } else {
            for (const auto &h : candidateHosts) {
                if (ProbeSmbPort445(h, 1200)) {
                    hostReachable = true;
                    break;
                }
            }
            if (probeCache) {
                probeCache->valid = true;
                probeCache->tick = probeNow;
                probeCache->reachable = hostReachable;
                probeCache->forceRefresh = false;
            }
        }
        out.raw.connectMode = hostReachable ? ConnectMode::SlowLink : ConnectMode::Offline;
    } else {
        out.raw.connectMode = ConnectMode::Unknown;
    }
    out.raw.serverReachable = hostReachable;

    if (!filterPath.empty()) {
        AddUniquePath(out.targets, filterPath);
    } else {
        for (const auto &p : discoveredPinnedRoots) {
            AddUniquePath(out.targets, p);
        }
        if (out.targets.empty()) {
            for (const auto &s : out.discoveredShares) {
                AddUniquePath(out.targets, s);
            }
        }
    }

    if (!csc.enabled || !csc.active) {
        out.sharesDesc = csc.enabled ? L"Offline Files enabled (reboot required to activate)"
                                     : L"Windows Offline Files is currently disabled";
    } else if (out.targets.empty() && out.discoveredShares.empty()) {
        out.sharesDesc = L"None detected yet (enable Always Available Offline on a share/folder)";
    } else {
        const auto &list = out.discoveredShares.empty() ? out.targets : out.discoveredShares;
        for (size_t i = 0; i < list.size() && i < 4; ++i) {
            if (i > 0) out.sharesDesc += L", ";
            out.sharesDesc += list[i];
        }
        if (list.size() > 4) {
            out.sharesDesc += L" (+" + std::to_wstring(list.size() - 4) + L" more)";
        }
    }

    return out;
}

std::string WideToUtf8(const std::wstring &w) {
    if (w.empty()) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                                     nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "";
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                        &out[0], needed, nullptr, nullptr);
    return out;
}

void AppendJsonEscaped(std::string &dst, const std::wstring &w) {
    std::string u = WideToUtf8(w);
    dst.push_back('"');
    for (unsigned char c : u) {
        switch (c) {
            case '"': dst += "\\\""; break;
            case '\\': dst += "\\\\"; break;
            case '\b': dst += "\\b"; break;
            case '\f': dst += "\\f"; break;
            case '\n': dst += "\\n"; break;
            case '\r': dst += "\\r"; break;
            case '\t': dst += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    dst += buf;
                } else {
                    dst.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    dst.push_back('"');
}

const char *VisualStateKey(SyncVisualState st) {
    switch (st) {
        case SyncVisualState::Synced: return "synced";
        case SyncVisualState::CatchingUp: return "catching_up";
        case SyncVisualState::Uploading: return "uploading";
        case SyncVisualState::OfflineWaiting: return "offline_waiting";
        case SyncVisualState::Conflict: return "conflict";
        case SyncVisualState::Paused: return "paused";
        case SyncVisualState::NoShares: return "no_shares";
        case SyncVisualState::CscDisabled:
        default: return "csc_disabled";
    }
}

const char *ConnectModeKey(ConnectMode mode) {
    switch (mode) {
        case ConnectMode::Online: return "online";
        case ConnectMode::SlowLink: return "slow_link";
        case ConnectMode::Offline: return "offline";
        default: return "unknown";
    }
}

}  // namespace

// COM IOfflineFilesEvents Sink
class CscEventsSink : public IOfflineFilesEventsCompat {
public:
    explicit CscEventsSink(SyncMonitor *owner) : owner_(owner) {}
    virtual ~CscEventsSink() = default;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IOfflineFilesEventsCompat)) {
            *ppv = static_cast<IOfflineFilesEventsCompat *>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&refCount_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = static_cast<ULONG>(InterlockedDecrement(&refCount_));
        if (r == 0) {
            delete this;
        }
        return r;
    }

    HRESULT STDMETHODCALLTYPE CacheMoved(LPCWSTR, LPCWSTR) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE CacheIsFull() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE CacheIsCorrupted() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE Enabled(BOOL) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE EncryptionChanged(BOOL, BOOL, BOOL, BOOL) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE SyncBegin(const GUID *) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE SyncFileResult(const GUID *, LPCWSTR, HRESULT) override { return S_OK; }

    HRESULT STDMETHODCALLTYPE SyncConflictRecAdded(
        LPCWSTR pszConflictPath, const FILETIME *, OFFLINEFILES_SYNC_STATE state) override {
        if (owner_) {
            owner_->OnComEventWake(false, pszConflictPath, nullptr, static_cast<int>(state));
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SyncConflictRecUpdated(
        LPCWSTR pszConflictPath, const FILETIME *, OFFLINEFILES_SYNC_STATE state) override {
        if (owner_) {
            owner_->OnComEventWake(false, pszConflictPath, nullptr, static_cast<int>(state));
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SyncConflictRecRemoved(
        LPCWSTR pszConflictPath, const FILETIME *, OFFLINEFILES_SYNC_STATE) override {
        if (owner_) owner_->OnComEventWake(false, nullptr, pszConflictPath, 0);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SyncEnd(const GUID *, HRESULT) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE NetTransportArrived() override { Wake(true); return S_OK; }
    HRESULT STDMETHODCALLTYPE NoNetTransports() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemDisconnected(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemReconnected(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(true); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemAvailableOffline(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemNotAvailableOffline(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemPinned(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemNotPinned(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemModified(LPCWSTR, OFFLINEFILES_ITEM_TYPE, BOOL, BOOL) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemAddedToCache(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemDeletedFromCache(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemRenamed(LPCWSTR, LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE DataLost() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE Ping() override { return S_OK; }

private:
    void Wake(bool reconnect) {
        if (owner_) owner_->OnComEventWake(reconnect, nullptr, nullptr, 0);
    }

    volatile LONG refCount_ = 1;
    SyncMonitor *owner_ = nullptr;
};

// COM IOfflineFilesSyncProgress Sink
class CscSyncProgressSink : public IOfflineFilesSyncProgressCompat {
public:
    explicit CscSyncProgressSink(SyncMonitor *owner, HANDLE stopEvent, volatile LONG *pausedFlag)
        : owner_(owner), stopEvent_(stopEvent), pausedFlag_(pausedFlag) {}
    virtual ~CscSyncProgressSink() = default;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, IID_IOfflineFilesProgressCompat) ||
            IsEqualIID(riid, IID_IOfflineFilesSyncProgressCompat)) {
            *ppv = static_cast<IOfflineFilesSyncProgressCompat *>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&refCount_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = static_cast<ULONG>(InterlockedDecrement(&refCount_));
        if (r == 0) {
            delete this;
        }
        return r;
    }

    HRESULT STDMETHODCALLTYPE Begin(BOOL *pbAbort) override {
        if (pbAbort) *pbAbort = ShouldAbort() ? TRUE : FALSE;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE QueryAbort(BOOL *pbAbort) override {
        if (pbAbort) *pbAbort = ShouldAbort() ? TRUE : FALSE;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE End(HRESULT) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SyncItemBegin(
        LPCWSTR pszFile, OFFLINEFILES_OP_RESPONSE *pResponse) override {
        ++seen_;
        if (owner_) {
            owner_->OnComSyncProgress(completed_, seen_, pszFile);
        }
        if (pResponse) {
            *pResponse = ShouldAbort() ? OFFLINEFILES_OP_ABORT : OFFLINEFILES_OP_CONTINUE;
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SyncItemResult(
        LPCWSTR pszFile, HRESULT, void *, OFFLINEFILES_OP_RESPONSE *pResponse) override {
        ++completed_;
        if (seen_ < completed_) seen_ = completed_;
        if (owner_) {
            owner_->OnComSyncProgress(completed_, seen_, pszFile);
        }
        if (pResponse) {
            *pResponse = ShouldAbort() ? OFFLINEFILES_OP_ABORT : OFFLINEFILES_OP_CONTINUE;
        }
        return S_OK;
    }

private:
    bool ShouldAbort() const {
        if (stopEvent_ && WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) {
            return true;
        }
        if (pausedFlag_ && InterlockedCompareExchange(const_cast<LONG *>(pausedFlag_), 0, 0) != 0) {
            return true;
        }
        return false;
    }

    volatile LONG refCount_ = 1;
    SyncMonitor *owner_ = nullptr;
    HANDLE stopEvent_ = nullptr;
    volatile LONG *pausedFlag_ = nullptr;
    int seen_ = 0;
    int completed_ = 0;
};

// COM IOfflineFilesSyncConflictHandler Sink
class CscConflictHandlerSink : public IOfflineFilesSyncConflictHandlerCompat {
public:
    explicit CscConflictHandlerSink(int policy) : policy_(policy) {}
    virtual ~CscConflictHandlerSink() = default;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, IID_IOfflineFilesSyncConflictHandlerCompat)) {
            *ppv = static_cast<IOfflineFilesSyncConflictHandlerCompat *>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(InterlockedIncrement(&refCount_));
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = static_cast<ULONG>(InterlockedDecrement(&refCount_));
        if (r == 0) {
            delete this;
        }
        return r;
    }

    HRESULT STDMETHODCALLTYPE ResolveConflict(
        LPCWSTR pszPath, DWORD fStateKnown, OFFLINEFILES_SYNC_STATE state, DWORD,
        OFFLINEFILES_SYNC_CONFLICT_RESOLVE *pConflictResolution,
        LPWSTR *ppszNewName) override {
        if (ppszNewName) {
            *ppszNewName = nullptr;
        }
        if (pConflictResolution) {
            switch (policy_) {
                case CONFLICT_KEEP_LOCAL:
                    *pConflictResolution = OFFLINEFILES_SYNC_CONFLICT_RESOLVE_KEEPLOCAL;
                    break;
                case CONFLICT_KEEP_REMOTE:
                    *pConflictResolution = OFFLINEFILES_SYNC_CONFLICT_RESOLVE_KEEPREMOTE;
                    break;
                case CONFLICT_KEEP_LATEST:
                    if (fStateKnown != 0 &&
                        !IsConflictSafeForKeepLatest(static_cast<int>(state))) {
                        *pConflictResolution = OFFLINEFILES_SYNC_CONFLICT_RESOLVE_LOG;
                    } else {
                        *pConflictResolution = OFFLINEFILES_SYNC_CONFLICT_RESOLVE_KEEPLATEST;
                    }
                    break;
                case CONFLICT_KEEP_ALL: {
                    if (fStateKnown != 0 &&
                        !IsConflictSafeForKeepLatest(static_cast<int>(state))) {
                        *pConflictResolution = OFFLINEFILES_SYNC_CONFLICT_RESOLVE_LOG;
                        break;
                    }
                    LPWSTR copyName = AllocConflictCopyName(pszPath);
                    if (ppszNewName && copyName) {
                        *ppszNewName = copyName;
                        *pConflictResolution = OFFLINEFILES_SYNC_CONFLICT_RESOLVE_KEEPALLCHANGES;
                    } else {
                        if (copyName) {
                            CoTaskMemFree(copyName);
                        }
                        *pConflictResolution = OFFLINEFILES_SYNC_CONFLICT_RESOLVE_LOG;
                    }
                    break;
                }
                default:
                    *pConflictResolution = OFFLINEFILES_SYNC_CONFLICT_RESOLVE_LOG;
                    break;
            }
        }
        return S_OK;
    }

private:
    LPWSTR AllocConflictCopyName(LPCWSTR pszPath) {
        if (!pszPath || pszPath[0] == L'\0') {
            return nullptr;
        }
        std::wstring full(pszPath);
        size_t slash = full.find_last_of(L"\\/");
        std::wstring file = (slash == std::wstring::npos) ? full : full.substr(slash + 1);
        if (file.empty()) {
            return nullptr;
        }
        size_t dot = file.find_last_of(L'.');
        std::wstring stem = (dot == std::wstring::npos || dot == 0) ? file : file.substr(0, dot);
        std::wstring ext = (dot == std::wstring::npos || dot == 0) ? L"" : file.substr(dot);

        SYSTEMTIME st{};
        GetLocalTime(&st);
        LONG seq = InterlockedIncrement(&copySeq_);
        wchar_t suffix[96]{};
        _snwprintf_s(suffix, ARRAYSIZE(suffix), _TRUNCATE,
                     L" (Conflict Copy %04u%02u%02u-%02u%02u%02u-%ld)",
                     st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                     static_cast<long>(seq));
        std::wstring out = stem + suffix + ext;
        size_t bytes = (out.size() + 1) * sizeof(wchar_t);
        auto *buf = static_cast<LPWSTR>(CoTaskMemAlloc(bytes));
        if (!buf) {
            return nullptr;
        }
        std::memcpy(buf, out.c_str(), bytes);
        return buf;
    }

    volatile LONG refCount_ = 1;
    volatile LONG copySeq_ = 0;
    int policy_ = CONFLICT_LOG;
};

SyncMonitor::SyncMonitor() {
    InitializeCriticalSection(&cs_);
}

SyncMonitor::~SyncMonitor() {
    Stop();
    DeleteCriticalSection(&cs_);
}

bool SyncMonitor::Start(HWND notifyHwnd, const AppSettings &initialSettings) {
    EnterCriticalSection(&cs_);
    notifyHwnd_ = notifyHwnd;
    settings_ = initialSettings;
    awaitingInitialCatchUp_ = settings_.syncOnStartup;
    eventConflicts_.clear();
    resolveQueue_.clear();
    rateEstimator_.Reset();
    activeSyncFile_.clear();
    lastProbeTick_ = 0;
    lastProbeReachable_ = false;
    hasProbeResult_ = false;
    snapshot_.syncRunning = false;
    snapshot_.paused = false;
    snapshot_.totalPendingCount = 0;
    snapshot_.transferBytesPerSec = 0.0;
    snapshot_.transferEtaSeconds = -1.0;
    snapshot_.state =
        settings_.syncOnStartup ? SyncVisualState::CatchingUp : SyncVisualState::Synced;
    snapshot_.leftFill = settings_.syncOnStartup ? 0.15f : 1.0f;
    snapshot_.rightFill = 1.0f;
    snapshot_.statusText = settings_.syncOnStartup ? L"Catching up..." : L"Checking...";
    LeaveCriticalSection(&cs_);

    InterlockedExchange(&paused_, 0);
    InterlockedExchange(&forceCheckSync_, 0);
    InterlockedExchange(&forceProbe_, 1);
    InterlockedExchange(&comItemsCompleted_, 0);
    InterlockedExchange(&comItemsTotal_, 0);

    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    pollWakeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    syncWakeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!stopEvent_ || !pollWakeEvent_ || !syncWakeEvent_) {
        Stop();
        return false;
    }

    pollThread_ = CreateThread(nullptr, 0, PollThreadProc, this, 0, nullptr);
    syncThread_ = CreateThread(nullptr, 0, SyncThreadProc, this, 0, nullptr);
    return (pollThread_ != nullptr && syncThread_ != nullptr);
}

void SyncMonitor::Stop() {
    if (stopEvent_) {
        SetEvent(stopEvent_);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
    if (syncWakeEvent_) {
        SetEvent(syncWakeEvent_);
    }

    HANDLE threads[2]{};
    DWORD count = 0;
    if (pollThread_) threads[count++] = pollThread_;
    if (syncThread_) threads[count++] = syncThread_;
    if (count > 0) {
        WaitForMultipleObjects(count, threads, TRUE, 4500);
    }

    if (pollThread_) {
        CloseHandle(pollThread_);
        pollThread_ = nullptr;
    }
    if (syncThread_) {
        CloseHandle(syncThread_);
        syncThread_ = nullptr;
    }
    if (stopEvent_) {
        CloseHandle(stopEvent_);
        stopEvent_ = nullptr;
    }
    if (pollWakeEvent_) {
        CloseHandle(pollWakeEvent_);
        pollWakeEvent_ = nullptr;
    }
    if (syncWakeEvent_) {
        CloseHandle(syncWakeEvent_);
        syncWakeEvent_ = nullptr;
    }
}

void SyncMonitor::UpdateSettings(const AppSettings &settings) {
    EnterCriticalSection(&cs_);
    bool pathChanged = !EqualsInsensitive(NormalizeUncPath(settings_.monitoredPath),
                                          NormalizeUncPath(settings.monitoredPath));
    settings_ = settings;
    if (pathChanged) {
        peaks_.ResetAll();
        rateEstimator_.Reset();
    }
    LeaveCriticalSection(&cs_);

    if (pathChanged) {
        InterlockedExchange(&forceProbe_, 1);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::TriggerManualSync() {
    InterlockedExchange(&paused_, 0);
    InterlockedExchange(&manualRequested_, 1);
    InterlockedExchange(&syncRequested_, 1);
    InterlockedExchange(&forceProbe_, 1);
    if (syncWakeEvent_) {
        SetEvent(syncWakeEvent_);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::ResolveConflicts(const std::vector<std::wstring> &paths, int conflictPolicy) {
    std::vector<std::wstring> cleanPaths;
    cleanPaths.reserve(paths.size());
    for (const auto &raw : paths) {
        std::wstring norm = NormalizeUncPath(raw);
        if (!norm.empty()) {
            cleanPaths.push_back(std::move(norm));
        }
    }
    if (cleanPaths.empty()) {
        return;
    }

    EnterCriticalSection(&cs_);
    resolveQueue_.push_back(PendingResolveJob{std::move(cleanPaths), conflictPolicy});
    LeaveCriticalSection(&cs_);

    InterlockedExchange(&forceProbe_, 1);
    if (syncWakeEvent_) {
        SetEvent(syncWakeEvent_);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::SetPaused(bool paused) {
    InterlockedExchange(&paused_, paused ? 1 : 0);
    if (!paused) {
        InterlockedExchange(&forceCheckSync_, 1);
        InterlockedExchange(&forceProbe_, 1);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

bool SyncMonitor::IsPaused() const {
    return InterlockedCompareExchange(const_cast<LONG *>(&paused_), 0, 0) != 0;
}

void SyncMonitor::OnSystemWakeOrNetworkChange() {
    InterlockedExchange(&forceCheckSync_, 1);
    InterlockedExchange(&forceProbe_, 1);
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::OnComEventWake(bool networkOrReconnect, LPCWSTR conflictPathAdded,
                                 LPCWSTR conflictPathRemoved, int conflictSyncState) {
    if (conflictPathAdded && conflictPathAdded[0] != L'\0') {
        std::wstring norm = NormalizeUncPath(conflictPathAdded);
        EnterCriticalSection(&cs_);
        bool found = false;
        for (auto &ev : eventConflicts_) {
            if (EqualsInsensitive(ev.path, norm)) {
                found = true;
                if (conflictSyncState != 0) {
                    ev.syncState = conflictSyncState;
                }
                break;
            }
        }
        if (!found) {
            eventConflicts_.push_back(EventConflictEntry{norm, conflictSyncState});
        }
        LeaveCriticalSection(&cs_);
    }
    if (conflictPathRemoved && conflictPathRemoved[0] != L'\0') {
        std::wstring norm = NormalizeUncPath(conflictPathRemoved);
        EnterCriticalSection(&cs_);
        eventConflicts_.erase(
            std::remove_if(eventConflicts_.begin(), eventConflicts_.end(),
                           [&](const EventConflictEntry &ev) {
                               return EqualsInsensitive(ev.path, norm);
                           }),
            eventConflicts_.end());
        LeaveCriticalSection(&cs_);
    }
    if (networkOrReconnect) {
        InterlockedExchange(&forceCheckSync_, 1);
        InterlockedExchange(&forceProbe_, 1);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::OnComSyncProgress(int completed, int total, LPCWSTR currentFile) {
    InterlockedExchange(&comItemsCompleted_, completed);
    InterlockedExchange(&comItemsTotal_, total);

    EnterCriticalSection(&cs_);
    if (currentFile && currentFile[0] != L'\0') {
        activeSyncFile_ = currentFile;
    }
    LeaveCriticalSection(&cs_);

    ULONGLONG now = GetTickCount64();
    if (now - lastProgressWakeTick_ >= 400ULL) {
        lastProgressWakeTick_ = now;
        if (pollWakeEvent_) {
            SetEvent(pollWakeEvent_);
        }
    }
}

SyncSnapshot SyncMonitor::GetSnapshot() const {
    EnterCriticalSection(&cs_);
    SyncSnapshot copy = snapshot_;
    LeaveCriticalSection(&cs_);
    return copy;
}

void SyncMonitor::PostUpdate() {
    if (notifyHwnd_ && IsWindow(notifyHwnd_)) {
        PostMessageW(notifyHwnd_, WM_APP_SYNC_UPDATE, 0, 0);
    }
}

DWORD WINAPI SyncMonitor::PollThreadProc(LPVOID param) {
    static_cast<SyncMonitor *>(param)->RunPollLoop();
    return 0;
}

DWORD WINAPI SyncMonitor::SyncThreadProc(LPVOID param) {
    static_cast<SyncMonitor *>(param)->RunSyncLoop();
    return 0;
}

void SyncMonitor::RunPollLoop() {
    HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    IWbemLocator *locator = nullptr;
    IWbemServices *services = nullptr;

    // Subscribe to native COM IOfflineFilesEvents notifications
    IOfflineFilesCacheCompat *evCache = nullptr;
    IConnectionPointContainer *cpc = nullptr;
    IConnectionPoint *cp = nullptr;
    CscEventsSink *evSink = nullptr;
    DWORD evCookie = 0;
    bool comEventsHooked = false;

    HRESULT cacheHr = CoCreateInstance(CLSID_OfflineFilesCacheCompat, nullptr, CLSCTX_ALL,
                                       IID_IOfflineFilesCacheCompat,
                                       reinterpret_cast<void **>(&evCache));
    if (SUCCEEDED(cacheHr) && evCache) {
        if (SUCCEEDED(evCache->QueryInterface(IID_IConnectionPointContainer,
                                              reinterpret_cast<void **>(&cpc))) &&
            cpc) {
            if (SUCCEEDED(cpc->FindConnectionPoint(IID_IOfflineFilesEventsCompat, &cp)) && cp) {
                evSink = new CscEventsSink(this);
                IUnknown *sinkUnk = static_cast<IOfflineFilesEventsCompat *>(evSink);
                if (SUCCEEDED(cp->Advise(sinkUnk, &evCookie))) {
                    comEventsHooked = true;
                } else {
                    SafeRelease(evSink);
                    SafeRelease(cp);
                }
            }
        }
    }

    ServerProbeCache probeCache;
    probeCache.forceRefresh = true;

    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        AppSettings cfg;
        bool awaitingCatchUp = false;
        std::vector<EventConflictEntry> evConflictsCopy;
        std::wstring curSyncFileCopy;
        EnterCriticalSection(&cs_);
        cfg = settings_;
        awaitingCatchUp = awaitingInitialCatchUp_;
        evConflictsCopy = eventConflicts_;
        curSyncFileCopy = activeSyncFile_;
        LeaveCriticalSection(&cs_);

        if (InterlockedExchange(&forceProbe_, 0) != 0) {
            probeCache.forceRefresh = true;
        }

        CscStatus csc = QueryOfflineFilesStatus();
        WmiPollScanResult scan = ScanOfflineFilesOnce(
            locator, services, cfg, csc, evConflictsCopy, stopEvent_, &probeCache);

        if (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) {
            break;
        }

        bool isPaused = IsPaused();
        bool syncRunning = (InterlockedCompareExchange(&syncRunning_, 0, 0) != 0);
        bool manualRunning = (InterlockedCompareExchange(&manualSyncRunning_, 0, 0) != 0);

        SyncRawMetrics &raw = scan.raw;
        raw.syncRunning = syncRunning;
        raw.manualSyncRunning = manualRunning;
        raw.isPaused = isPaused;
        raw.syncItemsCompleted = InterlockedCompareExchange(&comItemsCompleted_, 0, 0);
        raw.syncItemsTotal = InterlockedCompareExchange(&comItemsTotal_, 0, 0);
        if (syncRunning) {
            raw.syncElapsedSec =
                static_cast<double>(GetTickCount64() - syncStartTick_) / 1000.0;
        }

        if (!csc.enabled || !csc.active || (raw.totalItems == 0 && scan.targets.empty())) {
            awaitingCatchUp = false;
            EnterCriticalSection(&cs_);
            awaitingInitialCatchUp_ = false;
            LeaveCriticalSection(&cs_);
        }
        raw.awaitingInitialCatchUp = awaitingCatchUp;

        bool becameReachable = hasPrevReachable_ && !prevReachable_ && raw.serverReachable;
        prevReachable_ = raw.serverReachable;
        hasPrevReachable_ = true;
        bool forceRequested = (InterlockedExchange(&forceCheckSync_, 0) != 0);

        bool shouldTriggerCatchUp = false;
        ULONGLONG nowTick = GetTickCount64();
        if (!isPaused && csc.enabled && csc.active && raw.serverReachable &&
            !scan.targets.empty() && !syncRunning) {
            if (awaitingCatchUp) {
                shouldTriggerCatchUp = true;
            } else if (cfg.syncOnReconnect && (becameReachable || forceRequested)) {
                EnterCriticalSection(&cs_);
                awaitingInitialCatchUp_ = true;
                LeaveCriticalSection(&cs_);
                raw.awaitingInitialCatchUp = true;
                shouldTriggerCatchUp = true;
            } else if (cfg.syncOnReconnect && raw.dirtyCount > 0 &&
                       (scan.seenOffline || raw.connectMode == ConnectMode::SlowLink) &&
                       (lastAutoSyncTick_ == 0 || (nowTick - lastAutoSyncTick_) > 15000ULL)) {
                shouldTriggerCatchUp = true;
            }
        }

        if (shouldTriggerCatchUp) {
            lastAutoSyncTick_ = nowTick;
            InterlockedExchange(&syncRequested_, 1);
            SetEvent(syncWakeEvent_);
        }

        EnterCriticalSection(&cs_);
        VisualComputation vis = ComputeVisualMetrics(raw, peaks_);
        int transferDir = 0;
        int64_t remainingBytes = 0;
        if (!isPaused && raw.cscEnabled && raw.cscActive && raw.serverReachable) {
            if (raw.dirtyCount > 0 || raw.localDirtyBytes > 0) {
                transferDir = 1;
                remainingBytes = raw.localDirtyBytes;
            } else if (raw.remoteDirtyBytes > 0 || (raw.syncRunning && raw.sparseCount > 0)) {
                transferDir = 2;
                remainingBytes = raw.remoteDirtyBytes;
            }
        }
        TransferEstimate est = rateEstimator_.Update(transferDir, remainingBytes, nowTick);

        snapshot_.state = vis.state;
        snapshot_.leftFill = vis.leftFill;
        snapshot_.rightFill = vis.rightFill;
        snapshot_.cscEnabled = raw.cscEnabled;
        snapshot_.cscActive = raw.cscActive;
        snapshot_.totalItems = raw.totalItems;
        snapshot_.totalPendingCount = scan.totalPendingFound;
        snapshot_.dirtyCount = raw.dirtyCount;
        snapshot_.sparseCount = raw.sparseCount;
        snapshot_.conflictCount = raw.conflictCount;
        snapshot_.localDirtyBytes = raw.localDirtyBytes;
        snapshot_.remoteDirtyBytes = raw.remoteDirtyBytes;
        snapshot_.transferBytesPerSec = est.bytesPerSec;
        snapshot_.transferEtaSeconds = est.etaSeconds;
        snapshot_.connectMode = raw.connectMode;
        snapshot_.serverReachable = raw.serverReachable;
        snapshot_.syncRunning = raw.syncRunning;
        snapshot_.manualSyncRunning = raw.manualSyncRunning;
        snapshot_.paused = raw.isPaused;
        snapshot_.hasConflicts = vis.hasConflicts;
        snapshot_.comEventsActive = comEventsHooked;
        snapshot_.statusText = vis.statusText;
        snapshot_.detectedSharesText = scan.sharesDesc;
        snapshot_.currentSyncFile = syncRunning ? curSyncFileCopy : L"";
        snapshot_.targetPaths = scan.targets;
        snapshot_.pendingItems = std::move(scan.pendingItems);
        snapshot_.tooltipText = BuildTooltip(snapshot_);
        LeaveCriticalSection(&cs_);

        PostUpdate();

        DWORD waitMs = 1500;
        if (!raw.syncRunning && raw.dirtyCount == 0 && !awaitingCatchUp && raw.sparseCount == 0) {
            int baseSec = (std::max)(2, cfg.pollSeconds);
            if (comEventsHooked) {
                int idleSec = (std::min)(30, (std::max)(15, baseSec * 3));
                waitMs = static_cast<DWORD>(idleSec * 1000);
            } else {
                waitMs = static_cast<DWORD>(baseSec * 1000);
            }
        }

        HANDLE waitHandles[2] = {stopEvent_, pollWakeEvent_};
        DWORD w = WaitForMultipleObjects(2, waitHandles, FALSE, waitMs);
        if (w == WAIT_OBJECT_0) {
            break;
        }
    }

    if (cp && evCookie != 0) {
        cp->Unadvise(evCookie);
        evCookie = 0;
    }
    SafeRelease(evSink);
    SafeRelease(cp);
    SafeRelease(cpc);
    SafeRelease(evCache);

    SafeRelease(services);
    SafeRelease(locator);
    if (SUCCEEDED(comHr)) {
        CoUninitialize();
    }
}

void SyncMonitor::RunSyncLoop() {
    HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    IWbemLocator *locator = nullptr;
    IWbemServices *services = nullptr;

    IOfflineFilesCacheCompat *comCache = nullptr;
    CoCreateInstance(CLSID_OfflineFilesCacheCompat, nullptr, CLSCTX_ALL,
                     IID_IOfflineFilesCacheCompat, reinterpret_cast<void **>(&comCache));

    HANDLE waitHandles[2] = {stopEvent_, syncWakeEvent_};
    while (true) {
        DWORD w = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
        if (w == WAIT_OBJECT_0) {
            break;
        }

        while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
            bool isTargetedResolve = false;
            PendingResolveJob resolveReq;
            EnterCriticalSection(&cs_);
            if (!resolveQueue_.empty()) {
                resolveReq = std::move(resolveQueue_.front());
                resolveQueue_.erase(resolveQueue_.begin());
                isTargetedResolve = true;
            }
            LeaveCriticalSection(&cs_);

            bool isManual = isTargetedResolve;
            if (!isTargetedResolve) {
                if (InterlockedExchange(&syncRequested_, 0) == 0) {
                    break;
                }
                isManual = (InterlockedExchange(&manualRequested_, 0) != 0);
                if (!isManual && IsPaused()) {
                    continue;
                }
            }

            std::vector<std::wstring> paths;
            int conflictPolicy = CONFLICT_LOG;
            std::wstring filterPath;
            bool hadDirtyOrOffline = false;

            if (isTargetedResolve) {
                paths = std::move(resolveReq.paths);
                conflictPolicy = resolveReq.policy;
            } else {
                EnterCriticalSection(&cs_);
                paths = snapshot_.targetPaths;
                conflictPolicy = settings_.conflictPolicy;
                filterPath = NormalizeUncPath(ExpandEnvStrings(settings_.monitoredPath));
                hadDirtyOrOffline =
                    (snapshot_.dirtyCount > 0 || snapshot_.connectMode == ConnectMode::Offline);
                LeaveCriticalSection(&cs_);

                if (paths.empty() && !filterPath.empty()) {
                    paths.push_back(filterPath);
                }
                if (paths.empty()) {
                    paths = DiscoverRedirectedKnownFolders();
                }
            }

            if (paths.empty()) {
                if (!isTargetedResolve) {
                    EnterCriticalSection(&cs_);
                    awaitingInitialCatchUp_ = false;
                    LeaveCriticalSection(&cs_);
                }
                SetEvent(pollWakeEvent_);
                continue;
            }

            InterlockedExchange(&comItemsCompleted_, 0);
            InterlockedExchange(&comItemsTotal_, 0);
            EnterCriticalSection(&cs_);
            activeSyncFile_.clear();
            LeaveCriticalSection(&cs_);

            InterlockedExchange(&manualSyncRunning_, isManual ? 1 : 0);
            InterlockedExchange(&syncRunning_, 1);
            syncStartTick_ = GetTickCount64();
            SetEvent(pollWakeEvent_);

            DWORD flags = SC_SYNC_FILLSPARSE | SC_SYNC_IN | SC_SYNC_OUT;
            if (!isTargetedResolve) {
                flags |= SC_SYNC_PINNEWFILES;
                if (!isManual && !hadDirtyOrOffline) {
                    flags |= SC_SYNC_SKIPSUSPENDEDDIRS | SC_SYNC_BACKGROUND;
                }
            }

            DWORD err = ERROR_SERVICE_NOT_ACTIVE;
            bool triedCom = false;
            HRESULT syncHr = E_FAIL;
            if (!comCache) {
                CoCreateInstance(CLSID_OfflineFilesCacheCompat, nullptr, CLSCTX_ALL,
                                 IID_IOfflineFilesCacheCompat,
                                 reinterpret_cast<void **>(&comCache));
            }

            if (comCache) {
                triedCom = true;
                std::vector<LPCWSTR> rawPtrs;
                rawPtrs.reserve(paths.size());
                for (const auto &p : paths) {
                    rawPtrs.push_back(p.c_str());
                }

                auto *progSink = new CscSyncProgressSink(
                    this, stopEvent_, isTargetedResolve ? nullptr : &paused_);
                CscConflictHandlerSink *confHandler =
                    (conflictPolicy == CONFLICT_LOG) ? nullptr
                                                     : new CscConflictHandlerSink(conflictPolicy);

                syncHr = comCache->Synchronize(nullptr, rawPtrs.data(),
                                               static_cast<ULONG>(rawPtrs.size()), FALSE, flags,
                                               confHandler, progSink, nullptr);
                err = SUCCEEDED(syncHr) ? 0u : static_cast<DWORD>(syncHr);

                SafeRelease(confHandler);
                SafeRelease(progSink);
            }

            bool abortedByStop = (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0);
            bool abortedByPauseOrStop =
                (syncHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_CANCELLED)) ||
                 syncHr == E_ABORT || abortedByStop || (!isTargetedResolve && IsPaused()));
            if (!triedCom ||
                (syncHr != S_OK && !abortedByPauseOrStop && conflictPolicy != CONFLICT_KEEP_ALL)) {
                if (!services && !ConnectWmiRootCimv2(locator, services)) {
                    SafeRelease(services);
                }
                DWORD wmiFlags = flags | WmiConflictFlagsFromPolicy(conflictPolicy);
                if (services) {
                    err = InvokeWmiCacheSynchronize(services, paths, wmiFlags);
                    if (err == static_cast<DWORD>(WBEM_E_TRANSPORT_FAILURE) ||
                        err == static_cast<DWORD>(RPC_E_DISCONNECTED)) {
                        SafeRelease(services);
                        if (ConnectWmiRootCimv2(locator, services)) {
                            err = InvokeWmiCacheSynchronize(services, paths, wmiFlags);
                        }
                    }
                }
            }

            SYSTEMTIME now{};
            GetLocalTime(&now);

            EnterCriticalSection(&cs_);
            if (!isTargetedResolve) {
                awaitingInitialCatchUp_ = false;
            }
            activeSyncFile_.clear();
            snapshot_.hasCompletedSync = true;
            snapshot_.lastSyncTime = now;
            snapshot_.lastSyncError = err;
            if (err == 0) {
                if (isTargetedResolve) {
                    if (conflictPolicy != CONFLICT_LOG) {
                        eventConflicts_.erase(
                            std::remove_if(eventConflicts_.begin(), eventConflicts_.end(),
                                           [&](const EventConflictEntry &ec) {
                                               if ((conflictPolicy == CONFLICT_KEEP_LATEST ||
                                                    conflictPolicy == CONFLICT_KEEP_ALL) &&
                                                   ec.syncState != 0 &&
                                                   !IsConflictSafeForKeepLatest(ec.syncState)) {
                                                   return false;
                                               }
                                               for (const auto &rp : paths) {
                                                   if (EqualsInsensitive(ec.path, rp)) {
                                                       return true;
                                                   }
                                               }
                                               return false;
                                           }),
                            eventConflicts_.end());
                    }
                } else if (conflictPolicy == CONFLICT_KEEP_LOCAL ||
                           conflictPolicy == CONFLICT_KEEP_REMOTE) {
                    eventConflicts_.clear();
                } else if (conflictPolicy == CONFLICT_KEEP_LATEST ||
                           conflictPolicy == CONFLICT_KEEP_ALL) {
                    eventConflicts_.erase(
                        std::remove_if(eventConflicts_.begin(), eventConflicts_.end(),
                                       [&](const EventConflictEntry &ec) {
                                           return ec.syncState == 0 ||
                                                  IsConflictSafeForKeepLatest(ec.syncState);
                                       }),
                        eventConflicts_.end());
                }
            }
            LeaveCriticalSection(&cs_);

            InterlockedExchange(&syncRunning_, 0);
            InterlockedExchange(&manualSyncRunning_, 0);
            InterlockedExchange(&comItemsCompleted_, 0);
            InterlockedExchange(&comItemsTotal_, 0);
            SetEvent(pollWakeEvent_);
        }
    }

    SafeRelease(comCache);
    SafeRelease(services);
    SafeRelease(locator);
    if (SUCCEEDED(comHr)) {
        CoUninitialize();
    }
}

bool QueryOneShotStatusJson(const AppSettings &settings, std::string &outJson) {
    CscStatus csc = QueryOfflineFilesStatus();
    IWbemLocator *locator = nullptr;
    IWbemServices *services = nullptr;
    std::vector<EventConflictEntry> noEv;
    WmiPollScanResult scan = ScanOfflineFilesOnce(locator, services, settings, csc, noEv, nullptr);
    SafeRelease(services);
    SafeRelease(locator);

    PeakTracker peaks;
    scan.raw.awaitingInitialCatchUp = false;
    VisualComputation vis = ComputeVisualMetrics(scan.raw, peaks);

    bool shutdownBlocked = settings.shutdownGuard && (scan.raw.dirtyCount > 0);

    std::string j = "{";
    j += "\"app\":";
    AppendJsonEscaped(j, APP_NAME);
    j += ",\"version\":";
    AppendJsonEscaped(j, APP_VERSION_STR);
    j += ",\"state\":\"";
    j += VisualStateKey(vis.state);
    j += "\",\"statusText\":";
    AppendJsonEscaped(j, vis.statusText);
    j += ",\"cscEnabled\":";
    j += (scan.raw.cscEnabled ? "true" : "false");
    j += ",\"cscActive\":";
    j += (scan.raw.cscActive ? "true" : "false");
    j += ",\"connectMode\":\"";
    j += ConnectModeKey(scan.raw.connectMode);
    j += "\",\"serverReachable\":";
    j += (scan.raw.serverReachable ? "true" : "false");
    j += ",\"totalItems\":" + std::to_string(scan.raw.totalItems);
    j += ",\"totalPendingCount\":" + std::to_string(scan.totalPendingFound);
    j += ",\"dirtyCount\":" + std::to_string(scan.raw.dirtyCount);
    j += ",\"sparseCount\":" + std::to_string(scan.raw.sparseCount);
    j += ",\"conflictCount\":" + std::to_string(scan.raw.conflictCount);
    j += ",\"localDirtyBytes\":" + std::to_string(scan.raw.localDirtyBytes);
    j += ",\"remoteDirtyBytes\":" + std::to_string(scan.raw.remoteDirtyBytes);
    j += ",\"transferBytesPerSec\":0";
    j += ",\"transferEtaSeconds\":-1";
    j += ",\"shutdownBlocked\":";
    j += (shutdownBlocked ? "true" : "false");

    j += ",\"monitoredShares\":[";
    for (size_t i = 0; i < scan.targets.size(); ++i) {
        if (i > 0) j += ",";
        AppendJsonEscaped(j, scan.targets[i]);
    }
    j += "]";

    j += ",\"pendingItems\":[";
    for (size_t i = 0; i < scan.pendingItems.size(); ++i) {
        if (i > 0) j += ",";
        const auto &it = scan.pendingItems[i];
        const char *k = "pending_upload";
        if (it.kind == PendingItemKind::Conflict) k = "conflict";
        else if (it.kind == PendingItemKind::PendingDownload) k = "pending_download";
        j += "{\"kind\":\"";
        j += k;
        j += "\",\"path\":";
        AppendJsonEscaped(j, it.path);
        j += ",\"bytes\":" + std::to_string(it.bytes);
        j += ",\"detail\":";
        AppendJsonEscaped(j, it.detail);
        j += "}";
    }
    j += "]}";

    outJson = std::move(j);
    return true;
}

}  // namespace synccrest
