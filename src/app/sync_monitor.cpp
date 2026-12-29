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
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <memory>

#include "../common/app_info.h"
#include "../common/csc_com.h"
#include "../common/csc_helper.h"
#include "../common/netcache_policy.h"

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

class PdhSmbRateSampler {
public:
    ~PdhSmbRateSampler() {
        Close();
        if (pdhMod_) {
            FreeLibrary(pdhMod_);
            pdhMod_ = nullptr;
        }
    }

    void ResetRates() {
        readBps_ = 0.0;
        writeBps_ = 0.0;
        inFlightBytes_ = 0;
        primed_ = false;
        lastSampleTick_ = 0;
    }

    bool EnsureOpenAndPrime() {
        if (!EnsureLoaded()) {
            return false;
        }
        if (!hQuery_) {
            if (pOpenQuery_(nullptr, 0, &hQuery_) != 0 || !hQuery_) {
                hQuery_ = nullptr;
                return false;
            }
            constexpr const wchar_t *kReadCounter =
                L"\\SMB Client Shares(_Total)\\Read Bytes/sec";
            constexpr const wchar_t *kWriteCounter =
                L"\\SMB Client Shares(_Total)\\Write Bytes/sec";
            bool okR = (pAddEnglish_(hQuery_, kReadCounter, 0, &hRead_) == 0);
            bool okW = (pAddEnglish_(hQuery_, kWriteCounter, 0, &hWrite_) == 0);
            if (!okR && !okW) {
                Close();
                return false;
            }
            pCollect_(hQuery_);
            primed_ = false;
            lastSampleTick_ = GetTickCount64();
            inFlightBytes_ = 0;
            readBps_ = 0.0;
            writeBps_ = 0.0;
        }
        return true;
    }

    void Sample(ULONGLONG nowTick, bool directionUpload) {
        if (!EnsureOpenAndPrime()) {
            return;
        }
        if (lastSampleTick_ == 0 || nowTick <= lastSampleTick_) {
            return;
        }
        double dt = static_cast<double>(nowTick - lastSampleTick_) / 1000.0;
        if (!primed_) {
            if (dt < 0.16) {
                return;
            }
            if (pCollect_(hQuery_) == 0) {
                primed_ = true;
                lastSampleTick_ = nowTick;
            }
            return;
        }
        if (dt < 0.18) {
            return;
        }
        if (pCollect_(hQuery_) != 0) {
            return;
        }
        readBps_ = ReadCounterDouble(hRead_);
        writeBps_ = ReadCounterDouble(hWrite_);
        double activeBps = directionUpload ? writeBps_ : readBps_;
        double clampedDt = (std::min)(dt, 2.0);
        if (activeBps > 0.0) {
            inFlightBytes_ += static_cast<int64_t>(activeBps * clampedDt);
        }
        lastSampleTick_ = nowTick;
    }

    void Close() {
        if (hQuery_ && pCloseQuery_) {
            pCloseQuery_(hQuery_);
        }
        hQuery_ = nullptr;
        hRead_ = nullptr;
        hWrite_ = nullptr;
        ResetRates();
    }

    double ReadBytesPerSec() const { return readBps_; }
    double WriteBytesPerSec() const { return writeBps_; }
    int64_t InFlightBytes() const { return inFlightBytes_; }
    void ClearInFlightBytes() { inFlightBytes_ = 0; }

private:
    struct PdhFmtCounterValue {
        DWORD CStatus;
        double doubleValue;
    };

    typedef LONG(WINAPI *PFN_PdhOpenQueryW)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG(WINAPI *PFN_PdhAddEnglishCounterW)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG(WINAPI *PFN_PdhCollectQueryData)(HANDLE);
    typedef LONG(WINAPI *PFN_PdhGetFormattedCounterValue)(HANDLE, DWORD, LPDWORD,
                                                          PdhFmtCounterValue *);
    typedef LONG(WINAPI *PFN_PdhCloseQuery)(HANDLE);

    bool EnsureLoaded() {
        if (loadAttempted_) {
            return procsReady_;
        }
        loadAttempted_ = true;
        HMODULE mod = LoadSystemLibrary(L"pdh.dll");
        if (!mod) {
            return false;
        }
        pdhMod_ = mod;
        procsReady_ = ResolveProc(mod, "PdhOpenQueryW", pOpenQuery_) &&
                      ResolveProc(mod, "PdhAddEnglishCounterW", pAddEnglish_) &&
                      ResolveProc(mod, "PdhCollectQueryData", pCollect_) &&
                      ResolveProc(mod, "PdhGetFormattedCounterValue", pGetFmt_) &&
                      ResolveProc(mod, "PdhCloseQuery", pCloseQuery_);
        return procsReady_;
    }

    double ReadCounterDouble(HANDLE hCounter) const {
        if (!hCounter || !pGetFmt_) {
            return 0.0;
        }
        constexpr DWORD kPdhFmtDouble = 0x00000200u;
        DWORD type = 0;
        PdhFmtCounterValue val{};
        if (pGetFmt_(hCounter, kPdhFmtDouble, &type, &val) == 0 &&
            (val.CStatus == 0u || val.CStatus == 1u) &&
            std::isfinite(val.doubleValue) && val.doubleValue >= 0.0) {
            return val.doubleValue;
        }
        return 0.0;
    }

    HMODULE pdhMod_ = nullptr;
    bool loadAttempted_ = false;
    bool procsReady_ = false;
    PFN_PdhOpenQueryW pOpenQuery_ = nullptr;
    PFN_PdhAddEnglishCounterW pAddEnglish_ = nullptr;
    PFN_PdhCollectQueryData pCollect_ = nullptr;
    PFN_PdhGetFormattedCounterValue pGetFmt_ = nullptr;
    PFN_PdhCloseQuery pCloseQuery_ = nullptr;

    HANDLE hQuery_ = nullptr;
    HANDLE hRead_ = nullptr;
    HANDLE hWrite_ = nullptr;
    bool primed_ = false;
    ULONGLONG lastSampleTick_ = 0;
    double readBps_ = 0.0;
    double writeBps_ = 0.0;
    int64_t inFlightBytes_ = 0;
};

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

uint64_t FileTimeToU64(const FILETIME &ft) {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return uli.QuadPart;
}

uint64_t SystemTimeToU64(const SYSTEMTIME &st) {
    if (st.wYear < 1900) {
        return 0;
    }
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) {
        return 0;
    }
    return FileTimeToU64(ft);
}

void TryReadUtcFileTimeValue(HKEY hKey, LPCWSTR valName, uint64_t &bestUtcFt) {
    DWORD type = 0;
    BYTE buf[32]{};
    DWORD size = sizeof(buf);
    if (RegQueryValueExW(hKey, valName, nullptr, &type, buf, &size) != ERROR_SUCCESS) {
        return;
    }
    if ((type == REG_BINARY || type == REG_QWORD) && size == sizeof(FILETIME)) {
        FILETIME ft{};
        std::memcpy(&ft, buf, sizeof(ft));
        SYSTEMTIME st{};
        if (FileTimeToSystemTime(&ft, &st) && st.wYear >= 2000 && st.wYear <= 2100) {
            uint64_t v = FileTimeToU64(ft);
            if (v > bestUtcFt) {
                bestUtcFt = v;
            }
        }
    } else if (type == REG_BINARY && size == sizeof(SYSTEMTIME)) {
        SYSTEMTIME st{};
        std::memcpy(&st, buf, sizeof(st));
        if (st.wYear >= 2000 && st.wYear <= 2100 && st.wMonth >= 1 && st.wMonth <= 12 &&
            st.wDay >= 1 && st.wDay <= 31) {
            FILETIME ft{};
            if (SystemTimeToFileTime(&st, &ft)) {
                uint64_t v = FileTimeToU64(ft);
                if (v > bestUtcFt) {
                    bestUtcFt = v;
                }
            }
        }
    }
}

void ScanSyncMgrKeyForLastSync(HKEY hKey, uint64_t &bestUtcFt) {
    static const LPCWSTR kTimeNames[] = {L"LastSyncTime", L"SyncTime", L"LastSync"};
    for (LPCWSTR name : kTimeNames) {
        TryReadUtcFileTimeValue(hKey, name, bestUtcFt);
    }
}

bool QuerySyncCenterLastSyncTime(SYSTEMTIME &outLocalTime) {
    std::wstring basePath =
        L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\"
        L"SyncMgr\\HandlerInstances\\";
    basePath += OFFLINE_FILES_SYNCMGR_HANDLER_ID;

    HKEY hHandler = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, basePath.c_str(), 0, KEY_READ, &hHandler) !=
        ERROR_SUCCESS) {
        return false;
    }

    uint64_t bestUtcFt = 0;
    ScanSyncMgrKeyForLastSync(hHandler, bestUtcFt);

    HKEY hItems = nullptr;
    if (RegOpenKeyExW(hHandler, L"SyncItems", 0, KEY_READ, &hItems) == ERROR_SUCCESS) {
        ScanSyncMgrKeyForLastSync(hItems, bestUtcFt);
        for (DWORD idx = 0; idx < 64; ++idx) {
            wchar_t subName[256]{};
            DWORD subLen = ARRAYSIZE(subName);
            if (RegEnumKeyExW(hItems, idx, subName, &subLen, nullptr, nullptr, nullptr, nullptr) !=
                ERROR_SUCCESS) {
                break;
            }
            HKEY hItem = nullptr;
            if (RegOpenKeyExW(hItems, subName, 0, KEY_READ, &hItem) == ERROR_SUCCESS) {
                ScanSyncMgrKeyForLastSync(hItem, bestUtcFt);
                RegCloseKey(hItem);
            }
        }
        RegCloseKey(hItems);
    }

    RegCloseKey(hHandler);
    if (bestUtcFt == 0) {
        return false;
    }

    FILETIME utcFt{};
    utcFt.dwLowDateTime = static_cast<DWORD>(bestUtcFt & 0xFFFFFFFFULL);
    utcFt.dwHighDateTime = static_cast<DWORD>((bestUtcFt >> 32) & 0xFFFFFFFFULL);
    FILETIME localFt{};
    if (!FileTimeToLocalFileTime(&utcFt, &localFt)) {
        return false;
    }
    return FileTimeToSystemTime(&localFt, &outLocalTime) != FALSE;
}

std::wstring FormatLastSyncLine(const SyncSnapshot &snap) {
    if (!snap.hasCompletedSync) {
        return L"Last sync: Pending";
    }
    std::wstring timeStr = FormatTimestampCompact(snap.lastSyncTime);
    if (snap.lastSyncError == 0 ||
        snap.lastSyncError == static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_CANCELLED))) {
        return L"Last sync: " + timeStr;
    }
    std::wstring errText = snap.lastSyncErrorText.empty()
                               ? FormatSyncErrorFriendly(snap.lastSyncError)
                               : snap.lastSyncErrorText;
    return L"Last sync: " + timeStr + L" (" + errText + L")";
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
    std::vector<std::wstring> candidateHosts;
    std::vector<std::wstring> targets;
    std::vector<std::wstring> pinnedRoots;
    std::vector<std::wstring> dirtyPaths;
    std::vector<PendingFileItem> pendingItems;
    std::wstring sharesDesc;
    double lastSmbRttMs = -1.0;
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
    double lastRttMs = -1.0;
    bool seenOnline = false;
    bool seenSlowLink = false;
    bool forceRefresh = true;
};

struct ComWalkContext {
    WmiPollScanResult &out;
    const AppSettings &cfg;
    std::wstring filterPath;
    const std::vector<EventConflictEntry> &eventConflicts;
    HANDLE stopEvent = nullptr;
    std::vector<std::wstring> &discoveredPinnedRoots;
    std::vector<std::wstring> allHosts{};
    std::vector<std::wstring> pinnedHosts{};
    std::vector<std::wstring> allShares{};
    std::vector<std::wstring> pinnedShares{};
    bool allSeenOnline = false;
    bool allSeenSlowLink = false;
    bool pinnedSeenOnline = false;
    bool pinnedSeenSlowLink = false;
    bool pinnedSeenOffline = false;
    int allNonServerItems = 0;
    int pinnedOrActiveItems = 0;
};

void AddUniqueHostInsensitive(std::vector<std::wstring> &hosts, const std::wstring &host) {
    if (host.empty()) {
        return;
    }
    for (const auto &h : hosts) {
        if (EqualsInsensitive(h, host)) {
            return;
        }
    }
    hosts.push_back(host);
}

bool IsComItemPinned(IOfflineFilesItemCompat *item) {
    if (!item) {
        return false;
    }
    IOfflineFilesPinInfoCompat *pinInfo = nullptr;
    if (FAILED(item->QueryInterface(IID_IOfflineFilesPinInfoCompat,
                                    reinterpret_cast<void **>(&pinInfo))) ||
        !pinInfo) {
        return false;
    }
    BOOL b = FALSE;
    BOOL inh = FALSE;
    bool pinned = false;
    if (SUCCEEDED(pinInfo->IsPinned(&b)) && b) pinned = true;
    else if (SUCCEEDED(pinInfo->IsPinnedForUser(&b, &inh)) && b) pinned = true;
    else if (SUCCEEDED(pinInfo->IsPinnedForUserByPolicy(&b, &inh)) && b) pinned = true;
    else if (SUCCEEDED(pinInfo->IsPinnedForComputer(&b, &inh)) && b) pinned = true;
    else if (SUCCEEDED(pinInfo->IsPinnedForFolderRedirection(&b, &inh)) && b) pinned = true;
    pinInfo->Release();
    return pinned;
}

bool HasPinnedAncestorCom(IOfflineFilesItemCompat *item) {
    if (!item) {
        return false;
    }
    IOfflineFilesItemCompat *cur = item;
    cur->AddRef();
    for (int hop = 0; hop < 32 && cur; ++hop) {
        if (IsComItemPinned(cur)) {
            cur->Release();
            return true;
        }
        IOfflineFilesItemCompat *parent = nullptr;
        HRESULT hr = cur->GetParentItem(&parent);
        cur->Release();
        if (FAILED(hr) || !parent) {
            cur = nullptr;
            break;
        }
        cur = parent;
    }
    if (cur) {
        cur->Release();
    }
    return false;
}

bool QueryCscUsedBytes(IOfflineFilesCacheCompat *cache, UINT64 &outUsedBytes) {
    if (!cache) {
        return false;
    }
    UINT64 volTotal = 0;
    UINT64 limit = 0;
    UINT64 used = 0;
    UINT64 unpLimit = 0;
    UINT64 unpUsed = 0;
    if (SUCCEEDED(cache->GetDiskSpaceInformation(&volTotal, &limit, &used, &unpLimit, &unpUsed))) {
        outUsedBytes = used;
        return true;
    }
    return false;
}

std::wstring BuildSyncDetailText(const std::wstring &fallbackLabel, int completedItems,
                                 int64_t completedBytes) {
    std::wstring summary;
    if (completedItems > 0) {
        summary = std::to_wstring(completedItems) + (completedItems == 1 ? L" item" : L" items");
        if (completedBytes > 0) {
            summary += L" (" + FormatBytesFriendly(completedBytes) + L")";
        }
    } else if (completedBytes > 0) {
        summary = FormatBytesFriendly(completedBytes);
    }
    if (summary.empty()) {
        return fallbackLabel;
    }
    if (fallbackLabel.empty()) {
        return summary;
    }
    return fallbackLabel + L" - " + summary;
}

void WalkComItem(IOfflineFilesItemCompat *item, bool parentPinned, ComWalkContext &ctx,
                 int depth) {
    if (!item || depth > 64) {
        return;
    }
    if (ctx.stopEvent && WaitForSingleObject(ctx.stopEvent, 0) == WAIT_OBJECT_0) {
        return;
    }

    OFFLINEFILES_ITEM_TYPE rawType = static_cast<OFFLINEFILES_ITEM_TYPE>(0);
    if (FAILED(item->GetItemType(&rawType))) {
        return;
    }
    int itemType = static_cast<int>(rawType);

    LPWSTR rawPath = nullptr;
    if (FAILED(item->GetPath(&rawPath)) || !rawPath) {
        if (rawPath) CoTaskMemFree(rawPath);
        return;
    }
    std::wstring itemPath(rawPath);
    CoTaskMemFree(rawPath);

    BOOL markedDel = FALSE;
    if (SUCCEEDED(item->IsMarkedForDeletion(&markedDel)) && markedDel) {
        return;
    }

    bool matchesFilter =
        ctx.filterPath.empty() || IsUncPathUnderPrefix(itemPath, ctx.filterPath);
    bool isAncestorOfFilter =
        !ctx.filterPath.empty() && !matchesFilter && IsUncPathUnderPrefix(ctx.filterPath, itemPath);
    if (!matchesFilter && !isAncestorOfFilter) {
        return;
    }

    // For containers, prepare EnumItems upfront so broken/inaccessible containers (e.g.
    // 0x800704F8 on a stale share) are isolated and never poison healthy shares.
    IEnumOfflineFilesItemsCompat *subEnum = nullptr;
    if (itemType == SC_ITEM_TYPE_SERVER || itemType == SC_ITEM_TYPE_SHARE ||
        itemType == SC_ITEM_TYPE_DIRECTORY) {
        IOfflineFilesItemContainerCompat *container = nullptr;
        if (SUCCEEDED(item->QueryInterface(IID_IOfflineFilesItemContainerCompat,
                                           reinterpret_cast<void **>(&container))) &&
            container) {
            constexpr DWORD kChildQueryFlags = SC_ITEM_QUERY_LOCALDIRTYBYTECOUNT;
            HRESULT enumHr = container->EnumItems(kChildQueryFlags, &subEnum);
            container->Release();
            if (FAILED(enumHr)) {
                SafeRelease(subEnum);
                if (itemType == SC_ITEM_TYPE_SERVER || itemType == SC_ITEM_TYPE_SHARE) {
                    return;
                }
            }
        } else if (itemType == SC_ITEM_TYPE_SERVER || itemType == SC_ITEM_TYPE_SHARE) {
            return;
        }
    }

    bool effectivePinned = parentPinned;
    if (itemType != SC_ITEM_TYPE_SERVER) {
        effectivePinned = IsComItemPinned(item) || parentPinned;
    }

    if (itemType != SC_ITEM_TYPE_SERVER && matchesFilter) {
        bool isSparse = false;
        if (itemType == SC_ITEM_TYPE_FILE) {
            IOfflineFilesFileItemCompat *fileItem = nullptr;
            if (SUCCEEDED(item->QueryInterface(IID_IOfflineFilesFileItemCompat,
                                               reinterpret_cast<void **>(&fileItem))) &&
                fileItem) {
                BOOL bSparse = FALSE;
                if (SUCCEEDED(fileItem->IsSparse(&bSparse))) {
                    isSparse = (bSparse != FALSE);
                }
                fileItem->Release();
            }
        }

        bool isDirty = false;
        IOfflineFilesChangeInfoCompat *chgInfo = nullptr;
        if (SUCCEEDED(item->QueryInterface(IID_IOfflineFilesChangeInfoCompat,
                                           reinterpret_cast<void **>(&chgInfo))) &&
            chgInfo) {
            BOOL bDirty = FALSE;
            if (SUCCEEDED(chgInfo->IsDirty(&bDirty))) {
                isDirty = (bDirty != FALSE);
            }
            chgInfo->Release();
        }

        int64_t lBytes = 0;
        int64_t rBytes = 0;
        IOfflineFilesDirtyInfoCompat *dirtyInfo = nullptr;
        if (SUCCEEDED(item->QueryInterface(IID_IOfflineFilesDirtyInfoCompat,
                                           reinterpret_cast<void **>(&dirtyInfo))) &&
            dirtyInfo) {
            LARGE_INTEGER liL{};
            LARGE_INTEGER liR{};
            if (SUCCEEDED(dirtyInfo->LocalDirtyByteCount(&liL)) && liL.QuadPart > 0) {
                lBytes = liL.QuadPart;
            }
            if (SUCCEEDED(dirtyInfo->RemoteDirtyByteCount(&liR)) && liR.QuadPart > 0) {
                rBytes = liR.QuadPart;
            }
            dirtyInfo->Release();
        }

        if (itemType == SC_ITEM_TYPE_FILE && effectivePinned && isSparse && rBytes <= 0) {
            IOfflineFilesFileSysInfoCompat *fsInfo = nullptr;
            if (SUCCEEDED(item->QueryInterface(IID_IOfflineFilesFileSysInfoCompat,
                                               reinterpret_cast<void **>(&fsInfo))) &&
                fsInfo) {
                LARGE_INTEGER sz{};
                if (SUCCEEDED(fsInfo->GetFileSize(SC_ITEM_COPY_REMOTE, &sz)) && sz.QuadPart > 0) {
                    rBytes = sz.QuadPart;
                } else if (SUCCEEDED(fsInfo->GetFileSize(SC_ITEM_COPY_LOCAL, &sz)) &&
                           sz.QuadPart > 0) {
                    rBytes = sz.QuadPart;
                }
                fsInfo->Release();
            }
        }

        DWORD cs = 0;
        DWORD reason = 1;
        bool hasConnState = false;
        bool isConflict = false;
        IOfflineFilesConnectionInfoCompat *connInfo = nullptr;
        if (SUCCEEDED(item->QueryInterface(IID_IOfflineFilesConnectionInfoCompat,
                                           reinterpret_cast<void **>(&connInfo))) &&
            connInfo) {
            if (SUCCEEDED(connInfo->GetConnectState(&cs, &reason))) {
                hasConnState = true;
                if (cs == 1 && reason == 5) {
                    isConflict = true;
                }
            }
            connInfo->Release();
        }

        const bool isActiveItem = effectivePinned || isDirty || (lBytes > 0) || isConflict;
        ++ctx.allNonServerItems;
        if (isActiveItem) {
            ++ctx.pinnedOrActiveItems;
        }

        if (itemType == SC_ITEM_TYPE_SHARE) {
            AddUniquePath(ctx.allShares, itemPath);
            if (isActiveItem) {
                AddUniquePath(ctx.pinnedShares, itemPath);
            }
        } else {
            std::wstring sr = ExtractUncShareRoot(itemPath);
            if (!sr.empty()) {
                AddUniquePath(ctx.allShares, sr);
                if (isActiveItem) {
                    AddUniquePath(ctx.pinnedShares, sr);
                }
            }
        }

        std::wstring host = ExtractUncHost(itemPath);
        AddUniqueHostInsensitive(ctx.allHosts, host);
        if (isActiveItem) {
            AddUniqueHostInsensitive(ctx.pinnedHosts, host);
        }

        if ((itemType == SC_ITEM_TYPE_DIRECTORY || itemType == SC_ITEM_TYPE_SHARE) &&
            effectivePinned) {
            AddUniquePath(ctx.discoveredPinnedRoots, itemPath);
        }

        if (hasConnState) {
            if (cs == 2 || cs == 3 || cs == 4) {
                ctx.allSeenOnline = true;
                if (isActiveItem) ctx.pinnedSeenOnline = true;
            } else if (cs == 1) {
                if (reason == 3) {
                    ctx.allSeenSlowLink = true;
                    if (isActiveItem) ctx.pinnedSeenSlowLink = true;
                } else if (reason != 5) {
                    ctx.out.seenOffline = true;
                    if (isActiveItem) ctx.pinnedSeenOffline = true;
                }
            }
        }

        if (isConflict) {
            ++ctx.out.raw.conflictCount;
            int cSyncState = 0;
            for (const auto &ev : ctx.eventConflicts) {
                if (EqualsInsensitive(ev.path, itemPath)) {
                    cSyncState = ev.syncState;
                    break;
                }
            }
            AppendPendingItemCapped(ctx.out.pendingItems, ctx.out.totalPendingFound, itemPath,
                                    PendingItemKind::Conflict, (std::max)(lBytes, rBytes),
                                    cSyncState, DescribeConflictSyncState(cSyncState));
        } else if (isDirty || lBytes > 0) {
            ++ctx.out.raw.dirtyCount;
            if (lBytes > 0) ctx.out.raw.localDirtyBytes += lBytes;
            AddUniquePath(ctx.out.dirtyPaths, itemPath);
            AppendPendingItemCapped(ctx.out.pendingItems, ctx.out.totalPendingFound, itemPath,
                                    PendingItemKind::PendingUpload, lBytes, 0, L"");
        } else if (itemType == SC_ITEM_TYPE_FILE && effectivePinned &&
                   (isSparse || rBytes > 0)) {
            if (isSparse) {
                ++ctx.out.raw.sparseCount;
            }
            if (rBytes > 0) {
                ctx.out.raw.remoteDirtyBytes += rBytes;
            }
            AppendPendingItemCapped(ctx.out.pendingItems, ctx.out.totalPendingFound, itemPath,
                                    PendingItemKind::PendingDownload, rBytes, 0, L"");
        }
    }

    if (subEnum) {
        IOfflineFilesItemCompat *batch[32]{};
        ULONG fetched = 0;
        while (!ctx.stopEvent || WaitForSingleObject(ctx.stopEvent, 0) != WAIT_OBJECT_0) {
            fetched = 0;
            HRESULT nhr = subEnum->Next(ARRAYSIZE(batch), batch, &fetched);
            if (fetched == 0) {
                break;
            }
            for (ULONG i = 0; i < fetched; ++i) {
                WalkComItem(batch[i], effectivePinned, ctx, depth + 1);
                SafeRelease(batch[i]);
            }
            if (nhr == S_FALSE) {
                break;
            }
        }
        SafeRelease(subEnum);
    }
}

void FinalizeComWalkContext(const ComWalkContext &ctx, std::vector<std::wstring> &candidateHosts,
                            bool &outSeenOnline, bool &outSeenSlowLink, WmiPollScanResult &out) {
    if (ctx.pinnedOrActiveItems > 0) {
        out.raw.totalItems = ctx.pinnedOrActiveItems;
        outSeenOnline = ctx.pinnedSeenOnline;
        outSeenSlowLink = ctx.pinnedSeenSlowLink;
        out.seenOffline = ctx.pinnedSeenOffline;
        for (const auto &s : ctx.pinnedShares) {
            AddUniquePath(out.discoveredShares, s);
        }
        for (const auto &h : ctx.pinnedHosts) {
            AddUniqueHostInsensitive(candidateHosts, h);
        }
    } else {
        out.raw.totalItems = ctx.allNonServerItems;
        outSeenOnline = ctx.allSeenOnline;
        outSeenSlowLink = ctx.allSeenSlowLink;
        for (const auto &s : ctx.allShares) {
            AddUniquePath(out.discoveredShares, s);
        }
        for (const auto &h : ctx.allHosts) {
            AddUniqueHostInsensitive(candidateHosts, h);
        }
    }
}

class CscFlagFilter : public IOfflineFilesItemFilterCompat {
public:
    explicit CscFlagFilter(ULONGLONG flags, ULONGLONG mask)
        : flags_(flags), mask_(mask) {}
    virtual ~CscFlagFilter() = default;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
        if (!ppv) {
            return E_POINTER;
        }
        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, IID_IOfflineFilesItemFilterCompat)) {
            *ppv = static_cast<IOfflineFilesItemFilterCompat *>(this);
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

    HRESULT STDMETHODCALLTYPE GetFilterFlags(ULONGLONG *pullFlags,
                                             ULONGLONG *pullMask) override {
        if (!pullFlags || !pullMask) {
            return E_POINTER;
        }
        *pullFlags = flags_;
        *pullMask = mask_;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetTimeFilter(FILETIME *, BOOL *pbEvalTimeOfDay,
                                            OFFLINEFILES_ITEM_TIME *pTimeType,
                                            OFFLINEFILES_COMPARE *pCompare) override {
        if (pbEvalTimeOfDay) {
            *pbEvalTimeOfDay = FALSE;
        }
        if (pTimeType) {
            *pTimeType = OFFLINEFILES_ITEM_TIME_CREATION;
        }
        if (pCompare) {
            *pCompare = OFFLINEFILES_COMPARE_EQ;
        }
        return S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE GetPatternFilter(LPWSTR, ULONG) override {
        return S_FALSE;
    }

private:
    volatile LONG refCount_ = 1;
    ULONGLONG flags_ = 0;
    ULONGLONG mask_ = 0;
};

struct DirtyEnumItem {
    std::wstring path;
    int itemType = SC_ITEM_TYPE_FILE;
    int64_t lBytes = 0;
    int64_t rBytes = 0;
    bool isDeletedOffline = false;
    bool isCreatedOffline = false;
    bool isConflict = false;
    int conflictState = 0;
};

void WalkDiscoveryContainer(IOfflineFilesItemCompat *item, const std::wstring &filterPath,
                            HANDLE stopEvent, int depth,
                            std::vector<std::wstring> &outPinnedRoots,
                            std::vector<std::wstring> &outShares,
                            std::vector<std::wstring> &outHosts, int &inOutItemCount) {
    if (!item || depth > 6 || inOutItemCount >= 4000) {
        return;
    }
    if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
        return;
    }

    OFFLINEFILES_ITEM_TYPE rawType = static_cast<OFFLINEFILES_ITEM_TYPE>(0);
    if (FAILED(item->GetItemType(&rawType))) {
        return;
    }
    int itemType = static_cast<int>(rawType);

    LPWSTR rawPath = nullptr;
    if (FAILED(item->GetPath(&rawPath)) || !rawPath) {
        if (rawPath) CoTaskMemFree(rawPath);
        return;
    }
    std::wstring itemPath(rawPath);
    CoTaskMemFree(rawPath);

    BOOL markedDel = FALSE;
    if (SUCCEEDED(item->IsMarkedForDeletion(&markedDel)) && markedDel) {
        return;
    }

    bool matchesFilter =
        filterPath.empty() || IsUncPathUnderPrefix(itemPath, filterPath);
    bool isAncestorOfFilter =
        !filterPath.empty() && !matchesFilter && IsUncPathUnderPrefix(filterPath, itemPath);
    if (!matchesFilter && !isAncestorOfFilter) {
        return;
    }

    if (itemType != SC_ITEM_TYPE_SERVER && matchesFilter) {
        ++inOutItemCount;
        std::wstring host = ExtractUncHost(itemPath);
        AddUniqueHostInsensitive(outHosts, host);
        if (itemType == SC_ITEM_TYPE_SHARE) {
            AddUniquePath(outShares, itemPath);
        } else {
            std::wstring sr = ExtractUncShareRoot(itemPath);
            if (!sr.empty()) {
                AddUniquePath(outShares, sr);
            }
        }

        if (IsComItemPinned(item)) {
            if (itemType == SC_ITEM_TYPE_FILE) {
                size_t sl = itemPath.find_last_of(L"\\/");
                std::wstring parent = (sl != std::wstring::npos && sl > 2)
                                          ? itemPath.substr(0, sl)
                                          : ExtractUncShareRoot(itemPath);
                if (!parent.empty()) {
                    AddUniquePath(outPinnedRoots, parent);
                }
            } else {
                AddUniquePath(outPinnedRoots, itemPath);
            }
            return;  // Short-circuit: do NOT walk children of a pinned root
        }
    }

    if (itemType == SC_ITEM_TYPE_SERVER ||
        ((itemType == SC_ITEM_TYPE_SHARE || itemType == SC_ITEM_TYPE_DIRECTORY) && depth < 5)) {
        IOfflineFilesItemContainerCompat *container = nullptr;
        if (SUCCEEDED(item->QueryInterface(IID_IOfflineFilesItemContainerCompat,
                                           reinterpret_cast<void **>(&container))) &&
            container) {
            IEnumOfflineFilesItemsCompat *subEnum = nullptr;
            HRESULT enumHr = container->EnumItems(0u, &subEnum);
            container->Release();
            if (SUCCEEDED(enumHr) && subEnum) {
                IOfflineFilesItemCompat *batch[32]{};
                ULONG fetched = 0;
                while (!stopEvent || WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
                    fetched = 0;
                    HRESULT nhr = subEnum->Next(ARRAYSIZE(batch), batch, &fetched);
                    if (fetched == 0) {
                        break;
                    }
                    for (ULONG i = 0; i < fetched; ++i) {
                        WalkDiscoveryContainer(batch[i], filterPath, stopEvent, depth + 1,
                                               outPinnedRoots, outShares, outHosts,
                                               inOutItemCount);
                        SafeRelease(batch[i]);
                    }
                    if (nhr == S_FALSE) {
                        break;
                    }
                }
            }
            SafeRelease(subEnum);
        }
    }
}

bool DiscoverPinnedRootsCom(IOfflineFilesCacheCompat *comCache, const std::wstring &filterPath,
                            HANDLE stopEvent, std::vector<std::wstring> &outPinnedRoots,
                            std::vector<std::wstring> &outShares,
                            std::vector<std::wstring> &outHosts, int &outItemCount) {
    if (!comCache) {
        return false;
    }
    outItemCount = 0;
    if (!filterPath.empty()) {
        void *foundUnk = nullptr;
        HRESULT findHr = comCache->FindItem(filterPath.c_str(), 0u, &foundUnk);
        if (SUCCEEDED(findHr) && foundUnk) {
            IOfflineFilesItemCompat *item = nullptr;
            if (SUCCEEDED(reinterpret_cast<IUnknown *>(foundUnk)->QueryInterface(
                    IID_IOfflineFilesItemCompat, reinterpret_cast<void **>(&item))) &&
                item) {
                outItemCount = 1;
                if (IsComItemPinned(item) || HasPinnedAncestorCom(item)) {
                    AddUniquePath(outPinnedRoots, filterPath);
                }
                std::wstring sr = ExtractUncShareRoot(filterPath);
                if (!sr.empty()) {
                    AddUniquePath(outShares, sr);
                } else {
                    AddUniquePath(outShares, filterPath);
                }
                AddUniqueHostInsensitive(outHosts, ExtractUncHost(filterPath));
                item->Release();
            }
            reinterpret_cast<IUnknown *>(foundUnk)->Release();
            return true;
        }
        return (findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) ||
                findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)) ||
                findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(1272)));
    }

    IOfflineFilesItemContainerCompat *rootContainer = nullptr;
    if (FAILED(comCache->QueryInterface(IID_IOfflineFilesItemContainerCompat,
                                        reinterpret_cast<void **>(&rootContainer))) ||
        !rootContainer) {
        return false;
    }
    IEnumOfflineFilesItemsCompat *rootEnum = nullptr;
    HRESULT enumHr = rootContainer->EnumItems(0u, &rootEnum);
    rootContainer->Release();
    if (FAILED(enumHr) || !rootEnum) {
        SafeRelease(rootEnum);
        return false;
    }

    IOfflineFilesItemCompat *batch[32]{};
    ULONG fetched = 0;
    while (!stopEvent || WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
        fetched = 0;
        HRESULT nhr = rootEnum->Next(ARRAYSIZE(batch), batch, &fetched);
        if (fetched == 0) {
            break;
        }
        for (ULONG i = 0; i < fetched; ++i) {
            WalkDiscoveryContainer(batch[i], filterPath, stopEvent, 0, outPinnedRoots,
                                   outShares, outHosts, outItemCount);
            SafeRelease(batch[i]);
        }
        if (nhr == S_FALSE) {
            break;
        }
    }
    SafeRelease(rootEnum);
    outPinnedRoots = CollapseRedundantUncRoots(outPinnedRoots);
    return true;
}

bool ScanPendingItemsComEx(IOfflineFilesCacheCompat *comCache, const std::wstring &filterPath,
                            const std::vector<std::wstring> &scanRoots,
                            const std::vector<EventConflictEntry> &eventConflicts,
                            HANDLE stopEvent, int baselineItemCount,
                            bool deferUnverifiedCr5,
                            const std::vector<std::wstring> *testedCr5Paths,
                            WmiPollScanResult &out) {
    if (!comCache) {
        return false;
    }
    if (scanRoots.empty()) {
        out.raw.totalItems = baselineItemCount;
        return true;
    }

    std::vector<DirtyEnumItem> dirtyFiles;
    std::vector<DirtyEnumItem> dirtyDirs;

    for (const auto &root : scanRoots) {
        if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
            return false;
        }
        void *rootUnk = nullptr;
        HRESULT findHr = comCache->FindItem(root.c_str(), 0u, &rootUnk);
        if (FAILED(findHr) || !rootUnk) {
            if (findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) ||
                findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)) ||
                findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(1272))) {
                continue;
            }
            return false;
        }

        IOfflineFilesItemCompat *rootItem = nullptr;
        IOfflineFilesItemContainerCompat *container = nullptr;
        bool hasRootItem =
            SUCCEEDED(reinterpret_cast<IUnknown *>(rootUnk)->QueryInterface(
                IID_IOfflineFilesItemCompat, reinterpret_cast<void **>(&rootItem))) &&
            rootItem != nullptr;
        bool hasContainer =
            SUCCEEDED(reinterpret_cast<IUnknown *>(rootUnk)->QueryInterface(
                IID_IOfflineFilesItemContainerCompat, reinterpret_cast<void **>(&container))) &&
            container != nullptr;
        reinterpret_cast<IUnknown *>(rootUnk)->Release();

        if (!hasContainer) {
            SafeRelease(rootItem);
            SafeRelease(container);
            return false;
        }
        bool rootPinned =
            hasRootItem && (IsComItemPinned(rootItem) || HasPinnedAncestorCom(rootItem));
        SafeRelease(rootItem);

        // 1. Flat dirty enumeration: pass nullptr for pIncludeDirFilter so CSC descends into
        // clean subdirectories, then skip non-dirty directory traversal entries immediately.
        auto *dirtyFilter = new CscFlagFilter(SC_FILTER_DIRTY, SC_FILTER_DIRTY);
        IEnumOfflineFilesItemsCompat *dirtyEnum = nullptr;
        HRESULT dhr = container->EnumItemsEx(
            dirtyFilter, nullptr, nullptr, nullptr, SC_ENUM_FLAT,
            SC_ITEM_QUERY_LOCALDIRTYBYTECOUNT | SC_ITEM_QUERY_REMOTEDIRTYBYTECOUNT,
            &dirtyEnum);
        SafeRelease(dirtyFilter);
        if (FAILED(dhr) || !dirtyEnum) {
            SafeRelease(dirtyEnum);
            SafeRelease(container);
            return false;
        }

        IOfflineFilesItemCompat *batch[32]{};
        ULONG fetched = 0;
        while (!stopEvent || WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
            fetched = 0;
            HRESULT nhr = dirtyEnum->Next(ARRAYSIZE(batch), batch, &fetched);
            if (fetched == 0) {
                break;
            }
            for (ULONG i = 0; i < fetched; ++i) {
                IOfflineFilesItemCompat *it = batch[i];
                OFFLINEFILES_ITEM_TYPE rawType = static_cast<OFFLINEFILES_ITEM_TYPE>(0);
                if (SUCCEEDED(it->GetItemType(&rawType))) {
                    bool bItemDirty = false;
                    bool bDelOff = false;
                    bool bCreOff = false;
                    IOfflineFilesChangeInfoCompat *chgInfo = nullptr;
                    if (SUCCEEDED(it->QueryInterface(IID_IOfflineFilesChangeInfoCompat,
                                                     reinterpret_cast<void **>(&chgInfo))) &&
                        chgInfo) {
                        BOOL bD = FALSE;
                        BOOL bDel = FALSE;
                        BOOL bCre = FALSE;
                        if (SUCCEEDED(chgInfo->IsDirty(&bD))) bItemDirty = (bD != FALSE);
                        if (SUCCEEDED(chgInfo->IsDeletedOffline(&bDel))) bDelOff = (bDel != FALSE);
                        if (SUCCEEDED(chgInfo->IsCreatedOffline(&bCre))) bCreOff = (bCre != FALSE);
                        chgInfo->Release();
                    }

                    // Skip clean directories emitted only for subtree recursion
                    if (bItemDirty || static_cast<int>(rawType) == SC_ITEM_TYPE_FILE) {
                        LPWSTR rawPath = nullptr;
                        BOOL markedDel = FALSE;
                        if (SUCCEEDED(it->GetPath(&rawPath)) && rawPath) {
                            std::wstring itemPath(rawPath);
                            CoTaskMemFree(rawPath);
                            rawPath = nullptr;
                            if ((!SUCCEEDED(it->IsMarkedForDeletion(&markedDel)) || !markedDel) &&
                                (filterPath.empty() ||
                                 IsUncPathUnderPrefix(itemPath, filterPath))) {
                                DirtyEnumItem de;
                                de.path = std::move(itemPath);
                                de.itemType = static_cast<int>(rawType);
                                de.isDeletedOffline = bDelOff;
                                de.isCreatedOffline = bCreOff;

                                IOfflineFilesDirtyInfoCompat *dirtyInfo = nullptr;
                                if (SUCCEEDED(it->QueryInterface(
                                        IID_IOfflineFilesDirtyInfoCompat,
                                        reinterpret_cast<void **>(&dirtyInfo))) &&
                                    dirtyInfo) {
                                    LARGE_INTEGER liL{};
                                    LARGE_INTEGER liR{};
                                    if (SUCCEEDED(dirtyInfo->LocalDirtyByteCount(&liL)) &&
                                        liL.QuadPart > 0) {
                                        de.lBytes = liL.QuadPart;
                                    }
                                    if (SUCCEEDED(dirtyInfo->RemoteDirtyByteCount(&liR)) &&
                                        liR.QuadPart > 0) {
                                        de.rBytes = liR.QuadPart;
                                    }
                                    dirtyInfo->Release();
                                }

                                if (!bItemDirty && de.lBytes <= 0) {
                                    SafeRelease(batch[i]);
                                    continue;
                                }

                                if (de.itemType == SC_ITEM_TYPE_FILE && de.lBytes <= 0 &&
                                    !de.isDeletedOffline) {
                                    WIN32_FILE_ATTRIBUTE_DATA fad{};
                                    if (GetFileAttributesExW(de.path.c_str(), GetFileExInfoStandard,
                                                             &fad) &&
                                        (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                                        LARGE_INTEGER fs{};
                                        fs.HighPart = static_cast<LONG>(fad.nFileSizeHigh);
                                        fs.LowPart = fad.nFileSizeLow;
                                        if (fs.QuadPart > 0) {
                                            de.lBytes = fs.QuadPart;
                                        }
                                    }
                                    if (de.lBytes <= 0) {
                                        IOfflineFilesFileSysInfoCompat *fsInfo = nullptr;
                                        if (SUCCEEDED(it->QueryInterface(
                                                IID_IOfflineFilesFileSysInfoCompat,
                                                reinterpret_cast<void **>(&fsInfo))) &&
                                            fsInfo) {
                                            LARGE_INTEGER sz{};
                                            if (SUCCEEDED(fsInfo->GetFileSize(
                                                    SC_ITEM_COPY_LOCAL, &sz)) &&
                                                sz.QuadPart > 0) {
                                                de.lBytes = sz.QuadPart;
                                            }
                                            fsInfo->Release();
                                        }
                                    }
                                }

                                bool inEventConflicts = false;
                                for (const auto &ev : eventConflicts) {
                                    if (EqualsInsensitive(ev.path, de.path)) {
                                        de.isConflict = true;
                                        de.conflictState = ev.syncState;
                                        inEventConflicts = true;
                                        break;
                                    }
                                }
                                if (!inEventConflicts) {
                                    IOfflineFilesConnectionInfoCompat *connInfo = nullptr;
                                    if (SUCCEEDED(it->QueryInterface(
                                            IID_IOfflineFilesConnectionInfoCompat,
                                            reinterpret_cast<void **>(&connInfo))) &&
                                        connInfo) {
                                        DWORD cs = 0;
                                        DWORD reason = 1;
                                        if (SUCCEEDED(connInfo->GetConnectState(&cs, &reason)) &&
                                            cs == 1 && reason == 5) {
                                            bool alreadyTested = false;
                                            if (testedCr5Paths) {
                                                for (const auto &tp : *testedCr5Paths) {
                                                    if (EqualsInsensitive(tp, de.path)) {
                                                        alreadyTested = true;
                                                        break;
                                                    }
                                                }
                                            }
                                            if (!deferUnverifiedCr5 || alreadyTested) {
                                                de.isConflict = true;
                                            }
                                        }
                                        connInfo->Release();
                                    }
                                }

                                if (de.itemType == SC_ITEM_TYPE_DIRECTORY ||
                                    de.itemType == SC_ITEM_TYPE_SHARE) {
                                    dirtyDirs.push_back(std::move(de));
                                } else if (de.itemType != SC_ITEM_TYPE_SERVER) {
                                    dirtyFiles.push_back(std::move(de));
                                }
                            }
                        } else if (rawPath) {
                            CoTaskMemFree(rawPath);
                        }
                    }
                }
                SafeRelease(batch[i]);
            }
            if (nhr == S_FALSE) {
                break;
            }
        }
        SafeRelease(dirtyEnum);

        // 2. Flat pinned sparse file enumeration: verify itemType == FILE and IsSparse == TRUE so
        // directory traversal entries (d0..d9) are never counted as pending downloads.
        if (rootPinned || !filterPath.empty()) {
            auto *sparseFilter = new CscFlagFilter(SC_FILTER_SPARSE | SC_FILTER_PINNED,
                                                   SC_FILTER_SPARSE | SC_FILTER_PINNED);
            IEnumOfflineFilesItemsCompat *sparseEnum = nullptr;
            HRESULT shr = container->EnumItemsEx(
                sparseFilter, nullptr, nullptr, nullptr, SC_ENUM_FLAT_FILESONLY,
                SC_ITEM_QUERY_REMOTEDIRTYBYTECOUNT, &sparseEnum);
            SafeRelease(sparseFilter);
            if (SUCCEEDED(shr) && sparseEnum) {
                while (!stopEvent || WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
                    fetched = 0;
                    HRESULT nhr = sparseEnum->Next(ARRAYSIZE(batch), batch, &fetched);
                    if (fetched == 0) {
                        break;
                    }
                    for (ULONG i = 0; i < fetched; ++i) {
                        IOfflineFilesItemCompat *it = batch[i];
                        OFFLINEFILES_ITEM_TYPE rawType = static_cast<OFFLINEFILES_ITEM_TYPE>(0);
                        if (SUCCEEDED(it->GetItemType(&rawType)) &&
                            static_cast<int>(rawType) == SC_ITEM_TYPE_FILE) {
                            bool isSparse = false;
                            IOfflineFilesFileItemCompat *fileItem = nullptr;
                            if (SUCCEEDED(it->QueryInterface(
                                    IID_IOfflineFilesFileItemCompat,
                                    reinterpret_cast<void **>(&fileItem))) &&
                                fileItem) {
                                BOOL bSp = FALSE;
                                if (SUCCEEDED(fileItem->IsSparse(&bSp))) {
                                    isSparse = (bSp != FALSE);
                                }
                                fileItem->Release();
                            }
                            if (isSparse) {
                                LPWSTR rawPath = nullptr;
                                BOOL markedDel = FALSE;
                                if (SUCCEEDED(it->GetPath(&rawPath)) && rawPath) {
                                    std::wstring itemPath(rawPath);
                                    CoTaskMemFree(rawPath);
                                    rawPath = nullptr;
                                    if ((!SUCCEEDED(it->IsMarkedForDeletion(&markedDel)) ||
                                         !markedDel) &&
                                        (filterPath.empty() ||
                                         IsUncPathUnderPrefix(itemPath, filterPath))) {
                                        bool alreadyDirty = false;
                                        for (const auto &df : dirtyFiles) {
                                            if (EqualsInsensitive(df.path, itemPath)) {
                                                alreadyDirty = true;
                                                break;
                                            }
                                        }
                                        if (!alreadyDirty) {
                                            int64_t rBytes = 0;
                                            IOfflineFilesDirtyInfoCompat *dirtyInfo = nullptr;
                                            if (SUCCEEDED(it->QueryInterface(
                                                    IID_IOfflineFilesDirtyInfoCompat,
                                                    reinterpret_cast<void **>(&dirtyInfo))) &&
                                                dirtyInfo) {
                                                LARGE_INTEGER liR{};
                                                if (SUCCEEDED(dirtyInfo->RemoteDirtyByteCount(
                                                        &liR)) &&
                                                    liR.QuadPart > 0) {
                                                    rBytes = liR.QuadPart;
                                                }
                                                dirtyInfo->Release();
                                            }
                                            if (rBytes <= 0) {
                                                IOfflineFilesFileSysInfoCompat *fsInfo = nullptr;
                                                if (SUCCEEDED(it->QueryInterface(
                                                        IID_IOfflineFilesFileSysInfoCompat,
                                                        reinterpret_cast<void **>(&fsInfo))) &&
                                                    fsInfo) {
                                                    LARGE_INTEGER sz{};
                                                    if (SUCCEEDED(fsInfo->GetFileSize(
                                                            SC_ITEM_COPY_REMOTE, &sz)) &&
                                                        sz.QuadPart > 0) {
                                                        rBytes = sz.QuadPart;
                                                    } else if (SUCCEEDED(fsInfo->GetFileSize(
                                                                   SC_ITEM_COPY_LOCAL, &sz)) &&
                                                               sz.QuadPart > 0) {
                                                        rBytes = sz.QuadPart;
                                                    }
                                                    fsInfo->Release();
                                                }
                                            }
                                            ++out.raw.sparseCount;
                                            if (rBytes > 0) {
                                                out.raw.remoteDirtyBytes += rBytes;
                                            }
                                            AppendPendingItemCapped(
                                                out.pendingItems, out.totalPendingFound, itemPath,
                                                PendingItemKind::PendingDownload, rBytes, 0, L"");
                                        }
                                    }
                                } else if (rawPath) {
                                    CoTaskMemFree(rawPath);
                                }
                            }
                        }
                        SafeRelease(batch[i]);
                    }
                    if (nhr == S_FALSE) {
                        break;
                    }
                }
            }
            SafeRelease(sparseEnum);
        }

        SafeRelease(container);
    }

    for (const auto &df : dirtyFiles) {
        if (df.isConflict) {
            ++out.raw.conflictCount;
            AppendPendingItemCapped(out.pendingItems, out.totalPendingFound, df.path,
                                    PendingItemKind::Conflict, (std::max)(df.lBytes, df.rBytes),
                                    df.conflictState, DescribeConflictSyncState(df.conflictState));
        } else {
            ++out.raw.dirtyCount;
            if (df.lBytes > 0) {
                out.raw.localDirtyBytes += df.lBytes;
            }
            AddUniquePath(out.dirtyPaths, df.path);
            AppendPendingItemCapped(out.pendingItems, out.totalPendingFound, df.path,
                                    PendingItemKind::PendingUpload, df.lBytes, 0, L"");
        }
    }

    for (const auto &dd : dirtyDirs) {
        bool hasChildDirty = false;
        bool hasChildDeleted = false;
        for (const auto &df : dirtyFiles) {
            if (IsUncPathUnderPrefix(df.path, dd.path)) {
                hasChildDirty = true;
                if (df.isDeletedOffline) {
                    hasChildDeleted = true;
                }
            }
        }
        if (dd.isConflict) {
            ++out.raw.conflictCount;
            AppendPendingItemCapped(out.pendingItems, out.totalPendingFound, dd.path,
                                    PendingItemKind::Conflict, (std::max)(dd.lBytes, dd.rBytes),
                                    dd.conflictState, DescribeConflictSyncState(dd.conflictState));
        } else if (!hasChildDirty || dd.isCreatedOffline || dd.isDeletedOffline) {
            ++out.raw.dirtyCount;
            AddUniquePath(out.dirtyPaths, dd.path);
            AppendPendingItemCapped(out.pendingItems, out.totalPendingFound, dd.path,
                                    PendingItemKind::PendingUpload, dd.lBytes, 0, L"");
        } else if (hasChildDeleted) {
            AddUniquePath(out.dirtyPaths, dd.path);
        }
    }

    out.raw.totalItems =
        (std::max)(baselineItemCount,
                   out.raw.dirtyCount + out.raw.sparseCount + out.raw.conflictCount);
    return true;
}

void QueryRootConnectionStatesCom(IOfflineFilesCacheCompat *comCache,
                                  const std::vector<std::wstring> &roots,
                                  bool &outSeenOnline, bool &outSeenSlowLink,
                                  bool &outSeenOffline) {
    outSeenOnline = false;
    outSeenSlowLink = false;
    outSeenOffline = false;
    if (!comCache || roots.empty()) {
        return;
    }
    const size_t limit = (std::min<size_t>)(roots.size(), 6);
    for (size_t i = 0; i < limit; ++i) {
        void *unk = nullptr;
        if (FAILED(comCache->FindItem(roots[i].c_str(), SC_ITEM_QUERY_CONNECTIONSTATE, &unk)) ||
            !unk) {
            continue;
        }
        IOfflineFilesConnectionInfoCompat *connInfo = nullptr;
        if (SUCCEEDED(reinterpret_cast<IUnknown *>(unk)->QueryInterface(
                IID_IOfflineFilesConnectionInfoCompat,
                reinterpret_cast<void **>(&connInfo))) &&
            connInfo) {
            DWORD cs = 0;
            DWORD reason = 1;
            if (SUCCEEDED(connInfo->GetConnectState(&cs, &reason))) {
                if (cs == 2 || cs == 3 || cs == 4) {
                    outSeenOnline = true;
                } else if (cs == 1) {
                    if (reason == 3) {
                        outSeenSlowLink = true;
                    } else if (reason != 5) {
                        outSeenOffline = true;
                    }
                }
            }
            connInfo->Release();
        }
        reinterpret_cast<IUnknown *>(unk)->Release();
    }
}

bool ScanOfflineFilesCom(IOfflineFilesCacheCompat *comCache, const AppSettings &cfg,
                         const std::wstring &filterPath,
                         const std::vector<EventConflictEntry> &eventConflicts, HANDLE stopEvent,
                         const std::vector<std::wstring> *cachedRoots,
                         std::vector<std::wstring> &discoveredPinnedRoots,
                         std::vector<std::wstring> &candidateHosts, bool &outSeenOnline,
                         bool &outSeenSlowLink, bool &outUsedCachedFastPath,
                         WmiPollScanResult &out) {
    outUsedCachedFastPath = false;
    if (!comCache) {
        return false;
    }

    constexpr DWORD kRootQueryFlags = SC_ITEM_QUERY_LOCALDIRTYBYTECOUNT;

    if (!filterPath.empty()) {
        ComWalkContext ctx{out, cfg, filterPath, eventConflicts, stopEvent, discoveredPinnedRoots};
        void *foundUnk = nullptr;
        HRESULT findHr = comCache->FindItem(filterPath.c_str(), kRootQueryFlags, &foundUnk);
        if (SUCCEEDED(findHr) && foundUnk) {
            IOfflineFilesItemCompat *item = nullptr;
            if (SUCCEEDED(reinterpret_cast<IUnknown *>(foundUnk)->QueryInterface(
                    IID_IOfflineFilesItemCompat, reinterpret_cast<void **>(&item))) &&
                item) {
                bool inheritedPin = HasPinnedAncestorCom(item);
                WalkComItem(item, inheritedPin, ctx, 0);
                item->Release();
            }
            reinterpret_cast<IUnknown *>(foundUnk)->Release();
            FinalizeComWalkContext(ctx, candidateHosts, outSeenOnline, outSeenSlowLink, out);
            outUsedCachedFastPath = true;
            return true;
        }
        // If explicitly configured path is absent or inaccessible, treat cleanly as empty
        return (findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) ||
                findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)) ||
                findHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(1272)));
    }

    // Fast path when cached pinned roots are already known: inspect only those subtrees via FindItem
    if (cachedRoots && !cachedRoots->empty()) {
        std::vector<std::wstring> collapsedRoots = CollapseRedundantUncRoots(*cachedRoots);
        if (!collapsedRoots.empty()) {
            WmiPollScanResult fastOut;
            fastOut.raw.cscEnabled = out.raw.cscEnabled;
            fastOut.raw.cscActive = out.raw.cscActive;
            fastOut.raw.showCount = out.raw.showCount;
            std::vector<std::wstring> fastPinned = discoveredPinnedRoots;
            std::vector<std::wstring> fastHosts = candidateHosts;
            ComWalkContext fastCtx{fastOut, cfg, filterPath, eventConflicts, stopEvent, fastPinned};

            bool allOk = true;
            for (const auto &root : collapsedRoots) {
                if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
                    allOk = false;
                    break;
                }
                void *foundUnk = nullptr;
                HRESULT findHr = comCache->FindItem(root.c_str(), kRootQueryFlags, &foundUnk);
                if (FAILED(findHr) || !foundUnk) {
                    allOk = false;
                    break;
                }
                IOfflineFilesItemCompat *item = nullptr;
                if (SUCCEEDED(reinterpret_cast<IUnknown *>(foundUnk)->QueryInterface(
                        IID_IOfflineFilesItemCompat, reinterpret_cast<void **>(&item))) &&
                    item) {
                    bool inheritedPin = HasPinnedAncestorCom(item);
                    WalkComItem(item, inheritedPin, fastCtx, 0);
                    item->Release();
                } else {
                    allOk = false;
                }
                reinterpret_cast<IUnknown *>(foundUnk)->Release();
                if (!allOk) {
                    break;
                }
            }

            if (allOk && !fastPinned.empty()) {
                bool fOnline = false;
                bool fSlow = false;
                FinalizeComWalkContext(fastCtx, fastHosts, fOnline, fSlow, fastOut);
                out = std::move(fastOut);
                discoveredPinnedRoots = std::move(fastPinned);
                candidateHosts = std::move(fastHosts);
                outSeenOnline = fOnline;
                outSeenSlowLink = fSlow;
                outUsedCachedFastPath = true;
                return true;
            }
        }
    }

    ComWalkContext ctx{out, cfg, filterPath, eventConflicts, stopEvent, discoveredPinnedRoots};
    IOfflineFilesItemContainerCompat *rootContainer = nullptr;
    if (FAILED(comCache->QueryInterface(IID_IOfflineFilesItemContainerCompat,
                                        reinterpret_cast<void **>(&rootContainer))) ||
        !rootContainer) {
        return false;
    }
    IEnumOfflineFilesItemsCompat *rootEnum = nullptr;
    HRESULT enumHr = rootContainer->EnumItems(kRootQueryFlags, &rootEnum);
    rootContainer->Release();
    if (FAILED(enumHr) || !rootEnum) {
        SafeRelease(rootEnum);
        return false;
    }

    IOfflineFilesItemCompat *batch[32]{};
    ULONG fetched = 0;
    while (!stopEvent || WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
        fetched = 0;
        HRESULT nhr = rootEnum->Next(ARRAYSIZE(batch), batch, &fetched);
        if (fetched == 0) {
            break;
        }
        for (ULONG i = 0; i < fetched; ++i) {
            WalkComItem(batch[i], false, ctx, 0);
            SafeRelease(batch[i]);
        }
        if (nhr == S_FALSE) {
            break;
        }
    }
    SafeRelease(rootEnum);

    FinalizeComWalkContext(ctx, candidateHosts, outSeenOnline, outSeenSlowLink, out);
    return true;
}

WmiPollScanResult ScanOfflineFilesOnce(IOfflineFilesCacheCompat *comCache, IWbemLocator *&locator,
                                       IWbemServices *&services, const AppSettings &cfg,
                                       const CscStatus &csc,
                                       const std::vector<EventConflictEntry> &eventConflicts,
                                       HANDLE stopEvent, ServerProbeCache *probeCache = nullptr,
                                       const std::vector<std::wstring> *cachedRoots = nullptr,
                                       bool *outUsedCachedFastPath = nullptr,
                                       bool skipProbeIfCached = false,
                                       int *inOutCachedTotalItems = nullptr,
                                       bool deferUnverifiedCr5 = false,
                                       const std::vector<std::wstring> *testedCr5Paths = nullptr) {
    WmiPollScanResult out;
    if (outUsedCachedFastPath) {
        *outUsedCachedFastPath = false;
    }
    std::vector<std::wstring> redirected = DiscoverRedirectedKnownFolders();
    std::wstring filterPath = NormalizeUncPath(ExpandEnvStrings(cfg.monitoredPath));

    out.raw.cscEnabled = csc.enabled;
    out.raw.cscActive = csc.active;
    out.raw.showCount = cfg.showCount;

    std::vector<std::wstring> discoveredPinnedRoots;
    std::vector<std::wstring> candidateHosts;

    if (!filterPath.empty()) {
        AddUniquePath(out.discoveredShares, filterPath);
        AddUniqueHostInsensitive(candidateHosts, ExtractUncHost(filterPath));
    }
    for (const auto &rf : redirected) {
        if (filterPath.empty() || IsUncPathUnderPrefix(rf, filterPath)) {
            AddUniquePath(discoveredPinnedRoots, rf);
            std::wstring shareRoot = ExtractUncShareRoot(rf);
            if (!shareRoot.empty()) {
                AddUniquePath(out.discoveredShares, shareRoot);
            }
            AddUniqueHostInsensitive(candidateHosts, ExtractUncHost(rf));
        }
    }

    bool seenOnline = false;
    bool seenSlowLink = false;
    bool usedExFastScan = false;

    if (csc.enabled && csc.active) {
        bool comScanOk = false;
        if (comCache) {
            int baselineItems = inOutCachedTotalItems ? *inOutCachedTotalItems : 0;
            bool usedFastRoots = false;
            if (cachedRoots && !cachedRoots->empty() && filterPath.empty()) {
                discoveredPinnedRoots = CollapseRedundantUncRoots(*cachedRoots);
                for (const auto &r : discoveredPinnedRoots) {
                    std::wstring sr = ExtractUncShareRoot(r);
                    if (!sr.empty()) {
                        AddUniquePath(out.discoveredShares, sr);
                    }
                    AddUniqueHostInsensitive(candidateHosts, ExtractUncHost(r));
                }
                usedFastRoots = true;
            } else {
                if (DiscoverPinnedRootsCom(comCache, filterPath, stopEvent, discoveredPinnedRoots,
                                           out.discoveredShares, candidateHosts, baselineItems)) {
                    if (inOutCachedTotalItems) {
                        *inOutCachedTotalItems = baselineItems;
                    }
                }
            }

            std::vector<std::wstring> scanRoots;
            if (!filterPath.empty()) {
                scanRoots.push_back(filterPath);
            } else if (!discoveredPinnedRoots.empty()) {
                scanRoots = CollapseRedundantUncRoots(discoveredPinnedRoots);
            } else {
                scanRoots = CollapseRedundantUncRoots(out.discoveredShares);
            }

            bool exOk = ScanPendingItemsComEx(comCache, filterPath, scanRoots, eventConflicts,
                                              stopEvent, baselineItems, deferUnverifiedCr5,
                                              testedCr5Paths, out);
            if (!exOk && usedFastRoots) {
                usedFastRoots = false;
                discoveredPinnedRoots.clear();
                if (!filterPath.empty()) {
                    AddUniquePath(out.discoveredShares, filterPath);
                }
                for (const auto &rf : redirected) {
                    if (filterPath.empty() || IsUncPathUnderPrefix(rf, filterPath)) {
                        AddUniquePath(discoveredPinnedRoots, rf);
                    }
                }
                if (DiscoverPinnedRootsCom(comCache, filterPath, stopEvent, discoveredPinnedRoots,
                                           out.discoveredShares, candidateHosts, baselineItems)) {
                    if (inOutCachedTotalItems) {
                        *inOutCachedTotalItems = baselineItems;
                    }
                }
                scanRoots.clear();
                if (!filterPath.empty()) {
                    scanRoots.push_back(filterPath);
                } else if (!discoveredPinnedRoots.empty()) {
                    scanRoots = CollapseRedundantUncRoots(discoveredPinnedRoots);
                } else {
                    scanRoots = CollapseRedundantUncRoots(out.discoveredShares);
                }
                out.pendingItems.clear();
                out.dirtyPaths.clear();
                out.totalPendingFound = 0;
                out.raw.dirtyCount = 0;
                out.raw.sparseCount = 0;
                out.raw.conflictCount = 0;
                out.raw.localDirtyBytes = 0;
                out.raw.remoteDirtyBytes = 0;
                exOk = ScanPendingItemsComEx(comCache, filterPath, scanRoots, eventConflicts,
                                             stopEvent, baselineItems, deferUnverifiedCr5,
                                             testedCr5Paths, out);
            }

            if (exOk) {
                comScanOk = true;
                usedExFastScan = true;
                out.wmiQueryOk = true;
                if (outUsedCachedFastPath) {
                    *outUsedCachedFastPath = usedFastRoots;
                }
            }
        }

        if (!comScanOk) {
            bool usedFastWalk = false;
            comScanOk = ScanOfflineFilesCom(comCache, cfg, filterPath, eventConflicts, stopEvent,
                                            cachedRoots, discoveredPinnedRoots, candidateHosts,
                                            seenOnline, seenSlowLink, usedFastWalk, out);
            if (outUsedCachedFastPath) {
                *outUsedCachedFastPath = usedFastWalk;
            }
        }

        if (comScanOk) {
            out.wmiQueryOk = true;
        } else {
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

                            if (itemType == 3 ||
                                (!filterPath.empty() &&
                                 !IsUncPathUnderPrefix(itemPath, filterPath))) {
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
                            AddUniqueHostInsensitive(candidateHosts, ExtractUncHost(itemPath));

                            bool isPinned = false;
                            IWbemClassObject *pinInfo = GetEmbeddedObj(item, L"PinInfo");
                            if (pinInfo) {
                                isPinned = GetBoolProp(pinInfo, L"Pinned") ||
                                           GetBoolProp(pinInfo, L"PinnedForUser") ||
                                           GetBoolProp(pinInfo, L"PinnedForUserByPolicy") ||
                                           GetBoolProp(pinInfo, L"PinnedForComputer") ||
                                           GetBoolProp(pinInfo, L"PinnedForFolderRedirection");
                                if ((itemType == 1 || itemType == 2) && isPinned) {
                                    AddUniquePath(discoveredPinnedRoots, itemPath);
                                }
                                SafeRelease(pinInfo);
                            }

                            bool isSparse = GetBoolProp(item, L"Sparse");
                            if (isSparse && itemType == 0 && isPinned) {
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
                                if (rBytes > 0 && isPinned) out.raw.remoteDirtyBytes += rBytes;
                                SafeRelease(dirtyInfo);
                            }

                            bool isConflict = false;
                            IWbemClassObject *connInfo = GetEmbeddedObj(item, L"ConnectionInfo");
                            if (connInfo) {
                                uint32_t cs = GetUInt32Prop(connInfo, L"ConnectState", 0);
                                uint32_t reason = GetUInt32Prop(connInfo, L"OfflineReason", 1);
                                if (cs == 2 || cs == 3 || cs == 4) {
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
                                AddUniquePath(out.dirtyPaths, itemPath);
                                AppendPendingItemCapped(out.pendingItems, out.totalPendingFound,
                                                        itemPath, PendingItemKind::PendingUpload,
                                                        lBytes, 0, L"");
                            } else if (itemType == 0 && isPinned && (isSparse || rBytes > 0)) {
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
    if (!candidateHosts.empty()) {
        DWORD ttlMs = (probeCache && probeCache->reachable) ? 15000u : 3500u;
        bool useCached = probeCache && probeCache->valid && !probeCache->forceRefresh &&
                         (skipProbeIfCached || (probeNow - probeCache->tick) < ttlMs);
        if (useCached) {
            hostReachable = probeCache->reachable;
            out.lastSmbRttMs = probeCache->lastRttMs;
            if (usedExFastScan) {
                seenOnline = probeCache->seenOnline;
                seenSlowLink = probeCache->seenSlowLink;
            }
        } else {
            double measuredRtt = -1.0;
            for (const auto &h : candidateHosts) {
                double rtt = 0.0;
                if (MeasureSmbPort445Rtt(h, 900, rtt)) {
                    hostReachable = true;
                    measuredRtt = rtt;
                    break;
                }
            }
            out.lastSmbRttMs = hostReachable ? measuredRtt : -1.0;
            if (usedExFastScan && hostReachable && comCache && !skipProbeIfCached) {
                std::vector<std::wstring> connRoots =
                    !filterPath.empty()
                        ? std::vector<std::wstring>{filterPath}
                        : (!discoveredPinnedRoots.empty()
                               ? CollapseRedundantUncRoots(discoveredPinnedRoots)
                               : CollapseRedundantUncRoots(out.discoveredShares));
                bool cOnline = false;
                bool cSlow = false;
                bool cOff = false;
                QueryRootConnectionStatesCom(comCache, connRoots, cOnline, cSlow, cOff);
                seenOnline = cOnline;
                seenSlowLink = cSlow;
                if (cOff) {
                    out.seenOffline = true;
                }
            }
            if (probeCache) {
                probeCache->valid = true;
                probeCache->tick = probeNow;
                probeCache->reachable = hostReachable;
                probeCache->lastRttMs = out.lastSmbRttMs;
                probeCache->seenOnline = seenOnline;
                probeCache->seenSlowLink = seenSlowLink;
                probeCache->forceRefresh = false;
            }
        }
        if (!hostReachable) {
            out.raw.connectMode = ConnectMode::Offline;
        } else if (seenSlowLink) {
            out.raw.connectMode = ConnectMode::SlowLink;
        } else if (seenOnline) {
            out.raw.connectMode = ConnectMode::Online;
        } else {
            out.raw.connectMode = ConnectMode::Online;
        }
    } else {
        out.raw.connectMode = ConnectMode::Unknown;
    }
    out.raw.serverReachable = hostReachable;
    out.candidateHosts = candidateHosts;

    discoveredPinnedRoots = CollapseRedundantUncRoots(discoveredPinnedRoots);
    out.pinnedRoots = discoveredPinnedRoots;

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
        const auto &list = out.targets.empty() ? out.discoveredShares : out.targets;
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

const char *SlowLinkModeKey(int mode) {
    switch (mode) {
        case SLOWLINK_ALWAYS_OFFLINE: return "always_offline";
        case SLOWLINK_CUSTOM: return "custom";
        case SLOWLINK_DISABLED: return "disabled";
        case SLOWLINK_DEFAULT:
        default: return "default";
    }
}

const char *BgSyncModeKey(int mode) {
    return (mode == BGSYNC_CUSTOM) ? "custom" : "default";
}

std::wstring FormatTimestampIsoLocal(const SYSTEMTIME &st) {
    if (st.wYear < 1900) {
        return L"";
    }
    wchar_t buf[32]{};
    _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%04u-%02u-%02uT%02u:%02u:%02u",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

}  // namespace

// COM ISyncMgrSyncResult Callback Sink for Windows Sync Center
class SyncMgrResultSink : public ISyncMgrSyncResultCompat {
public:
    explicit SyncMgrResultSink(HANDLE doneEvent) : doneEvent_(doneEvent) {}
    virtual ~SyncMgrResultSink() = default;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ISyncMgrSyncResultCompat)) {
            *ppv = static_cast<ISyncMgrSyncResultCompat *>(this);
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

    HRESULT STDMETHODCALLTYPE Result(DWORD nStatus, UINT cError, UINT cConflicts) override {
        InterlockedExchange(&status_, static_cast<LONG>(nStatus));
        InterlockedExchange(&errorCount_, static_cast<LONG>(cError));
        InterlockedExchange(&conflictCount_, static_cast<LONG>(cConflicts));
        InterlockedExchange(&gotResult_, 1);
        if (doneEvent_) {
            SetEvent(doneEvent_);
        }
        return S_OK;
    }

    bool GotResult() const {
        return InterlockedCompareExchange(const_cast<LONG *>(&gotResult_), 0, 0) != 0;
    }
    DWORD Status() const {
        return static_cast<DWORD>(InterlockedCompareExchange(const_cast<LONG *>(&status_), 0, 0));
    }
    UINT ErrorCount() const {
        return static_cast<UINT>(
            InterlockedCompareExchange(const_cast<LONG *>(&errorCount_), 0, 0));
    }

private:
    volatile LONG refCount_ = 1;
    HANDLE doneEvent_ = nullptr;
    volatile LONG gotResult_ = 0;
    volatile LONG status_ = 0;
    volatile LONG errorCount_ = 0;
    volatile LONG conflictCount_ = 0;
};

// COM IOfflineFilesEvents / IOfflineFilesEvents2 Sink
class CscEventsSink : public IOfflineFilesEvents2Compat {
public:
    explicit CscEventsSink(SyncMonitor *owner) : owner_(owner) {}
    virtual ~CscEventsSink() = default;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IOfflineFilesEventsCompat) ||
            IsEqualIID(riid, IID_IOfflineFilesEvents2Compat)) {
            *ppv = static_cast<IOfflineFilesEvents2Compat *>(this);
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

    HRESULT STDMETHODCALLTYPE CacheMoved(LPCWSTR, LPCWSTR) override {
        WakeFullScan();
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE CacheIsFull() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE CacheIsCorrupted() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE Enabled(BOOL) override { WakeFullScan(); return S_OK; }
    HRESULT STDMETHODCALLTYPE EncryptionChanged(BOOL, BOOL, BOOL, BOOL) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE SyncBegin(const GUID *) override {
        InterlockedExchange(&evItemsDone_, 0);
        if (owner_) {
            owner_->OnComSyncBegin(false);
        } else {
            Wake(false);
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SyncFileResult(const GUID *, LPCWSTR pszFile, HRESULT) override {
        if (owner_ && pszFile && pszFile[0] != L'\0') {
            if (InterlockedCompareExchange(&owner_->syncDirection_, 0, 0) != 1) {
                EnterCriticalSection(&owner_->cs_);
                owner_->RecordRecentDownloadPathLocked(pszFile);
                LeaveCriticalSection(&owner_->cs_);
            }
            if (owner_->ShouldAcceptEventsSinkProgress()) {
                int done = InterlockedIncrement(&evItemsDone_);
                owner_->OnComSyncProgress(done, 0, pszFile);
            }
        }
        return S_OK;
    }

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

    HRESULT STDMETHODCALLTYPE SyncEnd(const GUID *, HRESULT hrResult) override {
        InterlockedExchange(&evItemsDone_, 0);
        if (owner_) owner_->OnComSyncEnd(hrResult, false);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE NetTransportArrived() override { Wake(true); return S_OK; }
    HRESULT STDMETHODCALLTYPE NoNetTransports() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemDisconnected(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemReconnected(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(true); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemAvailableOffline(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemNotAvailableOffline(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemPinned(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override {
        WakeFullScan();
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ItemNotPinned(LPCWSTR, OFFLINEFILES_ITEM_TYPE) override {
        WakeFullScan();
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ItemModified(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE, BOOL, BOOL) override {
        if (owner_ && pszPath && pszPath[0] != L'\0') {
            owner_->OnLocalFileTouched(pszPath);
        } else {
            Wake(false);
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ItemAddedToCache(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE) override {
        if (owner_ && pszPath && pszPath[0] != L'\0') {
            owner_->OnLocalFileTouched(pszPath);
        } else {
            Wake(false);
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ItemDeletedFromCache(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE) override {
        if (owner_ && pszPath && pszPath[0] != L'\0') {
            owner_->OnLocalFileTouched(pszPath);
        } else {
            Wake(false);
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ItemRenamed(
        LPCWSTR pszPathOld, LPCWSTR pszPathNew, OFFLINEFILES_ITEM_TYPE) override {
        if (owner_) {
            if (pszPathNew && pszPathNew[0] != L'\0') {
                owner_->OnLocalFileTouched(pszPathNew);
            } else if (pszPathOld && pszPathOld[0] != L'\0') {
                owner_->OnLocalFileTouched(pszPathOld);
            } else {
                Wake(false);
            }
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DataLost() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE Ping() override { return S_OK; }

    // IOfflineFilesEvents2 methods
    HRESULT STDMETHODCALLTYPE ItemReconnectBegin() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE ItemReconnectEnd() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE CacheEvictBegin() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE CacheEvictEnd() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE BackgroundSyncBegin(DWORD) override {
        InterlockedExchange(&evItemsDone_, 0);
        if (owner_) {
            owner_->OnComSyncBegin(true);
        } else {
            Wake(false);
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE BackgroundSyncEnd(DWORD) override {
        InterlockedExchange(&evItemsDone_, 0);
        if (owner_) {
            owner_->OnComSyncEnd(S_OK, true);
        } else {
            Wake(false);
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE PolicyChangeDetected() override { WakeFullScan(); return S_OK; }
    HRESULT STDMETHODCALLTYPE PreferenceChangeDetected() override { Wake(false); return S_OK; }
    HRESULT STDMETHODCALLTYPE SettingsChangesApplied() override { WakeFullScan(); return S_OK; }

private:
    void Wake(bool reconnect) {
        if (owner_) {
            InterlockedExchange(&owner_->comEventDirty_, 1);
            owner_->OnComEventWake(reconnect, nullptr, nullptr, 0);
        }
    }
    void WakeFullScan() {
        if (owner_) {
            InterlockedExchange(&owner_->forceFullScan_, 1);
            InterlockedExchange(&owner_->comEventDirty_, 1);
            owner_->OnComEventWake(false, nullptr, nullptr, 0);
        }
    }

    volatile LONG refCount_ = 1;
    volatile LONG evItemsDone_ = 0;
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
            if (InterlockedCompareExchange(&owner_->syncDirection_, 0, 0) != 1 &&
                pszFile && pszFile[0] != L'\0') {
                EnterCriticalSection(&owner_->cs_);
                owner_->RecordRecentDownloadPathLocked(pszFile);
                LeaveCriticalSection(&owner_->cs_);
            }
            owner_->OnComSyncProgress(completed_, 0, pszFile);
        }
        if (pResponse) {
            *pResponse = ShouldAbort() ? OFFLINEFILES_OP_ABORT : OFFLINEFILES_OP_CONTINUE;
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SyncItemResult(
        LPCWSTR pszFile, HRESULT hrItem, void *pItem,
        OFFLINEFILES_OP_RESPONSE *pResponse) override {
        ++completed_;
        if (seen_ < completed_) seen_ = completed_;
        if (owner_) {
            LARGE_INTEGER sz{};
            if (SUCCEEDED(hrItem) && pItem) {
                IOfflineFilesFileSysInfoCompat *fsInfo = nullptr;
                if (SUCCEEDED(reinterpret_cast<IUnknown *>(pItem)->QueryInterface(
                        IID_IOfflineFilesFileSysInfoCompat,
                        reinterpret_cast<void **>(&fsInfo))) &&
                    fsInfo) {
                    if (FAILED(fsInfo->GetFileSize(SC_ITEM_COPY_LOCAL, &sz)) ||
                        sz.QuadPart <= 0) {
                        sz.QuadPart = 0;
                        fsInfo->GetFileSize(SC_ITEM_COPY_REMOTE, &sz);
                    }
                    fsInfo->Release();
                }
            }
            if (SUCCEEDED(hrItem)) {
                owner_->OnComSyncItemBytesCompleted(pszFile, sz.QuadPart);
            }
            owner_->OnComSyncProgress(completed_, 0, pszFile);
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
    watchRoots_.clear();
    pendingEditPaths_.clear();
    targetedUploadPaths_.clear();
    activityLog_.clear();
    cachedPinnedRoots_.clear();
    pendingSyncTrigger_ = settings_.syncOnStartup ? L"Startup Catch-Up" : L"";
    deferredSyncTrigger_.clear();
    deferredSyncArmedTick_ = 0;
    lastFullDiscoveryTick_ = 0;
    externalSyncStartTick_ = 0;
    externalSyncIsBackground_ = false;
    syncStartCacheUsedBytes_ = 0;
    syncCompletedBytes_ = 0;
    rateEstimator_.Reset();
    activeSyncFile_.clear();
    lastLocalEditTick_ = 0;
    lastUploadAttemptTick_ = 0;
    lastDownloadSyncEndTick_ = 0;
    uploadBackoffMs_ = 0;
    lastProbeTick_ = 0;
    lastProbeReachable_ = false;
    hasProbeResult_ = false;
    snapshot_.syncRunning = false;
    snapshot_.manualSyncRunning = false;
    snapshot_.paused = false;
    snapshot_.lastSmbRttMs = -1.0;
    snapshot_.totalPendingCount = 0;
    snapshot_.transferBytesPerSec = 0.0;
    snapshot_.transferEtaSeconds = -1.0;
    snapshot_.hasCompletedSync = false;
    snapshot_.lastSyncTime = SYSTEMTIME{};
    snapshot_.lastSyncError = 0;
    snapshot_.lastSyncErrorText.clear();
    RefreshSyncCenterTimeLocked();
    snapshot_.state =
        settings_.syncOnStartup ? SyncVisualState::CatchingUp : SyncVisualState::Synced;
    snapshot_.leftFill = settings_.syncOnStartup ? 0.15f : 1.0f;
    snapshot_.rightFill = 1.0f;
    snapshot_.statusText = settings_.syncOnStartup ? L"Catching up..." : L"Checking...";
    LeaveCriticalSection(&cs_);

    InterlockedExchange(&paused_, 0);
    InterlockedExchange(&syncRequested_, 0);
    InterlockedExchange(&manualRequested_, 0);
    InterlockedExchange(&targetedUploadRequested_, 0);
    InterlockedExchange(&forceImmediateUpload_, 0);
    InterlockedExchange(&syncRunning_, 0);
    InterlockedExchange(&externalSyncRunning_, 0);
    InterlockedExchange(&syncViaSyncCenter_, 0);
    InterlockedExchange(&manualSyncRunning_, 0);
    InterlockedExchange(&forceCheckSync_, 0);
    InterlockedExchange(&forceProbe_, 1);
    InterlockedExchange(&forceFullScan_, 1);
    InterlockedExchange(&watchSuspended_, 0);
    InterlockedExchange(&comItemsCompleted_, 0);
    InterlockedExchange(&comItemsTotal_, 0);

    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    pollWakeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    syncWakeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    watchReconfigEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!stopEvent_ || !pollWakeEvent_ || !syncWakeEvent_ || !watchReconfigEvent_) {
        Stop();
        return false;
    }

    pollThread_ = CreateThread(nullptr, 0, PollThreadProc, this, 0, nullptr);
    syncThread_ = CreateThread(nullptr, 0, SyncThreadProc, this, 0, nullptr);
    watchThread_ = CreateThread(nullptr, 0, WatchThreadProc, this, 0, nullptr);
    return (pollThread_ != nullptr && syncThread_ != nullptr && watchThread_ != nullptr);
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
    if (watchReconfigEvent_) {
        SetEvent(watchReconfigEvent_);
    }

    HANDLE threads[3]{};
    DWORD count = 0;
    if (pollThread_) threads[count++] = pollThread_;
    if (syncThread_) threads[count++] = syncThread_;
    if (watchThread_) threads[count++] = watchThread_;
    if (count > 0) {
        WaitForMultipleObjects(count, threads, TRUE, 5000);
    }

    if (pollThread_) {
        CloseHandle(pollThread_);
        pollThread_ = nullptr;
    }
    if (syncThread_) {
        CloseHandle(syncThread_);
        syncThread_ = nullptr;
    }
    if (watchThread_) {
        CloseHandle(watchThread_);
        watchThread_ = nullptr;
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
    if (watchReconfigEvent_) {
        CloseHandle(watchReconfigEvent_);
        watchReconfigEvent_ = nullptr;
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
        pendingEditPaths_.clear();
        targetedUploadPaths_.clear();
        testedCr5Paths_.clear();
        cachedPinnedRoots_.clear();
        cachedTotalItems_ = 0;
        lastFullDiscoveryTick_ = 0;
        uploadBackoffMs_ = 0;
    }
    LeaveCriticalSection(&cs_);

    if (pathChanged) {
        InterlockedExchange(&forceProbe_, 1);
        InterlockedExchange(&forceFullScan_, 1);
    }
    InterlockedExchange(&comEventDirty_, 1);
    if (watchReconfigEvent_) {
        SetEvent(watchReconfigEvent_);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::TriggerManualSync() {
    EnterCriticalSection(&cs_);
    pendingSyncTrigger_ = L"Manual Sync";
    LeaveCriticalSection(&cs_);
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

void SyncMonitor::TriggerTargetedUploadNow() {
    InterlockedExchange(&paused_, 0);
    EnterCriticalSection(&cs_);
    uploadBackoffMs_ = 0;
    if (targetedUploadPaths_.empty()) {
        if (!pendingEditPaths_.empty()) {
            targetedUploadPaths_ = pendingEditPaths_;
        } else {
            for (const auto &it : snapshot_.pendingItems) {
                if (it.kind == PendingItemKind::PendingUpload) {
                    AddUniquePath(targetedUploadPaths_, it.path);
                }
            }
            if (targetedUploadPaths_.empty()) {
                targetedUploadPaths_ = snapshot_.targetPaths;
            }
        }
    }
    LeaveCriticalSection(&cs_);

    InterlockedExchange(&forceImmediateUpload_, 1);
    InterlockedExchange(&targetedUploadRequested_, 1);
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

void SyncMonitor::ArmDeferredSync(const wchar_t *triggerReason) {
    if (!triggerReason || triggerReason[0] == L'\0') {
        return;
    }
    EnterCriticalSection(&cs_);
    if (settings_.syncOnReconnect) {
        deferredSyncTrigger_ = triggerReason;
        deferredSyncArmedTick_ = GetTickCount64();
    }
    LeaveCriticalSection(&cs_);
    InterlockedExchange(&watchSuspended_, 0);
    InterlockedExchange(&forceProbe_, 1);
    InterlockedExchange(&forceFullScan_, 1);
    if (watchReconfigEvent_) {
        SetEvent(watchReconfigEvent_);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::OnSystemSuspend() {
    InterlockedExchange(&watchSuspended_, 1);
    InterlockedExchange(&forceProbe_, 1);
    if (watchReconfigEvent_) {
        SetEvent(watchReconfigEvent_);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::OnSystemWake() {
    ArmDeferredSync(L"Wake from Sleep");
}

void SyncMonitor::OnSessionUnlock() {
    ArmDeferredSync(L"Session Unlock");
}

void SyncMonitor::OnNetworkInterfaceChanged() {
    InterlockedExchange(&watchSuspended_, 0);
    InterlockedExchange(&forceProbe_, 1);
    if (watchReconfigEvent_) {
        SetEvent(watchReconfigEvent_);
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::OnTurnBuckleUpdate(const core::TurnBuckleSnapshot &snap) {
    bool triggerReconnect = false;
    EnterCriticalSection(&cs_);
    bool nowConn = snap.IsConnected();
    if (nowConn && !prevTurnBuckleConnected_ && settings_.syncOnReconnect &&
        InterlockedCompareExchange(&paused_, 0, 0) == 0) {
        triggerReconnect = true;
    }
    prevTurnBuckleConnected_ = nowConn;
    turnBuckle_ = snap;
    snapshot_.turnBuckle = snap;
    LeaveCriticalSection(&cs_);

    if (triggerReconnect) {
        OnNetworkInterfaceChanged();
        ArmDeferredSync(L"TurnBuckle VPN connected");
    } else if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
    PostUpdate();
}

void SyncMonitor::OnComEventWake(bool networkOrReconnect, LPCWSTR conflictPathAdded,
                                 LPCWSTR conflictPathRemoved, int conflictSyncState) {
    InterlockedExchange(&comEventDirty_, 1);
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
        ULONGLONG nowTick = GetTickCount64();
        bool allowReconnectSync = false;
        EnterCriticalSection(&cs_);
        bool busy = (InterlockedCompareExchange(&syncRunning_, 0, 0) != 0) ||
                    (InterlockedCompareExchange(&externalSyncRunning_, 0, 0) != 0) ||
                    (InterlockedCompareExchange(&syncRequested_, 0, 0) != 0);
        bool recentDownload =
            (lastDownloadSyncEndTick_ != 0 && (nowTick - lastDownloadSyncEndTick_) < 5000ULL);
        bool recentAuto =
            (lastAutoSyncTick_ != 0 && (nowTick - lastAutoSyncTick_) < 5000ULL);
        allowReconnectSync = (!busy && !recentDownload && !recentAuto);
        LeaveCriticalSection(&cs_);
        if (allowReconnectSync) {
            InterlockedExchange(&forceCheckSync_, 1);
            InterlockedExchange(&forceProbe_, 1);
        }
    }
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::RefreshSyncCenterTimeLocked() {
    SYSTEMTIME scLocal{};
    if (!QuerySyncCenterLastSyncTime(scLocal)) {
        return;
    }
    uint64_t scU64 = SystemTimeToU64(scLocal);
    uint64_t curU64 = snapshot_.hasCompletedSync ? SystemTimeToU64(snapshot_.lastSyncTime) : 0ULL;
    if (scU64 > 0ULL && (!snapshot_.hasCompletedSync || scU64 > curU64)) {
        snapshot_.lastSyncTime = scLocal;
        snapshot_.hasCompletedSync = true;
    }
}

void SyncMonitor::OnComSyncBegin(bool isBackground) {
    bool notifyNow = false;
    EnterCriticalSection(&cs_);
    if (InterlockedCompareExchange(&syncRunning_, 0, 0) == 0) {
        if (InterlockedCompareExchange(&externalSyncRunning_, 0, 0) == 0) {
            InterlockedExchange(&externalSyncRunning_, 1);
            InterlockedExchange(&comItemsCompleted_, 0);
            InterlockedExchange(&comItemsTotal_, 0);
            externalSyncStartTick_ = GetTickCount64();
            externalSyncIsBackground_ = isBackground;
            syncStartCacheUsedBytes_ = 0;
            syncCompletedBytes_ = 0;
            activeSyncFile_.clear();
            snapshot_.syncRunning = true;
            snapshot_.manualSyncRunning = false;
            notifyNow = true;
        } else if (isBackground) {
            externalSyncIsBackground_ = true;
        }
    }
    LeaveCriticalSection(&cs_);
    if (notifyNow) {
        PostUpdate();
    }
    InterlockedExchange(&postSyncScanNeeded_, 1);
    InterlockedExchange(&comEventDirty_, 1);
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::OnComSyncEnd(HRESULT hrResult, bool isBackground) {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    ULONGLONG nowTick = GetTickCount64();
    bool cancelled =
        (hrResult == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_CANCELLED)) ||
         hrResult == E_ABORT);
    bool externalRun = (InterlockedCompareExchange(&syncRunning_, 0, 0) == 0);
    bool notifyNow = false;

    EnterCriticalSection(&cs_);
    DWORD extDuration = 0;
    bool hadActiveExternal = (externalRun && externalSyncStartTick_ != 0);
    if (hadActiveExternal && nowTick >= externalSyncStartTick_) {
        extDuration = static_cast<DWORD>(nowTick - externalSyncStartTick_);
    }
    bool wasBg = externalSyncIsBackground_ || isBackground;
    int extItems = InterlockedCompareExchange(&comItemsCompleted_, 0, 0);
    int64_t extBytes = syncCompletedBytes_;

    if (externalRun) {
        InterlockedExchange(&externalSyncRunning_, 0);
        externalSyncStartTick_ = 0;
        externalSyncIsBackground_ = false;
        syncStartCacheUsedBytes_ = 0;
        syncCompletedBytes_ = 0;
        activeSyncFile_.clear();
        snapshot_.syncRunning = false;
        InterlockedExchange(&comItemsCompleted_, 0);
        InterlockedExchange(&comItemsTotal_, 0);
        notifyNow = true;
    }

    std::wstring extTrigger =
        wasBg ? L"Windows Background Sync" : L"Sync Center / External";

    if (SUCCEEDED(hrResult)) {
        lastDownloadSyncEndTick_ = nowTick;
        snapshot_.hasCompletedSync = true;
        snapshot_.lastSyncTime = now;
        snapshot_.lastSyncError = 0;
        snapshot_.lastSyncErrorText.clear();
        RefreshSyncCenterTimeLocked();
        if (hadActiveExternal) {
            std::wstring detail = BuildSyncDetailText(
                wasBg ? L"Windows scheduled sync" : L"Windows Sync Center",
                extItems, extBytes);
            RecordActivityLocked(extTrigger, extDuration, 0u, false, detail);
        }
    } else if (!cancelled) {
        DWORD err = static_cast<DWORD>(hrResult);
        snapshot_.lastSyncError = err;
        snapshot_.lastSyncErrorText = FormatSyncErrorFriendly(err);
        if (hadActiveExternal) {
            RecordActivityLocked(extTrigger, extDuration, err, false,
                                 snapshot_.lastSyncErrorText);
        }
    } else if (hadActiveExternal) {
        RecordActivityLocked(extTrigger, extDuration, static_cast<DWORD>(hrResult),
                             true, L"Cancelled");
    }
    LeaveCriticalSection(&cs_);

    if (notifyNow) {
        PostUpdate();
    }
    InterlockedExchange(&postSyncScanNeeded_, 1);
    InterlockedExchange(&comEventDirty_, 1);
    if (pollWakeEvent_) {
        SetEvent(pollWakeEvent_);
    }
}

void SyncMonitor::OnComSyncBytesCompleted(int64_t deltaBytes) {
    if (deltaBytes <= 0) {
        return;
    }
    EnterCriticalSection(&cs_);
    syncCompletedBytes_ += deltaBytes;
    LeaveCriticalSection(&cs_);
}

void SyncMonitor::OnComSyncItemBytesCompleted(LPCWSTR pszFile, int64_t reportedBytes) {
    int64_t addBytes = reportedBytes;
    std::wstring norm = (pszFile && pszFile[0] != L'\0') ? NormalizeUncPath(pszFile) : L"";
    if (addBytes <= 0 && !norm.empty()) {
        EnterCriticalSection(&cs_);
        for (const auto &h : preSyncSizeHints_) {
            if (EqualsInsensitive(h.path, norm) && h.bytes > 0) {
                addBytes = h.bytes;
                break;
            }
        }
        LeaveCriticalSection(&cs_);
    }
    if (addBytes <= 0 && !norm.empty()) {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(norm.c_str(), GetFileExInfoStandard, &fad) &&
            (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            LARGE_INTEGER fs{};
            fs.HighPart = static_cast<LONG>(fad.nFileSizeHigh);
            fs.LowPart = fad.nFileSizeLow;
            if (fs.QuadPart > 0) {
                addBytes = fs.QuadPart;
            }
        }
    }
    if (addBytes > 0) {
        OnComSyncBytesCompleted(addBytes);
    }
}

bool SyncMonitor::ShouldAcceptEventsSinkProgress() const {
    return (InterlockedCompareExchange(const_cast<LONG *>(&syncRunning_), 0, 0) == 0) ||
           (InterlockedCompareExchange(const_cast<LONG *>(&syncViaSyncCenter_), 0, 0) != 0);
}

void SyncMonitor::RecordRecentDownloadPathLocked(const std::wstring &path) {
    std::wstring norm = NormalizeUncPath(path);
    if (norm.empty()) {
        return;
    }
    ULONGLONG now = GetTickCount64();
    recentDownloadPaths_.erase(
        std::remove_if(recentDownloadPaths_.begin(), recentDownloadPaths_.end(),
                       [now](const RecentPathEntry &e) {
                           return now < e.tick || (now - e.tick) > 4000ULL;
                       }),
        recentDownloadPaths_.end());
    for (auto &e : recentDownloadPaths_) {
        if (EqualsInsensitive(e.path, norm)) {
            e.tick = now;
            return;
        }
    }
    if (recentDownloadPaths_.size() >= 256) {
        recentDownloadPaths_.erase(recentDownloadPaths_.begin());
    }
    recentDownloadPaths_.push_back(RecentPathEntry{std::move(norm), now});
}

void SyncMonitor::OnLocalFileTouched(LPCWSTR path) {
    if (!path || path[0] == L'\0') {
        return;
    }

    std::wstring norm = NormalizeUncPath(path);
    if (norm.size() < 5 || norm[0] != L'\\' || norm[1] != L'\\') {
        return;
    }
    if (ShouldIgnoreWatchFileName(norm)) {
        return;
    }

    ULONGLONG nowTick = GetTickCount64();
    bool queued = false;
    EnterCriticalSection(&cs_);
    recentDownloadPaths_.erase(
        std::remove_if(recentDownloadPaths_.begin(), recentDownloadPaths_.end(),
                       [nowTick](const RecentPathEntry &e) {
                           return nowTick < e.tick || (nowTick - e.tick) > 4000ULL;
                       }),
        recentDownloadPaths_.end());

    bool isDownloadEcho = false;
    for (const auto &e : recentDownloadPaths_) {
        if (EqualsInsensitive(e.path, norm)) {
            isDownloadEcho = true;
            break;
        }
    }
    if (!isDownloadEcho && !activeSyncFile_.empty() &&
        InterlockedCompareExchange(&syncDirection_, 0, 0) != 1 &&
        EqualsInsensitive(activeSyncFile_, norm)) {
        isDownloadEcho = true;
    }

    std::wstring filterPath = NormalizeUncPath(ExpandEnvStrings(settings_.monitoredPath));
    bool underFilter = filterPath.empty() || IsUncPathUnderPrefix(norm, filterPath);
    if (!isDownloadEcho && underFilter) {
        if (pendingEditPaths_.size() < 128) {
            AddUniquePath(pendingEditPaths_, norm);
        }
        testedCr5Paths_.erase(
            std::remove_if(testedCr5Paths_.begin(), testedCr5Paths_.end(),
                           [&](const std::wstring &tp) {
                               return EqualsInsensitive(tp, norm);
                           }),
            testedCr5Paths_.end());
        lastLocalEditTick_ = nowTick;
        uploadBackoffMs_ = 0;
        queued = true;
    }
    LeaveCriticalSection(&cs_);

    if (queued && pollWakeEvent_) {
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
    if (now - lastProgressWakeTick_ >= 250ULL) {
        lastProgressWakeTick_ = now;
        if (pollWakeEvent_) {
            SetEvent(pollWakeEvent_);
        }
    }
}

SyncSnapshot SyncMonitor::GetSnapshot() const {
    EnterCriticalSection(&cs_);
    SyncSnapshot copy = snapshot_;
    copy.operatingMode = MODE_CSC;
    copy.turnBuckle = turnBuckle_;
    copy.monitoredFolderPaths = copy.targetPaths;

    core::TunnelMetrics tm;
    tm.rttMs = snapshot_.lastSmbRttMs >= 0.0 ? snapshot_.lastSmbRttMs : turnBuckle_.rttMs;
    tm.throughputBytesPerSec = snapshot_.transferBytesPerSec;
    tm.isVpn = turnBuckle_.IsConnected();
    tm.isRelayed = turnBuckle_.IsRelayed();
    tm.isMetered = turnBuckle_.isMetered;

    core::TunnelManualOverrides ov;
    ov.mode = static_cast<core::TunnelTuningMode>(settings_.admin.tunnelTuningMode);
    ov.chunkSizeKb = static_cast<uint32_t>(settings_.admin.manualChunkSizeKb);
    ov.maxConcurrentStreams = static_cast<uint32_t>(settings_.admin.manualMaxStreams);
    ov.enableCompression = settings_.admin.compressionEnabled;
    copy.activeTunnelProfile = core::ComputeTunnelProfile(tm, ov);

    LeaveCriticalSection(&cs_);
    return copy;
}

std::vector<SyncActivityEntry> SyncMonitor::GetActivityLog() const {
    EnterCriticalSection(&cs_);
    std::vector<SyncActivityEntry> copy = activityLog_;
    LeaveCriticalSection(&cs_);
    return copy;
}

void SyncMonitor::RecordActivityLocked(const std::wstring &trigger, DWORD durationMs,
                                       DWORD errorCode, bool cancelled,
                                       const std::wstring &detail) {
    SyncActivityEntry entry;
    GetLocalTime(&entry.timestamp);
    entry.trigger = trigger;
    entry.durationMs = durationMs;
    entry.errorCode = errorCode;
    entry.cancelled = cancelled;
    entry.detail = detail;
    activityLog_.push_back(std::move(entry));
    constexpr size_t kMaxActivityEntries = 100;
    if (activityLog_.size() > kMaxActivityEntries) {
        activityLog_.erase(activityLog_.begin(),
                           activityLog_.begin() + (activityLog_.size() - kMaxActivityEntries));
    }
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

DWORD WINAPI SyncMonitor::WatchThreadProc(LPVOID param) {
    static_cast<SyncMonitor *>(param)->RunWatchLoop();
    return 0;
}

void SyncMonitor::RunWatchLoop() {
    struct DirWatchSlot {
        std::wstring rootPath;
        HANDLE hDir = INVALID_HANDLE_VALUE;
        HANDLE hEvent = nullptr;
        OVERLAPPED ov{};
        std::vector<BYTE> buffer;
        bool pending = false;
        bool dead = false;
    };

    auto cleanupSlots = [](std::vector<std::unique_ptr<DirWatchSlot>> &slots) {
        for (auto &slot : slots) {
            if (slot->pending && slot->hDir != INVALID_HANDLE_VALUE) {
                CancelIoEx(slot->hDir, &slot->ov);
                DWORD dummy = 0;
                GetOverlappedResult(slot->hDir, &slot->ov, &dummy, TRUE);
                slot->pending = false;
            }
            if (slot->hDir != INVALID_HANDLE_VALUE) {
                CloseHandle(slot->hDir);
                slot->hDir = INVALID_HANDLE_VALUE;
            }
            if (slot->hEvent) {
                CloseHandle(slot->hEvent);
                slot->hEvent = nullptr;
            }
        }
        slots.clear();
    };

    auto armWatch = [](DirWatchSlot *slot) -> bool {
        if (!slot || slot->hDir == INVALID_HANDLE_VALUE || !slot->hEvent) {
            return false;
        }
        ResetEvent(slot->hEvent);
        ZeroMemory(&slot->ov, sizeof(slot->ov));
        slot->ov.hEvent = slot->hEvent;
        DWORD bytesRet = 0;
        BOOL ok = ReadDirectoryChangesW(
            slot->hDir,
            slot->buffer.data(),
            static_cast<DWORD>(slot->buffer.size()),
            TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
            &bytesRet,
            &slot->ov,
            nullptr);
        if (!ok) {
            slot->pending = false;
            slot->dead = true;
            return false;
        }
        slot->pending = true;
        slot->dead = false;
        return true;
    };

    DWORD offlineBackoffMs = 10000u;

    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        std::vector<std::wstring> roots;
        EnterCriticalSection(&cs_);
        roots = watchRoots_;
        LeaveCriticalSection(&cs_);

        bool suspended = (InterlockedCompareExchange(&watchSuspended_, 0, 0) != 0);
        if (roots.empty() || suspended) {
            offlineBackoffMs = 10000u;
            HANDLE idleHandles[2] = {stopEvent_, watchReconfigEvent_};
            DWORD w = WaitForMultipleObjects(2, idleHandles, FALSE, INFINITE);
            if (w == WAIT_OBJECT_0) {
                break;
            }
            continue;
        }

        std::vector<std::unique_ptr<DirWatchSlot>> slots;
        bool anyFailedOpen = false;
        const size_t maxRoots = 12;
        for (size_t i = 0; i < roots.size() && slots.size() < maxRoots; ++i) {
            auto slot = std::make_unique<DirWatchSlot>();
            slot->rootPath = roots[i];
            slot->buffer.resize(64 * 1024);
            slot->hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            slot->hDir = CreateFileW(
                slot->rootPath.c_str(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                nullptr);
            if (slot->hDir == INVALID_HANDLE_VALUE || !slot->hEvent || !armWatch(slot.get())) {
                anyFailedOpen = true;
                if (slot->hDir != INVALID_HANDLE_VALUE) {
                    CloseHandle(slot->hDir);
                    slot->hDir = INVALID_HANDLE_VALUE;
                }
                if (slot->hEvent) {
                    CloseHandle(slot->hEvent);
                    slot->hEvent = nullptr;
                }
                continue;
            }
            slots.push_back(std::move(slot));
        }

        bool needReopen = false;
        while (!needReopen && WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
            std::vector<HANDLE> waitHandles;
            std::vector<size_t> slotMap;
            waitHandles.push_back(stopEvent_);
            waitHandles.push_back(watchReconfigEvent_);
            for (size_t i = 0; i < slots.size(); ++i) {
                if (!slots[i]->dead && slots[i]->hEvent && slots[i]->pending) {
                    waitHandles.push_back(slots[i]->hEvent);
                    slotMap.push_back(i);
                } else {
                    anyFailedOpen = true;
                }
            }

            if (!anyFailedOpen) {
                offlineBackoffMs = 10000u;
            }
            DWORD timeoutMs = anyFailedOpen ? offlineBackoffMs : INFINITE;
            DWORD w = WaitForMultipleObjects(
                static_cast<DWORD>(waitHandles.size()), waitHandles.data(), FALSE, timeoutMs);

            if (w == WAIT_OBJECT_0) {
                break;
            }
            if (w == WAIT_OBJECT_0 + 1) {
                offlineBackoffMs = 10000u;
                needReopen = true;
                break;
            }
            if (w == WAIT_TIMEOUT) {
                offlineBackoffMs = (std::min<DWORD>)(60000ul, offlineBackoffMs * 2ul);
                needReopen = true;
                break;
            }
            if (w >= WAIT_OBJECT_0 + 2 &&
                w < WAIT_OBJECT_0 + static_cast<DWORD>(waitHandles.size())) {
                size_t idx = slotMap[w - (WAIT_OBJECT_0 + 2)];
                DirWatchSlot *slot = slots[idx].get();
                DWORD bytesTransferred = 0;
                BOOL ovOk = GetOverlappedResult(slot->hDir, &slot->ov, &bytesTransferred, FALSE);
                DWORD ovErr = ovOk ? ERROR_SUCCESS : GetLastError();
                slot->pending = false;

                if (ovOk) {
                    if (bytesTransferred == 0) {
                        OnLocalFileTouched(slot->rootPath.c_str());
                    } else {
                        size_t offset = 0;
                        while (offset + sizeof(FILE_NOTIFY_INFORMATION) <= bytesTransferred) {
                            const auto *info = reinterpret_cast<const FILE_NOTIFY_INFORMATION *>(
                                slot->buffer.data() + offset);
                            size_t nameChars = info->FileNameLength / sizeof(WCHAR);
                            size_t maxChars =
                                (bytesTransferred - offset -
                                 offsetof(FILE_NOTIFY_INFORMATION, FileName)) /
                                sizeof(WCHAR);
                            if (nameChars <= maxChars && nameChars > 0) {
                                std::wstring rel(info->FileName, nameChars);
                                if (!ShouldIgnoreWatchFileName(rel)) {
                                    std::wstring full = slot->rootPath + L"\\" + rel;
                                    OnLocalFileTouched(full.c_str());
                                }
                            }
                            if (info->NextEntryOffset == 0 ||
                                info->NextEntryOffset > bytesTransferred - offset) {
                                break;
                            }
                            offset += info->NextEntryOffset;
                        }
                    }
                    if (!armWatch(slot)) {
                        anyFailedOpen = true;
                    }
                } else if (ovErr == ERROR_NOTIFY_ENUM_DIR) {
                    OnLocalFileTouched(slot->rootPath.c_str());
                    if (!armWatch(slot)) {
                        anyFailedOpen = true;
                    }
                } else {
                    CloseHandle(slot->hDir);
                    slot->hDir = INVALID_HANDLE_VALUE;
                    slot->dead = true;
                    anyFailedOpen = true;
                }
            } else {
                needReopen = true;
                break;
            }
        }

        cleanupSlots(slots);
    }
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
            bool useV2 = false;
            if (SUCCEEDED(cpc->FindConnectionPoint(IID_IOfflineFilesEvents2Compat, &cp)) && cp) {
                useV2 = true;
            } else {
                SafeRelease(cp);
                cpc->FindConnectionPoint(IID_IOfflineFilesEventsCompat, &cp);
            }
            if (cp) {
                evSink = new CscEventsSink(this);
                IUnknown *sinkUnk = useV2
                    ? static_cast<IUnknown *>(static_cast<IOfflineFilesEvents2Compat *>(evSink))
                    : static_cast<IUnknown *>(static_cast<IOfflineFilesEventsCompat *>(evSink));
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

    bool hasLastScan = false;
    WmiPollScanResult lastScan;
    ULONGLONG lastSafetyScanTick = 0;
    bool prevAnySyncRunning = false;
    PdhSmbRateSampler pdhSampler;
    int lastPdhCompleted = -1;
    UINT64 prevCacheUsed = 0;
    int64_t prevLocalDirtyBytes = -1;
    int64_t baselineUploadBytes = 0;
    int64_t baselineDownloadBytes = 0;

    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        AppSettings cfg;
        bool awaitingCatchUp = false;
        std::vector<EventConflictEntry> evConflictsCopy;
        std::wstring curSyncFileCopy;
        std::wstring deferredTriggerCopy;
        ULONGLONG deferredTickCopy = 0;
        std::vector<std::wstring> cachedRootsCopy;
        ULONGLONG lastFullTickCopy = 0;
        int cachedTotalCopy = 0;
        std::vector<std::wstring> pendingEditsCopy;
        std::vector<std::wstring> testedCr5Copy;
        ULONGLONG localEditTickCopy = 0;
        bool isPaused = IsPaused();
        EnterCriticalSection(&cs_);
        cfg = settings_;
        awaitingCatchUp = awaitingInitialCatchUp_;
        evConflictsCopy = eventConflicts_;
        curSyncFileCopy = activeSyncFile_;
        deferredTriggerCopy = deferredSyncTrigger_;
        deferredTickCopy = deferredSyncArmedTick_;
        cachedRootsCopy = cachedPinnedRoots_;
        lastFullTickCopy = lastFullDiscoveryTick_;
        cachedTotalCopy = cachedTotalItems_;
        pendingEditsCopy = pendingEditPaths_;
        testedCr5Copy = testedCr5Paths_;
        localEditTickCopy = lastLocalEditTick_;
        LeaveCriticalSection(&cs_);

        if (InterlockedExchange(&forceProbe_, 0) != 0) {
            probeCache.forceRefresh = true;
        }

        ULONGLONG scanNowTick = GetTickCount64();
        bool syncRunningPre = (InterlockedCompareExchange(&syncRunning_, 0, 0) != 0);
        bool externalRunningPre = (InterlockedCompareExchange(&externalSyncRunning_, 0, 0) != 0);
        bool anySyncRunningPre = syncRunningPre || externalRunningPre;
        bool postSyncFlag = (InterlockedExchange(&postSyncScanNeeded_, 0) != 0);
        bool justStoppedSync = (prevAnySyncRunning && !anySyncRunningPre) || postSyncFlag;
        prevAnySyncRunning = anySyncRunningPre;
        bool comDirty = (InterlockedExchange(&comEventDirty_, 0) != 0);
        bool hasPendingEdits = !pendingEditsCopy.empty();
        bool wantFullDiscovery = (InterlockedExchange(&forceFullScan_, 0) != 0) ||
                                 !hasLastScan ||
                                 cachedRootsCopy.empty() ||
                                 lastFullTickCopy == 0 ||
                                 (scanNowTick - lastFullTickCopy) >= 60000ULL;
        bool hasKnownPending = hasLastScan &&
            (lastScan.raw.dirtyCount > 0 || lastScan.raw.sparseCount > 0 || awaitingCatchUp);
        bool activeSyncSkipScan =
            anySyncRunningPre && hasLastScan && !justStoppedSync && !wantFullDiscovery;

        CscStatus csc = QueryOfflineFilesStatus();
        bool needCscScan = !csc.enabled || !csc.active ||
                           !hasLastScan || !comEventsHooked || wantFullDiscovery ||
                           comDirty || justStoppedSync || hasPendingEdits ||
                           (!activeSyncSkipScan && hasKnownPending) ||
                           (lastSafetyScanTick == 0) ||
                           ((scanNowTick - lastSafetyScanTick) >= 60000ULL);

        bool preferDirtyOverCr5 = (!isPaused && cfg.instantUploadOnEdit);
        bool usedCachedFastPath = false;
        WmiPollScanResult scan;
        if (needCscScan) {
            scan = ScanOfflineFilesOnce(
                evCache, locator, services, cfg, csc, evConflictsCopy, stopEvent_, &probeCache,
                wantFullDiscovery ? nullptr : &cachedRootsCopy, &usedCachedFastPath,
                anySyncRunningPre, &cachedTotalCopy, preferDirtyOverCr5, &testedCr5Copy);
            lastScan = scan;
            hasLastScan = true;
            lastSafetyScanTick = scanNowTick;
            EnterCriticalSection(&cs_);
            if (!usedCachedFastPath && csc.enabled && csc.active && scan.wmiQueryOk) {
                cachedPinnedRoots_ = scan.pinnedRoots;
                lastFullDiscoveryTick_ = scanNowTick;
                cachedTotalItems_ = cachedTotalCopy;
            }
            if (scan.wmiQueryOk && !testedCr5Paths_.empty()) {
                testedCr5Paths_.erase(
                    std::remove_if(testedCr5Paths_.begin(), testedCr5Paths_.end(),
                                   [&](const std::wstring &tp) {
                                       for (const auto &pi : scan.pendingItems) {
                                           if (EqualsInsensitive(pi.path, tp)) {
                                               return false;
                                           }
                                       }
                                       return true;
                                   }),
                    testedCr5Paths_.end());
            }
            LeaveCriticalSection(&cs_);
        } else {
            scan = lastScan;
            scan.raw.cscEnabled = csc.enabled;
            scan.raw.cscActive = csc.active;
            scan.raw.showCount = cfg.showCount;
            if (!anySyncRunningPre && !scan.candidateHosts.empty()) {
                DWORD ttlMs = probeCache.reachable ? 15000u : 3500u;
                bool probeExpired = !probeCache.valid || probeCache.forceRefresh ||
                                    ((scanNowTick - probeCache.tick) >= ttlMs);
                if (probeExpired) {
                    bool hostReachable = false;
                    double measuredRtt = -1.0;
                    for (const auto &h : scan.candidateHosts) {
                        double rtt = 0.0;
                        if (MeasureSmbPort445Rtt(h, 900, rtt)) {
                            hostReachable = true;
                            measuredRtt = rtt;
                            break;
                        }
                    }
                    probeCache.valid = true;
                    probeCache.tick = scanNowTick;
                    probeCache.reachable = hostReachable;
                    probeCache.lastRttMs = hostReachable ? measuredRtt : -1.0;
                    probeCache.forceRefresh = false;
                    scan.lastSmbRttMs = probeCache.lastRttMs;
                    scan.raw.serverReachable = hostReachable;
                    if (!hostReachable) {
                        scan.raw.connectMode = ConnectMode::Offline;
                    } else if (probeCache.seenSlowLink) {
                        scan.raw.connectMode = ConnectMode::SlowLink;
                    } else {
                        scan.raw.connectMode = ConnectMode::Online;
                    }
                    lastScan.lastSmbRttMs = scan.lastSmbRttMs;
                    lastScan.raw.serverReachable = scan.raw.serverReachable;
                    lastScan.raw.connectMode = scan.raw.connectMode;
                }
            }
        }

        std::vector<std::wstring> verifiedEditPaths;
        if (hasPendingEdits && scan.raw.dirtyCount == 0 && !anySyncRunningPre && evCache) {
            for (const auto &ep : pendingEditsCopy) {
                void *unk = nullptr;
                if (SUCCEEDED(evCache->FindItem(
                        ep.c_str(), SC_ITEM_QUERY_LOCALDIRTYBYTECOUNT, &unk)) &&
                    unk) {
                    IOfflineFilesChangeInfoCompat *chg = nullptr;
                    if (SUCCEEDED(reinterpret_cast<IUnknown *>(unk)->QueryInterface(
                            IID_IOfflineFilesChangeInfoCompat,
                            reinterpret_cast<void **>(&chg))) &&
                        chg) {
                        BOOL bDirty = FALSE;
                        if (SUCCEEDED(chg->IsDirty(&bDirty)) && bDirty) {
                            verifiedEditPaths.push_back(ep);
                        }
                        chg->Release();
                    }
                    reinterpret_cast<IUnknown *>(unk)->Release();
                }
            }
            if (localEditTickCopy != 0 && scanNowTick >= localEditTickCopy &&
                (scanNowTick - localEditTickCopy) >= 500ULL &&
                verifiedEditPaths.size() != pendingEditsCopy.size()) {
                EnterCriticalSection(&cs_);
                if (lastLocalEditTick_ == localEditTickCopy) {
                    pendingEditPaths_ = verifiedEditPaths;
                    if (pendingEditPaths_.empty()) {
                        lastLocalEditTick_ = 0;
                        uploadBackoffMs_ = 0;
                        hasPendingEdits = false;
                    }
                }
                LeaveCriticalSection(&cs_);
            }
        }

        if (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) {
            break;
        }

        // Synchronize directory watcher roots if targets or CSC activation changed
        std::vector<std::wstring> desiredWatchRoots;
        if (csc.enabled && csc.active && !scan.targets.empty()) {
            desiredWatchRoots = CollapseRedundantUncRoots(scan.targets);
        }
        bool watchChanged = false;
        EnterCriticalSection(&cs_);
        if (desiredWatchRoots.size() != watchRoots_.size()) {
            watchChanged = true;
        } else {
            for (size_t i = 0; i < desiredWatchRoots.size(); ++i) {
                if (!EqualsInsensitive(desiredWatchRoots[i], watchRoots_[i])) {
                    watchChanged = true;
                    break;
                }
            }
        }
        if (watchChanged) {
            watchRoots_ = std::move(desiredWatchRoots);
        }
        LeaveCriticalSection(&cs_);
        if (watchChanged && watchReconfigEvent_) {
            SetEvent(watchReconfigEvent_);
        }

        bool syncRunning = (InterlockedCompareExchange(&syncRunning_, 0, 0) != 0);
        bool externalRunning = (InterlockedCompareExchange(&externalSyncRunning_, 0, 0) != 0);
        bool anySyncRunning = syncRunning || externalRunning;
        bool manualRunning = (InterlockedCompareExchange(&manualSyncRunning_, 0, 0) != 0);

        ULONGLONG nowTick = GetTickCount64();
        UINT64 curUsedBytes = 0;
        bool hasCurUsed = (anySyncRunning && evCache && QueryCscUsedBytes(evCache, curUsedBytes));

        SyncRawMetrics &raw = scan.raw;
        raw.syncRunning = anySyncRunning;
        raw.manualSyncRunning = manualRunning;
        raw.isPaused = isPaused;
        raw.syncItemsCompleted = InterlockedCompareExchange(&comItemsCompleted_, 0, 0);
        raw.syncItemsTotal = InterlockedCompareExchange(&comItemsTotal_, 0, 0);
        if (syncRunning) {
            raw.syncElapsedSec =
                static_cast<double>(nowTick >= syncStartTick_ ? (nowTick - syncStartTick_) : 0ULL) /
                1000.0;
        } else if (externalRunning) {
            ULONGLONG extStart = 0;
            EnterCriticalSection(&cs_);
            extStart = externalSyncStartTick_;
            LeaveCriticalSection(&cs_);
            raw.syncElapsedSec =
                static_cast<double>((extStart > 0 && nowTick >= extStart) ? (nowTick - extStart) : 0ULL) /
                1000.0;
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
        bool postUploadCatchUp = (InterlockedExchange(&postUploadCatchUpNeeded_, 0) != 0);
        bool syncQueued = (InterlockedCompareExchange(&syncRequested_, 0, 0) != 0);
        bool uploadQueued = (InterlockedCompareExchange(&targetedUploadRequested_, 0, 0) != 0);
        bool queueActive = syncQueued || uploadQueued;

        if (!deferredTriggerCopy.empty() && deferredTickCopy != 0 &&
            (nowTick - deferredTickCopy) > 10ULL * 60ULL * 1000ULL) {
            deferredTriggerCopy.clear();
            EnterCriticalSection(&cs_);
            deferredSyncTrigger_.clear();
            deferredSyncArmedTick_ = 0;
            LeaveCriticalSection(&cs_);
        }

        bool shouldTriggerCatchUp = false;
        bool prioritizeDirtyUploadFirst = false;
        std::wstring nextSyncTrigger;
        DWORD debounceWaitOverrideMs = INFINITE;

        if (!isPaused && csc.enabled && csc.active && raw.serverReachable &&
            !scan.targets.empty() && !anySyncRunning && !queueActive) {
            if (awaitingCatchUp) {
                shouldTriggerCatchUp = true;
                nextSyncTrigger = L"Startup Catch-Up";
            } else if (!deferredTriggerCopy.empty()) {
                shouldTriggerCatchUp = true;
                nextSyncTrigger = deferredTriggerCopy;
            } else if (postUploadCatchUp) {
                shouldTriggerCatchUp = true;
                nextSyncTrigger = L"Post-Upload Catch-Up";
            } else if (cfg.syncOnReconnect && (becameReachable || forceRequested)) {
                shouldTriggerCatchUp = true;
                nextSyncTrigger = L"VPN / Reconnect";
            }
        }

        bool needWakeSync = false;
        if (shouldTriggerCatchUp && cfg.instantUploadOnEdit && raw.dirtyCount > 0 &&
            !scan.dirtyPaths.empty()) {
            prioritizeDirtyUploadFirst = true;
            shouldTriggerCatchUp = false;
            InterlockedExchange(&postUploadCatchUpNeeded_, 1);
        }

        if (shouldTriggerCatchUp) {
            EnterCriticalSection(&cs_);
            lastAutoSyncTick_ = nowTick;
            awaitingInitialCatchUp_ = false;
            deferredSyncTrigger_.clear();
            deferredSyncArmedTick_ = 0;
            pendingSyncTrigger_ = nextSyncTrigger;
            pendingEditPaths_.clear();
            lastLocalEditTick_ = 0;
            uploadBackoffMs_ = 0;
            LeaveCriticalSection(&cs_);
            InterlockedExchange(&forceCheckSync_, 0);
            InterlockedExchange(&syncRequested_, 1);
            syncQueued = true;
            queueActive = true;
            needWakeSync = true;
        } else if (!isPaused && csc.enabled && csc.active && raw.serverReachable &&
                   !anySyncRunning && !queueActive && cfg.instantUploadOnEdit) {
            std::vector<std::wstring> candidatePaths;
            ULONGLONG editTick = 0;
            ULONGLONG attemptTick = 0;
            ULONGLONG backoffMs = 0;

            EnterCriticalSection(&cs_);
            if (raw.dirtyCount == 0 && verifiedEditPaths.empty()) {
                if (pendingEditPaths_.empty() ||
                    (lastLocalEditTick_ != 0 && nowTick >= lastLocalEditTick_ &&
                     (nowTick - lastLocalEditTick_) >= 500ULL)) {
                    pendingEditPaths_.clear();
                    lastLocalEditTick_ = 0;
                    uploadBackoffMs_ = 0;
                    hasPendingEdits = false;
                }
            } else {
                for (const auto &dp : scan.dirtyPaths) {
                    AddUniquePath(candidatePaths, dp);
                }
                for (const auto &ep : verifiedEditPaths) {
                    AddUniquePath(candidatePaths, ep);
                }
                if (candidatePaths.empty() && raw.dirtyCount > 0) {
                    candidatePaths = scan.targets;
                }
                if (!candidatePaths.empty() && lastLocalEditTick_ == 0) {
                    lastLocalEditTick_ = nowTick;
                }
                editTick = lastLocalEditTick_;
                attemptTick = lastUploadAttemptTick_;
                backoffMs = uploadBackoffMs_;
            }
            LeaveCriticalSection(&cs_);

            if (!candidatePaths.empty() && (prioritizeDirtyUploadFirst || editTick != 0)) {
                ULONGLONG debounceMs =
                    static_cast<ULONGLONG>((std::max)(1, cfg.uploadDebounceSeconds)) * 1000ULL;
                ULONGLONG sinceEdit = (nowTick >= editTick) ? (nowTick - editTick) : 0ULL;
                ULONGLONG sinceAttempt =
                    (attemptTick != 0 && nowTick >= attemptTick) ? (nowTick - attemptTick) : 0ULL;
                bool backoffElapsed = (attemptTick == 0 || sinceAttempt >= backoffMs);

                if ((prioritizeDirtyUploadFirst || sinceEdit >= debounceMs) && backoffElapsed) {
                    EnterCriticalSection(&cs_);
                    if (prioritizeDirtyUploadFirst) {
                        awaitingInitialCatchUp_ = false;
                        deferredSyncTrigger_.clear();
                        deferredSyncArmedTick_ = 0;
                    }
                    targetedUploadPaths_ = std::move(candidatePaths);
                    pendingEditPaths_.clear();
                    lastLocalEditTick_ = 0;
                    lastUploadAttemptTick_ = nowTick;
                    LeaveCriticalSection(&cs_);
                    InterlockedExchange(&forceImmediateUpload_,
                                        prioritizeDirtyUploadFirst ? 1 : 0);
                    InterlockedExchange(&targetedUploadRequested_, 1);
                    uploadQueued = true;
                    queueActive = true;
                    needWakeSync = true;
                } else {
                    ULONGLONG remDebounce = (sinceEdit < debounceMs) ? (debounceMs - sinceEdit) : 0ULL;
                    ULONGLONG remBackoff =
                        (!backoffElapsed && sinceAttempt < backoffMs) ? (backoffMs - sinceAttempt)
                                                                      : 0ULL;
                    ULONGLONG rem = (std::max)(remDebounce, remBackoff);
                    debounceWaitOverrideMs =
                        static_cast<DWORD>((std::max)(180ULL, (std::min)(1500ULL, rem + 40ULL)));
                }
            }
        } else if (raw.dirtyCount == 0 && !anySyncRunning) {
            EnterCriticalSection(&cs_);
            pendingEditPaths_.clear();
            lastLocalEditTick_ = 0;
            uploadBackoffMs_ = 0;
            LeaveCriticalSection(&cs_);
            hasPendingEdits = false;
        }

        const bool effectiveSyncRunning = anySyncRunning || queueActive || shouldTriggerCatchUp;
        raw.syncRunning = effectiveSyncRunning;

        if (effectiveSyncRunning && !curSyncFileCopy.empty()) {
            AppendPendingItemCapped(scan.pendingItems, scan.totalPendingFound, curSyncFileCopy,
                                    PendingItemKind::SyncingNow, 0, 0, L"Syncing");
        }

        int syncDirVal = InterlockedCompareExchange(&syncDirection_, 0, 0);
        if (syncDirVal == 0) {
            if (raw.dirtyCount > 0 || raw.localDirtyBytes > 0) {
                syncDirVal = 1;
            } else if (raw.remoteDirtyBytes > 0 || raw.sparseCount > 0 || effectiveSyncRunning) {
                syncDirVal = 2;
            }
        }
        raw.syncDirection = effectiveSyncRunning ? syncDirVal : 0;

        if (anySyncRunning) {
            if (baselineUploadBytes == 0 && raw.localDirtyBytes > 0) {
                baselineUploadBytes = raw.localDirtyBytes;
            }
            if (baselineDownloadBytes == 0 && raw.remoteDirtyBytes > 0) {
                baselineDownloadBytes = raw.remoteDirtyBytes;
            }
            if (syncDirVal == 1) {
                if (prevLocalDirtyBytes >= 0 && raw.localDirtyBytes < prevLocalDirtyBytes) {
                    pdhSampler.ClearInFlightBytes();
                }
            } else {
                if (raw.syncItemsCompleted != lastPdhCompleted) {
                    pdhSampler.ClearInFlightBytes();
                    lastPdhCompleted = raw.syncItemsCompleted;
                }
                if (hasCurUsed && curUsedBytes > prevCacheUsed) {
                    pdhSampler.ClearInFlightBytes();
                    prevCacheUsed = curUsedBytes;
                }
            }
            prevLocalDirtyBytes = raw.localDirtyBytes;
        } else {
            baselineUploadBytes = raw.localDirtyBytes;
            baselineDownloadBytes = raw.remoteDirtyBytes;
            lastPdhCompleted = 0;
            prevCacheUsed = 0;
            prevLocalDirtyBytes = raw.localDirtyBytes;
            pdhSampler.ClearInFlightBytes();
        }

        double livePdhBps = 0.0;
        if (!isPaused && raw.cscEnabled && raw.cscActive && raw.serverReachable) {
            if (anySyncRunning && syncDirVal != 0) {
                pdhSampler.Sample(nowTick, syncDirVal == 1);
                livePdhBps = (syncDirVal == 1) ? pdhSampler.WriteBytesPerSec()
                                               : pdhSampler.ReadBytesPerSec();
            } else if (effectiveSyncRunning || raw.dirtyCount > 0 || raw.sparseCount > 0 ||
                       hasPendingEdits) {
                pdhSampler.EnsureOpenAndPrime();
            } else {
                pdhSampler.Close();
            }
        } else {
            pdhSampler.Close();
        }

        EnterCriticalSection(&cs_);
        RefreshSyncCenterTimeLocked();
        int transferDir = 0;
        int64_t remainingBytes = 0;
        int64_t bytesDone = 0;
        if (!isPaused && raw.cscEnabled && raw.cscActive && raw.serverReachable) {
            if (syncDirVal == 1 || raw.dirtyCount > 0 || raw.localDirtyBytes > 0) {
                transferDir = 1;
                int64_t inFlight = pdhSampler.InFlightBytes();
                int64_t scanDone = (baselineUploadBytes > raw.localDirtyBytes)
                                       ? (baselineUploadBytes - raw.localDirtyBytes)
                                       : syncCompletedBytes_;
                remainingBytes = (raw.localDirtyBytes > 0)
                                     ? (std::max<int64_t>)(0, raw.localDirtyBytes - inFlight)
                                     : 0;
                bytesDone = scanDone + inFlight;
                raw.estimatedInFlightBytes =
                    (raw.localDirtyBytes > 1)
                        ? (std::min<int64_t>)(raw.localDirtyBytes - 1, inFlight)
                        : 0;
            } else if (raw.remoteDirtyBytes > 0 || raw.sparseCount > 0 || effectiveSyncRunning) {
                transferDir = 2;
                int64_t cacheDelta = 0;
                if (hasCurUsed) {
                    if (externalRunning && syncStartCacheUsedBytes_ == 0) {
                        syncStartCacheUsedBytes_ = curUsedBytes;
                    }
                    cacheDelta =
                        (syncStartCacheUsedBytes_ > 0 && curUsedBytes > syncStartCacheUsedBytes_)
                            ? static_cast<int64_t>(curUsedBytes - syncStartCacheUsedBytes_)
                            : 0LL;
                    if (externalRunning && cacheDelta > syncCompletedBytes_) {
                        syncCompletedBytes_ = cacheDelta;
                    }
                }
                int64_t baseRem =
                    (raw.remoteDirtyBytes > 0) ? raw.remoteDirtyBytes : baselineDownloadBytes;
                int64_t dlDone =
                    (std::max)(cacheDelta, syncCompletedBytes_) + pdhSampler.InFlightBytes();
                remainingBytes = (baseRem > 0) ? (std::max<int64_t>)(0, baseRem - dlDone) : 0;
                bytesDone = dlDone;
                raw.estimatedInFlightBytes =
                    (baseRem > 1) ? (std::min<int64_t>)(baseRem - 1, dlDone) : 0;
            }
        }
        VisualComputation vis = ComputeVisualMetrics(raw, peaks_);
        TransferEstimate est = rateEstimator_.UpdateWithProgress(
            transferDir, remainingBytes, bytesDone, nowTick, raw.syncItemsCompleted,
            raw.syncItemsTotal, raw.syncElapsedSec, livePdhBps);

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
        snapshot_.lastSmbRttMs = scan.lastSmbRttMs;
        snapshot_.syncRunning = effectiveSyncRunning;
        snapshot_.manualSyncRunning = raw.manualSyncRunning;
        snapshot_.paused = raw.isPaused;
        snapshot_.hasConflicts = vis.hasConflicts;
        snapshot_.comEventsActive = comEventsHooked;
        snapshot_.statusText = vis.statusText;
        snapshot_.detectedSharesText = scan.sharesDesc;
        snapshot_.currentSyncFile = effectiveSyncRunning ? curSyncFileCopy : L"";
        snapshot_.detectedHosts = std::move(scan.candidateHosts);
        snapshot_.targetPaths = std::move(scan.targets);
        snapshot_.pendingItems = std::move(scan.pendingItems);
        snapshot_.tooltipText = BuildTooltip(snapshot_);
        LeaveCriticalSection(&cs_);

        if (needWakeSync && syncWakeEvent_) {
            SetEvent(syncWakeEvent_);
        }
        PostUpdate();

        DWORD waitMs = 1000;
        if (effectiveSyncRunning) {
            waitMs = 300;
        } else if (!isPaused &&
                   ((!deferredTriggerCopy.empty() || raw.dirtyCount > 0 || raw.sparseCount > 0) &&
                    !raw.serverReachable)) {
            waitMs = 3500;
        } else if (raw.dirtyCount == 0 && !awaitingCatchUp && raw.sparseCount == 0 &&
                   !hasPendingEdits) {
            baselineUploadBytes = 0;
            baselineDownloadBytes = 0;
            DWORD baseMs = static_cast<DWORD>((std::max)(2, cfg.pollSeconds)) * 1000u;
            waitMs = comEventsHooked ? (std::max<DWORD>)(15000u, baseMs) : baseMs;
        }
        if (debounceWaitOverrideMs < waitMs) {
            waitMs = debounceWaitOverrideMs;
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

namespace {

bool TryRunSyncCenterHandlerSync(HANDLE stopEvent, volatile LONG *pausedFlag,
                                 bool &outCancelled, DWORD &outErr) {
    outCancelled = false;
    outErr = ERROR_SUCCESS;

    ISyncMgrControlCompat *sm = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_SyncMgrControl, nullptr, CLSCTX_SERVER,
                                  IID_ISyncMgrControlCompat, reinterpret_cast<void **>(&sm));
    if (FAILED(hr) || !sm) {
        return false;
    }

    HANDLE doneEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!doneEvent) {
        sm->Release();
        return false;
    }

    auto *resSink = new SyncMgrResultSink(doneEvent);
    hr = sm->StartHandlerSync(OFFLINE_FILES_SYNCMGR_HANDLER_ID, nullptr, nullptr,
                              SC_SYNCMGR_SCF_IGNORE_IF_ALREADY_SYNCING, resSink);
    if (hr != S_OK) {
        resSink->Release();
        CloseHandle(doneEvent);
        sm->Release();
        return false;
    }

    HANDLE waitHandles[2] = {stopEvent, doneEvent};
    ULONGLONG startTick = GetTickCount64();
    bool handled = false;
    while (true) {
        if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) {
            sm->StopHandlerSync(OFFLINE_FILES_SYNCMGR_HANDLER_ID);
            outCancelled = true;
            outErr = static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_CANCELLED));
            handled = true;
            break;
        }
        if (pausedFlag && InterlockedCompareExchange(const_cast<LONG *>(pausedFlag), 0, 0) != 0) {
            sm->StopHandlerSync(OFFLINE_FILES_SYNCMGR_HANDLER_ID);
            outCancelled = true;
            outErr = static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_CANCELLED));
            handled = true;
            break;
        }
        DWORD w = WaitForMultipleObjects(2, waitHandles, FALSE, 250);
        if (w == WAIT_OBJECT_0) {
            sm->StopHandlerSync(OFFLINE_FILES_SYNCMGR_HANDLER_ID);
            outCancelled = true;
            outErr = static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_CANCELLED));
            handled = true;
            break;
        }
        if (w == WAIT_OBJECT_0 + 1 && resSink->GotResult()) {
            DWORD status = resSink->Status();
            if (status == SC_SYNCMGR_PS_SUCCEEDED) {
                outErr = 0;
                handled = true;
            } else if (status == SC_SYNCMGR_PS_CANCELED) {
                outCancelled = true;
                outErr = static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_CANCELLED));
                handled = true;
            } else {
                // Fall back cleanly to direct COM Synchronize to collect exact HRESULT/recovery
                handled = false;
            }
            break;
        }
        if ((GetTickCount64() - startTick) > 20ULL * 60ULL * 1000ULL) {
            handled = false;
            break;
        }
    }

    resSink->Release();
    CloseHandle(doneEvent);
    sm->Release();
    return handled;
}

void NotifySyncCenterHandlerUpdated() {
    ISyncMgrControlCompat *sm = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_SyncMgrControl, nullptr, CLSCTX_SERVER,
                                   IID_ISyncMgrControlCompat, reinterpret_cast<void **>(&sm))) &&
        sm) {
        sm->UpdateHandler(OFFLINE_FILES_SYNCMGR_HANDLER_ID, SC_SYNCMGR_CF_NOWAIT);
        sm->UpdateEvents(OFFLINE_FILES_SYNCMGR_HANDLER_ID, nullptr, SC_SYNCMGR_CF_NOWAIT);
        sm->UpdateConflicts(OFFLINE_FILES_SYNCMGR_HANDLER_ID, nullptr, SC_SYNCMGR_CF_NOWAIT);
        sm->Release();
    }
}

}  // namespace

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
            bool isTargetedUpload = false;
            PendingResolveJob resolveReq;
            std::vector<std::wstring> uploadPaths;
            bool immediateUpload = false;

            EnterCriticalSection(&cs_);
            if (!resolveQueue_.empty()) {
                resolveReq = std::move(resolveQueue_.front());
                resolveQueue_.erase(resolveQueue_.begin());
                isTargetedResolve = true;
            }
            LeaveCriticalSection(&cs_);

            bool isManual = isTargetedResolve;
            if (!isTargetedResolve) {
                if (InterlockedExchange(&syncRequested_, 0) != 0) {
                    isManual = (InterlockedExchange(&manualRequested_, 0) != 0);
                    if (!isManual && IsPaused()) {
                        continue;
                    }
                } else if (InterlockedExchange(&targetedUploadRequested_, 0) != 0) {
                    immediateUpload = (InterlockedExchange(&forceImmediateUpload_, 0) != 0);
                    if (!immediateUpload && IsPaused()) {
                        continue;
                    }
                    isTargetedUpload = true;
                    isManual = immediateUpload;
                    EnterCriticalSection(&cs_);
                    uploadPaths.swap(targetedUploadPaths_);
                    LeaveCriticalSection(&cs_);
                } else {
                    break;
                }
            }

            std::vector<std::wstring> paths;
            std::vector<std::wstring> preSyncPendingUploads;
            int conflictPolicy = CONFLICT_LOG;
            std::wstring filterPath;
            bool hadDirtyOrOffline = false;
            bool useSyncCenter = true;
            std::wstring syncTriggerLabel;

            if (isTargetedResolve) {
                paths = std::move(resolveReq.paths);
                conflictPolicy = resolveReq.policy;
                syncTriggerLabel = L"Conflict Resolve";
            } else if (isTargetedUpload) {
                paths = std::move(uploadPaths);
                EnterCriticalSection(&cs_);
                if (paths.empty()) {
                    paths = snapshot_.targetPaths;
                }
                conflictPolicy = settings_.conflictPolicy;
                filterPath = NormalizeUncPath(ExpandEnvStrings(settings_.monitoredPath));
                LeaveCriticalSection(&cs_);
                if (paths.size() > 64) {
                    paths = CollapseRedundantUncRoots(paths);
                }
                preSyncPendingUploads = paths;
                syncTriggerLabel = immediateUpload ? L"Reconnect / Guard Upload" : L"Instant Upload";
            } else {
                EnterCriticalSection(&cs_);
                paths = snapshot_.targetPaths;
                for (const auto &pi : snapshot_.pendingItems) {
                    if (pi.kind == PendingItemKind::PendingUpload) {
                        AddUniquePath(preSyncPendingUploads, pi.path);
                    }
                }
                conflictPolicy = settings_.conflictPolicy;
                filterPath = NormalizeUncPath(ExpandEnvStrings(settings_.monitoredPath));
                useSyncCenter = settings_.useSyncCenterForManualSync;
                hadDirtyOrOffline =
                    (snapshot_.dirtyCount > 0 || snapshot_.connectMode == ConnectMode::Offline);
                if (!pendingSyncTrigger_.empty()) {
                    syncTriggerLabel = std::move(pendingSyncTrigger_);
                    pendingSyncTrigger_.clear();
                }
                LeaveCriticalSection(&cs_);

                if (syncTriggerLabel.empty()) {
                    syncTriggerLabel = isManual ? L"Manual Sync" : L"Auto Catch-Up";
                }
                if (paths.empty() && !filterPath.empty()) {
                    paths.push_back(filterPath);
                }
                if (paths.empty()) {
                    paths = DiscoverRedirectedKnownFolders();
                }
            }

            if (paths.empty()) {
                if (!isTargetedResolve && !isTargetedUpload) {
                    EnterCriticalSection(&cs_);
                    awaitingInitialCatchUp_ = false;
                    LeaveCriticalSection(&cs_);
                }
                SetEvent(pollWakeEvent_);
                continue;
            }

            if (!comCache) {
                CoCreateInstance(CLSID_OfflineFilesCacheCompat, nullptr, CLSCTX_ALL,
                                 IID_IOfflineFilesCacheCompat,
                                 reinterpret_cast<void **>(&comCache));
            }
            UINT64 usedBefore = 0;
            QueryCscUsedBytes(comCache, usedBefore);

            InterlockedExchange(&comItemsCompleted_, 0);
            InterlockedExchange(&comItemsTotal_, 0);
            EnterCriticalSection(&cs_);
            activeSyncFile_.clear();
            syncStartCacheUsedBytes_ = usedBefore;
            syncCompletedBytes_ = 0;
            preSyncSizeHints_ = snapshot_.pendingItems;
            externalSyncStartTick_ = 0;
            externalSyncIsBackground_ = false;
            LeaveCriticalSection(&cs_);

            InterlockedExchange(&externalSyncRunning_, 0);
            InterlockedExchange(&manualSyncRunning_, isManual ? 1 : 0);
            InterlockedExchange(&syncDirection_, isTargetedUpload ? 1 : 2);
            InterlockedExchange(&syncRunning_, 1);
            syncStartTick_ = GetTickCount64();
            SetEvent(pollWakeEvent_);

            DWORD err = ERROR_SERVICE_NOT_ACTIVE;
            bool abortedByPauseOrStop = false;
            bool ranViaSyncCenter = false;

            bool trySyncCenter =
                (isManual && !isTargetedResolve && !isTargetedUpload && useSyncCenter &&
                 filterPath.empty() && conflictPolicy == CONFLICT_LOG);
            if (trySyncCenter) {
                InterlockedExchange(&syncViaSyncCenter_, 1);
                bool scCancelled = false;
                DWORD scErr = 0;
                if (TryRunSyncCenterHandlerSync(stopEvent_, &paused_, scCancelled, scErr)) {
                    ranViaSyncCenter = true;
                    abortedByPauseOrStop = scCancelled;
                    err = scErr;
                }
                InterlockedExchange(&syncViaSyncCenter_, 0);
            }

            if (!ranViaSyncCenter) {
                DWORD flags = 0;
                if (isTargetedUpload) {
                    flags = SC_SYNC_OUT;
                } else if (isTargetedResolve) {
                    flags = SC_SYNC_FILLSPARSE | SC_SYNC_IN | SC_SYNC_OUT;
                } else {
                    flags = SC_SYNC_FILLSPARSE | SC_SYNC_IN | SC_SYNC_OUT |
                            SC_SYNC_PINNEWFILES | SC_SYNC_PINFORUSER;
                    if (!isManual && !hadDirtyOrOffline) {
                        flags |= SC_SYNC_SKIPSUSPENDEDDIRS;
                    }
                }

                bool triedCom = false;
                HRESULT syncHr = E_FAIL;

                if (comCache) {
                    triedCom = true;
                    std::vector<LPCWSTR> rawPtrs;
                    rawPtrs.reserve(paths.size());
                    for (const auto &p : paths) {
                        rawPtrs.push_back(p.c_str());
                    }

                    auto *progSink = new CscSyncProgressSink(
                        this, stopEvent_,
                        (isTargetedResolve || immediateUpload) ? nullptr : &paused_);
                    CscConflictHandlerSink *confHandler =
                        (isTargetedUpload || conflictPolicy == CONFLICT_LOG)
                            ? nullptr
                            : new CscConflictHandlerSink(conflictPolicy);

                    syncHr = comCache->Synchronize(nullptr, rawPtrs.data(),
                                                   static_cast<ULONG>(rawPtrs.size()), FALSE,
                                                   flags, confHandler, progSink, nullptr);
                    err = SUCCEEDED(syncHr) ? 0u : static_cast<DWORD>(syncHr);

                    SafeRelease(confHandler);
                    SafeRelease(progSink);
                }

                bool abortedByStop = (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0);
                abortedByPauseOrStop =
                    (syncHr == static_cast<HRESULT>(HRESULT_FROM_WIN32(ERROR_CANCELLED)) ||
                     syncHr == E_ABORT || abortedByStop ||
                     (!isTargetedResolve && !immediateUpload && IsPaused()));
                if (!triedCom ||
                    (FAILED(syncHr) && !abortedByPauseOrStop &&
                     conflictPolicy != CONFLICT_KEEP_ALL)) {
                    if (!services && !ConnectWmiRootCimv2(locator, services)) {
                        SafeRelease(services);
                    }
                    DWORD wmiFlags = flags;
                    if (!isTargetedUpload) {
                        wmiFlags |= WmiConflictFlagsFromPolicy(conflictPolicy);
                    }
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

                if (err == 0 && !abortedByPauseOrStop) {
                    NotifySyncCenterHandlerUpdated();
                }
            }

            SYSTEMTIME now{};
            GetLocalTime(&now);
            ULONGLONG endTick = GetTickCount64();
            DWORD durationMs =
                (endTick >= syncStartTick_) ? static_cast<DWORD>(endTick - syncStartTick_) : 0u;
            if (ranViaSyncCenter) {
                syncTriggerLabel = L"Sync Center";
            }

            UINT64 usedAfter = 0;
            QueryCscUsedBytes(comCache, usedAfter);
            int completedItemsCount = InterlockedCompareExchange(&comItemsCompleted_, 0, 0);

            EnterCriticalSection(&cs_);
            int64_t cacheDelta =
                (usedBefore > 0 && usedAfter > usedBefore)
                    ? static_cast<int64_t>(usedAfter - usedBefore)
                    : 0LL;
            int64_t completedBytes = (std::max)(syncCompletedBytes_, cacheDelta);

            if (!isTargetedResolve && !isTargetedUpload) {
                awaitingInitialCatchUp_ = false;
            }
            if (!isTargetedUpload && !abortedByPauseOrStop) {
                lastDownloadSyncEndTick_ = endTick;
            }
            activeSyncFile_.clear();
            preSyncSizeHints_.clear();
            syncStartCacheUsedBytes_ = 0;
            syncCompletedBytes_ = 0;

            if (err == 0) {
                if (!isTargetedUpload) {
                    InterlockedExchange(&forceCheckSync_, 0);
                }
                snapshot_.hasCompletedSync = true;
                snapshot_.lastSyncTime = now;
                snapshot_.lastSyncError = 0;
                snapshot_.lastSyncErrorText.clear();
                RefreshSyncCenterTimeLocked();
                uploadBackoffMs_ = 0;

                std::wstring baseScope =
                    ranViaSyncCenter
                        ? L"Sync Center handler"
                        : (std::to_wstring(paths.size()) +
                           (paths.size() == 1 ? L" path" : L" paths"));
                std::wstring okDetail =
                    BuildSyncDetailText(baseScope, completedItemsCount, completedBytes);
                RecordActivityLocked(syncTriggerLabel, durationMs, 0u, false, okDetail);

                if (isTargetedResolve) {
                    if (conflictPolicy != CONFLICT_LOG) {
                        testedCr5Paths_.erase(
                            std::remove_if(testedCr5Paths_.begin(), testedCr5Paths_.end(),
                                           [&](const std::wstring &tp) {
                                               for (const auto &rp : paths) {
                                                   if (EqualsInsensitive(tp, rp)) {
                                                       return true;
                                                   }
                                               }
                                               return false;
                                           }),
                            testedCr5Paths_.end());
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
                } else if (!isTargetedUpload) {
                    if (conflictPolicy == CONFLICT_KEEP_LOCAL ||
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
            } else if (abortedByPauseOrStop) {
                snapshot_.lastSyncError = 0;
                snapshot_.lastSyncErrorText.clear();
                RecordActivityLocked(syncTriggerLabel, durationMs, err, true,
                                     IsPaused() ? L"Paused by user" : L"Cancelled");
            } else {
                snapshot_.lastSyncError = err;
                snapshot_.lastSyncErrorText = FormatSyncErrorFriendly(err);
                RecordActivityLocked(syncTriggerLabel, durationMs, err, false,
                                     snapshot_.lastSyncErrorText);
                if (isTargetedUpload) {
                    bool isSharingOrLockErr =
                        (err == static_cast<DWORD>(ERROR_SHARING_VIOLATION) ||
                         err == static_cast<DWORD>(ERROR_LOCK_VIOLATION) ||
                         err == static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION)) ||
                         err == static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_LOCK_VIOLATION)));
                    if (isSharingOrLockErr) {
                        uploadBackoffMs_ = (uploadBackoffMs_ == 0) ? 1500ULL : 3000ULL;
                    } else if (uploadBackoffMs_ == 0) {
                        uploadBackoffMs_ = 5000ULL;
                    } else if (uploadBackoffMs_ < 15000ULL) {
                        uploadBackoffMs_ = 15000ULL;
                    } else {
                        uploadBackoffMs_ = 30000ULL;
                    }
                    InterlockedExchange(&forceProbe_, 1);
                }
            }
            if (!abortedByPauseOrStop && !isTargetedResolve) {
                for (const auto &tp : preSyncPendingUploads) {
                    AddUniquePath(testedCr5Paths_, tp);
                }
            }
            LeaveCriticalSection(&cs_);

            InterlockedExchange(&syncRunning_, 0);
            InterlockedExchange(&syncDirection_, 0);
            InterlockedExchange(&manualSyncRunning_, 0);
            InterlockedExchange(&comItemsCompleted_, 0);
            InterlockedExchange(&comItemsTotal_, 0);
            InterlockedExchange(&postSyncScanNeeded_, 1);
            PostUpdate();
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

bool MeasureTcpPortRtt(const std::wstring &host, int port, DWORD timeoutMs, double &outRttMs) {
    outRttMs = 0.0;
    if (host.empty() || port <= 0 || port > 65535) {
        return false;
    }
    ADDRINFOW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    wchar_t portStr[16]{};
    _snwprintf_s(portStr, ARRAYSIZE(portStr), _TRUNCATE, L"%d", port);

    ADDRINFOW *res = nullptr;
    if (GetAddrInfoW(host.c_str(), portStr, &hints, &res) != 0 || !res) {
        return false;
    }

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    ULONGLONG startMs = GetTickCount64();
    bool connected = false;
    for (int pass = 0; pass < 2 && !connected; ++pass) {
        for (ADDRINFOW *ptr = res; ptr != nullptr && !connected; ptr = ptr->ai_next) {
            if (pass == 0 && ptr->ai_family != AF_INET) {
                continue;
            }
            if (pass == 1 && ptr->ai_family == AF_INET) {
                continue;
            }
            ULONGLONG elapsedMs = GetTickCount64() - startMs;
            if (elapsedMs >= timeoutMs) {
                break;
            }
            DWORD remMs = static_cast<DWORD>(timeoutMs - elapsedMs);

            SOCKET sock = socket(ptr->ai_family, ptr->ai_socktype, ptr->ai_protocol);
            if (sock == INVALID_SOCKET) {
                continue;
            }

            u_long nonBlocking = 1;
            ioctlsocket(sock, FIONBIO, &nonBlocking);

            LARGE_INTEGER t0{};
            QueryPerformanceCounter(&t0);
            int rc = connect(sock, ptr->ai_addr, static_cast<int>(ptr->ai_addrlen));
            if (rc == 0) {
                LARGE_INTEGER t1{};
                QueryPerformanceCounter(&t1);
                if (freq.QuadPart > 0) {
                    outRttMs = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 /
                               static_cast<double>(freq.QuadPart);
                }
                connected = true;
            } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
                fd_set writeSet;
                fd_set errSet;
                FD_ZERO(&writeSet);
                FD_ZERO(&errSet);
                FD_SET(sock, &writeSet);
                FD_SET(sock, &errSet);

                timeval tv{};
                tv.tv_sec = static_cast<long>(remMs / 1000);
                tv.tv_usec = static_cast<long>((remMs % 1000) * 1000);

                if (select(0, nullptr, &writeSet, &errSet, &tv) > 0 && FD_ISSET(sock, &writeSet)) {
                    int soErr = 0;
                    int optLen = sizeof(soErr);
                    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&soErr),
                                   &optLen) == 0 &&
                        soErr == 0) {
                        LARGE_INTEGER t1{};
                        QueryPerformanceCounter(&t1);
                        if (freq.QuadPart > 0) {
                            outRttMs = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 /
                                       static_cast<double>(freq.QuadPart);
                        }
                        connected = true;
                    }
                }
            }
            closesocket(sock);
        }
    }

    FreeAddrInfoW(res);
    return connected;
}

bool MeasureSmbPort445Rtt(const std::wstring &host, DWORD timeoutMs, double &outRttMs) {
    return MeasureTcpPortRtt(host, 445, timeoutMs, outRttMs);
}

std::wstring FormatTimestampCompact(const SYSTEMTIME &localTime) {
    if (localTime.wYear < 1900) {
        return L"Pending";
    }
    SYSTEMTIME now{};
    GetLocalTime(&now);

    wchar_t timeBuf[64]{};
    if (GetTimeFormatW(LOCALE_USER_DEFAULT, TIME_NOSECONDS, &localTime, nullptr, timeBuf,
                       ARRAYSIZE(timeBuf)) <= 0) {
        _snwprintf_s(timeBuf, ARRAYSIZE(timeBuf), _TRUNCATE, L"%02u:%02u",
                     localTime.wHour, localTime.wMinute);
    }

    if (localTime.wYear == now.wYear && localTime.wMonth == now.wMonth &&
        localTime.wDay == now.wDay) {
        return timeBuf;
    }

    wchar_t dateBuf[64]{};
    if (GetDateFormatW(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &localTime, nullptr, dateBuf,
                       ARRAYSIZE(dateBuf)) > 0) {
        return std::wstring(dateBuf) + L" " + timeBuf;
    }
    return timeBuf;
}

bool QueryOneShotStatusJson(const AppSettings &settings, std::string &outJson) {
    if (settings.admin.operatingMode == MODE_ENHANCED) {
        bool reachable = false;
        double rttMs = -1.0;
        if (!settings.admin.serverHost.empty()) {
            WSADATA wsaData{};
            bool wsaStarted = (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0);
            double measured = 0.0;
            if (MeasureTcpPortRtt(settings.admin.serverHost, settings.admin.serverPort,
                                  900, measured)) {
                reachable = true;
                rttMs = measured;
            }
            if (wsaStarted) WSACleanup();
        }
        const char *stateKey = settings.admin.serverHost.empty()
                                   ? "no_shares"
                                   : (reachable ? "synced" : "offline_waiting");
        const wchar_t *statusTxt = settings.admin.serverHost.empty()
                                       ? L"Setup Required"
                                       : (reachable ? L"Connected" : L"Server Unreachable");
        std::string j = "{";
        j += "\"app\":";
        AppendJsonEscaped(j, APP_NAME);
        j += ",\"version\":";
        AppendJsonEscaped(j, APP_VERSION_STR);
        j += ",\"operatingMode\":\"enhanced\"";
        j += ",\"state\":\"";
        j += stateKey;
        j += "\",\"statusText\":";
        AppendJsonEscaped(j, statusTxt);
        j += ",\"serverHost\":";
        AppendJsonEscaped(j, settings.admin.serverHost);
        j += ",\"serverPort\":" + std::to_string(settings.admin.serverPort);
        j += ",\"serverReachable\":";
        j += (reachable ? "true" : "false");
        if (rttMs >= 0.0) {
            char rttBuf[32]{};
            std::snprintf(rttBuf, sizeof(rttBuf), "%.1f", rttMs);
            j += ",\"smbRttMs\":";
            j += rttBuf;
            j += ",\"serverRttMs\":";
            j += rttBuf;
        } else {
            j += ",\"smbRttMs\":-1,\"serverRttMs\":-1";
        }
        j += ",\"cscEnabled\":false,\"cscActive\":false";
        j += ",\"connectMode\":\"";
        j += (reachable ? "online" : "offline");
        j += "\",\"monitoredShares\":[";
        bool first = true;
        for (const auto &p : settings.folderPairs) {
            if (!p.enabled) continue;
            if (!first) j += ",";
            first = false;
            AppendJsonEscaped(j, p.localPath);
        }
        j += "],\"pendingItems\":[]}";
        outJson = std::move(j);
        return true;
    }

    if (settings.admin.operatingMode == MODE_SERVER) {
        ServiceStatusInfo svc = QueryServiceStatusInfo(SVC_NAME);
        std::string j = "{";
        j += "\"app\":";
        AppendJsonEscaped(j, APP_NAME);
        j += ",\"version\":";
        AppendJsonEscaped(j, APP_VERSION_STR);
        j += ",\"operatingMode\":\"server\"";
        j += ",\"state\":\"";
        j += (svc.running ? "synced" : "offline_waiting");
        j += "\",\"statusText\":";
        AppendJsonEscaped(j, svc.running ? L"Server Running" : L"Server Stopped");
        j += ",\"serverPort\":" + std::to_string(settings.admin.serverPort);
        j += ",\"serverHeadless\":";
        j += (settings.admin.serverHeadless ? "true" : "false");
        j += ",\"serviceRunning\":";
        j += (svc.running ? "true" : "false");
        j += ",\"cscEnabled\":false,\"cscActive\":false";
        j += ",\"monitoredShares\":[],\"pendingItems\":[]}";
        outJson = std::move(j);
        return true;
    }

    CscStatus csc = QueryOfflineFilesStatus();
    IOfflineFilesCacheCompat *comCache = nullptr;
    if (csc.enabled && csc.active) {
        CoCreateInstance(CLSID_OfflineFilesCacheCompat, nullptr, CLSCTX_ALL,
                         IID_IOfflineFilesCacheCompat, reinterpret_cast<void **>(&comCache));
    }
    IWbemLocator *locator = nullptr;
    IWbemServices *services = nullptr;
    std::vector<EventConflictEntry> noEv;
    WmiPollScanResult scan =
        ScanOfflineFilesOnce(comCache, locator, services, settings, csc, noEv, nullptr);
    SafeRelease(comCache);
    SafeRelease(services);
    SafeRelease(locator);

    PeakTracker peaks;
    scan.raw.awaitingInitialCatchUp = false;
    VisualComputation vis = ComputeVisualMetrics(scan.raw, peaks);

    bool shutdownBlocked = settings.shutdownGuard && (scan.raw.dirtyCount > 0);
    SYSTEMTIME scTime{};
    std::wstring lastSyncIso;
    if (QuerySyncCenterLastSyncTime(scTime)) {
        lastSyncIso = FormatTimestampIsoLocal(scTime);
    }

    std::wstring smbHost;
    if (!scan.candidateHosts.empty()) {
        smbHost = scan.candidateHosts[0];
    }
    double smbRttMs = scan.lastSmbRttMs;
    if (smbRttMs < 0.0 && scan.raw.cscEnabled && scan.raw.cscActive && !smbHost.empty() &&
        scan.raw.serverReachable) {
        WSADATA wsaData{};
        bool wsaStarted = (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0);
        double measured = 0.0;
        if (MeasureSmbPort445Rtt(smbHost, 500, measured)) {
            smbRttMs = measured;
        }
        if (wsaStarted) {
            WSACleanup();
        }
    }

    NetCachePolicyState ncPolicy = ReadNetCachePolicy();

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
    j += ",\"lastSyncTimeIso\":";
    AppendJsonEscaped(j, lastSyncIso);
    j += ",\"lastSyncError\":0";
    j += ",\"lastSyncErrorText\":\"\"";
    j += ",\"smbHost\":";
    AppendJsonEscaped(j, smbHost);
    if (smbRttMs >= 0.0) {
        char rttBuf[32]{};
        std::snprintf(rttBuf, sizeof(rttBuf), "%.1f", smbRttMs);
        j += ",\"smbRttMs\":";
        j += rttBuf;
    } else {
        j += ",\"smbRttMs\":-1";
    }
    j += ",\"operatingMode\":\"";
    j += (settings.admin.operatingMode == MODE_ENHANCED ? "enhanced" :
          settings.admin.operatingMode == MODE_SERVER ? "server" : "csc");
    j += "\",\"instantUploadOnEdit\":";
    j += (settings.instantUploadOnEdit ? "true" : "false");
    j += ",\"uploadDebounceSeconds\":" + std::to_string(settings.uploadDebounceSeconds);
    j += ",\"useSyncCenterForManualSync\":";
    j += (settings.useSyncCenterForManualSync ? "true" : "false");
    j += ",\"cscPolicy\":{\"slowLinkMode\":\"";
    j += SlowLinkModeKey(ncPolicy.slowLinkMode);
    j += "\",\"slowLinkLatencyMs\":" + std::to_string(ncPolicy.slowLinkLatencyMs);
    j += ",\"bgSyncMode\":\"";
    j += BgSyncModeKey(ncPolicy.bgSyncMode);
    j += "\",\"bgSyncIntervalMin\":" + std::to_string(ncPolicy.bgSyncIntervalMin);
    j += ",\"allowMeteredSync\":";
    j += (ncPolicy.allowMeteredSync ? "true" : "false");
    j += "}";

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
