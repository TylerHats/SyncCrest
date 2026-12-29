#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <commctrl.h>
#include <objbase.h>
#include <gdiplus.h>
#include <exdisp.h>
#include <knownfolders.h>
#include <sddl.h>
#include <servprov.h>
#include <shellapi.h>
#include <shldisp.h>
#include <shlguid.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include <wchar.h>
#include <fdi.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>

#include "../common/app_info.h"
#include "../common/csc_helper.h"
#include "../common/netcache_policy.h"
#include "../common/theme_helper.h"
#include "../core/json_lite.h"

namespace synccrest {

namespace {

enum CtrlIds : int {
    IDC_BANNER = 4001,
    IDC_LBL_PREFLIGHT = 4002,
    IDC_ED_INSTALL_DIR = 4003,
    IDC_BTN_BROWSE = 4004,
    IDC_CHK_STARTUP = 4005,
    IDC_CHK_SHORTCUT = 4006,
    IDC_CHK_ENABLE_CSC = 4007,
    IDC_CHK_LAUNCH = 4008,
    IDC_PROGRESS = 4009,
    IDC_LBL_PROGRESS = 4010,
    IDC_BTN_INSTALL = 4011,
    IDC_BTN_CANCEL = 4012,
    IDC_CB_MODE = 4013,
    IDC_CHK_HEADLESS = 4014,
    IDC_ED_SERVER_HOST = 4015
};

template <typename T>
struct OptValue {
    bool set = false;
    T value{};
};

struct InstallOptions {
    bool silent = false;
    bool addStartup = true;
    bool addShortcut = true;
    bool enableCscIfDisabled = true;
    bool launchAfter = true;
    bool writeUserPrefs = false;
    std::wstring installDir;

    // v2.0 role & server deployment switches
    int operatingMode = 0;         // 0=CSC (default), 1=Enhanced, 2=Server
    bool serverHeadless = false;
    std::wstring serverHost;
    int serverPort = 9443;
    bool portExplicit = false;
    std::wstring serverToken;
    int serverAuthMode = 2;        // 0=SSPI, 1=Token, 2=Both
    bool authExplicit = false;
    bool disableCsc = false;

    // Optional HKLM default overrides from silent install switches
    OptValue<int> displayMode;      // 0=Both, 1=Desktop, 2=Tray
    OptValue<int> bgStyle;          // 0=Auto, 1=None, 2=Dark, 3=Light
    OptValue<int> bgOpacity;        // 0..100
    OptValue<int> scalePercent;     // 50..250
    OptValue<bool> lockPosition;
    OptValue<bool> shutdownGuard;
    OptValue<bool> showNotifications;
    OptValue<bool> showTransferSpeed;
    OptValue<bool> showTransferEta;
    OptValue<std::wstring> monitoredPath;
    OptValue<int> pollSeconds;      // 2..60
    OptValue<int> conflictPolicy;   // 0=Log, 1=Latest, 2=Local, 3=Remote, 4=KeepAll
    OptValue<bool> instantUploadOnEdit;
    OptValue<int> uploadDebounceSeconds;  // 1..30
    OptValue<bool> useSyncCenterForManualSync;

    // Optional Windows NetCache machine-wide CSC policy overrides
    OptValue<int> cscSlowLinkMode;   // 0=Default, 1=AlwaysOffline, 2=Custom, 3=Disabled
    OptValue<int> cscSlowLinkMs;     // 1..5000
    OptValue<int> cscBgSyncMode;     // 0=Default, 1=Custom
    OptValue<int> cscBgSyncMin;      // 1..1440
    OptValue<bool> cscAllowMetered;
};

struct InstallResult {
    bool success = false;
    bool rebootRequired = false;
    std::wstring errorMsg;
};

struct InstallerUiState {
    InstallOptions opts;
    CscStatus csc;
    ServiceStatusInfo wmiSvc;
    UINT dpi = 96;
    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    bool installing = false;
    DialogTheme theme;
};

InstallerUiState g_inst;

int S(int px, UINT dpi) {
    return MulDiv(px, static_cast<int>(dpi), 96);
}

UINT GetWindowDpiSafe(HWND hwnd) {
    return GetDpiForWindowCompat(hwnd);
}

std::wstring GetDefaultInstallDir() {
    PWSTR pf = nullptr;
    std::wstring base = L"C:\\Program Files";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &pf)) && pf) {
        base = pf;
        CoTaskMemFree(pf);
    }
    return base + L"\\" + INSTALL_SUBDIR;
}

std::wstring TrimTrailingSlash(std::wstring p) {
    while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/')) {
        p.pop_back();
    }
    return p;
}

struct CabExtractCtx {
    const BYTE *cabData = nullptr;
    DWORD cabSize = 0;
    std::wstring destDir;
    DWORD appBytes = 0;
    DWORD svcBytes = 0;
    DWORD uninstBytes = 0;
    bool gotApp = false;
    bool gotSvc = false;
    bool gotUninst = false;
    std::wstring err;
};

struct FdiHandle {
    bool isMem = false;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    size_t pos = 0;
    DWORD written = 0;
    bool isApp = false;
    bool isSvc = false;
    bool isUninst = false;
};

CabExtractCtx *g_activeCabCtx = nullptr;

FNALLOC(FdiAlloc) {
    return HeapAlloc(GetProcessHeap(), 0, cb);
}

FNFREE(FdiFree) {
    if (pv) {
        HeapFree(GetProcessHeap(), 0, pv);
    }
}

FNOPEN(FdiOpen) {
    (void)pmode;
    if (!g_activeCabCtx || !pszFile || (oflag & 3) != 0) {
        return -1;
    }
    const char *base = strrchr(pszFile, '\\');
    const char *baseSlash = strrchr(pszFile, '/');
    if (baseSlash && (!base || baseSlash > base)) base = baseSlash;
    const char *name = base ? (base + 1) : pszFile;
    if (_stricmp(name, "payload.cab") != 0) {
        return -1;
    }
    auto *h = new FdiHandle();
    h->isMem = true;
    return reinterpret_cast<INT_PTR>(h);
}

FNREAD(FdiRead) {
    auto *h = reinterpret_cast<FdiHandle *>(hf);
    if (!h || hf == -1 || !h->isMem || !g_activeCabCtx || !pv) {
        return static_cast<UINT>(-1);
    }
    size_t avail = (h->pos < g_activeCabCtx->cabSize) ? (g_activeCabCtx->cabSize - h->pos) : 0;
    size_t toCopy = (static_cast<size_t>(cb) < avail) ? static_cast<size_t>(cb) : avail;
    if (toCopy > 0) {
        std::memcpy(pv, g_activeCabCtx->cabData + h->pos, toCopy);
        h->pos += toCopy;
    }
    return static_cast<UINT>(toCopy);
}

FNWRITE(FdiWrite) {
    auto *h = reinterpret_cast<FdiHandle *>(hf);
    if (!h || hf == -1 || h->isMem || h->hFile == INVALID_HANDLE_VALUE || !pv) {
        return static_cast<UINT>(-1);
    }
    DWORD written = 0;
    if (!WriteFile(h->hFile, pv, static_cast<DWORD>(cb), &written, nullptr) ||
        written != static_cast<DWORD>(cb)) {
        if (g_activeCabCtx && g_activeCabCtx->err.empty()) {
            wchar_t buf[256]{};
            _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                         L"Failed writing extracted payload (error %lu).", GetLastError());
            g_activeCabCtx->err = buf;
        }
        return static_cast<UINT>(-1);
    }
    h->written += written;
    return static_cast<UINT>(written);
}

FNCLOSE(FdiClose) {
    auto *h = reinterpret_cast<FdiHandle *>(hf);
    if (!h || hf == -1) {
        return -1;
    }
    if (!h->isMem && h->hFile != INVALID_HANDLE_VALUE) {
        CloseHandle(h->hFile);
        h->hFile = INVALID_HANDLE_VALUE;
    }
    delete h;
    return 0;
}

FNSEEK(FdiSeek) {
    auto *h = reinterpret_cast<FdiHandle *>(hf);
    if (!h || hf == -1) {
        return -1;
    }
    if (h->isMem) {
        if (!g_activeCabCtx) return -1;
        long long target = static_cast<long long>(h->pos);
        if (seektype == SEEK_SET) {
            target = static_cast<long long>(dist);
        } else if (seektype == SEEK_CUR) {
            target = static_cast<long long>(h->pos) + static_cast<long long>(dist);
        } else if (seektype == SEEK_END) {
            target = static_cast<long long>(g_activeCabCtx->cabSize) + static_cast<long long>(dist);
        } else {
            return -1;
        }
        if (target < 0) target = 0;
        if (target > static_cast<long long>(g_activeCabCtx->cabSize)) {
            target = static_cast<long long>(g_activeCabCtx->cabSize);
        }
        h->pos = static_cast<size_t>(target);
        return static_cast<__LONG32>(h->pos);
    }
    if (h->hFile == INVALID_HANDLE_VALUE) {
        return -1;
    }
    DWORD moveMethod = FILE_BEGIN;
    if (seektype == SEEK_CUR) moveMethod = FILE_CURRENT;
    else if (seektype == SEEK_END) moveMethod = FILE_END;
    DWORD newPos = SetFilePointer(h->hFile, dist, nullptr, moveMethod);
    return (newPos == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR)
               ? -1
               : static_cast<__LONG32>(newPos);
}

FNFDINOTIFY(FdiNotify) {
    auto *ctx = reinterpret_cast<CabExtractCtx *>(pfdin ? pfdin->pv : nullptr);
    if (!ctx) {
        return -1;
    }
    switch (fdint) {
        case fdintCOPY_FILE: {
            const char *rawName = pfdin->psz1;
            if (!rawName || std::strchr(rawName, '\\') || std::strchr(rawName, '/') ||
                std::strstr(rawName, "..")) {
                ctx->err = L"Invalid path inside installation cabinet.";
                return -1;
            }
            bool isApp = (_stricmp(rawName, "SyncCrest.exe") == 0);
            bool isSvc = (_stricmp(rawName, "SyncCrestSvc.exe") == 0);
            bool isUninst = (_stricmp(rawName, "Uninstall.exe") == 0);
            if (!isApp && !isSvc && !isUninst) {
                ctx->err = L"Unexpected file inside installation cabinet.";
                return -1;
            }
            const wchar_t *destName = isApp ? APP_EXE_NAME : (isSvc ? SVC_EXE_NAME : UNINSTALL_EXE_NAME);
            std::wstring destPath = ctx->destDir + L"\\" + destName;
            HANDLE hFile = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                       FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile == INVALID_HANDLE_VALUE) {
                wchar_t buf[512]{};
                _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                             L"Failed to write file:\n%s\n(Error %lu)",
                             destPath.c_str(), GetLastError());
                ctx->err = buf;
                return -1;
            }
            auto *h = new FdiHandle();
            h->isMem = false;
            h->hFile = hFile;
            h->isApp = isApp;
            h->isSvc = isSvc;
            h->isUninst = isUninst;
            return reinterpret_cast<INT_PTR>(h);
        }
        case fdintCLOSE_FILE_INFO: {
            auto *h = reinterpret_cast<FdiHandle *>(pfdin->hf);
            if (!h || pfdin->hf == -1) {
                return FALSE;
            }
            if (h->hFile != INVALID_HANDLE_VALUE) {
                FlushFileBuffers(h->hFile);
                CloseHandle(h->hFile);
                h->hFile = INVALID_HANDLE_VALUE;
            }
            if (h->isApp) {
                ctx->appBytes = h->written;
                ctx->gotApp = true;
            } else if (h->isSvc) {
                ctx->svcBytes = h->written;
                ctx->gotSvc = true;
            } else if (h->isUninst) {
                ctx->uninstBytes = h->written;
                ctx->gotUninst = true;
            }
            delete h;
            return TRUE;
        }
        case fdintPARTIAL_FILE:
        case fdintNEXT_CABINET:
            ctx->err = L"Unexpected multi-volume installation cabinet.";
            return -1;
        default:
            return 0;
    }
}

bool ExtractCabResourceToDir(int resId, const std::wstring &destDir, DWORD &outAppBytes,
                             DWORD &outSvcBytes, DWORD &outUninstBytes, std::wstring &outErr) {
    outAppBytes = 0;
    outSvcBytes = 0;
    outUninstBytes = 0;
    HRSRC hrsrc = FindResourceW(nullptr, MAKEINTRESOURCEW(resId), RT_RCDATA);
    if (!hrsrc) {
        outErr = L"Embedded installation payload cabinet missing.";
        return false;
    }
    DWORD size = SizeofResource(nullptr, hrsrc);
    HGLOBAL hglob = LoadResource(nullptr, hrsrc);
    if (!hglob || size == 0) {
        outErr = L"Failed to load embedded installation cabinet.";
        return false;
    }
    const void *data = LockResource(hglob);
    if (!data) {
        outErr = L"Failed to lock embedded installation cabinet.";
        return false;
    }

    CabExtractCtx ctx;
    ctx.cabData = static_cast<const BYTE *>(data);
    ctx.cabSize = size;
    ctx.destDir = destDir;

    ERF erf{};
    g_activeCabCtx = &ctx;
    HFDI hfdi = FDICreate(FdiAlloc, FdiFree, FdiOpen, FdiRead, FdiWrite, FdiClose, FdiSeek,
                          cpu80386, &erf);
    if (!hfdi) {
        g_activeCabCtx = nullptr;
        outErr = L"Failed to initialize Windows Cabinet decompressor.";
        return false;
    }

    char cabName[] = "payload.cab";
    char cabPath[] = "";
    BOOL ok = FDICopy(hfdi, cabName, cabPath, 0, FdiNotify, nullptr, &ctx);
    FDIDestroy(hfdi);
    g_activeCabCtx = nullptr;

    if (!ok || !ctx.gotApp || !ctx.gotSvc || !ctx.gotUninst ||
        ctx.appBytes == 0 || ctx.svcBytes == 0 || ctx.uninstBytes == 0) {
        if (!ctx.err.empty()) {
            outErr = ctx.err;
        } else {
            wchar_t buf[256]{};
            _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                         L"Failed to extract installation files (CAB error %d/%d).",
                         erf.erfOper, erf.erfType);
            outErr = buf;
        }
        return false;
    }

    outAppBytes = ctx.appBytes;
    outSvcBytes = ctx.svcBytes;
    outUninstBytes = ctx.uninstBytes;
    return true;
}

bool CreateShortcutFile(const std::wstring &lnkPath, const std::wstring &targetExe,
                        const std::wstring &workDir, const std::wstring &desc) {
    IShellLinkW *psl = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_IShellLinkW, reinterpret_cast<void **>(&psl));
    if (FAILED(hr) || !psl) {
        return false;
    }

    psl->SetPath(targetExe.c_str());
    psl->SetWorkingDirectory(workDir.c_str());
    psl->SetDescription(desc.c_str());
    psl->SetIconLocation(targetExe.c_str(), 0);

    IPersistFile *ppf = nullptr;
    hr = psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void **>(&ppf));
    bool ok = false;
    if (SUCCEEDED(hr) && ppf) {
        ok = SUCCEEDED(ppf->Save(lnkPath.c_str(), TRUE));
        ppf->Release();
    }
    psl->Release();
    return ok;
}

void WriteRegStr(HKEY hKey, LPCWSTR name, const std::wstring &val) {
    DWORD bytes = static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t));
    RegSetValueExW(hKey, name, 0, REG_SZ, reinterpret_cast<const BYTE *>(val.c_str()), bytes);
}

void WriteRegDword(HKEY hKey, LPCWSTR name, DWORD val) {
    RegSetValueExW(hKey, name, 0, REG_DWORD, reinterpret_cast<const BYTE *>(&val), sizeof(val));
}

bool EnsureServerConfigForInstaller(int port, int authMode, bool portExplicit, bool authExplicit) {
    PWSTR pd = nullptr;
    std::wstring base = L"C:\\ProgramData";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &pd)) && pd) {
        base = pd;
        CoTaskMemFree(pd);
    }
    std::wstring dir = base + L"\\SyncCrest";
    std::wstring cfgPath = dir + L"\\server_config.json";

    bool exists = false;
    core::JsonValue j = core::JsonValue::MakeObject();
    HANDLE hRead = CreateFileW(cfgPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hRead != INVALID_HANDLE_VALUE) {
        exists = true;
        DWORD sz = GetFileSize(hRead, nullptr);
        if (sz != INVALID_FILE_SIZE && sz > 0 && sz <= 4u * 1024u * 1024u) {
            std::string raw(sz, '\0');
            DWORD rd = 0;
            if (ReadFile(hRead, &raw[0], sz, &rd, nullptr)) {
                raw.resize(rd);
                core::JsonValue parsed;
                if (core::ParseJson(raw, parsed) && parsed.IsObject()) {
                    j = std::move(parsed);
                }
            }
        }
        CloseHandle(hRead);
    }

    if (exists && !portExplicit && !authExplicit) {
        return true;
    }

    const char *authStr = (authMode == 0) ? "sspi" : (authMode == 1 ? "token" : "both");
    int clampedPort = (std::max)(1, (std::min)(65535, port));
    if (!exists) {
        j["listen_port"] = clampedPort;
        j["tls_cert_thumbprint"] = "";
        j["auth_mode"] = authStr;
        j["auto_tune_defaults"] = true;
        j["compression_enabled"] = true;
        j["max_streams_per_client"] = 8;
        j["max_chunk_size_kb"] = 1024;
        j["turnbuckle_enabled"] = true;
        j["shares"] = core::JsonValue::MakeArray();
        j["tokens"] = core::JsonValue::MakeArray();
    } else {
        if (portExplicit) j["listen_port"] = clampedPort;
        if (authExplicit) j["auth_mode"] = authStr;
    }

    CreateDirectoryW(dir.c_str(), nullptr);
    std::string text = core::SerializeJson(j, true);
    std::wstring tmpPath = cfgPath + L".tmp";

    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
    }
    HANDLE hWrite = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, sd ? &sa : nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sd) LocalFree(sd);
    if (hWrite == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    BOOL ok = WriteFile(hWrite, text.data(), static_cast<DWORD>(text.size()), &wr, nullptr);
    CloseHandle(hWrite);
    if (!ok || wr != static_cast<DWORD>(text.size())) {
        DeleteFileW(tmpPath.c_str());
        return false;
    }
    return MoveFileExW(tmpPath.c_str(), cfgPath.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
}

void LoadExistingInstallDefaults(InstallOptions &opts) {
    auto readStr = [](HKEY hKey, LPCWSTR name, std::wstring &out) -> bool {
        DWORD type = 0, size = 0;
        if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
            (type != REG_SZ && type != REG_EXPAND_SZ) || size < sizeof(wchar_t)) {
            return false;
        }
        std::wstring buf(size / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(hKey, name, nullptr, &type,
                             reinterpret_cast<LPBYTE>(&buf[0]), &size) == ERROR_SUCCESS) {
            size_t nul = buf.find(L'\0');
            if (nul != std::wstring::npos) buf.resize(nul);
            out = buf;
            return true;
        }
        return false;
    };
    auto readDword = [](HKEY hKey, LPCWSTR name, DWORD &out) -> bool {
        DWORD type = 0, val = 0, sz = sizeof(val);
        if (RegQueryValueExW(hKey, name, nullptr, &type,
                             reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS &&
            type == REG_DWORD) {
            out = val;
            return true;
        }
        return false;
    };

    HKEY hUninst = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_UNINSTALL_KEY, 0,
                      KEY_READ | KEY_WOW64_64KEY, &hUninst) == ERROR_SUCCESS) {
        std::wstring loc;
        if (readStr(hUninst, L"InstallLocation", loc) && !loc.empty()) {
            opts.installDir = TrimTrailingSlash(loc);
        }
        RegCloseKey(hUninst);
    }

    HKEY hSet = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_SETTINGS_KEY, 0,
                      KEY_READ | KEY_WOW64_64KEY, &hSet) == ERROR_SUCCESS) {
        DWORD dw = 0;
        if (readDword(hSet, L"OperatingMode", dw)) {
            opts.operatingMode = (std::max)(0, (std::min)(2, static_cast<int>(dw)));
        }
        if (readDword(hSet, L"ServerHeadless", dw)) {
            opts.serverHeadless = (dw != 0);
        }
        std::wstring host;
        if (readStr(hSet, L"ServerHost", host) && !host.empty()) {
            opts.serverHost = host;
        }
        if (readDword(hSet, L"ServerPort", dw)) {
            opts.serverPort = (std::max)(1, (std::min)(65535, static_cast<int>(dw)));
        }
        if (readDword(hSet, L"ServerAuthMode", dw)) {
            opts.serverAuthMode = (std::max)(0, (std::min)(2, static_cast<int>(dw)));
        }
        RegCloseKey(hSet);
    }
}

void ApplyCliDefaultsToRegistry(const InstallOptions &opts) {
    bool anySet = opts.displayMode.set || opts.bgStyle.set || opts.bgOpacity.set ||
                  opts.scalePercent.set || opts.lockPosition.set || opts.shutdownGuard.set ||
                  opts.showNotifications.set || opts.showTransferSpeed.set ||
                  opts.showTransferEta.set || opts.monitoredPath.set ||
                  opts.pollSeconds.set || opts.conflictPolicy.set ||
                  opts.instantUploadOnEdit.set || opts.uploadDebounceSeconds.set ||
                  opts.useSyncCenterForManualSync.set;
    if (anySet) {
        auto writeToKey = [&](HKEY root, REGSAM extraFlags) {
            HKEY hKey = nullptr;
            if (RegCreateKeyExW(root, REG_SETTINGS_KEY, 0, nullptr, REG_OPTION_NON_VOLATILE,
                                KEY_WRITE | extraFlags, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
                if (opts.displayMode.set) WriteRegDword(hKey, L"DisplayMode", static_cast<DWORD>(opts.displayMode.value));
                if (opts.bgStyle.set) WriteRegDword(hKey, L"BgStyle", static_cast<DWORD>(opts.bgStyle.value));
                if (opts.bgOpacity.set) WriteRegDword(hKey, L"BgOpacity", static_cast<DWORD>(opts.bgOpacity.value));
                if (opts.scalePercent.set) WriteRegDword(hKey, L"ScalePercent", static_cast<DWORD>(opts.scalePercent.value));
                if (opts.lockPosition.set) WriteRegDword(hKey, L"LockPosition", opts.lockPosition.value ? 1u : 0u);
                if (opts.shutdownGuard.set) WriteRegDword(hKey, L"ShutdownGuard", opts.shutdownGuard.value ? 1u : 0u);
                if (opts.showNotifications.set) WriteRegDword(hKey, L"ShowNotifications", opts.showNotifications.value ? 1u : 0u);
                if (opts.showTransferSpeed.set) WriteRegDword(hKey, L"ShowTransferSpeed", opts.showTransferSpeed.value ? 1u : 0u);
                if (opts.showTransferEta.set) WriteRegDword(hKey, L"ShowTransferEta", opts.showTransferEta.value ? 1u : 0u);
                if (opts.monitoredPath.set) WriteRegStr(hKey, L"MonitoredPath", opts.monitoredPath.value);
                if (opts.pollSeconds.set) WriteRegDword(hKey, L"PollSeconds", static_cast<DWORD>(opts.pollSeconds.value));
                if (opts.conflictPolicy.set) WriteRegDword(hKey, L"ConflictPolicy", static_cast<DWORD>(opts.conflictPolicy.value));
                if (opts.instantUploadOnEdit.set) WriteRegDword(hKey, L"InstantUploadOnEdit", opts.instantUploadOnEdit.value ? 1u : 0u);
                if (opts.uploadDebounceSeconds.set) WriteRegDword(hKey, L"UploadDebounceSeconds", static_cast<DWORD>(opts.uploadDebounceSeconds.value));
                if (opts.useSyncCenterForManualSync.set) WriteRegDword(hKey, L"UseSyncCenterForManualSync", opts.useSyncCenterForManualSync.value ? 1u : 0u);
                RegCloseKey(hKey);
            }
        };

        // Write enterprise/machine defaults under HKLM only unless /USERPREFS is explicitly passed
        writeToKey(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY);
        if (opts.writeUserPrefs) {
            writeToKey(HKEY_CURRENT_USER, 0);
        }
    }

    if (opts.cscSlowLinkMode.set || opts.cscBgSyncMode.set || opts.cscAllowMetered.set) {
        NetCachePolicyState pol = ReadNetCachePolicy();
        if (opts.cscSlowLinkMode.set) {
            pol.slowLinkMode = opts.cscSlowLinkMode.value;
            if (opts.cscSlowLinkMs.set) {
                pol.slowLinkLatencyMs = opts.cscSlowLinkMs.value;
            }
        }
        if (opts.cscBgSyncMode.set) {
            pol.bgSyncMode = opts.cscBgSyncMode.value;
            if (opts.cscBgSyncMin.set) {
                pol.bgSyncIntervalMin = opts.cscBgSyncMin.value;
            }
        }
        if (opts.cscAllowMetered.set) {
            pol.allowMeteredSync = opts.cscAllowMetered.value;
        }
        DWORD unusedErr = ERROR_SUCCESS;
        ApplyNetCachePolicy(pol, unusedErr);
    }
}

bool LaunchViaExplorerShellExecute(const std::wstring &exePath, const std::wstring &workDir,
                                   const std::wstring &args = L"") {
    IShellWindows *shellWindows = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_LOCAL_SERVER,
                                  IID_IShellWindows, reinterpret_cast<void **>(&shellWindows));
    if (FAILED(hr) || !shellWindows) {
        return false;
    }

    VARIANT vEmpty;
    VariantInit(&vEmpty);
    LONG hwndDesktop = 0;
    IDispatch *dispDesktop = nullptr;
    hr = shellWindows->FindWindowSW(&vEmpty, &vEmpty, SWC_DESKTOP, &hwndDesktop,
                                    SWFO_NEEDDISPATCH, &dispDesktop);

    bool launched = false;
    if (SUCCEEDED(hr) && dispDesktop) {
        IServiceProvider *sp = nullptr;
        if (SUCCEEDED(dispDesktop->QueryInterface(IID_IServiceProvider,
                                                 reinterpret_cast<void **>(&sp))) &&
            sp) {
            IShellBrowser *browser = nullptr;
            if (SUCCEEDED(sp->QueryService(SID_STopLevelBrowser, IID_IShellBrowser,
                                           reinterpret_cast<void **>(&browser))) &&
                browser) {
                IShellView *view = nullptr;
                if (SUCCEEDED(browser->QueryActiveShellView(&view)) && view) {
                    IDispatch *dispBg = nullptr;
                    if (SUCCEEDED(view->GetItemObject(SVGIO_BACKGROUND, IID_IDispatch,
                                                      reinterpret_cast<void **>(&dispBg))) &&
                        dispBg) {
                        IShellFolderViewDual *sfv = nullptr;
                        if (SUCCEEDED(dispBg->QueryInterface(IID_IShellFolderViewDual,
                                                             reinterpret_cast<void **>(&sfv))) &&
                            sfv) {
                            IDispatch *dispApp = nullptr;
                            if (SUCCEEDED(sfv->get_Application(&dispApp)) && dispApp) {
                                IShellDispatch2 *sd2 = nullptr;
                                if (SUCCEEDED(dispApp->QueryInterface(
                                        IID_IShellDispatch2, reinterpret_cast<void **>(&sd2))) &&
                                    sd2) {
                                    BSTR bstrExe = SysAllocString(exePath.c_str());
                                    BSTR bstrArgs = args.empty() ? nullptr : SysAllocString(args.c_str());
                                    BSTR bstrDir = SysAllocString(workDir.c_str());
                                    BSTR bstrOp = SysAllocString(L"open");
                                    VARIANT vArgs, vDir, vOp, vShow;
                                    VariantInit(&vArgs);
                                    VariantInit(&vDir);
                                    VariantInit(&vOp);
                                    VariantInit(&vShow);
                                    if (bstrArgs) {
                                        vArgs.vt = VT_BSTR;
                                        vArgs.bstrVal = bstrArgs;
                                    }
                                    if (bstrDir) {
                                        vDir.vt = VT_BSTR;
                                        vDir.bstrVal = bstrDir;
                                    }
                                    if (bstrOp) {
                                        vOp.vt = VT_BSTR;
                                        vOp.bstrVal = bstrOp;
                                    }
                                    vShow.vt = VT_I4;
                                    vShow.lVal = SW_SHOWNORMAL;

                                    if (bstrExe &&
                                        SUCCEEDED(sd2->ShellExecute(bstrExe, vArgs, vDir, vOp,
                                                                    vShow))) {
                                        launched = true;
                                    }

                                    if (bstrExe) SysFreeString(bstrExe);
                                    VariantClear(&vArgs);
                                    VariantClear(&vDir);
                                    VariantClear(&vOp);
                                    VariantClear(&vShow);
                                    sd2->Release();
                                }
                                dispApp->Release();
                            }
                            sfv->Release();
                        }
                        dispBg->Release();
                    }
                    view->Release();
                }
                browser->Release();
            }
            sp->Release();
        }
        dispDesktop->Release();
    }

    shellWindows->Release();
    return launched;
}

bool LaunchDeElevatedAsInteractiveUser(const std::wstring &exePath, const std::wstring &workDir,
                                       const std::wstring &args = L"") {
    // Tier 1: Ask non-elevated Explorer desktop shell to launch directly (zero seclogon needed).
    if (LaunchViaExplorerShellExecute(exePath, workDir, args)) {
        return true;
    }

    // Tier 2: Start Secondary Logon if idle and duplicate Explorer's primary token.
    EnsureServiceRunning(L"seclogon", 2500);
    HWND shellWnd = GetShellWindow();
    if (shellWnd) {
        DWORD shellPid = 0;
        GetWindowThreadProcessId(shellWnd, &shellPid);
        if (shellPid != 0) {
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid);
            if (hProc) {
                HANDLE hTok = nullptr;
                if (OpenProcessToken(hProc, TOKEN_DUPLICATE, &hTok)) {
                    HANDLE hPrimary = nullptr;
                    if (DuplicateTokenEx(hTok,
                                         TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY |
                                             TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                                         nullptr, SecurityImpersonation, TokenPrimary,
                                         &hPrimary)) {
                        const DWORD logonAttempts[] = {0u, LOGON_WITH_PROFILE};
                        for (DWORD logonFlags : logonAttempts) {
                            STARTUPINFOW si{};
                            si.cb = sizeof(si);
                            PROCESS_INFORMATION pi{};
                            std::wstring cmd = L"\"" + exePath + L"\"";
                            if (!args.empty()) {
                                cmd += L" ";
                                cmd += args;
                            }
                            if (CreateProcessWithTokenW(
                                    hPrimary, logonFlags, exePath.c_str(), &cmd[0],
                                    DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
                                    nullptr, workDir.c_str(), &si, &pi)) {
                                CloseHandle(pi.hThread);
                                CloseHandle(pi.hProcess);
                                CloseHandle(hPrimary);
                                CloseHandle(hTok);
                                CloseHandle(hProc);
                                return true;
                            }
                        }
                        CloseHandle(hPrimary);
                    }
                    CloseHandle(hTok);
                }
                CloseHandle(hProc);
            }
        }
    }

    // Tier 3: Last-resort ShellExecuteW fallback.
    HINSTANCE res = ShellExecuteW(nullptr, L"open", exePath.c_str(),
                                  args.empty() ? nullptr : args.c_str(),
                                  workDir.c_str(), SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(res) > 32;
}

void SetProgressStep(HWND hwnd, int pct, LPCWSTR text) {
    if (!hwnd || !IsWindow(hwnd)) return;
    SendDlgItemMessageW(hwnd, IDC_PROGRESS, PBM_SETPOS, pct, 0);
    SetDlgItemTextW(hwnd, IDC_LBL_PROGRESS, text);
    UpdateWindow(hwnd);
}

InstallResult RunInstallation(const InstallOptions &opts, HWND progressHwnd) {
    InstallResult res;
    std::wstring dir = TrimTrailingSlash(opts.installDir);
    if (dir.empty()) {
        res.errorMsg = L"Installation directory cannot be empty.";
        return res;
    }

    SetProgressStep(progressHwnd, 12, L"Stopping any running instances & service...");
    StopRunningWidgetInstances(3500);
    {
        SC_HANDLE scmStop = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (scmStop) {
            SC_HANDLE svc = OpenServiceW(scmStop, SVC_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS);
            if (svc) {
                SERVICE_STATUS st{};
                ControlService(svc, SERVICE_CONTROL_STOP, &st);
                for (int i = 0; i < 30; ++i) {
                    if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break;
                    Sleep(150);
                }
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scmStop);
        }
    }

    SetProgressStep(progressHwnd, 25, L"Checking WMI & Offline Files prerequisites...");
    EnsureServiceRunning(L"Winmgmt", 5000);

    CscStatus csc = QueryOfflineFilesStatus();
    bool cscDisabledByUs = false;
    if (opts.operatingMode == 0) {
        if (!csc.enabled && opts.enableCscIfDisabled) {
            bool reboot = false;
            DWORD err = EnableOfflineFiles(true, &reboot);
            if (err == ERROR_SUCCESS && reboot) {
                res.rebootRequired = true;
            }
        } else if (csc.enabled && !csc.active) {
            res.rebootRequired = true;
        }
    } else if (opts.operatingMode == 1 && opts.disableCsc && csc.enabled) {
        bool reboot = false;
        if (EnableOfflineFiles(false, &reboot) == ERROR_SUCCESS) {
            cscDisabledByUs = true;
            if (reboot) res.rebootRequired = true;
        }
    }

    SetProgressStep(progressHwnd, 42, L"Creating program directory...");
    int dirRc = SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
    if (dirRc != ERROR_SUCCESS && dirRc != ERROR_ALREADY_EXISTS && dirRc != ERROR_FILE_EXISTS) {
        wchar_t buf[512]{};
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                     L"Failed to create directory:\n%s\n(Error %d)", dir.c_str(), dirRc);
        res.errorMsg = buf;
        return res;
    }

    SetProgressStep(progressHwnd, 58, L"Extracting application files...");
    std::wstring appExe = dir + L"\\" + APP_EXE_NAME;
    std::wstring uninstExe = dir + L"\\" + UNINSTALL_EXE_NAME;
    DWORD appBytes = 0;
    DWORD svcBytes = 0;
    DWORD uninstBytes = 0;
    if (!ExtractCabResourceToDir(IDR_PAYLOAD_CAB, dir, appBytes, svcBytes, uninstBytes, res.errorMsg)) {
        return res;
    }

    SetProgressStep(progressHwnd, 74, L"Applying configuration & registering shortcuts...");
    ApplyCliDefaultsToRegistry(opts);

    HKEY modeKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_SETTINGS_KEY, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE | KEY_WOW64_64KEY, nullptr, &modeKey, nullptr) == ERROR_SUCCESS) {
        DWORD m = static_cast<DWORD>(opts.operatingMode);
        DWORD hl = opts.serverHeadless ? 1u : 0u;
        DWORD sp = static_cast<DWORD>((std::max)(1, (std::min)(65535, opts.serverPort)));
        DWORD am = static_cast<DWORD>(opts.serverAuthMode);
        RegSetValueExW(modeKey, L"OperatingMode", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&m), sizeof(m));
        RegSetValueExW(modeKey, L"ServerHeadless", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&hl), sizeof(hl));
        RegSetValueExW(modeKey, L"ServerPort", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&sp), sizeof(sp));
        RegSetValueExW(modeKey, L"ServerAuthMode", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&am), sizeof(am));
        if (!opts.serverHost.empty()) {
            WriteRegStr(modeKey, L"ServerHost", opts.serverHost);
        }
        if (cscDisabledByUs) {
            DWORD dc = 1u;
            RegSetValueExW(modeKey, L"CscDisabledBySyncCrest", 0, REG_DWORD,
                           reinterpret_cast<const BYTE *>(&dc), sizeof(dc));
        }
        if (!opts.serverToken.empty()) {
            DATA_BLOB in{};
            in.cbData = static_cast<DWORD>(opts.serverToken.size() * sizeof(wchar_t));
            in.pbData = reinterpret_cast<BYTE *>(const_cast<wchar_t *>(opts.serverToken.data()));
            DATA_BLOB out{};
            if (CryptProtectData(&in, L"SyncCrestToken", nullptr, nullptr, nullptr,
                                 CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE, &out)) {
                static const char kHex[] = "0123456789abcdef";
                std::wstring enc = L"dpapi:";
                enc.reserve(6 + out.cbData * 2);
                for (DWORD i = 0; i < out.cbData; ++i) {
                    enc.push_back(static_cast<wchar_t>(kHex[(out.pbData[i] >> 4) & 0xF]));
                    enc.push_back(static_cast<wchar_t>(kHex[out.pbData[i] & 0xF]));
                }
                LocalFree(out.pbData);
                WriteRegStr(modeKey, L"ServerAuthToken", enc);
            }
        }
        RegCloseKey(modeKey);
    }

    if (opts.operatingMode == 2) {
        EnsureServerConfigForInstaller(opts.serverPort, opts.serverAuthMode,
                                       opts.portExplicit, opts.authExplicit);
    }

    std::wstring svcExe = dir + L"\\" + SVC_EXE_NAME;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (scm) {
        if (opts.operatingMode == 1 || opts.operatingMode == 2) {
            std::wstring svcCmd = L"\"" + svcExe + L"\"";
            SC_HANDLE svc = OpenServiceW(scm, SVC_NAME, SERVICE_ALL_ACCESS);
            if (!svc) {
                svc = CreateServiceW(scm, SVC_NAME, SVC_DISPLAY_NAME, SERVICE_ALL_ACCESS,
                                     SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                     SERVICE_ERROR_NORMAL, svcCmd.c_str(),
                                     nullptr, nullptr, nullptr, nullptr, nullptr);
            } else {
                ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                     SERVICE_ERROR_NORMAL, svcCmd.c_str(),
                                     nullptr, nullptr, nullptr, nullptr, nullptr, SVC_DISPLAY_NAME);
            }
            if (svc) {
                StartServiceW(svc, 0, nullptr);
                CloseServiceHandle(svc);
            }
        } else {
            SC_HANDLE svc = OpenServiceW(scm, SVC_NAME, SERVICE_CHANGE_CONFIG);
            if (svc) {
                ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DEMAND_START,
                                     SERVICE_NO_CHANGE, nullptr, nullptr, nullptr,
                                     nullptr, nullptr, nullptr, nullptr);
                CloseServiceHandle(svc);
            }
        }
        CloseServiceHandle(scm);
    }

    HKEY runKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_RUN_KEY, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE | KEY_WOW64_64KEY, nullptr, &runKey, nullptr) == ERROR_SUCCESS) {
        if (opts.addStartup && !(opts.operatingMode == 2 && opts.serverHeadless)) {
            std::wstring runCmd = L"\"" + appExe + L"\"";
            if (opts.operatingMode == 2) {
                runCmd += L" --server-ui";
            }
            WriteRegStr(runKey, REG_RUN_VALUE, runCmd);
        } else {
            RegDeleteValueW(runKey, REG_RUN_VALUE);
        }
        RegCloseKey(runKey);
    }

    if (opts.addShortcut) {
        PWSTR commonPrograms = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_CommonPrograms, 0, nullptr, &commonPrograms)) &&
            commonPrograms) {
            std::wstring menuDir = std::wstring(commonPrograms) + L"\\" + STARTMENU_SUBDIR;
            SHCreateDirectoryExW(nullptr, menuDir.c_str(), nullptr);
            CreateShortcutFile(menuDir + L"\\" + SHORTCUT_NAME, appExe, dir,
                               L"SyncCrest - Desktop & tray sync status indicator for Windows Offline Files");
            CreateShortcutFile(menuDir + L"\\" + UNINSTALL_SHORTCUT_NAME, uninstExe, dir,
                               L"Uninstall SyncCrest");
            CoTaskMemFree(commonPrograms);
        }
    }

    HKEY uninstKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_UNINSTALL_KEY, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE | KEY_WOW64_64KEY, nullptr, &uninstKey, nullptr) == ERROR_SUCCESS) {
        SYSTEMTIME st{};
        GetLocalTime(&st);
        wchar_t dateStr[16]{};
        _snwprintf_s(dateStr, ARRAYSIZE(dateStr), _TRUNCATE, L"%04d%02d%02d",
                     st.wYear, st.wMonth, st.wDay);
        DWORD estKb = (appBytes + svcBytes + uninstBytes + 1023u) / 1024u;

        WriteRegStr(uninstKey, L"DisplayName", APP_NAME);
        WriteRegStr(uninstKey, L"DisplayVersion", APP_VERSION_STR);
        WriteRegStr(uninstKey, L"Publisher", APP_PUBLISHER);
        WriteRegStr(uninstKey, L"URLInfoAbout", APP_REPO_URL);
        WriteRegStr(uninstKey, L"DisplayIcon", appExe + L",0");
        WriteRegStr(uninstKey, L"InstallLocation", dir);
        WriteRegStr(uninstKey, L"UninstallString", L"\"" + uninstExe + L"\"");
        WriteRegStr(uninstKey, L"QuietUninstallString", L"\"" + uninstExe + L"\" /S");
        WriteRegStr(uninstKey, L"InstallDate", dateStr);
        WriteRegStr(uninstKey, L"Comments",
                    L"Lightweight desktop & system tray sync arc indicator for Windows Offline Files (CSC).");
        WriteRegDword(uninstKey, L"EstimatedSize", estKb);
        WriteRegDword(uninstKey, L"VersionMajor", APP_VERSION_MAJOR);
        WriteRegDword(uninstKey, L"VersionMinor", APP_VERSION_MINOR);
        WriteRegDword(uninstKey, L"NoModify", 1);
        WriteRegDword(uninstKey, L"NoRepair", 1);
        RegCloseKey(uninstKey);
    }

    SetProgressStep(progressHwnd, 90, L"Launching SyncCrest...");
    if (opts.launchAfter && !(opts.operatingMode == 2 && opts.serverHeadless)) {
        if (opts.operatingMode == 1 && !opts.silent) {
            LaunchDeElevatedAsInteractiveUser(appExe, dir, L"--setup-wizard");
        } else if (opts.operatingMode == 2) {
            LaunchDeElevatedAsInteractiveUser(appExe, dir, L"--server-ui");
        } else {
            LaunchDeElevatedAsInteractiveUser(appExe, dir);
        }
    }

    SetProgressStep(progressHwnd, 100, L"Installation complete.");
    res.success = true;
    return res;
}

void PaintHeaderBanner(HWND hwnd, HDC hdc) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return;

    UINT d = g_inst.dpi;
    float s = static_cast<float>(d) / 96.0f;

    Gdiplus::Bitmap bmp(w, h, PixelFormat32bppARGB);
    Gdiplus::Graphics g(&bmp);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

    // Dark obsidian gradient header matching SyncCrest dark aesthetic
    Gdiplus::LinearGradientBrush bgBrush(
        Gdiplus::Point(0, 0), Gdiplus::Point(w, h),
        Gdiplus::Color(255, 17, 22, 31), Gdiplus::Color(255, 28, 36, 51));
    g.FillRectangle(&bgBrush, 0, 0, w, h);

    // Subtle tri-accent bottom rule
    Gdiplus::Pen accentPen(Gdiplus::Color(230, 34, 197, 94), (std::max)(2.0f, 2.0f * s));
    g.DrawLine(&accentPen, 0.0f, static_cast<float>(h - 1), static_cast<float>(w),
               static_cast<float>(h - 1));

    // Logo 2 Tri-State Sync Crest emblem on left
    float badgePad = 12.0f * s;
    float badgeSz = static_cast<float>(h) - badgePad * 2.0f;
    Gdiplus::RectF arcRect(badgePad + 4.0f * s, badgePad + 7.0f * s,
                           badgeSz - 8.0f * s, badgeSz - 8.0f * s);

    float arcThick = 5.4f * s;
    Gdiplus::Pen yellowPen(Gdiplus::Color(255, 241, 196, 15), arcThick);
    yellowPen.SetStartCap(Gdiplus::LineCapRound);
    g.DrawArc(&yellowPen, arcRect, 162.0f, 62.0f);

    Gdiplus::Pen greenPen(Gdiplus::Color(255, 34, 197, 94), arcThick);
    g.DrawArc(&greenPen, arcRect, 232.0f, 76.0f);

    Gdiplus::Pen redPen(Gdiplus::Color(255, 231, 76, 60), arcThick);
    redPen.SetEndCap(Gdiplus::LineCapRound);
    g.DrawArc(&redPen, arcRect, 316.0f, 62.0f);

    // Center mini dot under arch
    float cx = arcRect.X + arcRect.Width * 0.5f;
    float cy = arcRect.Y + arcRect.Height * 0.55f;
    Gdiplus::SolidBrush dotBrush(Gdiplus::Color(245, 248, 250, 252));
    g.FillEllipse(&dotBrush, cx - 3.5f * s, cy - 3.5f * s, 7.0f * s, 7.0f * s);

    // Title & subtitle
    Gdiplus::FontFamily fam(L"Segoe UI");
    Gdiplus::Font titleFont(&fam, 17.5f * s, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
    Gdiplus::Font subFont(&fam, 11.5f * s, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
    Gdiplus::SolidBrush whiteBrush(Gdiplus::Color(255, 248, 250, 252));
    Gdiplus::SolidBrush mutedBrush(Gdiplus::Color(225, 168, 182, 204));

    float textX = badgePad + badgeSz + 12.0f * s;
    g.DrawString(L"SyncCrest Setup", -1, &titleFont,
                 Gdiplus::PointF(textX, 13.0f * s), &whiteBrush);
    std::wstring bannerSub =
        std::wstring(L"Version ") + APP_VERSION_STR +
        L"  \u2022  Windows Offline Files Indicator  \u2022  GPL-3.0";
    g.DrawString(bannerSub.c_str(), -1, &subFont,
                 Gdiplus::PointF(textX, 39.0f * s), &mutedBrush);

    Gdiplus::Graphics out(hdc);
    out.DrawImage(&bmp, 0, 0);
}

LRESULT CALLBACK BannerProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);
        PaintHeaderBanner(hwnd, hdc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_ERASEBKGND) {
        return 1;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

std::wstring BuildPreflightSummary() {
    std::wstring s;
    s += L"• Runtime Dependencies: Native Win32 x64 (none required) — Ready\r\n";
    s += L"• WMI Service (Winmgmt): ";
    s += g_inst.wmiSvc.running ? L"Running\r\n" : L"Stopped (will start automatically)\r\n";
    s += L"• Windows Offline Files (CSC): ";
    if (g_inst.csc.enabled && g_inst.csc.active) {
        s += L"Enabled & Active";
    } else if (g_inst.csc.enabled) {
        s += L"Enabled (reboot required to activate)";
    } else if (g_inst.csc.apiAvailable) {
        s += L"Disabled (installer can enable)";
    } else {
        s += L"Not available on this Windows SKU";
    }
    return s;
}

void BrowseForInstallDir(HWND parent) {
    BROWSEINFOW bi{};
    bi.hwndOwner = parent;
    bi.lpszTitle = L"Select installation folder for SyncCrest:";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (pidl) {
        wchar_t path[MAX_PATH]{};
        if (SHGetPathFromIDListW(pidl, path)) {
            std::wstring chosen = TrimTrailingSlash(path);
            if (_wcsicmp(PathFindFileNameW(chosen.c_str()), INSTALL_SUBDIR) != 0) {
                chosen += L"\\";
                chosen += INSTALL_SUBDIR;
            }
            SetDlgItemTextW(parent, IDC_ED_INSTALL_DIR, chosen.c_str());
        }
        CoTaskMemFree(pidl);
    }
}

LRESULT CALLBACK InstallerWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            HINSTANCE inst = GetModuleHandleW(nullptr);
            g_inst.dpi = GetWindowDpiSafe(hwnd);
            UINT d = g_inst.dpi;

            g_inst.uiFont = CreateFontW(-MulDiv(9, static_cast<int>(d), 72), 0, 0, 0, FW_NORMAL,
                                        FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                        CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                        DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            g_inst.boldFont = CreateFontW(-MulDiv(9, static_cast<int>(d), 72), 0, 0, 0, FW_SEMIBOLD,
                                          FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                          CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                          DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            auto applyFont = [&](HWND h, HFONT f) {
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
            };

            RECT client{};
            GetClientRect(hwnd, &client);
            int clientW = client.right - client.left;

            CreateWindowExW(0, L"SyncCrest_InstallBanner", nullptr,
                            WS_CHILD | WS_VISIBLE,
                            0, 0, clientW, S(74, d), hwnd,
                            reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BANNER)), inst, nullptr);

            HWND grpPre = CreateWindowExW(0, L"BUTTON", L"System Readiness Check",
                                          WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                          S(16, d), S(86, d), S(456, d), S(82, d), hwnd,
                                          nullptr, inst, nullptr);
            applyFont(grpPre, g_inst.boldFont);

            HWND lblPre = CreateWindowExW(0, L"STATIC", BuildPreflightSummary().c_str(),
                                          WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                                          S(28, d), S(106, d), S(432, d), S(56, d), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_PREFLIGHT)),
                                          inst, nullptr);
            applyFont(lblPre, g_inst.uiFont);

            HWND grpDir = CreateWindowExW(0, L"BUTTON", L"Destination Folder",
                                          WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                          S(16, d), S(176, d), S(456, d), S(62, d), hwnd,
                                          nullptr, inst, nullptr);
            applyFont(grpDir, g_inst.boldFont);

            HWND edDir = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", g_inst.opts.installDir.c_str(),
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                         S(28, d), S(200, d), S(340, d), S(24, d), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_ED_INSTALL_DIR)),
                                         inst, nullptr);
            applyFont(edDir, g_inst.uiFont);

            HWND btnBrowse = CreateWindowExW(0, L"BUTTON", L"Browse...",
                                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                             S(376, d), S(199, d), S(84, d), S(26, d), hwnd,
                                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_BROWSE)),
                                             inst, nullptr);
            applyFont(btnBrowse, g_inst.uiFont);

            HWND grpMode = CreateWindowExW(0, L"BUTTON", L"Install Role / Mode",
                                           WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                           S(16, d), S(246, d), S(456, d), S(88, d), hwnd,
                                           nullptr, inst, nullptr);
            applyFont(grpMode, g_inst.boldFont);

            HWND cbMode = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                          WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
                                          S(28, d), S(268, d), S(432, d), S(120, d), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_CB_MODE)),
                                          inst, nullptr);
            applyFont(cbMode, g_inst.uiFont);
            SendMessageW(cbMode, CB_ADDSTRING, 0,
                         reinterpret_cast<LPARAM>(L"Standard Client (Offline Files / CSC — Default)"));
            SendMessageW(cbMode, CB_ADDSTRING, 0,
                         reinterpret_cast<LPARAM>(L"Enhanced Client (SyncCrest Server Sync)"));
            SendMessageW(cbMode, CB_ADDSTRING, 0,
                         reinterpret_cast<LPARAM>(L"SyncCrest Server (Indexer + Streaming Host)"));
            SendMessageW(cbMode, CB_SETCURSEL, g_inst.opts.operatingMode, 0);

            HWND edSrv = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", g_inst.opts.serverHost.c_str(),
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                         S(28, d), S(298, d), S(220, d), S(24, d), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_ED_SERVER_HOST)),
                                         inst, nullptr);
            applyFont(edSrv, g_inst.uiFont);
            SendMessageW(edSrv, EM_SETCUEBANNER, TRUE,
                         reinterpret_cast<LPARAM>(L"Server host (optional)"));
            EnableWindow(edSrv, g_inst.opts.operatingMode == 1);

            HWND chkHeadless = CreateWindowExW(0, L"BUTTON", L"Headless / Backend Only",
                                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                               S(260, d), S(300, d), S(200, d), S(22, d), hwnd,
                                               reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_CHK_HEADLESS)),
                                               inst, nullptr);
            applyFont(chkHeadless, g_inst.uiFont);
            SendMessageW(chkHeadless, BM_SETCHECK,
                         g_inst.opts.serverHeadless ? BST_CHECKED : BST_UNCHECKED, 0);
            EnableWindow(chkHeadless, g_inst.opts.operatingMode == 2);

            HWND grpOpts = CreateWindowExW(0, L"BUTTON", L"Installation Options",
                                           WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                           S(16, d), S(342, d), S(456, d), S(116, d), hwnd,
                                           nullptr, inst, nullptr);
            applyFont(grpOpts, g_inst.boldFont);

            auto addChk = [&](LPCWSTR txt, int id, int y, bool checked, bool enabled = true) {
                HWND h = CreateWindowExW(0, L"BUTTON", txt,
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                         S(28, d), S(y, d), S(432, d), S(22, d), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
                applyFont(h, g_inst.uiFont);
                SendMessageW(h, BM_SETCHECK, checked ? BST_CHECKED : BST_UNCHECKED, 0);
                EnableWindow(h, enabled);
                return h;
            };

            addChk(L"Start automatically for all users at Windows logon", IDC_CHK_STARTUP, 364,
                   g_inst.opts.addStartup);
            addChk(L"Create Start Menu shortcuts (All Users)", IDC_CHK_SHORTCUT, 387,
                   g_inst.opts.addShortcut);

            if (g_inst.csc.enabled) {
                addChk(L"Windows Offline Files (CSC) is already enabled", IDC_CHK_ENABLE_CSC, 410,
                       true, false);
            } else {
                addChk(L"Enable Windows Offline Files (CSC) automatically if disabled",
                       IDC_CHK_ENABLE_CSC, 410, g_inst.opts.enableCscIfDisabled,
                       g_inst.csc.apiAvailable && g_inst.opts.operatingMode == 0);
            }

            addChk(L"Launch SyncCrest when setup finishes", IDC_CHK_LAUNCH,
                   433, g_inst.opts.launchAfter);

            HWND lblProg = CreateWindowExW(0, L"STATIC", L"Ready to install.",
                                           WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                                           S(18, d), S(468, d), S(452, d), S(18, d), hwnd,
                                           reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_PROGRESS)),
                                           inst, nullptr);
            applyFont(lblProg, g_inst.uiFont);

            HWND prog = CreateWindowExW(0, PROGRESS_CLASSW, nullptr,
                                        WS_CHILD | WS_VISIBLE,
                                        S(16, d), S(489, d), S(456, d), S(16, d), hwnd,
                                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROGRESS)),
                                        inst, nullptr);
            SendMessageW(prog, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

            HWND btnInstall = CreateWindowExW(0, L"BUTTON", L"Install",
                                              WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                              S(284, d), S(518, d), S(90, d), S(28, d), hwnd,
                                              reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_INSTALL)),
                                              inst, nullptr);
            applyFont(btnInstall, g_inst.uiFont);

            HWND btnCancel = CreateWindowExW(0, L"BUTTON", L"Cancel",
                                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                             S(382, d), S(518, d), S(90, d), S(28, d), hwnd,
                                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_CANCEL)),
                                             inst, nullptr);
            applyFont(btnCancel, g_inst.uiFont);
            SetFocus(btnInstall);
            ApplyDialogDarkTheme(hwnd, g_inst.theme);
            return 0;
        }

        case DM_GETDEFID:
            return MAKELRESULT(IDC_BTN_INSTALL, DC_HASDEFID);

        case WM_ERASEBKGND: {
            if (HandleThemeEraseBkgnd(hwnd, reinterpret_cast<HDC>(wParam), g_inst.theme)) {
                return 1;
            }
            break;
        }

        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            LRESULT res = 0;
            if (HandleThemeCtlColor(msg, reinterpret_cast<HDC>(wParam),
                                    reinterpret_cast<HWND>(lParam), g_inst.theme, res)) {
                return res;
            }
            break;
        }

        case WM_SETTINGCHANGE: {
            if (lParam && _wcsicmp(reinterpret_cast<LPCWSTR>(lParam), L"ImmersiveColorSet") == 0) {
                RefreshDarkModeMenuThemes();
                ApplyDialogDarkTheme(hwnd, g_inst.theme);
            }
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_BTN_BROWSE) {
                BrowseForInstallDir(hwnd);
                return 0;
            }
            if (id == IDC_BTN_CANCEL || id == IDCANCEL) {
                if (!g_inst.installing) {
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            if (id == IDC_CB_MODE && HIWORD(wParam) == CBN_SELCHANGE) {
                int sel = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_CB_MODE, CB_GETCURSEL, 0, 0));
                EnableWindow(GetDlgItem(hwnd, IDC_ED_SERVER_HOST), sel == 1);
                EnableWindow(GetDlgItem(hwnd, IDC_CHK_HEADLESS), sel == 2);
                if (!g_inst.csc.enabled) {
                    EnableWindow(GetDlgItem(hwnd, IDC_CHK_ENABLE_CSC), g_inst.csc.apiAvailable && sel == 0);
                }
                return 0;
            }
            if (id == IDC_BTN_INSTALL && !g_inst.installing) {
                wchar_t dirBuf[MAX_PATH * 2]{};
                GetDlgItemTextW(hwnd, IDC_ED_INSTALL_DIR, dirBuf, ARRAYSIZE(dirBuf));
                g_inst.opts.installDir = dirBuf;
                int selMode = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_CB_MODE, CB_GETCURSEL, 0, 0));
                if (selMode >= 0 && selMode <= 2) g_inst.opts.operatingMode = selMode;
                g_inst.opts.serverHeadless = (IsDlgButtonChecked(hwnd, IDC_CHK_HEADLESS) == BST_CHECKED);
                wchar_t srvBuf[256]{};
                GetDlgItemTextW(hwnd, IDC_ED_SERVER_HOST, srvBuf, ARRAYSIZE(srvBuf));
                if (srvBuf[0] != L'\0') {
                    std::wstring sv = srvBuf;
                    size_t col = sv.rfind(L':');
                    if (col != std::wstring::npos && col > 0 && col + 1 < sv.size()) {
                        g_inst.opts.serverHost = sv.substr(0, col);
                        int p = _wtoi(sv.substr(col + 1).c_str());
                        if (p >= 1 && p <= 65535) g_inst.opts.serverPort = p;
                    } else {
                        g_inst.opts.serverHost = sv;
                    }
                }
                g_inst.opts.addStartup = (IsDlgButtonChecked(hwnd, IDC_CHK_STARTUP) == BST_CHECKED);
                g_inst.opts.addShortcut = (IsDlgButtonChecked(hwnd, IDC_CHK_SHORTCUT) == BST_CHECKED);
                g_inst.opts.enableCscIfDisabled =
                    !g_inst.csc.enabled && g_inst.opts.operatingMode == 0 &&
                    (IsDlgButtonChecked(hwnd, IDC_CHK_ENABLE_CSC) == BST_CHECKED);
                g_inst.opts.launchAfter = (IsDlgButtonChecked(hwnd, IDC_CHK_LAUNCH) == BST_CHECKED);

                g_inst.installing = true;
                EnableWindow(GetDlgItem(hwnd, IDC_BTN_INSTALL), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_BTN_CANCEL), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_ED_INSTALL_DIR), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_BTN_BROWSE), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_CB_MODE), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_ED_SERVER_HOST), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_CHK_HEADLESS), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_CHK_STARTUP), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_CHK_SHORTCUT), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_CHK_ENABLE_CSC), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_CHK_LAUNCH), FALSE);

                InstallResult res = RunInstallation(g_inst.opts, hwnd);
                g_inst.installing = false;

                if (!res.success) {
                    MessageBoxW(hwnd, res.errorMsg.c_str(), L"Installation Failed",
                                MB_OK | MB_ICONERROR);
                    EnableWindow(GetDlgItem(hwnd, IDC_BTN_INSTALL), TRUE);
                    EnableWindow(GetDlgItem(hwnd, IDC_BTN_CANCEL), TRUE);
                    EnableWindow(GetDlgItem(hwnd, IDC_ED_INSTALL_DIR), TRUE);
                    EnableWindow(GetDlgItem(hwnd, IDC_BTN_BROWSE), TRUE);
                    EnableWindow(GetDlgItem(hwnd, IDC_CB_MODE), TRUE);
                    EnableWindow(GetDlgItem(hwnd, IDC_ED_SERVER_HOST), g_inst.opts.operatingMode == 1);
                    EnableWindow(GetDlgItem(hwnd, IDC_CHK_HEADLESS), g_inst.opts.operatingMode == 2);
                    EnableWindow(GetDlgItem(hwnd, IDC_CHK_STARTUP), TRUE);
                    EnableWindow(GetDlgItem(hwnd, IDC_CHK_SHORTCUT), TRUE);
                    EnableWindow(GetDlgItem(hwnd, IDC_CHK_ENABLE_CSC),
                                 !g_inst.csc.enabled && g_inst.csc.apiAvailable &&
                                     g_inst.opts.operatingMode == 0);
                    EnableWindow(GetDlgItem(hwnd, IDC_CHK_LAUNCH), TRUE);
                    return 0;
                }

                std::wstring doneMsg =
                    std::wstring(L"SyncCrest v") + APP_VERSION_STR +
                    L" was installed successfully.\n\n"
                    L"Click the desktop or system tray sync arc to inspect pending uploads or conflicts, "
                    L"or right-click to trigger a manual sync, pause sync, or customize settings.";
                if (res.rebootRequired) {
                    doneMsg +=
                        L"\n\nNote: Windows Offline Files (CSC) requires a computer restart "
                        L"before it becomes active.";
                }
                MessageBoxW(hwnd, doneMsg.c_str(), L"Setup Complete", MB_OK | MB_ICONINFORMATION);
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }

        case WM_CLOSE:
            if (g_inst.installing) return 0;
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (g_inst.uiFont) DeleteObject(g_inst.uiFont);
            if (g_inst.boldFont) DeleteObject(g_inst.boldFont);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool ParseOnOffValue(LPCWSTR val, bool &out) {
    if (!val) return false;
    if (_wcsicmp(val, L"ON") == 0 || _wcsicmp(val, L"1") == 0 || _wcsicmp(val, L"TRUE") == 0 ||
        _wcsicmp(val, L"YES") == 0) {
        out = true;
        return true;
    }
    if (_wcsicmp(val, L"OFF") == 0 || _wcsicmp(val, L"0") == 0 || _wcsicmp(val, L"FALSE") == 0 ||
        _wcsicmp(val, L"NO") == 0) {
        out = false;
        return true;
    }
    return false;
}

void ParseInstallerArgs(InstallOptions &opts) {
    opts.installDir = GetDefaultInstallDir();
    LoadExistingInstallDefaults(opts);

    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return;

    for (int i = 1; i < argc; ++i) {
        LPCWSTR a = argv[i];
        if (_wcsicmp(a, L"/S") == 0 || _wcsicmp(a, L"/SILENT") == 0 ||
            _wcsicmp(a, L"/VERYSILENT") == 0) {
            opts.silent = true;
        } else if (_wcsicmp(a, L"/NOSTARTUP") == 0) {
            opts.addStartup = false;
        } else if (_wcsicmp(a, L"/NOSHORTCUT") == 0) {
            opts.addShortcut = false;
        } else if (_wcsicmp(a, L"/NORUN") == 0 || _wcsicmp(a, L"/NOLAUNCH") == 0) {
            opts.launchAfter = false;
        } else if (_wcsicmp(a, L"/NOCSC") == 0 || _wcsicmp(a, L"/NOENABLECSC") == 0) {
            opts.enableCscIfDisabled = false;
        } else if (_wcsnicmp(a, L"/DIR=", 5) == 0 && a[5] != L'\0') {
            opts.installDir = a + 5;
        } else if (_wcsnicmp(a, L"/DISPLAY=", 9) == 0) {
            LPCWSTR v = a + 9;
            if (_wcsicmp(v, L"BOTH") == 0) opts.displayMode = {true, 0};
            else if (_wcsicmp(v, L"DESKTOP") == 0) opts.displayMode = {true, 1};
            else if (_wcsicmp(v, L"TRAY") == 0) opts.displayMode = {true, 2};
        } else if (_wcsnicmp(a, L"/BG=", 4) == 0) {
            LPCWSTR v = a + 4;
            if (_wcsicmp(v, L"AUTO") == 0) opts.bgStyle = {true, 0};
            else if (_wcsicmp(v, L"NONE") == 0) opts.bgStyle = {true, 1};
            else if (_wcsicmp(v, L"DARK") == 0) opts.bgStyle = {true, 2};
            else if (_wcsicmp(v, L"LIGHT") == 0) opts.bgStyle = {true, 3};
        } else if (_wcsnicmp(a, L"/OPACITY=", 9) == 0) {
            int val = _wtoi(a + 9);
            opts.bgOpacity = {true, (std::max)(0, (std::min)(100, val))};
        } else if (_wcsnicmp(a, L"/SCALE=", 7) == 0) {
            int val = _wtoi(a + 7);
            opts.scalePercent = {true, (std::max)(50, (std::min)(250, val))};
        } else if (_wcsicmp(a, L"/LOCK") == 0) {
            opts.lockPosition = {true, true};
        } else if (_wcsicmp(a, L"/UNLOCK") == 0) {
            opts.lockPosition = {true, false};
        } else if (_wcsicmp(a, L"/USERPREFS") == 0) {
            opts.writeUserPrefs = true;
        } else if (_wcsnicmp(a, L"/SHUTDOWNGUARD=", 15) == 0) {
            bool b = true;
            if (ParseOnOffValue(a + 15, b)) opts.shutdownGuard = {true, b};
        } else if (_wcsnicmp(a, L"/NOTIFICATIONS=", 15) == 0) {
            bool b = true;
            if (ParseOnOffValue(a + 15, b)) opts.showNotifications = {true, b};
        } else if (_wcsnicmp(a, L"/SHOWSPEED=", 11) == 0) {
            bool b = false;
            if (ParseOnOffValue(a + 11, b)) opts.showTransferSpeed = {true, b};
        } else if (_wcsnicmp(a, L"/SHOWETA=", 9) == 0) {
            bool b = false;
            if (ParseOnOffValue(a + 9, b)) opts.showTransferEta = {true, b};
        } else if (_wcsnicmp(a, L"/PATH=", 6) == 0) {
            opts.monitoredPath = {true, std::wstring(a + 6)};
        } else if (_wcsnicmp(a, L"/POLL=", 6) == 0) {
            int val = _wtoi(a + 6);
            opts.pollSeconds = {true, (std::max)(2, (std::min)(60, val))};
        } else if (_wcsnicmp(a, L"/CONFLICT=", 10) == 0) {
            LPCWSTR v = a + 10;
            if (_wcsicmp(v, L"LOG") == 0) opts.conflictPolicy = {true, 0};
            else if (_wcsicmp(v, L"LATEST") == 0) opts.conflictPolicy = {true, 1};
            else if (_wcsicmp(v, L"LOCAL") == 0) opts.conflictPolicy = {true, 2};
            else if (_wcsicmp(v, L"REMOTE") == 0) opts.conflictPolicy = {true, 3};
            else if (_wcsicmp(v, L"KEEPALL") == 0) opts.conflictPolicy = {true, 4};
        } else if (_wcsnicmp(a, L"/INSTANT-UPLOAD=", 16) == 0) {
            bool b = true;
            if (ParseOnOffValue(a + 16, b)) opts.instantUploadOnEdit = {true, b};
        } else if (_wcsnicmp(a, L"/UPLOAD-DEBOUNCE=", 17) == 0) {
            int val = _wtoi(a + 17);
            if (val >= 1) opts.uploadDebounceSeconds = {true, (std::max)(1, (std::min)(30, val))};
        } else if (_wcsnicmp(a, L"/SYNC-CENTER-MANUAL=", 20) == 0) {
            bool b = true;
            if (ParseOnOffValue(a + 20, b)) opts.useSyncCenterForManualSync = {true, b};
        } else if (_wcsnicmp(a, L"/CSC-SLOWLINK=", 14) == 0) {
            LPCWSTR v = a + 14;
            if (_wcsicmp(v, L"DEFAULT") == 0) {
                opts.cscSlowLinkMode = {true, SLOWLINK_DEFAULT};
            } else if (_wcsicmp(v, L"ALWAYS-OFFLINE") == 0) {
                opts.cscSlowLinkMode = {true, SLOWLINK_ALWAYS_OFFLINE};
            } else if (_wcsicmp(v, L"DISABLED") == 0) {
                opts.cscSlowLinkMode = {true, SLOWLINK_DISABLED};
            } else {
                wchar_t *endPtr = nullptr;
                long ms = wcstol(v, &endPtr, 10);
                if (endPtr && *endPtr == L'\0' && ms >= 1 && ms <= 5000) {
                    opts.cscSlowLinkMode = {true, (ms == 1) ? SLOWLINK_ALWAYS_OFFLINE : SLOWLINK_CUSTOM};
                    opts.cscSlowLinkMs = {true, static_cast<int>(ms)};
                }
            }
        } else if (_wcsnicmp(a, L"/CSC-BGSYNC=", 12) == 0) {
            LPCWSTR v = a + 12;
            if (_wcsicmp(v, L"DEFAULT") == 0) {
                opts.cscBgSyncMode = {true, BGSYNC_DEFAULT};
            } else {
                wchar_t *endPtr = nullptr;
                long minVal = wcstol(v, &endPtr, 10);
                if (endPtr && *endPtr == L'\0' && minVal >= 1 && minVal <= 1440) {
                    opts.cscBgSyncMode = {true, BGSYNC_CUSTOM};
                    opts.cscBgSyncMin = {true, static_cast<int>(minVal)};
                }
            }
        } else if (_wcsnicmp(a, L"/CSC-METERED=", 13) == 0) {
            LPCWSTR v = a + 13;
            bool b = false;
            if (_wcsicmp(v, L"ALLOW") == 0 || (ParseOnOffValue(v, b) && b)) {
                opts.cscAllowMetered = {true, true};
            } else if (_wcsicmp(v, L"DEFAULT") == 0 || (ParseOnOffValue(v, b) && !b)) {
                opts.cscAllowMetered = {true, false};
            }
        } else if (_wcsnicmp(a, L"/MODE=", 6) == 0) {
            LPCWSTR v = a + 6;
            if (_wcsicmp(v, L"ENHANCED") == 0) opts.operatingMode = 1;
            else if (_wcsicmp(v, L"SERVER") == 0) opts.operatingMode = 2;
            else opts.operatingMode = 0;
        } else if (_wcsicmp(a, L"/HEADLESS") == 0) {
            opts.serverHeadless = true;
        } else if (_wcsicmp(a, L"/DISABLECSC") == 0) {
            opts.disableCsc = true;
        } else if (_wcsnicmp(a, L"/SERVER=", 8) == 0) {
            std::wstring sv = a + 8;
            size_t colon = sv.rfind(L':');
            if (colon != std::wstring::npos && colon > 0 && colon + 1 < sv.size()) {
                opts.serverHost = sv.substr(0, colon);
                int p = _wtoi(sv.substr(colon + 1).c_str());
                if (p >= 1 && p <= 65535) {
                    opts.serverPort = p;
                    opts.portExplicit = true;
                }
            } else {
                opts.serverHost = sv;
            }
        } else if (_wcsnicmp(a, L"/PORT=", 6) == 0) {
            int p = _wtoi(a + 6);
            if (p >= 1 && p <= 65535) {
                opts.serverPort = p;
                opts.portExplicit = true;
            }
        } else if (_wcsnicmp(a, L"/TOKEN=", 7) == 0) {
            opts.serverToken = a + 7;
        } else if (_wcsnicmp(a, L"/AUTH=", 6) == 0) {
            LPCWSTR v = a + 6;
            if (_wcsicmp(v, L"SSPI") == 0) opts.serverAuthMode = 0;
            else if (_wcsicmp(v, L"TOKEN") == 0) opts.serverAuthMode = 1;
            else opts.serverAuthMode = 2;
            opts.authExplicit = true;
        }
    }
    LocalFree(argv);
}

}  // namespace

}  // namespace synccrest

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    using namespace synccrest;

    HardenProcessDllSearchPath();
    InitDarkModeMenuSupport();

    HRESULT comHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_WIN95_CLASSES | ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&icc);

    Gdiplus::GdiplusStartupInput gdiIn;
    ULONG_PTR gdiToken = 0;
    Gdiplus::GdiplusStartup(&gdiToken, &gdiIn, nullptr);

    ParseInstallerArgs(g_inst.opts);
    g_inst.csc = QueryOfflineFilesStatus();
    g_inst.wmiSvc = QueryServiceStatusInfo(L"Winmgmt");

    if (g_inst.opts.silent) {
        InstallResult res = RunInstallation(g_inst.opts, nullptr);
        if (gdiToken) Gdiplus::GdiplusShutdown(gdiToken);
        if (SUCCEEDED(comHr)) CoUninitialize();
        if (!res.success) return 1;
        return res.rebootRequired ? 3010 : 0;
    }

    WNDCLASSEXW bannerWc{};
    bannerWc.cbSize = sizeof(bannerWc);
    bannerWc.lpfnWndProc = BannerProc;
    bannerWc.hInstance = hInstance;
    bannerWc.lpszClassName = L"SyncCrest_InstallBanner";
    RegisterClassExW(&bannerWc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = InstallerWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = INSTALLER_WND_CLASS;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    if (!RegisterClassExW(&wc)) {
        if (gdiToken) Gdiplus::GdiplusShutdown(gdiToken);
        if (SUCCEEDED(comHr)) CoUninitialize();
        return 1;
    }

    UINT dpi = GetWindowDpiSafe(nullptr);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);

    int cw = S(488, dpi);
    int ch = S(560, dpi);
    RECT rc{0, 0, cw, ch};
    AdjustWindowRectEx(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE, 0);
    int ww = rc.right - rc.left;
    int wh = rc.bottom - rc.top;
    int x = work.left + ((work.right - work.left) - ww) / 2;
    int y = work.top + ((work.bottom - work.top) - wh) / 2;

    std::wstring setupTitle = std::wstring(L"SyncCrest v") + APP_VERSION_STR + L" - Setup";
    HWND hwnd = CreateWindowExW(
        0, INSTALLER_WND_CLASS,
        setupTitle.c_str(),
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
        x, y, ww, wh, nullptr, nullptr, hInstance, nullptr);

    if (!hwnd) {
        if (gdiToken) Gdiplus::GdiplusShutdown(gdiToken);
        if (SUCCEEDED(comHr)) CoUninitialize();
        return 1;
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(hwnd, &msg)) {
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (gdiToken) Gdiplus::GdiplusShutdown(gdiToken);
    if (SUCCEEDED(comHr)) CoUninitialize();
    return 0;
}
