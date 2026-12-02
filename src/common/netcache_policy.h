#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <shellapi.h>
#include <wchar.h>

#include <algorithm>
#include <cwchar>
#include <string>

#include "../app/sync_logic.h"
#include "csc_helper.h"

namespace synccrest {

constexpr wchar_t REG_NETCACHE_POLICY_KEY[] =
    L"SOFTWARE\\Policies\\Microsoft\\Windows\\NetCache";
constexpr wchar_t REG_NETCACHE_SLOWLINK_SUBKEY[] =
    L"SOFTWARE\\Policies\\Microsoft\\Windows\\NetCache\\SlowLinkParams";

enum SlowLinkPolicyMode : int {
    SLOWLINK_DEFAULT = 0,
    SLOWLINK_ALWAYS_OFFLINE = 1,
    SLOWLINK_CUSTOM = 2,
    SLOWLINK_DISABLED = 3
};

enum BgSyncPolicyMode : int {
    BGSYNC_DEFAULT = 0,
    BGSYNC_CUSTOM = 1
};

struct NetCachePolicyState {
    int slowLinkMode = SLOWLINK_DEFAULT;
    int slowLinkLatencyMs = 150;  // Used when slowLinkMode == SLOWLINK_CUSTOM (1..5000)
    int bgSyncMode = BGSYNC_DEFAULT;
    int bgSyncIntervalMin = 5;    // Used when bgSyncMode == BGSYNC_CUSTOM (1..1440)
    bool allowMeteredSync = false;

    void Clamp() {
        slowLinkMode = (std::max)(static_cast<int>(SLOWLINK_DEFAULT),
                                  (std::min)(static_cast<int>(SLOWLINK_DISABLED), slowLinkMode));
        slowLinkLatencyMs = (std::max)(1, (std::min)(5000, slowLinkLatencyMs));
        bgSyncMode = (std::max)(static_cast<int>(BGSYNC_DEFAULT),
                                (std::min)(static_cast<int>(BGSYNC_CUSTOM), bgSyncMode));
        bgSyncIntervalMin = (std::max)(1, (std::min)(1440, bgSyncIntervalMin));
    }

    bool operator==(const NetCachePolicyState &o) const {
        if (slowLinkMode != o.slowLinkMode) return false;
        if (slowLinkMode == SLOWLINK_CUSTOM && slowLinkLatencyMs != o.slowLinkLatencyMs) {
            return false;
        }
        if (bgSyncMode != o.bgSyncMode) return false;
        if (bgSyncMode == BGSYNC_CUSTOM && bgSyncIntervalMin != o.bgSyncIntervalMin) {
            return false;
        }
        return allowMeteredSync == o.allowMeteredSync;
    }

    bool operator!=(const NetCachePolicyState &o) const { return !(*this == o); }
};

namespace detail_netcache {

inline bool ReadPolicyDword(HKEY hKey, LPCWSTR name, DWORD &outVal) {
    DWORD type = 0;
    DWORD data = 0;
    DWORD size = sizeof(data);
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&data), &size) ==
            ERROR_SUCCESS &&
        type == REG_DWORD) {
        outVal = data;
        return true;
    }
    return false;
}

inline bool ReadPolicyString(HKEY hKey, LPCWSTR name, std::wstring &outVal) {
    DWORD type = 0;
    DWORD size = 0;
    if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || size < sizeof(wchar_t)) {
        return false;
    }
    std::wstring buf(size / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&buf[0]), &size) ==
        ERROR_SUCCESS) {
        size_t nul = buf.find(L'\0');
        if (nul != std::wstring::npos) {
            buf.resize(nul);
        }
        outVal = buf;
        return true;
    }
    return false;
}

inline DWORD WritePolicyDword(HKEY hKey, LPCWSTR name, DWORD val) {
    return static_cast<DWORD>(RegSetValueExW(
        hKey, name, 0, REG_DWORD, reinterpret_cast<const BYTE *>(&val), sizeof(val)));
}

inline DWORD WritePolicyString(HKEY hKey, LPCWSTR name, const std::wstring &val) {
    DWORD bytes = static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t));
    return static_cast<DWORD>(RegSetValueExW(
        hKey, name, 0, REG_SZ, reinterpret_cast<const BYTE *>(val.c_str()), bytes));
}

inline DWORD DeletePolicyValueIgnoreMissing(HKEY hKey, LPCWSTR name) {
    LSTATUS rc = RegDeleteValueW(hKey, name);
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) {
        return ERROR_SUCCESS;
    }
    return static_cast<DWORD>(rc);
}

inline void NotifySystemPolicyChanged() {
    HMODULE userenv = LoadSystemLibrary(L"userenv.dll");
    if (userenv) {
        typedef BOOL(WINAPI *PFN_RefreshPolicyEx)(BOOL, DWORD);
        PFN_RefreshPolicyEx pRefresh = nullptr;
        if (ResolveProc(userenv, "RefreshPolicyEx", pRefresh) && pRefresh) {
            pRefresh(TRUE, 0);
        }
        FreeLibrary(userenv);
    }
    SendNotifyMessageW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
                       reinterpret_cast<LPARAM>(L"Policy"));
}

inline bool ParseStrictIntRange(LPCWSTR text, int minVal, int maxVal, int &outVal) {
    if (!text || text[0] == L'\0') {
        return false;
    }
    wchar_t *endPtr = nullptr;
    long v = wcstol(text, &endPtr, 10);
    if (!endPtr || *endPtr != L'\0' || v < minVal || v > maxVal) {
        return false;
    }
    outVal = static_cast<int>(v);
    return true;
}

}  // namespace detail_netcache

inline bool IsProcessElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        return false;
    }
    TOKEN_ELEVATION elev{};
    DWORD retLen = 0;
    BOOL ok = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &retLen);
    CloseHandle(tok);
    return (ok != FALSE && elev.TokenIsElevated != 0);
}

inline NetCachePolicyState ReadNetCachePolicy() {
    NetCachePolicyState s;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_NETCACHE_POLICY_KEY, 0,
                      KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        s.Clamp();
        return s;
    }

    DWORD slowEnabled = 0;
    if (detail_netcache::ReadPolicyDword(hKey, L"SlowLinkEnabled", slowEnabled)) {
        if (slowEnabled == 0) {
            s.slowLinkMode = SLOWLINK_DISABLED;
        } else {
            HKEY hParams = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_NETCACHE_SLOWLINK_SUBKEY, 0,
                              KEY_READ | KEY_WOW64_64KEY, &hParams) == ERROR_SUCCESS) {
                std::wstring wildcardVal;
                if (detail_netcache::ReadPolicyString(hParams, L"*", wildcardVal)) {
                    int latMs = 0;
                    if (ParseSlowLinkLatencyMs(wildcardVal, latMs)) {
                        if (latMs == 1) {
                            s.slowLinkMode = SLOWLINK_ALWAYS_OFFLINE;
                        } else {
                            s.slowLinkMode = SLOWLINK_CUSTOM;
                            s.slowLinkLatencyMs = (std::max)(1, (std::min)(5000, latMs));
                        }
                    }
                }
                RegCloseKey(hParams);
            }
        }
    }

    DWORD bgEnabled = 0;
    DWORD bgPeriod = 0;
    if (detail_netcache::ReadPolicyDword(hKey, L"BackgroundSyncEnabled", bgEnabled) &&
        bgEnabled == 1 &&
        detail_netcache::ReadPolicyDword(hKey, L"BackgroundSyncPeriodMin", bgPeriod) &&
        bgPeriod >= 1 && bgPeriod <= 1440) {
        s.bgSyncMode = BGSYNC_CUSTOM;
        s.bgSyncIntervalMin = static_cast<int>(bgPeriod);
    }

    DWORD costed = 0;
    if (detail_netcache::ReadPolicyDword(hKey, L"SyncEnabledForCostedNetwork", costed)) {
        s.allowMeteredSync = (costed != 0);
    }

    RegCloseKey(hKey);
    s.Clamp();
    return s;
}

inline bool ApplyNetCachePolicy(const NetCachePolicyState &input, DWORD &outWin32Err) {
    NetCachePolicyState p = input;
    p.Clamp();
    outWin32Err = ERROR_SUCCESS;

    HKEY hKey = nullptr;
    LSTATUS openRc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_NETCACHE_POLICY_KEY, 0, nullptr,
                                     REG_OPTION_NON_VOLATILE,
                                     KEY_READ | KEY_WRITE | KEY_WOW64_64KEY,
                                     nullptr, &hKey, nullptr);
    if (openRc != ERROR_SUCCESS) {
        outWin32Err = static_cast<DWORD>(openRc);
        return false;
    }

    auto recordErr = [&](DWORD rc) {
        if (rc != ERROR_SUCCESS && outWin32Err == ERROR_SUCCESS) {
            outWin32Err = rc;
        }
    };

    // 1. Slow-Link Mode + Wildcard Threshold
    if (p.slowLinkMode == SLOWLINK_DEFAULT || p.slowLinkMode == SLOWLINK_DISABLED) {
        if (p.slowLinkMode == SLOWLINK_DEFAULT) {
            recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(hKey, L"SlowLinkEnabled"));
        } else {
            recordErr(detail_netcache::WritePolicyDword(hKey, L"SlowLinkEnabled", 0u));
        }

        HKEY hParams = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_NETCACHE_SLOWLINK_SUBKEY, 0,
                          KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &hParams) == ERROR_SUCCESS) {
            recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(hParams, L"*"));
            DWORD subKeys = 0;
            DWORD values = 0;
            bool empty = (RegQueryInfoKeyW(hParams, nullptr, nullptr, nullptr, &subKeys, nullptr,
                                           nullptr, &values, nullptr, nullptr, nullptr,
                                           nullptr) == ERROR_SUCCESS &&
                          subKeys == 0 && values == 0);
            RegCloseKey(hParams);
            if (empty && p.slowLinkMode == SLOWLINK_DEFAULT) {
                RegDeleteKeyExW(HKEY_LOCAL_MACHINE, REG_NETCACHE_SLOWLINK_SUBKEY,
                                KEY_WOW64_64KEY, 0);
            }
        }
    } else {
        recordErr(detail_netcache::WritePolicyDword(hKey, L"SlowLinkEnabled", 1u));
        HKEY hParams = nullptr;
        LSTATUS prc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_NETCACHE_SLOWLINK_SUBKEY, 0, nullptr,
                                      REG_OPTION_NON_VOLATILE, KEY_WRITE | KEY_WOW64_64KEY,
                                      nullptr, &hParams, nullptr);
        if (prc == ERROR_SUCCESS) {
            int lat = (p.slowLinkMode == SLOWLINK_ALWAYS_OFFLINE) ? 1 : p.slowLinkLatencyMs;
            recordErr(detail_netcache::WritePolicyString(
                hParams, L"*", FormatSlowLinkLatencyValue(lat)));
            RegCloseKey(hParams);
        } else {
            recordErr(static_cast<DWORD>(prc));
        }
    }

    // 2. Background Sync Interval (Slow-Link)
    if (p.bgSyncMode == BGSYNC_DEFAULT) {
        recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(hKey, L"BackgroundSyncEnabled"));
        recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(hKey, L"BackgroundSyncPeriodMin"));
        recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(hKey, L"BackgroundSyncMaxStartMin"));
        recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(
            hKey, L"BackgroundSyncIgnoreBlockOutAfterMin"));
        recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(
            hKey, L"BackgroundSyncBlockOutStartTime"));
        recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(
            hKey, L"BackgroundSyncBlockOutDurationMin"));
    } else {
        DWORD interval = static_cast<DWORD>(p.bgSyncIntervalMin);
        DWORD variance = (interval <= 2u) ? 0u : 1u;
        recordErr(detail_netcache::WritePolicyDword(hKey, L"BackgroundSyncEnabled", 1u));
        recordErr(detail_netcache::WritePolicyDword(hKey, L"BackgroundSyncPeriodMin", interval));
        recordErr(detail_netcache::WritePolicyDword(hKey, L"BackgroundSyncMaxStartMin", variance));
        recordErr(detail_netcache::WritePolicyDword(hKey, L"BackgroundSyncBlockOutStartTime", 0u));
        recordErr(detail_netcache::WritePolicyDword(hKey, L"BackgroundSyncBlockOutDurationMin", 0u));
        recordErr(detail_netcache::WritePolicyDword(
            hKey, L"BackgroundSyncIgnoreBlockOutAfterMin", 1440u));
    }

    // 3. Metered / Costed Network Sync Override
    if (p.allowMeteredSync) {
        recordErr(detail_netcache::WritePolicyDword(hKey, L"SyncEnabledForCostedNetwork", 1u));
    } else {
        recordErr(detail_netcache::DeletePolicyValueIgnoreMissing(
            hKey, L"SyncEnabledForCostedNetwork"));
    }

    RegCloseKey(hKey);

    if (outWin32Err == ERROR_SUCCESS) {
        detail_netcache::NotifySystemPolicyChanged();
        return true;
    }
    return false;
}

inline std::wstring BuildApplyCscPolicyArgs(const NetCachePolicyState &input) {
    NetCachePolicyState p = input;
    p.Clamp();
    wchar_t buf[256]{};
    _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                 L"--apply-csc-policy --slowlink-mode %d --slowlink-ms %d "
                 L"--bgsync-mode %d --bgsync-min %d --metered %d",
                 p.slowLinkMode, p.slowLinkLatencyMs, p.bgSyncMode, p.bgSyncIntervalMin,
                 p.allowMeteredSync ? 1 : 0);
    return buf;
}

inline bool TryParseApplyCscPolicyArgs(int argc, LPWSTR *argv, NetCachePolicyState &outPolicy) {
    if (!argv || argc <= 1) {
        return false;
    }
    bool foundMainFlag = false;
    NetCachePolicyState parsed;
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--apply-csc-policy") == 0) {
            foundMainFlag = true;
        } else if (_wcsicmp(argv[i], L"--slowlink-mode") == 0 && i + 1 < argc) {
            if (!detail_netcache::ParseStrictIntRange(
                    argv[++i], SLOWLINK_DEFAULT, SLOWLINK_DISABLED, parsed.slowLinkMode)) {
                return false;
            }
        } else if (_wcsicmp(argv[i], L"--slowlink-ms") == 0 && i + 1 < argc) {
            if (!detail_netcache::ParseStrictIntRange(argv[++i], 1, 5000, parsed.slowLinkLatencyMs)) {
                return false;
            }
        } else if (_wcsicmp(argv[i], L"--bgsync-mode") == 0 && i + 1 < argc) {
            if (!detail_netcache::ParseStrictIntRange(
                    argv[++i], BGSYNC_DEFAULT, BGSYNC_CUSTOM, parsed.bgSyncMode)) {
                return false;
            }
        } else if (_wcsicmp(argv[i], L"--bgsync-min") == 0 && i + 1 < argc) {
            if (!detail_netcache::ParseStrictIntRange(argv[++i], 1, 1440, parsed.bgSyncIntervalMin)) {
                return false;
            }
        } else if (_wcsicmp(argv[i], L"--metered") == 0 && i + 1 < argc) {
            int m = 0;
            if (!detail_netcache::ParseStrictIntRange(argv[++i], 0, 1, m)) {
                return false;
            }
            parsed.allowMeteredSync = (m != 0);
        }
    }
    if (!foundMainFlag) {
        return false;
    }
    parsed.Clamp();
    outPolicy = parsed;
    return true;
}

inline bool ApplyNetCachePolicyElevated(HWND parentHwnd, const NetCachePolicyState &input,
                                        DWORD &outErr) {
    NetCachePolicyState p = input;
    p.Clamp();
    outErr = ERROR_SUCCESS;

    if (IsProcessElevated()) {
        return ApplyNetCachePolicy(p, outErr);
    }

    wchar_t exePath[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, exePath, ARRAYSIZE(exePath));
    if (n == 0 || n >= ARRAYSIZE(exePath)) {
        outErr = GetLastError();
        if (outErr == 0) outErr = ERROR_PATH_NOT_FOUND;
        return false;
    }

    std::wstring args = BuildApplyCscPolicyArgs(p);
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.hwnd = parentHwnd;
    sei.lpVerb = L"runas";
    sei.lpFile = exePath;
    sei.lpParameters = args.c_str();
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei)) {
        outErr = GetLastError();
        if (outErr == 0) outErr = ERROR_CANCELLED;
        return false;
    }

    bool ok = false;
    if (sei.hProcess) {
        ULONGLONG deadline = GetTickCount64() + 15000ULL;
        while (true) {
            if (WaitForSingleObject(sei.hProcess, 0) == WAIT_OBJECT_0) {
                DWORD exitCode = ERROR_GEN_FAILURE;
                if (GetExitCodeProcess(sei.hProcess, &exitCode)) {
                    outErr = exitCode;
                    ok = (exitCode == ERROR_SUCCESS);
                } else {
                    outErr = GetLastError();
                }
                break;
            }
            ULONGLONG now = GetTickCount64();
            if (now >= deadline) {
                outErr = WAIT_TIMEOUT;
                break;
            }
            DWORD rem = static_cast<DWORD>((std::min)(100ULL, deadline - now));
            DWORD w = MsgWaitForMultipleObjects(1, &sei.hProcess, FALSE, rem, QS_ALLINPUT);
            if (w == WAIT_OBJECT_0) {
                continue;
            }
            MSG msg{};
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        CloseHandle(sei.hProcess);
    } else {
        outErr = ERROR_GEN_FAILURE;
    }
    return ok;
}

}  // namespace synccrest
