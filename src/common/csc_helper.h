#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <tlhelp32.h>
#include <wchar.h>

#include <cstring>

#include "app_info.h"

namespace synccrest {

template <typename Fn>
inline bool ResolveProc(HMODULE mod, LPCSTR name, Fn &outFn) {
    outFn = nullptr;
    if (!mod) return false;
    FARPROC p = GetProcAddress(mod, name);
    if (!p) return false;
    std::memcpy(&outFn, &p, sizeof(outFn));
    return true;
}

inline void HardenProcessDllSearchPath() {
    typedef BOOL(WINAPI *PFN_SetDefaultDllDirectories)(DWORD);
    PFN_SetDefaultDllDirectories fn = nullptr;
    if (ResolveProc(GetModuleHandleW(L"kernel32.dll"), "SetDefaultDllDirectories", fn) && fn) {
        fn(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

inline HMODULE LoadSystemLibrary(LPCWSTR dllName) {
    HMODULE mod = LoadLibraryExW(dllName, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod && GetLastError() == ERROR_INVALID_PARAMETER) {
        mod = LoadLibraryW(dllName);
    }
    return mod;
}

inline UINT GetDpiForWindowCompat(HWND hwnd) {
    typedef UINT(WINAPI *PFN_GetDpiForWindow)(HWND);
    static PFN_GetDpiForWindow pGetDpi = []() -> PFN_GetDpiForWindow {
        PFN_GetDpiForWindow fn = nullptr;
        ResolveProc(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow", fn);
        return fn;
    }();

    if (pGetDpi && hwnd) {
        UINT d = pGetDpi(hwnd);
        if (d >= 72) return d;
    }
    HDC hdc = GetDC(hwnd);
    UINT dpi = 96;
    if (hdc) {
        int px = GetDeviceCaps(hdc, LOGPIXELSX);
        if (px >= 72) dpi = static_cast<UINT>(px);
        ReleaseDC(hwnd, hdc);
    }
    return dpi;
}

struct CscStatus {
    bool apiAvailable = false;
    bool enabled = false;
    bool active = false;
    DWORD error = ERROR_SUCCESS;
};

inline CscStatus QueryOfflineFilesStatus() {
    CscStatus status{};
    HMODULE mod = LoadSystemLibrary(L"cscapi.dll");
    if (!mod) {
        status.error = GetLastError();
        return status;
    }

    typedef DWORD(WINAPI *PFN_OfflineFilesQueryStatus)(BOOL *pbActive, BOOL *pbEnabled);
    PFN_OfflineFilesQueryStatus fn = nullptr;
    if (ResolveProc(mod, "OfflineFilesQueryStatus", fn)) {
        status.apiAvailable = true;
        BOOL active = FALSE;
        BOOL enabled = FALSE;
        DWORD err = fn(&active, &enabled);
        status.error = err;
        if (err == ERROR_SUCCESS) {
            status.active = (active != FALSE);
            status.enabled = (enabled != FALSE);
        }
    } else {
        status.error = GetLastError();
    }

    FreeLibrary(mod);
    return status;
}

inline DWORD EnableOfflineFiles(bool enable, bool *rebootRequired) {
    if (rebootRequired) {
        *rebootRequired = false;
    }

    HMODULE mod = LoadSystemLibrary(L"cscapi.dll");
    if (!mod) {
        return GetLastError();
    }

    typedef DWORD(WINAPI *PFN_OfflineFilesEnable)(BOOL bEnable, BOOL *pbRebootRequired);
    PFN_OfflineFilesEnable fn = nullptr;
    if (!ResolveProc(mod, "OfflineFilesEnable", fn)) {
        DWORD err = GetLastError();
        FreeLibrary(mod);
        return err ? err : ERROR_PROC_NOT_FOUND;
    }

    BOOL reboot = FALSE;
    DWORD err = fn(enable ? TRUE : FALSE, &reboot);
    if (rebootRequired) {
        *rebootRequired = (reboot != FALSE);
    }

    FreeLibrary(mod);
    return err;
}

struct ServiceStatusInfo {
    bool exists = false;
    bool running = false;
    DWORD currentState = 0;
    DWORD startType = SERVICE_DISABLED;
    DWORD error = ERROR_SUCCESS;
};

inline ServiceStatusInfo QueryServiceStatusInfo(LPCWSTR serviceName) {
    ServiceStatusInfo info{};
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        info.error = GetLastError();
        return info;
    }

    SC_HANDLE svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!svc) {
        svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS);
    }
    if (!svc) {
        info.error = GetLastError();
        CloseServiceHandle(scm);
        return info;
    }

    info.exists = true;
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                             sizeof(ssp), &needed)) {
        info.currentState = ssp.dwCurrentState;
        info.running = (ssp.dwCurrentState == SERVICE_RUNNING);
    } else {
        info.error = GetLastError();
    }

    BYTE buf[4096]{};
    auto *cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(buf);
    if (QueryServiceConfigW(svc, cfg, sizeof(buf), &needed)) {
        info.startType = cfg->dwStartType;
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return info;
}

inline bool EnsureServiceRunning(LPCWSTR serviceName, DWORD waitMs = 5000) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return false;
    }

    SC_HANDLE svc = OpenServiceW(scm, serviceName,
                                 SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_QUERY_CONFIG |
                                     SERVICE_CHANGE_CONFIG);
    if (!svc) {
        svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS | SERVICE_START);
    }
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                             sizeof(ssp), &needed)) {
        if (ssp.dwCurrentState == SERVICE_RUNNING) {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return true;
        }
        if (ssp.dwCurrentState == SERVICE_STOPPED) {
            // If service is disabled, leave system policy intact unless starting fails;
            // Winmgmt is normally Automatic/Trigger Start.
            StartServiceW(svc, 0, nullptr);
        }
    }

    ULONGLONG start = GetTickCount64();
    bool running = false;
    while (GetTickCount64() - start < waitMs) {
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                                 sizeof(ssp), &needed)) {
            if (ssp.dwCurrentState == SERVICE_RUNNING) {
                running = true;
                break;
            }
            if (ssp.dwCurrentState == SERVICE_STOPPED) {
                break;
            }
        }
        Sleep(150);
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return running;
}

inline bool IsProcessNameMatch(LPCWSTR exeFile, LPCWSTR targetName) {
    return _wcsicmp(exeFile, targetName) == 0;
}

inline int CountProcessesByName(LPCWSTR targetName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    int count = 0;
    DWORD selfPid = GetCurrentProcessId();
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID != selfPid && IsProcessNameMatch(pe.szExeFile, targetName)) {
                ++count;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return count;
}

inline bool StopRunningWidgetInstances(DWORD timeoutMs = 3500) {
    UINT shutdownMsg = RegisterWindowMessageW(APP_SHUTDOWN_MSG_NAME);
    if (shutdownMsg != 0) {
        // Direct-post to any matching widget windows across desktops in our session
        struct EnumCtx {
            UINT msg;
        } ctx{shutdownMsg};

        EnumWindows(
            [](HWND hwnd, LPARAM lp) -> BOOL {
                wchar_t cls[128]{};
                if (GetClassNameW(hwnd, cls, ARRAYSIZE(cls)) > 0 &&
                    (_wcsicmp(cls, APP_WND_CLASS) == 0 ||
                     _wcsicmp(cls, SERVER_GUI_WND_CLASS) == 0 ||
                     _wcsicmp(cls, L"SyncCrest_ServerTrayHidden") == 0)) {
                    const auto *c = reinterpret_cast<const EnumCtx *>(lp);
                    PostMessageW(hwnd, c->msg, 0, 0);
                }
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&ctx));

        SendNotifyMessageW(HWND_BROADCAST, shutdownMsg, 0, 0);
    }

    ULONGLONG start = GetTickCount64();
    while (GetTickCount64() - start < timeoutMs) {
        if (CountProcessesByName(APP_EXE_NAME) == 0) {
            return true;
        }
        Sleep(100);
    }

    // Fallback: forcefully terminate any lingering widget processes
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        DWORD selfPid = GetCurrentProcessId();
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID != selfPid && IsProcessNameMatch(pe.szExeFile, APP_EXE_NAME)) {
                    HANDLE proc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
                    if (proc) {
                        TerminateProcess(proc, 0);
                        WaitForSingleObject(proc, 1000);
                        CloseHandle(proc);
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    return CountProcessesByName(APP_EXE_NAME) == 0;
}

}  // namespace synccrest
