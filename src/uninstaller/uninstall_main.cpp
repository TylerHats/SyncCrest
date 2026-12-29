#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <commctrl.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wchar.h>

#include <string>

#include "../common/app_info.h"
#include "../common/csc_helper.h"
#include "../common/netcache_policy.h"
#include "../common/rollback_manager.h"
#include "../common/theme_helper.h"

namespace synccrest {

namespace {

enum CtrlIds : int {
    IDC_CHK_PURGE = 3001,
    IDC_BTN_UNINSTALL = 3002,
    IDC_BTN_CANCEL = 3003,
    IDC_LBL_STATUS = 3004,
    IDC_CHK_RESET_CSC = 3005
};

struct UninstState {
    bool silent = false;
    bool purgeSettings = false;
    bool resetCscPolicy = false;
    bool uninstalling = false;
    bool finished = false;
    UINT dpi = 96;
    HFONT titleFont = nullptr;
    HFONT uiFont = nullptr;
    HICON dialogIcon = nullptr;
    DialogTheme theme;
};

UninstState g_u;

int S(int px, UINT dpi) {
    return MulDiv(px, static_cast<int>(dpi), 96);
}

UINT GetWindowDpiSafe(HWND hwnd) {
    return GetDpiForWindowCompat(hwnd);
}

std::wstring GetExePath() {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD len = GetModuleFileNameW(nullptr, buf, ARRAYSIZE(buf));
    return std::wstring(buf, len);
}

std::wstring GetDirName(const std::wstring &path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return L"";
    return path.substr(0, pos);
}

void DeleteRegistryValue(HKEY root, LPCWSTR subkey, LPCWSTR valueName, REGSAM wow64 = 0) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_SET_VALUE | wow64, &hKey) == ERROR_SUCCESS) {
        RegDeleteValueW(hKey, valueName);
        RegCloseKey(hKey);
    }
}

void DeleteRegistryTreeSafe(HKEY root, LPCWSTR subkey, REGSAM wow64 = 0) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | wow64,
                      &hKey) == ERROR_SUCCESS) {
        RegDeleteTreeW(hKey, nullptr);
        RegCloseKey(hKey);
    }
    RegDeleteKeyExW(root, subkey, wow64, 0);
}

void RemoveStartMenuShortcuts() {
    PWSTR commonPrograms = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_CommonPrograms, 0, nullptr, &commonPrograms)) &&
        commonPrograms) {
        std::wstring menuDir = std::wstring(commonPrograms) + L"\\" + STARTMENU_SUBDIR;
        std::wstring lnk = menuDir + L"\\" + SHORTCUT_NAME;
        std::wstring uninstLnk = menuDir + L"\\" + UNINSTALL_SHORTCUT_NAME;
        DeleteFileW(lnk.c_str());
        DeleteFileW(uninstLnk.c_str());
        RemoveDirectoryW(menuDir.c_str());
        CoTaskMemFree(commonPrograms);
    }
}

void ScheduleSelfDelete(const std::wstring &selfExe, const std::wstring &installDir) {
    if (selfExe.empty() || installDir.empty()) {
        return;
    }

    MoveFileExW(selfExe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    MoveFileExW(installDir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);

    // Pass target paths via environment variables so cmd.exe never interprets metacharacters (&, %, ^, |) in custom paths.
    SetEnvironmentVariableW(L"SYNCCREST_DEL_EXE", selfExe.c_str());
    SetEnvironmentVariableW(L"SYNCCREST_DEL_DIR", installDir.c_str());

    std::wstring rmBlock =
        L"del /f /q \"%SYNCCREST_DEL_EXE%\" 2>nul & rmdir \"%SYNCCREST_DEL_DIR%\" 2>nul";
    std::wstring cmdArgs = L"/c ping -n 2 127.0.0.1 >nul & " + rmBlock +
                           L" & ping -n 3 127.0.0.1 >nul & " + rmBlock;

    wchar_t cmdExe[MAX_PATH]{};
    UINT sysLen = GetSystemDirectoryW(cmdExe, ARRAYSIZE(cmdExe));
    if (sysLen > 0 && sysLen + 10 < ARRAYSIZE(cmdExe)) {
        wcscat_s(cmdExe, L"\\cmd.exe");
    } else {
        GetEnvironmentVariableW(L"ComSpec", cmdExe, ARRAYSIZE(cmdExe));
        if (cmdExe[0] == L'\0') {
            wcscpy_s(cmdExe, L"cmd.exe");
        }
    }

    wchar_t safeCwd[MAX_PATH]{};
    UINT winDirLen = GetWindowsDirectoryW(safeCwd, ARRAYSIZE(safeCwd));
    if (winDirLen == 0 || winDirLen >= ARRAYSIZE(safeCwd)) {
        wcscpy_s(safeCwd, L"C:\\");
    }

    std::wstring fullCmd = L"\"" + std::wstring(cmdExe) + L"\" " + cmdArgs;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(cmdExe, &fullCmd[0], nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, safeCwd, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    SetEnvironmentVariableW(L"SYNCCREST_DEL_EXE", nullptr);
    SetEnvironmentVariableW(L"SYNCCREST_DEL_DIR", nullptr);
}

void ScheduleSelfDeleteNow() {
    std::wstring selfExe = GetExePath();
    std::wstring installDir = GetDirName(selfExe);
    ScheduleSelfDelete(selfExe, installDir);
}

void StopAndDeleteService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, SVC_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (svc) {
        SERVICE_STATUS st{};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 20; ++i) {
            if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(150);
        }
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

bool PerformUninstall(bool purgeSettings, bool resetCscPolicy) {
    StopRunningWidgetInstances(3500);
    StopAndDeleteService();

    std::wstring rbErr;
    RollbackOptions rbOpts;
    rbOpts.restoreKnownFolders = true;
    rbOpts.reenableCscIfWeDisabled = true;
    ExecuteEnhancedRollback(rbOpts, nullptr, rbErr);

    DeleteRegistryValue(HKEY_LOCAL_MACHINE, REG_RUN_KEY, REG_RUN_VALUE, KEY_WOW64_64KEY);
    DeleteRegistryValue(HKEY_CURRENT_USER, REG_RUN_KEY, REG_RUN_VALUE, 0);
    DeleteRegistryValue(HKEY_CURRENT_USER,
                        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
                        REG_RUN_VALUE, 0);

    RemoveStartMenuShortcuts();

    DeleteRegistryTreeSafe(HKEY_LOCAL_MACHINE, REG_UNINSTALL_KEY, KEY_WOW64_64KEY);

    if (purgeSettings) {
        DeleteRegistryTreeSafe(HKEY_CURRENT_USER, REG_SETTINGS_KEY, 0);
        DeleteRegistryTreeSafe(HKEY_LOCAL_MACHINE, REG_SETTINGS_KEY, KEY_WOW64_64KEY);

        PWSTR localApp = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localApp)) && localApp) {
            std::wstring scDir = std::wstring(localApp) + L"\\SyncCrest";
            DeleteFileW((scDir + L"\\sync_pairs.json").c_str());
            DeleteFileW((scDir + L"\\rollback_manifest.json").c_str());
            RemoveDirectoryW(scDir.c_str());
            CoTaskMemFree(localApp);
        }
        PWSTR progData = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &progData)) && progData) {
            std::wstring srvDir = std::wstring(progData) + L"\\SyncCrest";
            DeleteFileW((srvDir + L"\\server_config.json").c_str());
            RemoveDirectoryW(srvDir.c_str());
            CoTaskMemFree(progData);
        }
    }

    if (resetCscPolicy) {
        DWORD ncErr = ERROR_SUCCESS;
        ApplyNetCachePolicy(NetCachePolicyState{}, ncErr);
    }

    std::wstring selfExe = GetExePath();
    std::wstring installDir = GetDirName(selfExe);
    if (!installDir.empty()) {
        const wchar_t *bins[2] = {APP_EXE_NAME, SVC_EXE_NAME};
        for (const wchar_t *bn : bins) {
            std::wstring p = installDir + L"\\" + bn;
            if (!DeleteFileW(p.c_str()) && GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) {
                MoveFileExW(p.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
            }
        }
    }

    return true;
}

LRESULT CALLBACK UninstWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            HINSTANCE inst = GetModuleHandleW(nullptr);
            g_u.dpi = GetWindowDpiSafe(hwnd);
            UINT d = g_u.dpi;

            g_u.titleFont = CreateFontW(-MulDiv(12, static_cast<int>(d), 72), 0, 0, 0, FW_SEMIBOLD,
                                        FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                        CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                        DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            g_u.uiFont = CreateFontW(-MulDiv(9, static_cast<int>(d), 72), 0, 0, 0, FW_NORMAL,
                                     FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                     CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                     DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            HWND iconCtl = CreateWindowExW(0, L"STATIC", nullptr,
                                           WS_CHILD | WS_VISIBLE | SS_ICON,
                                           S(18, d), S(18, d), S(32, d), S(32, d), hwnd, nullptr,
                                           inst, nullptr);
            HICON ico = static_cast<HICON>(LoadImageW(
                inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, S(32, d), S(32, d), LR_DEFAULTCOLOR));
            g_u.dialogIcon = ico;
            SendMessageW(iconCtl, STM_SETICON, reinterpret_cast<WPARAM>(ico), 0);

            HWND title = CreateWindowExW(0, L"STATIC",
                                         L"Uninstall SyncCrest",
                                         WS_CHILD | WS_VISIBLE | SS_LEFT,
                                         S(62, d), S(18, d), S(404, d), S(24, d), hwnd, nullptr,
                                         inst, nullptr);
            SendMessageW(title, WM_SETFONT, reinterpret_cast<WPARAM>(g_u.titleFont), TRUE);

            HWND sub = CreateWindowExW(
                0, L"STATIC",
                L"This will stop SyncCrest, remove the all-users startup entry, "
                L"delete Start Menu shortcuts, and uninstall all program files.\n\n"
                L"Windows Offline Files (CSC) cache and policies are preserved unless selected below.",
                WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                S(62, d), S(46, d), S(404, d), S(84, d), hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_STATUS)), inst, nullptr);
            SendMessageW(sub, WM_SETFONT, reinterpret_cast<WPARAM>(g_u.uiFont), TRUE);

            HWND chk = CreateWindowExW(
                0, L"BUTTON",
                L"Also delete saved widget preferences (position and visual settings)",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX | BS_MULTILINE,
                S(62, d), S(134, d), S(404, d), S(28, d), hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_CHK_PURGE)), inst, nullptr);
            SendMessageW(chk, WM_SETFONT, reinterpret_cast<WPARAM>(g_u.uiFont), TRUE);
            if (g_u.purgeSettings) {
                SendMessageW(chk, BM_SETCHECK, BST_CHECKED, 0);
            }

            HWND chkResetCsc = CreateWindowExW(
                0, L"BUTTON",
                L"Also reset Windows Offline Files (CSC) slow-link && metered policies to defaults",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX | BS_MULTILINE,
                S(62, d), S(168, d), S(404, d), S(32, d), hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_CHK_RESET_CSC)), inst, nullptr);
            SendMessageW(chkResetCsc, WM_SETFONT, reinterpret_cast<WPARAM>(g_u.uiFont), TRUE);
            if (g_u.resetCscPolicy) {
                SendMessageW(chkResetCsc, BM_SETCHECK, BST_CHECKED, 0);
            }

            HWND btnUninst = CreateWindowExW(
                0, L"BUTTON", L"Uninstall",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                S(280, d), S(214, d), S(90, d), S(28, d), hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_UNINSTALL)), inst, nullptr);
            SendMessageW(btnUninst, WM_SETFONT, reinterpret_cast<WPARAM>(g_u.uiFont), TRUE);

            HWND btnCancel = CreateWindowExW(
                0, L"BUTTON", L"Cancel",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                S(378, d), S(214, d), S(90, d), S(28, d), hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_BTN_CANCEL)), inst, nullptr);
            SendMessageW(btnCancel, WM_SETFONT, reinterpret_cast<WPARAM>(g_u.uiFont), TRUE);
            SetFocus(btnUninst);
            ApplyDialogDarkTheme(hwnd, g_u.theme);
            return 0;
        }

        case DM_GETDEFID:
            return MAKELRESULT(IDC_BTN_UNINSTALL, DC_HASDEFID);

        case WM_ERASEBKGND: {
            if (HandleThemeEraseBkgnd(hwnd, reinterpret_cast<HDC>(wParam), g_u.theme)) {
                return 1;
            }
            break;
        }

        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN: {
            LRESULT res = 0;
            if (HandleThemeCtlColor(msg, reinterpret_cast<HDC>(wParam),
                                    reinterpret_cast<HWND>(lParam), g_u.theme, res)) {
                return res;
            }
            break;
        }

        case WM_SETTINGCHANGE: {
            if (lParam && _wcsicmp(reinterpret_cast<LPCWSTR>(lParam), L"ImmersiveColorSet") == 0) {
                RefreshDarkModeMenuThemes();
                ApplyDialogDarkTheme(hwnd, g_u.theme);
            }
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_BTN_CANCEL || id == IDCANCEL) {
                if (!g_u.uninstalling) {
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            if (id == IDC_BTN_UNINSTALL && !g_u.uninstalling) {
                bool purge = (IsDlgButtonChecked(hwnd, IDC_CHK_PURGE) == BST_CHECKED);
                bool resetCsc = (IsDlgButtonChecked(hwnd, IDC_CHK_RESET_CSC) == BST_CHECKED);
                g_u.uninstalling = true;
                EnableWindow(GetDlgItem(hwnd, IDC_BTN_UNINSTALL), FALSE);
                EnableWindow(GetDlgItem(hwnd, IDC_BTN_CANCEL), FALSE);
                SetDlgItemTextW(hwnd, IDC_LBL_STATUS,
                                L"Stopping running SyncCrest instances and removing program files...");
                UpdateWindow(hwnd);

                PerformUninstall(purge, resetCsc);
                g_u.uninstalling = false;
                g_u.finished = true;

                MessageBoxW(hwnd,
                            L"SyncCrest has been successfully uninstalled.",
                            L"Uninstall Complete", MB_OK | MB_ICONINFORMATION);
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }

        case WM_CLOSE:
            if (g_u.uninstalling) return 0;
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (g_u.dialogIcon) {
                DestroyIcon(g_u.dialogIcon);
                g_u.dialogIcon = nullptr;
            }
            if (g_u.titleFont) DeleteObject(g_u.titleFont);
            if (g_u.uiFont) DeleteObject(g_u.uiFont);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void ParseArgs(bool &silent, bool &purge, bool &resetCscPolicy) {
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return;
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"/S") == 0 || _wcsicmp(argv[i], L"/SILENT") == 0 ||
            _wcsicmp(argv[i], L"/VERYSILENT") == 0) {
            silent = true;
        } else if (_wcsicmp(argv[i], L"/PURGE") == 0 || _wcsicmp(argv[i], L"/PURGESETTINGS") == 0) {
            purge = true;
        } else if (_wcsicmp(argv[i], L"/RESETCSCPOLICY") == 0) {
            resetCscPolicy = true;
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
    ParseArgs(g_u.silent, g_u.purgeSettings, g_u.resetCscPolicy);

    if (g_u.silent) {
        PerformUninstall(g_u.purgeSettings, g_u.resetCscPolicy);
        ScheduleSelfDeleteNow();
        if (SUCCEEDED(comHr)) CoUninitialize();
        return 0;
    }

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_WIN95_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = UninstWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = UNINSTALLER_WND_CLASS;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    if (!RegisterClassExW(&wc)) {
        if (SUCCEEDED(comHr)) CoUninitialize();
        return 1;
    }

    UINT dpi = GetWindowDpiSafe(nullptr);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int cw = S(484, dpi);
    int ch = S(258, dpi);
    RECT rc{0, 0, cw, ch};
    AdjustWindowRectEx(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, FALSE, 0);
    int ww = rc.right - rc.left;
    int wh = rc.bottom - rc.top;
    int x = work.left + ((work.right - work.left) - ww) / 2;
    int y = work.top + ((work.bottom - work.top) - wh) / 2;

    HWND hwnd = CreateWindowExW(0, UNINSTALLER_WND_CLASS,
                                L"SyncCrest Uninstall",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                                x, y, ww, wh, nullptr, nullptr, hInstance, nullptr);
    if (!hwnd) {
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

    if (g_u.finished) {
        ScheduleSelfDeleteNow();
    }

    if (SUCCEEDED(comHr)) CoUninitialize();
    return 0;
}
