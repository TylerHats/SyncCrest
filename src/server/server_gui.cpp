#include "server_gui.h"

#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wchar.h>

#include <string>

#include "../app/admin_settings_dialog.h"
#include "../common/app_info.h"
#include "../common/svc_ipc.h"
#include "../common/theme_helper.h"
#include "server_config.h"

namespace synccrest::server {

namespace {

constexpr UINT WM_APP_SRV_TRAY = WM_APP + 301;
constexpr UINT SRV_TRAY_ID = 1;

enum SrvMenuIds : UINT {
    IDM_SRV_OPEN = 6001,
    IDM_SRV_RESTART_SVC = 6002,
    IDM_SRV_ADMIN_MODE = 6003,
    IDM_SRV_EXIT = 6004
};

enum SrvCtrlIds : int {
    IDC_SRV_LV_SHARES = 6101,
    IDC_SRV_BTN_ADD_SHARE = 6102,
    IDC_SRV_BTN_DEL_SHARE = 6103,
    IDC_SRV_BTN_REINDEX = 6104,
    IDC_SRV_CB_AUTH = 6105,
    IDC_SRV_ED_PORT = 6106,
    IDC_SRV_CHK_COMPRESS = 6107,
    IDC_SRV_BTN_GEN_TOKEN = 6108,
    IDC_SRV_ED_LAST_TOKEN = 6109,
    IDC_SRV_BTN_SAVE = 6110,
    IDC_SRV_BTN_CLOSE = 6111,
    IDC_SRV_BTN_TOGGLE_IDX = 6112
};

struct ServerGuiState {
    HWND trayHwnd = nullptr;
    HWND cfgHwnd = nullptr;
    HICON trayIcon = nullptr;
    ServerConfig cfg;
    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    DialogTheme theme;
    UINT msgShutdown = 0;
    UINT msgOpenSettings = 0;
    UINT msgTaskbarCreated = 0;
};

ServerGuiState g_srv;

std::wstring Utf8ToW(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

std::string WToUtf8(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

void PopulateSharesLv(HWND dlg) {
    HWND lv = GetDlgItem(dlg, IDC_SRV_LV_SHARES);
    if (!lv) return;
    ListView_DeleteAllItems(lv);
    for (int i = 0; i < static_cast<int>(g_srv.cfg.shares.size()); ++i) {
        const auto &sc = g_srv.cfg.shares[static_cast<size_t>(i)];
        std::wstring wName = Utf8ToW(sc.name);
        LVITEMW it{};
        it.mask = LVIF_TEXT;
        it.iItem = i;
        it.pszText = const_cast<LPWSTR>(wName.c_str());
        ListView_InsertItem(lv, &it);
        ListView_SetItemText(lv, i, 1, const_cast<LPWSTR>(sc.localPath.c_str()));
        ListView_SetItemText(lv, i, 2, const_cast<LPWSTR>(sc.indexingEnabled ? L"Enabled" : L"Off"));
    }
}

LRESULT CALLBACK ServerCfgWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            HINSTANCE inst = GetModuleHandleW(nullptr);
            UINT d = GetDpiForWindowCompat(hwnd);
            auto S = [d](int px) { return MulDiv(px, static_cast<int>(d), 96); };
            int lfH = -MulDiv(9, static_cast<int>(d), 72);
            g_srv.uiFont = CreateFontW(lfH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            g_srv.boldFont = CreateFontW(lfH, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                         DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                         CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            auto apply = [](HWND h, HFONT f) { SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE); };

            HWND grp = CreateWindowExW(0, L"BUTTON", L"Configured Shares && Per-Share Indexing",
                                       WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                       S(14), S(12), S(620), S(200), hwnd, nullptr, inst, nullptr);
            apply(grp, g_srv.boldFont);

            HWND lv = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, nullptr,
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL,
                                      S(26), S(36), S(596), S(130), hwnd,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_LV_SHARES)), inst, nullptr);
            apply(lv, g_srv.uiFont);
            ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
            LVCOLUMNW col{};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = const_cast<LPWSTR>(L"Name");
            col.cx = S(130);
            ListView_InsertColumn(lv, 0, &col);
            col.pszText = const_cast<LPWSTR>(L"Local Path / {username} Template");
            col.cx = S(360);
            ListView_InsertColumn(lv, 1, &col);
            col.pszText = const_cast<LPWSTR>(L"Indexing");
            col.cx = S(90);
            ListView_InsertColumn(lv, 2, &col);

            HWND bAdd = CreateWindowExW(0, L"BUTTON", L"Add Share...", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                        S(26), S(174), S(110), S(28), hwnd,
                                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_BTN_ADD_SHARE)), inst, nullptr);
            HWND bDel = CreateWindowExW(0, L"BUTTON", L"Remove", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                        S(144), S(174), S(90), S(28), hwnd,
                                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_BTN_DEL_SHARE)), inst, nullptr);
            HWND bTogIdx = CreateWindowExW(0, L"BUTTON", L"Toggle Indexing", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                           S(242), S(174), S(124), S(28), hwnd,
                                           reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_BTN_TOGGLE_IDX)), inst, nullptr);
            HWND bIdx = CreateWindowExW(0, L"BUTTON", L"Re-index All", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                        S(502), S(174), S(120), S(28), hwnd,
                                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_BTN_REINDEX)), inst, nullptr);
            apply(bAdd, g_srv.uiFont); apply(bDel, g_srv.uiFont); apply(bTogIdx, g_srv.uiFont); apply(bIdx, g_srv.uiFont);

            HWND secGrp = CreateWindowExW(0, L"BUTTON", L"Security, Auth && Network",
                                        WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                        S(14), S(222), S(620), S(136), hwnd, nullptr, inst, nullptr);
            apply(secGrp, g_srv.boldFont);

            HWND lAuth = CreateWindowExW(0, L"STATIC", L"Auth Mode:", WS_CHILD | WS_VISIBLE,
                                         S(28), S(250), S(80), S(20), hwnd, nullptr, inst, nullptr);
            apply(lAuth, g_srv.uiFont);
            HWND cbAuth = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                          WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
                                          S(112), S(247), S(240), S(120), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_CB_AUTH)), inst, nullptr);
            apply(cbAuth, g_srv.uiFont);
            SendMessageW(cbAuth, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Windows Integrated (SSPI)"));
            SendMessageW(cbAuth, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Enrollment Tokens"));
            SendMessageW(cbAuth, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Both (SSPI + Tokens)"));
            int selAuth = (g_srv.cfg.authMode == "sspi") ? 0 : (g_srv.cfg.authMode == "token" ? 1 : 2);
            SendMessageW(cbAuth, CB_SETCURSEL, selAuth, 0);

            HWND lPort = CreateWindowExW(0, L"STATIC", L"Port:", WS_CHILD | WS_VISIBLE,
                                         S(380), S(250), S(40), S(20), hwnd, nullptr, inst, nullptr);
            apply(lPort, g_srv.uiFont);
            HWND edPort = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                          WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER,
                                          S(424), S(247), S(80), S(24), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_ED_PORT)), inst, nullptr);
            apply(edPort, g_srv.uiFont);
            SetDlgItemInt(hwnd, IDC_SRV_ED_PORT, static_cast<UINT>(g_srv.cfg.listenPort), FALSE);

            HWND chkComp = CreateWindowExW(0, L"BUTTON", L"Enable LZ4 wire compression",
                                           WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                           S(28), S(284), S(260), S(22), hwnd,
                                           reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_CHK_COMPRESS)), inst, nullptr);
            apply(chkComp, g_srv.uiFont);
            CheckDlgButton(hwnd, IDC_SRV_CHK_COMPRESS, g_srv.cfg.compressionEnabled ? BST_CHECKED : BST_UNCHECKED);

            HWND bTok = CreateWindowExW(0, L"BUTTON", L"Generate Enrollment Token",
                                        WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                        S(28), S(316), S(190), S(28), hwnd,
                                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_BTN_GEN_TOKEN)), inst, nullptr);
            apply(bTok, g_srv.uiFont);
            HWND edTok = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                         WS_CHILD | WS_VISIBLE | ES_READONLY | ES_AUTOHSCROLL,
                                         S(228), S(318), S(392), S(24), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_ED_LAST_TOKEN)), inst, nullptr);
            apply(edTok, g_srv.uiFont);

            HWND bSave = CreateWindowExW(0, L"BUTTON", L"Save && Reload", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                         S(410), S(372), S(120), S(30), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_BTN_SAVE)), inst, nullptr);
            HWND bClose = CreateWindowExW(0, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                          S(538), S(372), S(94), S(30), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SRV_BTN_CLOSE)), inst, nullptr);
            apply(bSave, g_srv.uiFont); apply(bClose, g_srv.uiFont);

            PopulateSharesLv(hwnd);
            ApplyDialogDarkTheme(hwnd, g_srv.theme);
            return 0;
        }
        case WM_ERASEBKGND:
            if (HandleThemeEraseBkgnd(hwnd, reinterpret_cast<HDC>(wParam), g_srv.theme)) return 1;
            break;
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            LRESULT r = 0;
            if (HandleThemeCtlColor(msg, reinterpret_cast<HDC>(wParam),
                                    reinterpret_cast<HWND>(lParam), g_srv.theme, r)) return r;
            break;
        }
        case WM_SETTINGCHANGE:
            if (lParam && _wcsicmp(reinterpret_cast<LPCWSTR>(lParam), L"ImmersiveColorSet") == 0) {
                RefreshDarkModeMenuThemes();
                ApplyDialogDarkTheme(hwnd, g_srv.theme);
            }
            return 0;
        case WM_NOTIFY: {
            LRESULT hdrRes = 0;
            if (HandleListViewHeaderCustomDraw(GetDlgItem(hwnd, IDC_SRV_LV_SHARES), lParam,
                                               g_srv.theme, hdrRes)) {
                return hdrRes;
            }
            break;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_SRV_BTN_ADD_SHARE) {
                BROWSEINFOW bi{};
                bi.hwndOwner = hwnd;
                bi.lpszTitle = L"Select folder to share via SyncCrest Server";
                bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
                PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
                if (pidl) {
                    wchar_t path[MAX_PATH * 2]{};
                    if (SHGetPathFromIDListW(pidl, path)) {
                        std::wstring wp = path;
                        size_t sl = wp.find_last_of(L"\\/");
                        std::wstring base = (sl == std::wstring::npos) ? wp : wp.substr(sl + 1);
                        int nextNum = 1;
                        std::string candId;
                        while (true) {
                            candId = "share_" + std::to_string(nextNum++);
                            bool taken = false;
                            for (const auto &ex : g_srv.cfg.shares) {
                                if (ex.id == candId) { taken = true; break; }
                            }
                            if (!taken) break;
                        }
                        ServerShareConfig sc;
                        sc.id = candId;
                        sc.name = WToUtf8(base);
                        sc.localPath = wp;
                        sc.indexingEnabled = true;
                        g_srv.cfg.shares.push_back(std::move(sc));
                        PopulateSharesLv(hwnd);
                    }
                    CoTaskMemFree(pidl);
                }
                return 0;
            }
            if (id == IDC_SRV_BTN_TOGGLE_IDX) {
                HWND lv = GetDlgItem(hwnd, IDC_SRV_LV_SHARES);
                int sel = lv ? ListView_GetNextItem(lv, -1, LVNI_SELECTED) : -1;
                if (sel >= 0 && static_cast<size_t>(sel) < g_srv.cfg.shares.size()) {
                    g_srv.cfg.shares[static_cast<size_t>(sel)].indexingEnabled =
                        !g_srv.cfg.shares[static_cast<size_t>(sel)].indexingEnabled;
                    PopulateSharesLv(hwnd);
                }
                return 0;
            }
            if (id == IDC_SRV_BTN_DEL_SHARE) {
                HWND lv = GetDlgItem(hwnd, IDC_SRV_LV_SHARES);
                int sel = lv ? ListView_GetNextItem(lv, -1, LVNI_SELECTED) : -1;
                if (sel >= 0 && static_cast<size_t>(sel) < g_srv.cfg.shares.size()) {
                    g_srv.cfg.shares.erase(g_srv.cfg.shares.begin() + sel);
                    PopulateSharesLv(hwnd);
                }
                return 0;
            }
            if (id == IDC_SRV_BTN_GEN_TOKEN) {
                std::string plain = CreateServerToken(g_srv.cfg, "GUI Token", "user");
                SetDlgItemTextW(hwnd, IDC_SRV_ED_LAST_TOKEN, Utf8ToW(plain).c_str());
                return 0;
            }
            if (id == IDC_SRV_BTN_REINDEX) {
                core::JsonValue req = core::JsonValue::MakeObject();
                req["cmd"] = "trigger_reindex";
                core::JsonValue resp;
                if (!SendSvcIpcRequest(req, resp) || !resp.GetBool("ok", false)) {
                    MessageBoxW(hwnd, L"Unable to trigger re-index. Run elevated as Administrator.",
                                L"SyncCrest Server", MB_ICONWARNING | MB_OK);
                }
                return 0;
            }
            if (id == IDC_SRV_BTN_SAVE) {
                int a = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_SRV_CB_AUTH, CB_GETCURSEL, 0, 0));
                g_srv.cfg.authMode = (a == 0) ? "sspi" : (a == 1 ? "token" : "both");
                int p = static_cast<int>(GetDlgItemInt(hwnd, IDC_SRV_ED_PORT, nullptr, FALSE));
                if (p >= 1 && p <= 65535) g_srv.cfg.listenPort = p;
                g_srv.cfg.compressionEnabled = (IsDlgButtonChecked(hwnd, IDC_SRV_CHK_COMPRESS) == BST_CHECKED);
                if (!SaveServerConfig(g_srv.cfg)) {
                    MessageBoxW(hwnd, L"Failed to save server_config.json. Run SyncCrest Server GUI as Administrator.",
                                L"SyncCrest Server", MB_ICONERROR | MB_OK);
                    return 0;
                }
                core::JsonValue req = core::JsonValue::MakeObject();
                req["cmd"] = "reload_server_config";
                core::JsonValue resp;
                if (!SendSvcIpcRequest(req, resp) || !resp.GetBool("ok", false)) {
                    MessageBoxW(hwnd, L"Configuration saved, but reloading SyncCrestSvc failed (access denied or service stopped).",
                                L"SyncCrest Server", MB_ICONWARNING | MB_OK);
                }
                return 0;
            }
            if (id == IDC_SRV_BTN_CLOSE) {
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            g_srv.cfgHwnd = nullptr;
            if (g_srv.uiFont) { DeleteObject(g_srv.uiFont); g_srv.uiFont = nullptr; }
            if (g_srv.boldFont) { DeleteObject(g_srv.boldFont); g_srv.boldFont = nullptr; }
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void OpenServerConfigWindow() {
    if (g_srv.cfgHwnd && IsWindow(g_srv.cfgHwnd)) {
        SetForegroundWindow(g_srv.cfgHwnd);
        return;
    }
    HINSTANCE inst = GetModuleHandleW(nullptr);
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = ServerCfgWndProc;
        wc.hInstance = inst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = SERVER_GUI_WND_CLASS;
        wc.hIcon = static_cast<HICON>(LoadImageW(
            inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
        reg = (RegisterClassExW(&wc) != 0);
    }
    g_srv.cfg = LoadServerConfig();
    UINT d = GetDpiForWindowCompat(nullptr);
    RECT rc{0, 0, MulDiv(650, d, 96), MulDiv(418, d, 96)};
    AdjustWindowRectEx(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, FALSE, 0);
    g_srv.cfgHwnd = CreateWindowExW(
        0, SERVER_GUI_WND_CLASS, L"SyncCrest Server Configuration",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
        nullptr, nullptr, inst, nullptr);
}

void AddServerTrayIcon(HWND hwnd) {
    if (!hwnd || !IsWindow(hwnd)) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd;
    nid.uID = SRV_TRAY_ID;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_APP_SRV_TRAY;
    nid.hIcon = g_srv.trayIcon;
    wcscpy_s(nid.szTip, L"SyncCrest Server (click to configure)");
    if (!Shell_NotifyIconW(NIM_MODIFY, &nid)) {
        Shell_NotifyIconW(NIM_ADD, &nid);
    }
}

LRESULT CALLBACK ServerTrayWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg != 0 && msg == g_srv.msgShutdown) {
        if (g_srv.cfgHwnd && IsWindow(g_srv.cfgHwnd)) {
            DestroyWindow(g_srv.cfgHwnd);
            g_srv.cfgHwnd = nullptr;
        }
        DestroyWindow(hwnd);
        PostQuitMessage(0);
        return 0;
    }
    if (msg != 0 && msg == g_srv.msgOpenSettings) {
        OpenServerConfigWindow();
        return 0;
    }
    if (msg != 0 && msg == g_srv.msgTaskbarCreated) {
        AddServerTrayIcon(hwnd);
        return 0;
    }
    if (msg == WM_APP_SRV_TRAY) {
        if (LOWORD(lParam) == WM_LBUTTONDBLCLK || LOWORD(lParam) == WM_LBUTTONUP) {
            OpenServerConfigWindow();
        } else if (LOWORD(lParam) == WM_RBUTTONUP || LOWORD(lParam) == WM_CONTEXTMENU) {
            RefreshDarkModeMenuThemes();
            AllowDarkModeForWindowSafe(hwnd, IsSystemAppsDarkTheme());
            POINT pt{};
            GetCursorPos(&pt);
            HMENU m = CreatePopupMenu();
            AppendMenuW(m, MF_STRING, IDM_SRV_OPEN, L"&Open Server Configuration...");
            AppendMenuW(m, MF_STRING, IDM_SRV_RESTART_SVC, L"&Reload Server Config");
            AppendMenuW(m, MF_STRING, IDM_SRV_ADMIN_MODE, L"Switch Operating &Mode...");
            AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(m, MF_STRING, IDM_SRV_EXIT, L"E&xit Tray");
            SetForegroundWindow(hwnd);
            UINT cmd = TrackPopupMenuEx(m, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                        pt.x, pt.y, hwnd, nullptr);
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(m);
            if (cmd == IDM_SRV_OPEN) OpenServerConfigWindow();
            else if (cmd == IDM_SRV_RESTART_SVC) {
                core::JsonValue req = core::JsonValue::MakeObject();
                req["cmd"] = "reload_server_config";
                core::JsonValue resp;
                SendSvcIpcRequest(req, resp);
            } else if (cmd == IDM_SRV_ADMIN_MODE) {
                OpenOrLaunchAdminSettings(hwnd);
            } else if (cmd == IDM_SRV_EXIT) {
                PostQuitMessage(0);
            }
        }
        return 0;
    }
    if (msg == WM_DESTROY) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd;
        nid.uID = SRV_TRAY_ID;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        if (g_srv.trayIcon) {
            DestroyIcon(g_srv.trayIcon);
            g_srv.trayIcon = nullptr;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}  // namespace

int RunServerGuiApp(HINSTANCE hInstance) {
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\SyncCrest_ServerGui");
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        UINT openMsg = RegisterWindowMessageW(APP_SETTINGS_MSG_NAME);
        HWND existing = FindWindowW(L"SyncCrest_ServerTrayHidden", nullptr);
        if (existing && openMsg) {
            PostMessageW(existing, openMsg, 0, 0);
        }
        CloseHandle(mutex);
        return 0;
    }

    g_srv.msgShutdown = RegisterWindowMessageW(APP_SHUTDOWN_MSG_NAME);
    g_srv.msgOpenSettings = RegisterWindowMessageW(APP_SETTINGS_MSG_NAME);
    g_srv.msgTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = ServerTrayWndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"SyncCrest_ServerTrayHidden";
    if (!RegisterClassExW(&wc)) {
        if (mutex) CloseHandle(mutex);
        return 1;
    }

    g_srv.trayHwnd = CreateWindowExW(0, wc.lpszClassName, L"SyncCrest Server",
                                     0, 0, 0, 0, 0, nullptr, nullptr, hInstance, nullptr);
    if (!g_srv.trayHwnd) {
        if (mutex) CloseHandle(mutex);
        return 1;
    }

    g_srv.trayIcon = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    AddServerTrayIcon(g_srv.trayHwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (g_srv.trayHwnd && IsWindow(g_srv.trayHwnd)) {
        DestroyWindow(g_srv.trayHwnd);
    }
    if (mutex) CloseHandle(mutex);
    return 0;
}

}  // namespace synccrest::server
