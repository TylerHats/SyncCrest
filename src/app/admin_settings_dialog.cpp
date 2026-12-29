#include <winsock2.h>
#include <windows.h>

#include "admin_settings_dialog.h"

#include <commctrl.h>
#include <shellapi.h>
#include <wchar.h>

#include <string>

#include "../common/app_info.h"
#include "../common/csc_helper.h"
#include "../common/netcache_policy.h"
#include "../common/rollback_manager.h"
#include "../common/theme_helper.h"
#include "settings.h"

namespace synccrest {

namespace {

enum AdminCtrlIds : int {
    IDC_ADM_TAB_MODE = 5001,
    IDC_ADM_TAB_SERVER = 5002,
    IDC_ADM_TAB_CSC = 5003,

    // Mode tab
    IDC_ADM_RB_CSC = 5010,
    IDC_ADM_RB_ENHANCED = 5011,
    IDC_ADM_RB_SERVER = 5012,
    IDC_ADM_CHK_HEADLESS = 5013,
    IDC_ADM_LBL_MODE_DESC = 5014,
    IDC_ADM_CHK_TB_ENABLE = 5015,
    IDC_ADM_ED_TB_PIPE = 5016,

    // Server / Tunnel tab
    IDC_ADM_ED_HOST = 5020,
    IDC_ADM_ED_PORT = 5021,
    IDC_ADM_CB_AUTH = 5022,
    IDC_ADM_ED_TOKEN = 5023,
    IDC_ADM_CHK_AUTOTUNE = 5024,
    IDC_ADM_ED_CHUNK_KB = 5025,
    IDC_ADM_ED_STREAMS = 5026,
    IDC_ADM_CHK_COMPRESS = 5027,
    IDC_ADM_ED_BW_MBPS = 5028,

    // CSC Policy tab
    IDC_ADM_CB_SLOWLINK = 5030,
    IDC_ADM_ED_LATENCY = 5031,
    IDC_ADM_CB_BGSYNC = 5032,
    IDC_ADM_ED_BGMIN = 5033,
    IDC_ADM_CHK_METERED = 5034,
    IDC_ADM_BTN_APPLY_CSC = 5035,
    IDC_ADM_LBL_CSC_STATUS = 5036,

    // Footer
    IDC_ADM_BTN_SAVE = 5090,
    IDC_ADM_BTN_CANCEL = 5091
};

struct AdminState {
    AdminSettings orig;
    AdminSettings work;
    NetCachePolicyState origCsc;
    NetCachePolicyState workCsc;
    int activeTab = 0;
    std::vector<HWND> tabs[3];
    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    UINT dpi = 96;
    DialogTheme theme;
    bool saved = false;
    bool *pClosed = nullptr;
};

int S(int px, UINT dpi) { return MulDiv(px, static_cast<int>(dpi), 96); }

void ApplyF(HWND h, HFONT f) {
    if (h && f) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
}

void ShowAdminTab(HWND dlg, AdminState *st, int tab) {
    st->activeTab = tab;
    for (int t = 0; t < 3; ++t) {
        int cmd = (t == tab) ? SW_SHOW : SW_HIDE;
        for (HWND h : st->tabs[t]) {
            if (h && IsWindow(h)) ShowWindow(h, cmd);
        }
    }
    const int ids[3] = {IDC_ADM_TAB_MODE, IDC_ADM_TAB_SERVER, IDC_ADM_TAB_CSC};
    for (int t = 0; t < 3; ++t) {
        HWND b = GetDlgItem(dlg, ids[t]);
        if (b) {
            ApplyF(b, t == tab ? st->boldFont : st->uiFont);
            EnableWindow(b, t != tab);
        }
    }
}

void PopulateAdmin(HWND dlg, const AdminState *st) {
    CheckRadioButton(dlg, IDC_ADM_RB_CSC, IDC_ADM_RB_SERVER,
                     st->work.operatingMode == MODE_ENHANCED ? IDC_ADM_RB_ENHANCED :
                     st->work.operatingMode == MODE_SERVER ? IDC_ADM_RB_SERVER : IDC_ADM_RB_CSC);
    CheckDlgButton(dlg, IDC_ADM_CHK_HEADLESS, st->work.serverHeadless ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_ADM_CHK_TB_ENABLE, st->work.turnBuckleEnabled ? BST_CHECKED : BST_UNCHECKED);
    SetDlgItemTextW(dlg, IDC_ADM_ED_TB_PIPE, st->work.turnBucklePipeName.c_str());

    SetDlgItemTextW(dlg, IDC_ADM_ED_HOST, st->work.serverHost.c_str());
    SetDlgItemInt(dlg, IDC_ADM_ED_PORT, static_cast<UINT>(st->work.serverPort), FALSE);
    SendDlgItemMessageW(dlg, IDC_ADM_CB_AUTH, CB_SETCURSEL, st->work.serverAuthMode, 0);
    SetDlgItemTextW(dlg, IDC_ADM_ED_TOKEN, st->work.serverAuthToken.c_str());
    bool autoTune = (st->work.tunnelTuningMode == static_cast<int>(core::TunnelTuningMode::Auto));
    CheckDlgButton(dlg, IDC_ADM_CHK_AUTOTUNE, autoTune ? BST_CHECKED : BST_UNCHECKED);
    SetDlgItemInt(dlg, IDC_ADM_ED_CHUNK_KB, static_cast<UINT>(st->work.manualChunkSizeKb), FALSE);
    SetDlgItemInt(dlg, IDC_ADM_ED_STREAMS, static_cast<UINT>(st->work.manualMaxStreams), FALSE);
    CheckDlgButton(dlg, IDC_ADM_CHK_COMPRESS, st->work.compressionEnabled ? BST_CHECKED : BST_UNCHECKED);
    SetDlgItemInt(dlg, IDC_ADM_ED_BW_MBPS, static_cast<UINT>(st->work.bandwidthLimitMbps), FALSE);
    EnableWindow(GetDlgItem(dlg, IDC_ADM_ED_CHUNK_KB), !autoTune);
    EnableWindow(GetDlgItem(dlg, IDC_ADM_ED_STREAMS), !autoTune);

    SendDlgItemMessageW(dlg, IDC_ADM_CB_SLOWLINK, CB_SETCURSEL, st->workCsc.slowLinkMode, 0);
    SetDlgItemInt(dlg, IDC_ADM_ED_LATENCY, static_cast<UINT>(st->workCsc.slowLinkLatencyMs), FALSE);
    SendDlgItemMessageW(dlg, IDC_ADM_CB_BGSYNC, CB_SETCURSEL, st->workCsc.bgSyncMode, 0);
    SetDlgItemInt(dlg, IDC_ADM_ED_BGMIN, static_cast<UINT>(st->workCsc.bgSyncIntervalMin), FALSE);
    CheckDlgButton(dlg, IDC_ADM_CHK_METERED, st->workCsc.allowMeteredSync ? BST_CHECKED : BST_UNCHECKED);
}

void ReadAdmin(HWND dlg, AdminState *st) {
    if (IsDlgButtonChecked(dlg, IDC_ADM_RB_ENHANCED) == BST_CHECKED) {
        st->work.operatingMode = MODE_ENHANCED;
    } else if (IsDlgButtonChecked(dlg, IDC_ADM_RB_SERVER) == BST_CHECKED) {
        st->work.operatingMode = MODE_SERVER;
    } else {
        st->work.operatingMode = MODE_CSC;
    }
    st->work.serverHeadless = (IsDlgButtonChecked(dlg, IDC_ADM_CHK_HEADLESS) == BST_CHECKED);
    st->work.turnBuckleEnabled = (IsDlgButtonChecked(dlg, IDC_ADM_CHK_TB_ENABLE) == BST_CHECKED);
    wchar_t buf[512]{};
    GetDlgItemTextW(dlg, IDC_ADM_ED_TB_PIPE, buf, ARRAYSIZE(buf));
    st->work.turnBucklePipeName = buf;

    GetDlgItemTextW(dlg, IDC_ADM_ED_HOST, buf, ARRAYSIZE(buf));
    st->work.serverHost = buf;
    st->work.serverPort = static_cast<int>(GetDlgItemInt(dlg, IDC_ADM_ED_PORT, nullptr, FALSE));
    int auth = static_cast<int>(SendDlgItemMessageW(dlg, IDC_ADM_CB_AUTH, CB_GETCURSEL, 0, 0));
    if (auth >= 0) st->work.serverAuthMode = auth;
    GetDlgItemTextW(dlg, IDC_ADM_ED_TOKEN, buf, ARRAYSIZE(buf));
    st->work.serverAuthToken = buf;
    st->work.tunnelTuningMode = (IsDlgButtonChecked(dlg, IDC_ADM_CHK_AUTOTUNE) == BST_CHECKED)
                                    ? static_cast<int>(core::TunnelTuningMode::Auto)
                                    : static_cast<int>(core::TunnelTuningMode::Manual);
    st->work.manualChunkSizeKb = static_cast<int>(GetDlgItemInt(dlg, IDC_ADM_ED_CHUNK_KB, nullptr, FALSE));
    st->work.manualMaxStreams = static_cast<int>(GetDlgItemInt(dlg, IDC_ADM_ED_STREAMS, nullptr, FALSE));
    st->work.compressionEnabled = (IsDlgButtonChecked(dlg, IDC_ADM_CHK_COMPRESS) == BST_CHECKED);
    st->work.bandwidthLimitMbps = static_cast<int>(GetDlgItemInt(dlg, IDC_ADM_ED_BW_MBPS, nullptr, FALSE));
    st->work.Clamp();

    int sl = static_cast<int>(SendDlgItemMessageW(dlg, IDC_ADM_CB_SLOWLINK, CB_GETCURSEL, 0, 0));
    if (sl >= 0) st->workCsc.slowLinkMode = sl;
    st->workCsc.slowLinkLatencyMs = static_cast<int>(GetDlgItemInt(dlg, IDC_ADM_ED_LATENCY, nullptr, FALSE));
    int bg = static_cast<int>(SendDlgItemMessageW(dlg, IDC_ADM_CB_BGSYNC, CB_GETCURSEL, 0, 0));
    if (bg >= 0) st->workCsc.bgSyncMode = bg;
    st->workCsc.bgSyncIntervalMin = static_cast<int>(GetDlgItemInt(dlg, IDC_ADM_ED_BGMIN, nullptr, FALSE));
    st->workCsc.allowMeteredSync = (IsDlgButtonChecked(dlg, IDC_ADM_CHK_METERED) == BST_CHECKED);
    st->workCsc.Clamp();
}

LRESULT CALLBACK AdminWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<AdminState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_NCCREATE: {
            auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
            st = reinterpret_cast<AdminState *>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            st->dpi = GetDpiForWindowCompat(hwnd);
            return TRUE;
        }
        case WM_CREATE: {
            if (!st) return -1;
            const UINT d = st->dpi;
            HINSTANCE inst = GetModuleHandleW(nullptr);
            int lfH = -MulDiv(9, static_cast<int>(d), 72);
            st->uiFont = CreateFontW(lfH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                     DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                     CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            st->boldFont = CreateFontW(lfH, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            int curTab = -1;
            auto trk = [&](HWND h) {
                if (curTab >= 0 && curTab < 3) st->tabs[curTab].push_back(h);
                return h;
            };
            auto addBtn = [&](LPCWSTR t, int id, int x, int y, int w, int h, DWORD extra = 0) {
                HWND hw = CreateWindowExW(0, L"BUTTON", t, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON | extra,
                                          S(x, d), S(y, d), S(w, d), S(h, d), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
                ApplyF(hw, st->uiFont);
                return trk(hw);
            };
            auto addGrp = [&](LPCWSTR t, int x, int y, int w, int h) {
                HWND hw = CreateWindowExW(0, L"BUTTON", t, WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                          S(x, d), S(y, d), S(w, d), S(h, d), hwnd, nullptr, inst, nullptr);
                ApplyF(hw, st->boldFont);
                return trk(hw);
            };
            auto addLbl = [&](LPCWSTR t, int x, int y, int w, int h, int id = 0) {
                HWND hw = CreateWindowExW(0, L"STATIC", t, WS_CHILD | WS_VISIBLE | SS_LEFT,
                                          S(x, d), S(y, d), S(w, d), S(h, d), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
                ApplyF(hw, st->uiFont);
                return trk(hw);
            };
            auto addChk = [&](LPCWSTR t, int id, int x, int y, int w, int h) {
                HWND hw = CreateWindowExW(0, L"BUTTON", t, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                          S(x, d), S(y, d), S(w, d), S(h, d), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
                ApplyF(hw, st->uiFont);
                return trk(hw);
            };
            auto addRadio = [&](LPCWSTR t, int id, int x, int y, int w, int h, DWORD extra = 0) {
                HWND hw = CreateWindowExW(0, L"BUTTON", t, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON | extra,
                                          S(x, d), S(y, d), S(w, d), S(h, d), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
                ApplyF(hw, st->uiFont);
                return trk(hw);
            };
            auto addEdit = [&](int id, int x, int y, int w, int h, DWORD extra = 0) {
                HWND hw = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                          WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | extra,
                                          S(x, d), S(y, d), S(w, d), S(h, d), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
                ApplyF(hw, st->uiFont);
                return trk(hw);
            };
            auto addCombo = [&](int id, int x, int y, int w, int h) {
                HWND hw = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                          WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                                          S(x, d), S(y, d), S(w, d), S(h, d), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
                ApplyF(hw, st->uiFont);
                return trk(hw);
            };

            addBtn(L"Mode && TurnBuckle", IDC_ADM_TAB_MODE, 14, 12, 160, 30);
            addBtn(L"Server && Tunnel", IDC_ADM_TAB_SERVER, 180, 12, 150, 30);
            addBtn(L"Windows CSC Policy", IDC_ADM_TAB_CSC, 336, 12, 160, 30);

            // Tab 0: Operating Mode & TurnBuckle
            curTab = 0;
            addGrp(L"Operating Mode (Machine-Wide)", 14, 52, 612, 166);
            addRadio(L"Standard Client (Windows Offline Files / CSC) — Default", IDC_ADM_RB_CSC, 30, 80, 560, 22, WS_GROUP);
            addRadio(L"Enhanced Client (SyncCrest Server + Cloud Placeholders)", IDC_ADM_RB_ENHANCED, 30, 108, 560, 22);
            addRadio(L"SyncCrest Server (Indexer + Streaming TLS Host)", IDC_ADM_RB_SERVER, 30, 136, 560, 22);
            addChk(L"Headless Server mode (no tray GUI)", IDC_ADM_CHK_HEADLESS, 52, 162, 300, 22);
            addLbl(L"Switching away from Enhanced Client runs a safe rollback checklist before detaching sync roots.",
                   30, 190, 576, 20, IDC_ADM_LBL_MODE_DESC);

            addGrp(L"TurnBuckle IPC Endpoint", 14, 228, 612, 102);
            addChk(L"Enable TurnBuckle VPN/zTNA IPC integration machine-wide", IDC_ADM_CHK_TB_ENABLE, 30, 254, 460, 22);
            addLbl(L"Named Pipe:", 30, 286, 86, 20);
            addEdit(IDC_ADM_ED_TB_PIPE, 120, 283, 480, 24);

            // Tab 1: Server & Tunnel Tuning
            curTab = 1;
            addGrp(L"Enhanced Client Server Connection", 14, 52, 612, 146);
            addLbl(L"Server Host:", 30, 80, 96, 20);
            addEdit(IDC_ADM_ED_HOST, 130, 77, 320, 24);
            addLbl(L"Port:", 466, 80, 40, 20);
            addEdit(IDC_ADM_ED_PORT, 510, 77, 88, 24, ES_NUMBER);
            addLbl(L"Auth Mode:", 30, 114, 96, 20);
            HWND cbAuth = addCombo(IDC_ADM_CB_AUTH, 130, 111, 260, 110);
            SendMessageW(cbAuth, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Windows Integrated (SSPI / Kerberos)"));
            SendMessageW(cbAuth, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Enrollment Token"));
            SendMessageW(cbAuth, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Both (Auto-negotiate)"));
            addLbl(L"Token (DPAPI):", 30, 148, 96, 20);
            addEdit(IDC_ADM_ED_TOKEN, 130, 145, 468, 24, ES_PASSWORD);

            addGrp(L"Adaptive Tunnel Tuning && Compression", 14, 208, 612, 122);
            addChk(L"Auto-tune chunk size && parallel streams from RTT / TurnBuckle", IDC_ADM_CHK_AUTOTUNE, 30, 234, 480, 22);
            addLbl(L"Chunk (KB):", 30, 266, 82, 20);
            addEdit(IDC_ADM_ED_CHUNK_KB, 116, 263, 76, 24, ES_NUMBER);
            addLbl(L"Streams:", 210, 266, 62, 20);
            addEdit(IDC_ADM_ED_STREAMS, 276, 263, 60, 24, ES_NUMBER);
            addLbl(L"BW Cap (Mbps, 0=off):", 354, 266, 140, 20);
            addEdit(IDC_ADM_ED_BW_MBPS, 498, 263, 100, 24, ES_NUMBER);
            addChk(L"Enable LZ4 wire compression (auto-skips media/archives)", IDC_ADM_CHK_COMPRESS, 30, 296, 460, 22);

            // Tab 2: Windows CSC Policy
            curTab = 2;
            addGrp(L"Windows Offline Files (NetCache) Group Policy", 14, 52, 612, 278);
            addLbl(L"Slow-Link Mode:", 30, 82, 116, 20);
            HWND cbSl = addCombo(IDC_ADM_CB_SLOWLINK, 152, 79, 260, 120);
            SendMessageW(cbSl, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Windows Default (~80 ms)"));
            SendMessageW(cbSl, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Always Offline / Fast Local (1 ms)"));
            SendMessageW(cbSl, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Custom Latency (ms)"));
            SendMessageW(cbSl, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Disabled"));
            addLbl(L"Custom ms:", 430, 82, 74, 20);
            addEdit(IDC_ADM_ED_LATENCY, 508, 79, 90, 24, ES_NUMBER);

            addLbl(L"Background Sync:", 30, 120, 116, 20);
            HWND cbBg = addCombo(IDC_ADM_CB_BGSYNC, 152, 117, 260, 100);
            SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Windows Default"));
            SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Custom Interval (min)"));
            addLbl(L"Minutes:", 430, 120, 74, 20);
            addEdit(IDC_ADM_ED_BGMIN, 508, 117, 90, 24, ES_NUMBER);

            addChk(L"Allow CSC sync on metered / hotspot networks", IDC_ADM_CHK_METERED, 30, 158, 420, 22);
            addBtn(L"Apply CSC Policy Now", IDC_ADM_BTN_APPLY_CSC, 30, 198, 190, 30);
            addLbl(L"", 234, 204, 360, 22, IDC_ADM_LBL_CSC_STATUS);

            // Footer
            curTab = -1;
            addBtn(L"Save Settings", IDC_ADM_BTN_SAVE, 422, 346, 108, 30, BS_DEFPUSHBUTTON);
            addBtn(L"Close", IDC_ADM_BTN_CANCEL, 538, 346, 88, 30);

            PopulateAdmin(hwnd, st);
            ShowAdminTab(hwnd, st, 0);
            ApplyDialogDarkTheme(hwnd, st->theme);
            return 0;
        }
        case WM_ERASEBKGND:
            if (st && HandleThemeEraseBkgnd(hwnd, reinterpret_cast<HDC>(wParam), st->theme)) return 1;
            break;
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            if (st) {
                LRESULT r = 0;
                if (HandleThemeCtlColor(msg, reinterpret_cast<HDC>(wParam),
                                        reinterpret_cast<HWND>(lParam), st->theme, r)) {
                    return r;
                }
            }
            break;
        }
        case WM_SETTINGCHANGE: {
            if (st && lParam &&
                _wcsicmp(reinterpret_cast<LPCWSTR>(lParam), L"ImmersiveColorSet") == 0) {
                ApplyDialogDarkTheme(hwnd, st->theme);
            }
            return 0;
        }
        case WM_COMMAND: {
            if (!st) break;
            int id = LOWORD(wParam);
            if (id == IDC_ADM_TAB_MODE) { ShowAdminTab(hwnd, st, 0); return 0; }
            if (id == IDC_ADM_TAB_SERVER) { ShowAdminTab(hwnd, st, 1); return 0; }
            if (id == IDC_ADM_TAB_CSC) { ShowAdminTab(hwnd, st, 2); return 0; }
            if (id == IDC_ADM_CHK_AUTOTUNE) {
                bool at = (IsDlgButtonChecked(hwnd, IDC_ADM_CHK_AUTOTUNE) == BST_CHECKED);
                EnableWindow(GetDlgItem(hwnd, IDC_ADM_ED_CHUNK_KB), !at);
                EnableWindow(GetDlgItem(hwnd, IDC_ADM_ED_STREAMS), !at);
                return 0;
            }
            if (id == IDC_ADM_BTN_APPLY_CSC) {
                ReadAdmin(hwnd, st);
                DWORD err = ERROR_SUCCESS;
                bool ok = ApplyNetCachePolicyElevated(hwnd, st->workCsc, err);
                SetDlgItemTextW(hwnd, IDC_ADM_LBL_CSC_STATUS,
                                ok ? L"CSC policy applied." : L"Failed to apply policy.");
                return 0;
            }
            if (id == IDC_ADM_BTN_SAVE) {
                ReadAdmin(hwnd, st);
                bool modeChanged = (st->work.operatingMode != st->orig.operatingMode);
                bool headlessChanged = (st->work.operatingMode == MODE_SERVER &&
                                        st->work.serverHeadless != st->orig.serverHeadless);
                if (modeChanged && st->orig.operatingMode == MODE_ENHANCED) {
                    int ans = MessageBoxW(
                        hwnd,
                        L"You are switching away from Enhanced Client mode.\n\n"
                        L"Restore any redirected Known Folders (Desktop/Documents/etc.) back to their original pre-SyncCrest paths now?",
                        L"SyncCrest Mode Switch Rollback", MB_YESNOCANCEL | MB_ICONQUESTION);
                    if (ans == IDCANCEL) return 0;
                    if (ans == IDYES) {
                        RollbackOptions rbOpts;
                        rbOpts.restoreKnownFolders = true;
                        rbOpts.reenableCscIfWeDisabled = true;
                        std::wstring rbErr;
                        ExecuteEnhancedRollback(rbOpts, nullptr, rbErr);
                    }
                }
                if (!SaveAdminSettings(st->work)) {
                    MessageBoxW(hwnd, L"Failed writing machine settings to HKLM. Ensure this dialog is running elevated.",
                                L"SyncCrest Admin", MB_ICONERROR | MB_OK);
                    return 0;
                }
                if (modeChanged || headlessChanged) {
                    wchar_t exeBuf[MAX_PATH * 2]{};
                    GetModuleFileNameW(nullptr, exeBuf, ARRAYSIZE(exeBuf));
                    HKEY hRun = nullptr;
                    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_RUN_KEY, 0, nullptr,
                                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_WOW64_64KEY,
                                        nullptr, &hRun, nullptr) == ERROR_SUCCESS) {
                        if (st->work.operatingMode == MODE_SERVER && st->work.serverHeadless) {
                            RegDeleteValueW(hRun, REG_RUN_VALUE);
                        } else {
                            std::wstring runVal = L"\"" + std::wstring(exeBuf) + L"\"";
                            if (st->work.operatingMode == MODE_SERVER) {
                                runVal += L" --server-ui";
                            }
                            RegSetValueExW(hRun, REG_RUN_VALUE, 0, REG_SZ,
                                           reinterpret_cast<const BYTE *>(runVal.c_str()),
                                           static_cast<DWORD>((runVal.size() + 1) * sizeof(wchar_t)));
                        }
                        RegCloseKey(hRun);
                    }
                }
                if (modeChanged) {
                    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
                    if (scm) {
                        if (st->work.operatingMode == MODE_CSC) {
                            SC_HANDLE svc = OpenServiceW(scm, SVC_NAME, SERVICE_STOP | SERVICE_CHANGE_CONFIG);
                            if (svc) {
                                SERVICE_STATUS ss{};
                                ControlService(svc, SERVICE_CONTROL_STOP, &ss);
                                ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DEMAND_START,
                                                     SERVICE_NO_CHANGE, nullptr, nullptr, nullptr,
                                                     nullptr, nullptr, nullptr, nullptr);
                                CloseServiceHandle(svc);
                            }
                        } else {
                            wchar_t exeBuf[MAX_PATH * 2]{};
                            GetModuleFileNameW(nullptr, exeBuf, ARRAYSIZE(exeBuf));
                            std::wstring dir = exeBuf;
                            size_t sl = dir.find_last_of(L"\\/");
                            if (sl != std::wstring::npos) dir.resize(sl);
                            std::wstring svcCmd = L"\"" + dir + L"\\" + SVC_EXE_NAME + L"\"";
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
                        }
                        CloseServiceHandle(scm);
                    }
                }
                st->orig = st->work;
                st->saved = true;
                if (modeChanged) {
                    MessageBoxW(hwnd,
                                L"Operating mode updated. Restart SyncCrest to activate the new mode.",
                                L"SyncCrest Admin", MB_ICONINFORMATION | MB_OK);
                }
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_ADM_BTN_CANCEL) {
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            if (st && st->pClosed) {
                *st->pClosed = true;
            }
            return 0;
        case WM_NCDESTROY:
            if (st) {
                if (st->uiFont) DeleteObject(st->uiFont);
                if (st->boldFont) DeleteObject(st->boldFont);
                delete st;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool RegisterAdminClass(HINSTANCE inst) {
    static bool reg = false;
    if (reg) return true;
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = AdminWndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = ADMIN_SETTINGS_WND_CLASS;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    reg = (RegisterClassExW(&wc) != 0);
    return reg;
}

}  // namespace

int RunAdminSettingsDialogModal(HWND owner) {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    if (!RegisterAdminClass(inst)) return 1;

    bool closed = false;
    auto *st = new AdminState();
    st->pClosed = &closed;
    st->orig = LoadAdminSettings();
    st->work = st->orig;
    st->origCsc = ReadNetCachePolicy();
    st->workCsc = st->origCsc;

    UINT dpi = GetDpiForWindowCompat(owner);
    RECT wa{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    RECT rc{0, 0, S(640, dpi), S(390, dpi)};
    AdjustWindowRectEx(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, FALSE, WS_EX_DLGMODALFRAME);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    int x = wa.left + ((wa.right - wa.left) - w) / 2;
    int y = wa.top + ((wa.bottom - wa.top) - h) / 2;

    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME, ADMIN_SETTINGS_WND_CLASS,
        L"SyncCrest - Administrator Settings",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        x, y, w, h, owner, nullptr, inst, st);
    if (!dlg) {
        delete st;
        return 1;
    }

    bool disabledOwner = false;
    if (owner && IsWindow(owner) && IsWindowEnabled(owner)) {
        EnableWindow(owner, FALSE);
        disabledOwner = true;
    }
    MSG msg{};
    bool gotQuit = false;
    WPARAM quitCode = 0;
    while (!closed && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (msg.message == WM_QUIT) {
        gotQuit = true;
        quitCode = msg.wParam;
    }
    if (disabledOwner && IsWindow(owner)) {
        EnableWindow(owner, TRUE);
        SetForegroundWindow(owner);
    }
    if (gotQuit) {
        PostQuitMessage(static_cast<int>(quitCode));
    }
    return 0;
}

bool OpenOrLaunchAdminSettings(HWND owner) {
    if (IsProcessElevated()) {
        RunAdminSettingsDialogModal(owner);
        return true;
    }
    wchar_t exeBuf[MAX_PATH * 2]{};
    GetModuleFileNameW(nullptr, exeBuf, ARRAYSIZE(exeBuf));
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.hwnd = owner;
    sei.lpVerb = L"runas";
    sei.lpFile = exeBuf;
    sei.lpParameters = L"--admin-settings";
    sei.nShow = SW_SHOWNORMAL;
    return ShellExecuteExW(&sei) != FALSE;
}

}  // namespace synccrest
