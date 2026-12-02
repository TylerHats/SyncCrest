#include "settings_dialog.h"

#include <commctrl.h>
#include <windows.h>
#include <algorithm>
#include <cmath>
#include <wchar.h>

#include "../common/app_info.h"
#include "../common/theme_helper.h"
#include "renderer.h"

namespace synccrest {

namespace {

enum ControlIds : int {
    IDC_CB_DISPLAY_MODE = 1000,
    IDC_CB_BG_STYLE = 1001,
    IDC_SL_OPACITY = 1002,
    IDC_LBL_OPACITY_VAL = 1003,
    IDC_SL_RADIUS = 1004,
    IDC_LBL_RADIUS_VAL = 1005,
    IDC_SL_SCALE = 1006,
    IDC_LBL_SCALE_VAL = 1007,
    IDC_SL_THICKNESS = 1008,
    IDC_LBL_THICKNESS_VAL = 1009,
    IDC_CB_TEXT_COLOR = 1010,
    IDC_CHK_SHOW_LABEL = 1011,
    IDC_CHK_SHOW_COUNT = 1012,
    IDC_CHK_TEXT_SHADOW = 1013,
    IDC_CHK_SHOW_SPEED = 1014,
    IDC_CHK_SHOW_ETA = 1015,

    IDC_ED_MONITOR_PATH = 1020,
    IDC_LBL_DETECTED_SHARES = 1021,
    IDC_ED_POLL_SEC = 1022,
    IDC_UD_POLL_SEC = 1023,
    IDC_CB_CONFLICT = 1024,
    IDC_CHK_SYNC_STARTUP = 1025,
    IDC_CHK_SYNC_RECONNECT = 1026,
    IDC_CHK_SHUTDOWN_GUARD = 1027,

    IDC_CHK_LOCK_POS = 1030,
    IDC_BTN_RESET_POS = 1031,
    IDC_CHK_NOTIFICATIONS = 1032,

    IDC_BTN_DEFAULTS = 1040,
    IDC_BTN_APPLY = 1041,
    IDC_BTN_OK = 1042,
    IDC_BTN_CANCEL = 1043
};

struct DialogState {
    HWND ownerWidget = nullptr;
    AppSettings originalSettings;
    AppSettings workingSettings;
    std::wstring detectedShares;
    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    UINT dpi = 96;
    bool initialized = false;
    bool committed = false;
    DialogTheme theme;
};

int S(int logicalPx, UINT dpi) {
    return MulDiv(logicalPx, static_cast<int>(dpi), 96);
}

void ApplyFont(HWND ctrl, HFONT font) {
    if (ctrl && font) {
        SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
}

void SetValueLabelPercent(HWND dlg, int id, int val) {
    wchar_t buf[32]{};
    _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%d%%", val);
    SetDlgItemTextW(dlg, id, buf);
}

void SetValueLabelPx(HWND dlg, int id, int val) {
    wchar_t buf[32]{};
    _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%d px", val);
    SetDlgItemTextW(dlg, id, buf);
}

void UpdateDependentControlStates(HWND dlg, const AppSettings &s) {
    bool hasDesktop = (s.displayMode != DISPLAY_TRAY);
    bool hasBg = hasDesktop && (ResolveEffectiveBgStyle(s.bgStyle) != BG_NONE || s.bgStyle == BG_AUTO);
    if (hasDesktop && s.bgStyle == BG_NONE) {
        hasBg = false;
    }

    EnableWindow(GetDlgItem(dlg, IDC_CB_BG_STYLE), hasDesktop);
    EnableWindow(GetDlgItem(dlg, IDC_SL_OPACITY), hasBg);
    EnableWindow(GetDlgItem(dlg, IDC_SL_RADIUS), hasBg);
    EnableWindow(GetDlgItem(dlg, IDC_SL_SCALE), hasDesktop);
    EnableWindow(GetDlgItem(dlg, IDC_SL_THICKNESS), hasDesktop);
    EnableWindow(GetDlgItem(dlg, IDC_CHK_SHOW_LABEL), hasDesktop);
    EnableWindow(GetDlgItem(dlg, IDC_CHK_SHOW_COUNT), s.showLabel || !hasDesktop);
    EnableWindow(GetDlgItem(dlg, IDC_CHK_TEXT_SHADOW), hasDesktop && s.showLabel);
    EnableWindow(GetDlgItem(dlg, IDC_CB_TEXT_COLOR), hasDesktop && s.showLabel);
    EnableWindow(GetDlgItem(dlg, IDC_CHK_SHOW_SPEED), hasDesktop && s.showLabel);
    EnableWindow(GetDlgItem(dlg, IDC_CHK_SHOW_ETA), hasDesktop && s.showLabel);
    EnableWindow(GetDlgItem(dlg, IDC_CHK_LOCK_POS), hasDesktop);
    EnableWindow(GetDlgItem(dlg, IDC_BTN_RESET_POS), hasDesktop);
}

void PopulateControlsFromSettings(HWND dlg, DialogState *st) {
    st->initialized = false;
    const AppSettings &s = st->workingSettings;

    SendDlgItemMessageW(dlg, IDC_CB_DISPLAY_MODE, CB_SETCURSEL, s.displayMode, 0);
    SendDlgItemMessageW(dlg, IDC_CB_BG_STYLE, CB_SETCURSEL, s.bgStyle, 0);
    SendDlgItemMessageW(dlg, IDC_SL_OPACITY, TBM_SETPOS, TRUE, s.bgOpacity);
    SetValueLabelPercent(dlg, IDC_LBL_OPACITY_VAL, s.bgOpacity);

    SendDlgItemMessageW(dlg, IDC_SL_RADIUS, TBM_SETPOS, TRUE, s.cornerRadius);
    SetValueLabelPx(dlg, IDC_LBL_RADIUS_VAL, s.cornerRadius);

    SendDlgItemMessageW(dlg, IDC_SL_SCALE, TBM_SETPOS, TRUE, s.scalePercent);
    SetValueLabelPercent(dlg, IDC_LBL_SCALE_VAL, s.scalePercent);

    SendDlgItemMessageW(dlg, IDC_SL_THICKNESS, TBM_SETPOS, TRUE, s.arcThickness);
    SetValueLabelPx(dlg, IDC_LBL_THICKNESS_VAL, s.arcThickness);

    SendDlgItemMessageW(dlg, IDC_CB_TEXT_COLOR, CB_SETCURSEL, s.textColorMode, 0);

    SendDlgItemMessageW(dlg, IDC_CHK_SHOW_LABEL, BM_SETCHECK,
                        s.showLabel ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_SHOW_COUNT, BM_SETCHECK,
                        s.showCount ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_TEXT_SHADOW, BM_SETCHECK,
                        s.textShadow ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_SHOW_SPEED, BM_SETCHECK,
                        s.showTransferSpeed ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_SHOW_ETA, BM_SETCHECK,
                        s.showTransferEta ? BST_CHECKED : BST_UNCHECKED, 0);

    SetDlgItemTextW(dlg, IDC_ED_MONITOR_PATH, s.monitoredPath.c_str());
    SetDlgItemTextW(dlg, IDC_LBL_DETECTED_SHARES, st->detectedShares.c_str());

    SendDlgItemMessageW(dlg, IDC_UD_POLL_SEC, UDM_SETPOS32, 0, s.pollSeconds);
    SendDlgItemMessageW(dlg, IDC_CB_CONFLICT, CB_SETCURSEL, s.conflictPolicy, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_SYNC_STARTUP, BM_SETCHECK,
                        s.syncOnStartup ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_SYNC_RECONNECT, BM_SETCHECK,
                        s.syncOnReconnect ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_SHUTDOWN_GUARD, BM_SETCHECK,
                        s.shutdownGuard ? BST_CHECKED : BST_UNCHECKED, 0);

    SendDlgItemMessageW(dlg, IDC_CHK_LOCK_POS, BM_SETCHECK,
                        s.lockPosition ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_NOTIFICATIONS, BM_SETCHECK,
                        s.showNotifications ? BST_CHECKED : BST_UNCHECKED, 0);

    UpdateDependentControlStates(dlg, s);
    st->initialized = true;
}

void ReadControlsIntoWorking(HWND dlg, DialogState *st) {
    AppSettings &s = st->workingSettings;

    int sel = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_DISPLAY_MODE, CB_GETCURSEL, 0, 0));
    if (sel >= 0) s.displayMode = sel;

    sel = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_BG_STYLE, CB_GETCURSEL, 0, 0));
    if (sel >= 0) s.bgStyle = sel;

    s.bgOpacity = static_cast<int>(SendDlgItemMessageW(dlg, IDC_SL_OPACITY, TBM_GETPOS, 0, 0));
    s.cornerRadius = static_cast<int>(SendDlgItemMessageW(dlg, IDC_SL_RADIUS, TBM_GETPOS, 0, 0));
    s.scalePercent = static_cast<int>(SendDlgItemMessageW(dlg, IDC_SL_SCALE, TBM_GETPOS, 0, 0));
    s.arcThickness = static_cast<int>(SendDlgItemMessageW(dlg, IDC_SL_THICKNESS, TBM_GETPOS, 0, 0));

    sel = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_TEXT_COLOR, CB_GETCURSEL, 0, 0));
    if (sel >= 0) s.textColorMode = sel;

    s.showLabel = (IsDlgButtonChecked(dlg, IDC_CHK_SHOW_LABEL) == BST_CHECKED);
    s.showCount = (IsDlgButtonChecked(dlg, IDC_CHK_SHOW_COUNT) == BST_CHECKED);
    s.textShadow = (IsDlgButtonChecked(dlg, IDC_CHK_TEXT_SHADOW) == BST_CHECKED);
    s.showTransferSpeed = (IsDlgButtonChecked(dlg, IDC_CHK_SHOW_SPEED) == BST_CHECKED);
    s.showTransferEta = (IsDlgButtonChecked(dlg, IDC_CHK_SHOW_ETA) == BST_CHECKED);

    wchar_t pathBuf[512]{};
    GetDlgItemTextW(dlg, IDC_ED_MONITOR_PATH, pathBuf, ARRAYSIZE(pathBuf));
    s.monitoredPath = pathBuf;

    BOOL pollErr = FALSE;
    int pollVal = static_cast<int>(
        SendDlgItemMessageW(dlg, IDC_UD_POLL_SEC, UDM_GETPOS32, 0, reinterpret_cast<LPARAM>(&pollErr)));
    if (!pollErr) {
        s.pollSeconds = pollVal;
    } else {
        int raw = GetDlgItemInt(dlg, IDC_ED_POLL_SEC, &pollErr, FALSE);
        if (pollErr) s.pollSeconds = raw;
    }

    sel = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_CONFLICT, CB_GETCURSEL, 0, 0));
    if (sel >= 0) s.conflictPolicy = sel;

    s.syncOnStartup = (IsDlgButtonChecked(dlg, IDC_CHK_SYNC_STARTUP) == BST_CHECKED);
    s.syncOnReconnect = (IsDlgButtonChecked(dlg, IDC_CHK_SYNC_RECONNECT) == BST_CHECKED);
    s.shutdownGuard = (IsDlgButtonChecked(dlg, IDC_CHK_SHUTDOWN_GUARD) == BST_CHECKED);
    s.lockPosition = (IsDlgButtonChecked(dlg, IDC_CHK_LOCK_POS) == BST_CHECKED);
    s.showNotifications = (IsDlgButtonChecked(dlg, IDC_CHK_NOTIFICATIONS) == BST_CHECKED);

    s.Clamp();

    SetValueLabelPercent(dlg, IDC_LBL_OPACITY_VAL, s.bgOpacity);
    SetValueLabelPx(dlg, IDC_LBL_RADIUS_VAL, s.cornerRadius);
    SetValueLabelPercent(dlg, IDC_LBL_SCALE_VAL, s.scalePercent);
    SetValueLabelPx(dlg, IDC_LBL_THICKNESS_VAL, s.arcThickness);

    UpdateDependentControlStates(dlg, s);
}

void SendPreview(DialogState *st, bool persist) {
    if (!st->ownerWidget || !IsWindow(st->ownerWidget)) {
        return;
    }
    auto *copy = new AppSettings(st->workingSettings);
    SendMessageW(st->ownerWidget, WM_APP_SETTINGS_PREVIEW, persist ? 1 : 0,
                 reinterpret_cast<LPARAM>(copy));
    if (persist) {
        st->originalSettings = st->workingSettings;
    }
}

void CreateFonts(DialogState *st) {
    if (st->uiFont) DeleteObject(st->uiFont);
    if (st->boldFont) DeleteObject(st->boldFont);

    int lfHeight = -MulDiv(9, static_cast<int>(st->dpi), 72);
    st->uiFont = CreateFontW(lfHeight, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    st->boldFont = CreateFontW(lfHeight, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
}

void BuildControls(HWND dlg, DialogState *st) {
    const UINT d = st->dpi;
    HINSTANCE inst = GetModuleHandleW(nullptr);

    auto addGroup = [&](LPCWSTR text, int x, int y, int w, int h) {
        HWND hWnd = CreateWindowExW(0, L"BUTTON", text,
                                    WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                    S(x, d), S(y, d), S(w, d), S(h, d), dlg, nullptr, inst, nullptr);
        ApplyFont(hWnd, st->boldFont);
        return hWnd;
    };
    auto addLabel = [&](LPCWSTR text, int x, int y, int w, int h, int id = 0, DWORD extra = 0) {
        HWND hWnd = CreateWindowExW(0, L"STATIC", text,
                                    WS_CHILD | WS_VISIBLE | SS_LEFT | extra,
                                    S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hWnd, st->uiFont);
        return hWnd;
    };
    auto addCheck = [&](LPCWSTR text, int id, int x, int y, int w, int h) {
        HWND hWnd = CreateWindowExW(0, L"BUTTON", text,
                                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                    S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hWnd, st->uiFont);
        return hWnd;
    };
    auto addCombo = [&](int id, int x, int y, int w, int h) {
        HWND hWnd = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                                    S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hWnd, st->uiFont);
        return hWnd;
    };
    auto addSlider = [&](int id, int x, int y, int w, int h, int minV, int maxV, int freq) {
        HWND hWnd = CreateWindowExW(0, TRACKBAR_CLASSW, nullptr,
                                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | TBS_AUTOTICKS | TBS_HORZ,
                                    S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        SendMessageW(hWnd, TBM_SETRANGE, TRUE, MAKELPARAM(minV, maxV));
        SendMessageW(hWnd, TBM_SETTICFREQ, freq, 0);
        return hWnd;
    };
    auto addButton = [&](LPCWSTR text, int id, int x, int y, int w, int h, DWORD style = 0) {
        HWND hWnd = CreateWindowExW(0, L"BUTTON", text,
                                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON | style,
                                    S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hWnd, st->uiFont);
        return hWnd;
    };

    // Group 1: Visual Style & Display (y=10, h=278)
    addGroup(L"Display && Visual Style (Live Preview)", 14, 10, 432, 278);

    addLabel(L"Display Mode:", 28, 36, 105, 20);
    HWND cbDisp = addCombo(IDC_CB_DISPLAY_MODE, 140, 32, 288, 120);
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Both Desktop Widget & System Tray"));
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Desktop Widget Only"));
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"System Tray Icon Only"));

    addLabel(L"Background:", 28, 66, 105, 20);
    HWND cbBg = addCombo(IDC_CB_BG_STYLE, 140, 62, 288, 120);
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Follow System Theme (Auto)"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"None (Transparent Icon Only)"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Dark Translucent Rounded Card"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Light Translucent Rounded Card"));

    addLabel(L"Bg Opacity:", 28, 97, 105, 20);
    addSlider(IDC_SL_OPACITY, 136, 92, 232, 26, 0, 100, 10);
    addLabel(L"62%", 374, 97, 54, 20, IDC_LBL_OPACITY_VAL, SS_RIGHT);

    addLabel(L"Corner Radius:", 28, 126, 105, 20);
    addSlider(IDC_SL_RADIUS, 136, 121, 232, 26, 0, 32, 4);
    addLabel(L"16 px", 374, 126, 54, 20, IDC_LBL_RADIUS_VAL, SS_RIGHT);

    addLabel(L"Widget Size:", 28, 155, 105, 20);
    addSlider(IDC_SL_SCALE, 136, 150, 232, 26, 50, 250, 25);
    addLabel(L"100%", 374, 155, 54, 20, IDC_LBL_SCALE_VAL, SS_RIGHT);

    addLabel(L"Arc Thickness:", 28, 184, 105, 20);
    addSlider(IDC_SL_THICKNESS, 136, 179, 232, 26, 6, 18, 2);
    addLabel(L"10 px", 374, 184, 54, 20, IDC_LBL_THICKNESS_VAL, SS_RIGHT);

    addLabel(L"Label Color:", 28, 214, 105, 20);
    HWND cbTxt = addCombo(IDC_CB_TEXT_COLOR, 140, 210, 145, 110);
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Auto"));
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"White"));
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Black"));
    addCheck(L"Text shadow", IDC_CHK_TEXT_SHADOW, 300, 213, 130, 22);

    addCheck(L"Show status label", IDC_CHK_SHOW_LABEL, 28, 238, 165, 22);
    addCheck(L"Show pending file count", IDC_CHK_SHOW_COUNT, 206, 238, 215, 22);
    addCheck(L"Show transfer speed (MB/s)", IDC_CHK_SHOW_SPEED, 28, 262, 178, 22);
    addCheck(L"Show transfer ETA", IDC_CHK_SHOW_ETA, 206, 262, 215, 22);

    // Group 2: Offline Files Monitoring & Sync (y=296, h=196)
    addGroup(L"Offline Files Monitoring && Sync", 14, 296, 432, 196);

    addLabel(L"UNC Filter Path:", 28, 320, 105, 20);
    HWND edPath = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                  S(140, d), S(316, d), S(288, d), S(23, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_ED_MONITOR_PATH)),
                                  inst, nullptr);
    ApplyFont(edPath, st->uiFont);
    SendMessageW(edPath, EM_SETCUEBANNER, TRUE,
                 reinterpret_cast<LPARAM>(L"Blank = Auto-detect all Offline Files & Redirected Folders"));

    addLabel(L"Detected:", 28, 347, 105, 20);
    addLabel(L"Auto-detecting...", 140, 347, 288, 30, IDC_LBL_DETECTED_SHARES);

    addLabel(L"Poll Interval (s):", 28, 382, 105, 20);
    HWND edPoll = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"5",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER | ES_RIGHT,
                                  S(140, d), S(379, d), S(56, d), S(23, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_ED_POLL_SEC)),
                                  inst, nullptr);
    ApplyFont(edPoll, st->uiFont);
    HWND udPoll = CreateWindowExW(0, UPDOWN_CLASSW, nullptr,
                                  WS_CHILD | WS_VISIBLE | UDS_SETBUDDYINT | UDS_ALIGNRIGHT |
                                      UDS_ARROWKEYS | UDS_NOTHOUSANDS,
                                  0, 0, 0, 0, dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_UD_POLL_SEC)),
                                  inst, nullptr);
    SendMessageW(udPoll, UDM_SETBUDDY, reinterpret_cast<WPARAM>(edPoll), 0);
    SendMessageW(udPoll, UDM_SETRANGE32, 2, 60);

    addLabel(L"Conflict Policy:", 212, 382, 96, 20);
    HWND cbConf = addCombo(IDC_CB_CONFLICT, 310, 379, 118, 120);
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Sync Center"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Latest"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Local"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Remote"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Both"));

    addCheck(L"Trigger catch-up sync automatically at startup / logon", IDC_CHK_SYNC_STARTUP,
             28, 410, 395, 22);
    addCheck(L"Trigger catch-up sync when VPN / server reconnects", IDC_CHK_SYNC_RECONNECT,
             28, 434, 395, 22);
    addCheck(L"Warn before shutdown when offline uploads are pending", IDC_CHK_SHUTDOWN_GUARD,
             28, 458, 395, 22);

    // Group 3: Position & Notifications (y=500, h=82)
    addGroup(L"Desktop Position && Notifications", 14, 500, 432, 82);
    addCheck(L"Lock widget position (prevent accidental dragging)", IDC_CHK_LOCK_POS,
             28, 522, 290, 22);
    addButton(L"Reset Position", IDC_BTN_RESET_POS, 326, 519, 104, 26);
    addCheck(L"Show tray notifications for catch-up, uploads, and conflicts", IDC_CHK_NOTIFICATIONS,
             28, 550, 398, 22);

    // Footer buttons (y=592)
    addButton(L"Defaults", IDC_BTN_DEFAULTS, 14, 592, 86, 28);
    addButton(L"Apply", IDC_BTN_APPLY, 184, 592, 82, 28);
    addButton(L"OK", IDC_BTN_OK, 274, 592, 82, 28, BS_DEFPUSHBUTTON);
    addButton(L"Cancel", IDC_BTN_CANCEL, 364, 592, 82, 28);
}

LRESULT CALLBACK SettingsWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<DialogState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_CREATE: {
            auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
            st = reinterpret_cast<DialogState *>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            st->dpi = GetWindowDpiSafe(hwnd);
            CreateFonts(st);
            BuildControls(hwnd, st);
            PopulateControlsFromSettings(hwnd, st);
            SetFocus(GetDlgItem(hwnd, IDC_BTN_OK));
            ApplyDialogDarkTheme(hwnd, st->theme);
            return 0;
        }

        case DM_GETDEFID:
            return MAKELRESULT(IDC_BTN_OK, DC_HASDEFID);

        case WM_ERASEBKGND: {
            if (st && HandleThemeEraseBkgnd(hwnd, reinterpret_cast<HDC>(wParam), st->theme)) {
                return 1;
            }
            break;
        }

        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            if (st) {
                LRESULT res = 0;
                if (HandleThemeCtlColor(msg, reinterpret_cast<HDC>(wParam),
                                        reinterpret_cast<HWND>(lParam), st->theme, res)) {
                    return res;
                }
            }
            break;
        }

        case WM_SETTINGCHANGE: {
            if (st && lParam &&
                _wcsicmp(reinterpret_cast<LPCWSTR>(lParam), L"ImmersiveColorSet") == 0) {
                RefreshDarkModeMenuThemes();
                ApplyDialogDarkTheme(hwnd, st->theme);
            }
            return 0;
        }

        case WM_HSCROLL: {
            if (st && st->initialized) {
                ReadControlsIntoWorking(hwnd, st);
                SendPreview(st, false);
            }
            return 0;
        }

        case WM_COMMAND: {
            if (!st || !st->initialized) {
                break;
            }
            const int id = LOWORD(wParam);
            const int code = HIWORD(wParam);

            if (id == IDC_BTN_OK) {
                ReadControlsIntoWorking(hwnd, st);
                st->committed = true;
                SendPreview(st, true);
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_BTN_APPLY) {
                ReadControlsIntoWorking(hwnd, st);
                SendPreview(st, true);
                return 0;
            }
            if (id == IDC_BTN_CANCEL || id == IDCANCEL) {
                st->workingSettings = st->originalSettings;
                SendPreview(st, false);
                st->committed = true;
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_BTN_DEFAULTS) {
                AppSettings def;
                def.hasSavedPos = st->workingSettings.hasSavedPos;
                def.posX = st->workingSettings.posX;
                def.posY = st->workingSettings.posY;
                st->workingSettings = def;
                PopulateControlsFromSettings(hwnd, st);
                SendPreview(st, false);
                return 0;
            }
            if (id == IDC_BTN_RESET_POS) {
                if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_RESET_POS, 0, 0);
                }
                return 0;
            }

            bool isLiveVisualChange =
                (code == CBN_SELCHANGE &&
                 (id == IDC_CB_DISPLAY_MODE || id == IDC_CB_BG_STYLE ||
                  id == IDC_CB_TEXT_COLOR || id == IDC_CB_CONFLICT)) ||
                (code == BN_CLICKED &&
                 (id == IDC_CHK_SHOW_LABEL || id == IDC_CHK_SHOW_COUNT ||
                  id == IDC_CHK_TEXT_SHADOW || id == IDC_CHK_SHOW_SPEED ||
                  id == IDC_CHK_SHOW_ETA || id == IDC_CHK_SYNC_STARTUP ||
                  id == IDC_CHK_SYNC_RECONNECT || id == IDC_CHK_SHUTDOWN_GUARD ||
                  id == IDC_CHK_LOCK_POS || id == IDC_CHK_NOTIFICATIONS)) ||
                (code == EN_CHANGE && (id == IDC_ED_POLL_SEC || id == IDC_ED_MONITOR_PATH));

            if (isLiveVisualChange) {
                ReadControlsIntoWorking(hwnd, st);
                SendPreview(st, false);
                return 0;
            }
            break;
        }

        case WM_CLOSE: {
            if (st && !st->committed) {
                st->workingSettings = st->originalSettings;
                SendPreview(st, false);
            }
            DestroyWindow(hwnd);
            return 0;
        }

        case WM_DESTROY: {
            if (st && st->ownerWidget && IsWindow(st->ownerWidget)) {
                PostMessageW(st->ownerWidget, WM_APP_SETTINGS_CLOSED, 0, 0);
            }
            return 0;
        }

        case WM_NCDESTROY: {
            if (st) {
                if (st->uiFont) DeleteObject(st->uiFont);
                if (st->boldFont) DeleteObject(st->boldFont);
                delete st;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            return 0;
        }
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool RegisterSettingsClass(HINSTANCE inst) {
    static bool registered = false;
    if (registered) {
        return true;
    }
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = SettingsWndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = SETTINGS_WND_CLASS;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    registered = (RegisterClassExW(&wc) != 0);
    return registered;
}

}  // namespace

HWND OpenSettingsDialog(HWND ownerWidget, const AppSettings &currentSettings,
                        const std::wstring &detectedSharesText) {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    if (!RegisterSettingsClass(inst)) {
        return nullptr;
    }

    auto *st = new DialogState();
    st->ownerWidget = ownerWidget;
    st->originalSettings = currentSettings;
    st->workingSettings = currentSettings;
    st->detectedShares = detectedSharesText;

    UINT dpi = GetWindowDpiSafe(ownerWidget);
    RECT workArea{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);

    const int clientW = S(460, dpi);
    const int clientH = S(632, dpi);
    RECT rc{0, 0, clientW, clientH};
    AdjustWindowRectEx(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE,
                       WS_EX_DLGMODALFRAME);
    int wndW = rc.right - rc.left;
    int wndH = rc.bottom - rc.top;
    int x = workArea.left + ((workArea.right - workArea.left) - wndW) / 2;
    int y = workArea.top + ((workArea.bottom - workArea.top) - wndH) / 2;

    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME, SETTINGS_WND_CLASS,
        L"SyncCrest - Settings",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
        x, y, wndW, wndH, nullptr, nullptr, inst, st);

    if (!dlg) {
        delete st;
        return nullptr;
    }

    SetForegroundWindow(dlg);
    return dlg;
}

void UpdateSettingsDialogSharesInfo(HWND settingsHwnd, const std::wstring &detectedSharesText) {
    if (!settingsHwnd || !IsWindow(settingsHwnd)) {
        return;
    }
    auto *st = reinterpret_cast<DialogState *>(GetWindowLongPtrW(settingsHwnd, GWLP_USERDATA));
    if (st) {
        st->detectedShares = detectedSharesText;
        SetDlgItemTextW(settingsHwnd, IDC_LBL_DETECTED_SHARES, detectedSharesText.c_str());
    }
}

}  // namespace synccrest
