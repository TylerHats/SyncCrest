#include <winsock2.h>
#include <windows.h>

#include "settings_dialog.h"

#include <commctrl.h>
#include <wchar.h>

#include <algorithm>
#include <cmath>
#include <string>
#include <vector>

#include "../common/app_info.h"
#include "../common/netcache_policy.h"
#include "../common/theme_helper.h"
#include "renderer.h"
#include "sync_logic.h"
#include "sync_monitor.h"

#ifndef BCM_SETSHIELD
#define BCM_SETSHIELD 0x160C
#endif

namespace synccrest {

namespace {

constexpr UINT WM_APP_RTT_UPDATE = WM_APP + 210;

enum ControlIds : int {
    // Left column - Visual & Display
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

    // Left column - Position, Alerts & Shutdown Guard
    IDC_CHK_LOCK_POS = 1030,
    IDC_BTN_RESET_POS = 1031,
    IDC_CHK_NOTIFICATIONS = 1032,
    IDC_CHK_SHUTDOWN_GUARD = 1033,
    IDC_LBL_SHUTDOWN_HINT = 1034,

    // Right column - Monitoring & Auto-Sync
    IDC_ED_MONITOR_PATH = 1020,
    IDC_LBL_DETECTED_SHARES = 1021,
    IDC_ED_POLL_SEC = 1022,
    IDC_UD_POLL_SEC = 1023,
    IDC_CB_CONFLICT = 1024,
    IDC_CHK_SYNC_STARTUP = 1025,
    IDC_CHK_SYNC_RECONNECT = 1026,
    IDC_CHK_INSTANT_UPLOAD = 1027,
    IDC_ED_DEBOUNCE_SEC = 1028,
    IDC_UD_DEBOUNCE_SEC = 1029,
    IDC_CHK_SYNC_CENTER_MANUAL = 1035,

    // Right column - Windows CSC / VPN Policy & Live RTT
    IDC_LBL_SMB_RTT = 1050,
    IDC_CB_CSC_SLOWLINK = 1051,
    IDC_ED_CSC_LATENCY = 1052,
    IDC_UD_CSC_LATENCY = 1053,
    IDC_LBL_CSC_LATENCY_HINT = 1054,
    IDC_CB_CSC_BGSYNC = 1055,
    IDC_ED_CSC_BGMIN = 1056,
    IDC_UD_CSC_BGMIN = 1057,
    IDC_CHK_CSC_METERED = 1058,
    IDC_BTN_APPLY_CSC_POLICY = 1059,
    IDC_LBL_CSC_POLICY_STATUS = 1060,

    // Footer buttons
    IDC_BTN_DEFAULTS = 1040,
    IDC_BTN_APPLY = 1041,
    IDC_BTN_OK = 1042,
    IDC_BTN_CANCEL = 1043,
    IDC_BTN_CHECK_UPDATES = 1044
};

struct DialogState {
    HWND ownerWidget = nullptr;
    HWND selfHwnd = nullptr;
    AppSettings originalSettings;
    AppSettings workingSettings;
    NetCachePolicyState originalCscPolicy;
    NetCachePolicyState workingCscPolicy;
    std::wstring detectedShares;
    std::vector<std::wstring> detectedHosts;
    bool demoMode = false;

    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    UINT dpi = 96;
    bool initialized = false;
    bool committed = false;
    DialogTheme theme;

    // Live 2s SMB RTT background probe (active only while Settings is open)
    CRITICAL_SECTION rttCs{};
    bool rttCsInit = false;
    HANDLE rttStopEvent = nullptr;
    HANDLE rttWakeEvent = nullptr;
    HANDLE rttThread = nullptr;
    std::wstring rttTargetHost;
    std::wstring latestRttText = L"Measuring SMB host...";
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

std::wstring ExpandPathEnvForHost(const std::wstring &raw) {
    if (raw.empty()) {
        return L"";
    }
    DWORD needed = ExpandEnvironmentStringsW(raw.c_str(), nullptr, 0);
    if (needed == 0) {
        return raw;
    }
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(raw.c_str(), &out[0], needed);
    if (written == 0) {
        return raw;
    }
    size_t nul = out.find(L'\0');
    if (nul != std::wstring::npos) {
        out.resize(nul);
    }
    return out;
}

std::wstring ResolveRttTargetHost(const std::wstring &monitoredPath,
                                  const std::vector<std::wstring> &detectedHosts) {
    std::wstring expanded = ExpandPathEnvForHost(monitoredPath);
    std::wstring host = ExtractUncHost(expanded);
    if (!host.empty() && host.find(L'%') == std::wstring::npos) {
        return host;
    }
    if (!detectedHosts.empty()) {
        return detectedHosts.front();
    }
    return L"";
}

DWORD WINAPI RttProbeThreadProc(LPVOID param) {
    auto *st = reinterpret_cast<DialogState *>(param);
    if (!st) {
        return 0;
    }

    while (WaitForSingleObject(st->rttStopEvent, 0) != WAIT_OBJECT_0) {
        std::wstring host;
        bool demo = false;
        EnterCriticalSection(&st->rttCs);
        host = st->rttTargetHost;
        demo = st->demoMode;
        LeaveCriticalSection(&st->rttCs);

        std::wstring text;
        if (demo) {
            std::wstring sampleHost = host.empty() ? L"fileserver" : host;
            text = FormatSmbRttStatus(sampleHost, true, 42.0);
        } else if (host.empty()) {
            text = FormatSmbRttStatus(L"", false, 0.0);
        } else {
            double rttMs = 0.0;
            bool ok = MeasureSmbPort445Rtt(host, 1100, rttMs);
            text = FormatSmbRttStatus(host, ok, rttMs);
        }

        EnterCriticalSection(&st->rttCs);
        st->latestRttText = text;
        LeaveCriticalSection(&st->rttCs);

        if (st->selfHwnd && IsWindow(st->selfHwnd)) {
            PostMessageW(st->selfHwnd, WM_APP_RTT_UPDATE, 0, 0);
        }

        HANDLE waitHandles[2] = {st->rttStopEvent, st->rttWakeEvent};
        DWORD w = WaitForMultipleObjects(2, waitHandles, FALSE, 2000);
        if (w == WAIT_OBJECT_0) {
            break;
        }
    }
    return 0;
}

void UpdateCscPolicyStatusLabel(HWND dlg, const DialogState *st, LPCWSTR overrideText = nullptr) {
    if (overrideText && overrideText[0] != L'\0') {
        SetDlgItemTextW(dlg, IDC_LBL_CSC_POLICY_STATUS, overrideText);
        return;
    }
    if (st->workingCscPolicy != st->originalCscPolicy) {
        SetDlgItemTextW(dlg, IDC_LBL_CSC_POLICY_STATUS, L"Pending changes (requires UAC)");
    } else {
        SetDlgItemTextW(dlg, IDC_LBL_CSC_POLICY_STATUS, L"Matches Windows policy");
    }
}

void UpdateDependentControlStates(HWND dlg, const AppSettings &s, const NetCachePolicyState &csc) {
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

    EnableWindow(GetDlgItem(dlg, IDC_ED_DEBOUNCE_SEC), s.instantUploadOnEdit);
    EnableWindow(GetDlgItem(dlg, IDC_UD_DEBOUNCE_SEC), s.instantUploadOnEdit);

    bool customLat = (csc.slowLinkMode == SLOWLINK_CUSTOM);
    EnableWindow(GetDlgItem(dlg, IDC_ED_CSC_LATENCY), customLat);
    EnableWindow(GetDlgItem(dlg, IDC_UD_CSC_LATENCY), customLat);

    bool customBgSync = (csc.bgSyncMode == BGSYNC_CUSTOM);
    EnableWindow(GetDlgItem(dlg, IDC_ED_CSC_BGMIN), customBgSync);
    EnableWindow(GetDlgItem(dlg, IDC_UD_CSC_BGMIN), customBgSync);
}

void PopulateCscPolicyControls(HWND dlg, DialogState *st) {
    const NetCachePolicyState &p = st->workingCscPolicy;
    SendDlgItemMessageW(dlg, IDC_CB_CSC_SLOWLINK, CB_SETCURSEL, p.slowLinkMode, 0);
    SendDlgItemMessageW(dlg, IDC_UD_CSC_LATENCY, UDM_SETPOS32, 0, p.slowLinkLatencyMs);
    SendDlgItemMessageW(dlg, IDC_CB_CSC_BGSYNC, CB_SETCURSEL, p.bgSyncMode, 0);
    SendDlgItemMessageW(dlg, IDC_UD_CSC_BGMIN, UDM_SETPOS32, 0, p.bgSyncIntervalMin);
    SendDlgItemMessageW(dlg, IDC_CHK_CSC_METERED, BM_SETCHECK,
                        p.allowMeteredSync ? BST_CHECKED : BST_UNCHECKED, 0);
    UpdateCscPolicyStatusLabel(dlg, st);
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
    SendDlgItemMessageW(dlg, IDC_CHK_INSTANT_UPLOAD, BM_SETCHECK,
                        s.instantUploadOnEdit ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_UD_DEBOUNCE_SEC, UDM_SETPOS32, 0, s.uploadDebounceSeconds);
    SendDlgItemMessageW(dlg, IDC_CHK_SYNC_CENTER_MANUAL, BM_SETCHECK,
                        s.useSyncCenterForManualSync ? BST_CHECKED : BST_UNCHECKED, 0);

    SendDlgItemMessageW(dlg, IDC_CHK_SHUTDOWN_GUARD, BM_SETCHECK,
                        s.shutdownGuard ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_LOCK_POS, BM_SETCHECK,
                        s.lockPosition ? BST_CHECKED : BST_UNCHECKED, 0);
    SendDlgItemMessageW(dlg, IDC_CHK_NOTIFICATIONS, BM_SETCHECK,
                        s.showNotifications ? BST_CHECKED : BST_UNCHECKED, 0);

    PopulateCscPolicyControls(dlg, st);
    UpdateDependentControlStates(dlg, s, st->workingCscPolicy);
    st->initialized = true;
}

int ReadSpinIntSafe(HWND dlg, int udId, int edId, int currentVal) {
    BOOL err = FALSE;
    int val = static_cast<int>(
        SendDlgItemMessageW(dlg, udId, UDM_GETPOS32, 0, reinterpret_cast<LPARAM>(&err)));
    if (!err) {
        return val;
    }
    int raw = GetDlgItemInt(dlg, edId, &err, FALSE);
    return err ? raw : currentVal;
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

    s.pollSeconds = ReadSpinIntSafe(dlg, IDC_UD_POLL_SEC, IDC_ED_POLL_SEC, s.pollSeconds);
    sel = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_CONFLICT, CB_GETCURSEL, 0, 0));
    if (sel >= 0) s.conflictPolicy = sel;

    s.syncOnStartup = (IsDlgButtonChecked(dlg, IDC_CHK_SYNC_STARTUP) == BST_CHECKED);
    s.syncOnReconnect = (IsDlgButtonChecked(dlg, IDC_CHK_SYNC_RECONNECT) == BST_CHECKED);
    s.instantUploadOnEdit = (IsDlgButtonChecked(dlg, IDC_CHK_INSTANT_UPLOAD) == BST_CHECKED);
    s.uploadDebounceSeconds =
        ReadSpinIntSafe(dlg, IDC_UD_DEBOUNCE_SEC, IDC_ED_DEBOUNCE_SEC, s.uploadDebounceSeconds);
    s.useSyncCenterForManualSync =
        (IsDlgButtonChecked(dlg, IDC_CHK_SYNC_CENTER_MANUAL) == BST_CHECKED);

    s.shutdownGuard = (IsDlgButtonChecked(dlg, IDC_CHK_SHUTDOWN_GUARD) == BST_CHECKED);
    s.lockPosition = (IsDlgButtonChecked(dlg, IDC_CHK_LOCK_POS) == BST_CHECKED);
    s.showNotifications = (IsDlgButtonChecked(dlg, IDC_CHK_NOTIFICATIONS) == BST_CHECKED);
    s.Clamp();

    // Windows CSC / VPN Machine Policy controls
    NetCachePolicyState &p = st->workingCscPolicy;
    sel = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_CSC_SLOWLINK, CB_GETCURSEL, 0, 0));
    if (sel >= 0) p.slowLinkMode = sel;
    p.slowLinkLatencyMs =
        ReadSpinIntSafe(dlg, IDC_UD_CSC_LATENCY, IDC_ED_CSC_LATENCY, p.slowLinkLatencyMs);

    sel = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_CSC_BGSYNC, CB_GETCURSEL, 0, 0));
    if (sel >= 0) p.bgSyncMode = sel;
    p.bgSyncIntervalMin =
        ReadSpinIntSafe(dlg, IDC_UD_CSC_BGMIN, IDC_ED_CSC_BGMIN, p.bgSyncIntervalMin);

    p.allowMeteredSync = (IsDlgButtonChecked(dlg, IDC_CHK_CSC_METERED) == BST_CHECKED);
    p.Clamp();

    SetValueLabelPercent(dlg, IDC_LBL_OPACITY_VAL, s.bgOpacity);
    SetValueLabelPx(dlg, IDC_LBL_RADIUS_VAL, s.cornerRadius);
    SetValueLabelPercent(dlg, IDC_LBL_SCALE_VAL, s.scalePercent);
    SetValueLabelPx(dlg, IDC_LBL_THICKNESS_VAL, s.arcThickness);

    UpdateDependentControlStates(dlg, s, p);
    UpdateCscPolicyStatusLabel(dlg, st);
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

void RefreshRttTarget(DialogState *st) {
    if (!st || !st->rttCsInit) return;
    std::wstring nextHost = ResolveRttTargetHost(st->workingSettings.monitoredPath, st->detectedHosts);
    bool changed = false;
    EnterCriticalSection(&st->rttCs);
    if (!EqualsInsensitive(nextHost, st->rttTargetHost)) {
        st->rttTargetHost = nextHost;
        changed = true;
    }
    LeaveCriticalSection(&st->rttCs);
    if (changed && st->rttWakeEvent) {
        SetEvent(st->rttWakeEvent);
    }
}

bool ApplyPendingCscPolicyFromUi(HWND dlg, DialogState *st) {
    if (st->demoMode) {
        st->originalCscPolicy = st->workingCscPolicy;
        UpdateCscPolicyStatusLabel(dlg, st, L"Simulated policy updated (Demo)");
        return true;
    }

    HWND btnApplyCsc = GetDlgItem(dlg, IDC_BTN_APPLY_CSC_POLICY);
    HWND btnOk = GetDlgItem(dlg, IDC_BTN_OK);
    HWND btnApply = GetDlgItem(dlg, IDC_BTN_APPLY);
    EnableWindow(btnApplyCsc, FALSE);
    EnableWindow(btnOk, FALSE);
    EnableWindow(btnApply, FALSE);
    SetDlgItemTextW(dlg, IDC_LBL_CSC_POLICY_STATUS, L"Applying Windows CSC policy...");

    DWORD err = ERROR_SUCCESS;
    bool ok = ApplyNetCachePolicyElevated(dlg, st->workingCscPolicy, err);

    EnableWindow(btnApplyCsc, TRUE);
    EnableWindow(btnOk, TRUE);
    EnableWindow(btnApply, TRUE);

    if (ok) {
        st->originalCscPolicy = ReadNetCachePolicy();
        st->workingCscPolicy = st->originalCscPolicy;
        PopulateCscPolicyControls(dlg, st);
        UpdateDependentControlStates(dlg, st->workingSettings, st->workingCscPolicy);
        UpdateCscPolicyStatusLabel(dlg, st, L"Applied (reconnect share if active)");
        return true;
    }

    if (err == ERROR_CANCELLED) {
        UpdateCscPolicyStatusLabel(dlg, st, L"UAC cancelled — policy not applied");
    } else {
        wchar_t msg[96]{};
        _snwprintf_s(msg, ARRAYSIZE(msg), _TRUNCATE, L"Policy error %lu", err);
        UpdateCscPolicyStatusLabel(dlg, st, msg);
    }
    return false;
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
    auto addSpinNumber = [&](int edId, int udId, LPCWSTR defText,
                             int x, int y, int w, int h, int minV, int maxV) {
        HWND ed = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", defText,
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER | ES_RIGHT,
                                  S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(edId)),
                                  inst, nullptr);
        ApplyFont(ed, st->uiFont);
        HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, nullptr,
                                  WS_CHILD | WS_VISIBLE | UDS_SETBUDDYINT | UDS_ALIGNRIGHT |
                                      UDS_ARROWKEYS | UDS_NOTHOUSANDS,
                                  0, 0, 0, 0, dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(udId)),
                                  inst, nullptr);
        SendMessageW(ud, UDM_SETBUDDY, reinterpret_cast<WPARAM>(ed), 0);
        SendMessageW(ud, UDM_SETRANGE32, minV, maxV);
        return ed;
    };
    auto addButton = [&](LPCWSTR text, int id, int x, int y, int w, int h, DWORD style = 0) {
        HWND hWnd = CreateWindowExW(0, L"BUTTON", text,
                                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON | style,
                                    S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hWnd, st->uiFont);
        return hWnd;
    };

    // ==================== LEFT COLUMN (x=14, w=402) ====================
    // Group 1: Visual Style & Display (y=10, h=278)
    addGroup(L"Display && Visual Style (Live Preview)", 14, 10, 402, 278);

    addLabel(L"Display Mode:", 28, 36, 100, 20);
    HWND cbDisp = addCombo(IDC_CB_DISPLAY_MODE, 132, 32, 270, 120);
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Both Desktop Widget & System Tray"));
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Desktop Widget Only"));
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"System Tray Icon Only"));

    addLabel(L"Background:", 28, 66, 100, 20);
    HWND cbBg = addCombo(IDC_CB_BG_STYLE, 132, 62, 270, 120);
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Follow System Theme (Auto)"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"None (Transparent Icon Only)"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Dark Translucent Rounded Card"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Light Translucent Rounded Card"));

    addLabel(L"Bg Opacity:", 28, 97, 100, 20);
    addSlider(IDC_SL_OPACITY, 128, 92, 216, 26, 0, 100, 10);
    addLabel(L"62%", 348, 97, 54, 20, IDC_LBL_OPACITY_VAL, SS_RIGHT);

    addLabel(L"Corner Radius:", 28, 126, 100, 20);
    addSlider(IDC_SL_RADIUS, 128, 121, 216, 26, 0, 32, 4);
    addLabel(L"16 px", 348, 126, 54, 20, IDC_LBL_RADIUS_VAL, SS_RIGHT);

    addLabel(L"Widget Size:", 28, 155, 100, 20);
    addSlider(IDC_SL_SCALE, 128, 150, 216, 26, 50, 250, 25);
    addLabel(L"100%", 348, 155, 54, 20, IDC_LBL_SCALE_VAL, SS_RIGHT);

    addLabel(L"Arc Thickness:", 28, 184, 100, 20);
    addSlider(IDC_SL_THICKNESS, 128, 179, 216, 26, 6, 18, 2);
    addLabel(L"10 px", 348, 184, 54, 20, IDC_LBL_THICKNESS_VAL, SS_RIGHT);

    addLabel(L"Label Color:", 28, 214, 100, 20);
    HWND cbTxt = addCombo(IDC_CB_TEXT_COLOR, 132, 210, 134, 110);
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Auto"));
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"White"));
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Black"));
    addCheck(L"Text shadow", IDC_CHK_TEXT_SHADOW, 278, 213, 124, 22);

    addCheck(L"Show status label", IDC_CHK_SHOW_LABEL, 28, 238, 165, 22);
    addCheck(L"Show pending file count", IDC_CHK_SHOW_COUNT, 202, 238, 200, 22);
    addCheck(L"Show transfer speed (MB/s)", IDC_CHK_SHOW_SPEED, 28, 262, 170, 22);
    addCheck(L"Show transfer ETA", IDC_CHK_SHOW_ETA, 202, 262, 200, 22);

    // Group 2: Position, Notifications & Shutdown Guard (y=296, h=136)
    addGroup(L"Position, Alerts && Shutdown Guard", 14, 296, 402, 136);
    addCheck(L"Lock widget position (prevent dragging)", IDC_CHK_LOCK_POS,
             28, 318, 264, 22);
    addButton(L"Reset Position", IDC_BTN_RESET_POS, 298, 315, 104, 26);
    addCheck(L"Show tray alerts for catch-up, uploads, and conflicts", IDC_CHK_NOTIFICATIONS,
             28, 348, 374, 22);
    addCheck(L"Block shutdown while local offline edits await upload", IDC_CHK_SHUTDOWN_GUARD,
             28, 374, 374, 22);
    addLabel(L"(Uploads pending files && automatically proceeds when finished)",
             46, 398, 356, 20, IDC_LBL_SHUTDOWN_HINT);

    // ==================== RIGHT COLUMN (x=428, w=404) ====================
    // Group 3: Offline Files Monitoring & Auto-Sync (y=10, h=222)
    addGroup(L"Offline Files Monitoring && Auto-Sync", 428, 10, 404, 222);

    addLabel(L"UNC Filter Path:", 442, 36, 96, 20);
    HWND edPath = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                  S(542, d), S(32, d), S(276, d), S(23, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_ED_MONITOR_PATH)),
                                  inst, nullptr);
    ApplyFont(edPath, st->uiFont);
    SendMessageW(edPath, EM_SETCUEBANNER, TRUE,
                 reinterpret_cast<LPARAM>(L"Blank = Auto-detect Offline Files shares"));

    addLabel(L"Detected:", 442, 62, 96, 20);
    addLabel(L"Auto-detecting...", 542, 62, 276, 30, IDC_LBL_DETECTED_SHARES);

    addLabel(L"Poll (sec):", 442, 98, 72, 20);
    addSpinNumber(IDC_ED_POLL_SEC, IDC_UD_POLL_SEC, L"5", 518, 95, 56, 23, 2, 60);

    addLabel(L"Conflict:", 584, 98, 56, 20);
    HWND cbConf = addCombo(IDC_CB_CONFLICT, 644, 95, 174, 120);
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Sync Center"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Latest"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Local"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Remote"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Both"));

    addCheck(L"Trigger catch-up sync automatically at startup / logon", IDC_CHK_SYNC_STARTUP,
             442, 126, 376, 22);
    addCheck(L"Auto-sync on wake, unlock, and VPN / server reconnect", IDC_CHK_SYNC_RECONNECT,
             442, 150, 376, 22);
    addCheck(L"Auto-upload local edits after", IDC_CHK_INSTANT_UPLOAD,
             442, 174, 202, 22);
    addSpinNumber(IDC_ED_DEBOUNCE_SEC, IDC_UD_DEBOUNCE_SEC, L"2", 648, 173, 52, 23, 1, 30);
    addLabel(L"sec", 706, 176, 38, 20);
    addCheck(L"Route \"Sync Now\" through Windows Sync Center", IDC_CHK_SYNC_CENTER_MANUAL,
             442, 200, 376, 22);

    // Group 4: Windows CSC / VPN Policy & Live 2s SMB RTT (y=240, h=192)
    addGroup(L"Windows CSC / VPN Policy (Machine-Wide)", 428, 240, 404, 192);

    addLabel(L"Live SMB RTT:", 442, 264, 96, 20);
    addLabel(L"Measuring SMB host...", 542, 264, 276, 20, IDC_LBL_SMB_RTT, SS_ENDELLIPSIS);

    addLabel(L"Slow-Link Mode:", 442, 292, 96, 20);
    HWND cbSlow = addCombo(IDC_CB_CSC_SLOWLINK, 542, 288, 276, 120);
    SendMessageW(cbSlow, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Windows Default (Auto ~35 ms)"));
    SendMessageW(cbSlow, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Always Offline / Fast Local (1 ms - VPN)"));
    SendMessageW(cbSlow, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Custom Latency Threshold (ms)"));
    SendMessageW(cbSlow, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Disabled (Always Online)"));

    addLabel(L"Latency (ms):", 442, 320, 96, 20);
    addSpinNumber(IDC_ED_CSC_LATENCY, IDC_UD_CSC_LATENCY, L"150", 542, 317, 68, 23, 1, 5000);
    addLabel(L"(above RTT switches to Slow-Link)", 616, 320, 202, 20, IDC_LBL_CSC_LATENCY_HINT);

    addLabel(L"Bg Sync Interval:", 442, 348, 96, 20);
    HWND cbBgSync = addCombo(IDC_CB_CSC_BGSYNC, 542, 345, 178, 100);
    SendMessageW(cbBgSync, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Windows Default (120 min)"));
    SendMessageW(cbBgSync, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Custom Interval"));
    addSpinNumber(IDC_ED_CSC_BGMIN, IDC_UD_CSC_BGMIN, L"5", 726, 345, 56, 23, 1, 1440);
    addLabel(L"min", 786, 348, 32, 20);

    addCheck(L"Allow Offline Files sync on metered / hotspot networks", IDC_CHK_CSC_METERED,
             442, 374, 376, 22);

    HWND btnCscApply = addButton(L"Apply CSC Policy", IDC_BTN_APPLY_CSC_POLICY,
                                 442, 398, 146, 26);
    if (!IsProcessElevated() && !st->demoMode) {
        SendMessageW(btnCscApply, BCM_SETSHIELD, 0, TRUE);
    }
    addLabel(L"Matches Windows policy", 596, 403, 222, 20, IDC_LBL_CSC_POLICY_STATUS,
             SS_ENDELLIPSIS);

    // ==================== FOOTER BUTTONS (y=446) ====================
    addButton(L"Defaults", IDC_BTN_DEFAULTS, 14, 446, 92, 28);
    addButton(L"Check for Updates", IDC_BTN_CHECK_UPDATES, 114, 446, 126, 28);
    addButton(L"Apply", IDC_BTN_APPLY, 564, 446, 84, 28);
    addButton(L"OK", IDC_BTN_OK, 656, 446, 84, 28, BS_DEFPUSHBUTTON);
    addButton(L"Cancel", IDC_BTN_CANCEL, 748, 446, 84, 28);
}

LRESULT CALLBACK SettingsWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<DialogState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_CREATE: {
            auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
            st = reinterpret_cast<DialogState *>(cs->lpCreateParams);
            st->selfHwnd = hwnd;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            st->dpi = GetWindowDpiSafe(hwnd);

            st->originalCscPolicy = st->demoMode ? NetCachePolicyState{} : ReadNetCachePolicy();
            st->workingCscPolicy = st->originalCscPolicy;

            CreateFonts(st);
            BuildControls(hwnd, st);
            PopulateControlsFromSettings(hwnd, st);
            SetFocus(GetDlgItem(hwnd, IDC_BTN_OK));
            ApplyDialogDarkTheme(hwnd, st->theme);

            InitializeCriticalSection(&st->rttCs);
            st->rttCsInit = true;
            st->rttTargetHost =
                ResolveRttTargetHost(st->workingSettings.monitoredPath, st->detectedHosts);
            st->rttStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            st->rttWakeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
            if (st->rttStopEvent && st->rttWakeEvent) {
                st->rttThread = CreateThread(nullptr, 0, RttProbeThreadProc, st, 0, nullptr);
            }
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

        case WM_APP_RTT_UPDATE: {
            if (st && st->rttCsInit) {
                std::wstring txt;
                EnterCriticalSection(&st->rttCs);
                txt = st->latestRttText;
                LeaveCriticalSection(&st->rttCs);
                SetDlgItemTextW(hwnd, IDC_LBL_SMB_RTT, txt.c_str());
            }
            return 0;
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

            if (id == IDC_BTN_APPLY_CSC_POLICY) {
                ReadControlsIntoWorking(hwnd, st);
                ApplyPendingCscPolicyFromUi(hwnd, st);
                return 0;
            }
            if (id == IDC_BTN_OK) {
                ReadControlsIntoWorking(hwnd, st);
                SendPreview(st, true);
                if (st->workingCscPolicy != st->originalCscPolicy) {
                    if (!ApplyPendingCscPolicyFromUi(hwnd, st)) {
                        return 0;
                    }
                }
                st->committed = true;
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_BTN_APPLY) {
                ReadControlsIntoWorking(hwnd, st);
                SendPreview(st, true);
                if (st->workingCscPolicy != st->originalCscPolicy) {
                    ApplyPendingCscPolicyFromUi(hwnd, st);
                }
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
                def.hasAnchor = st->workingSettings.hasAnchor;
                def.anchorRight = st->workingSettings.anchorRight;
                def.anchorBottom = st->workingSettings.anchorBottom;
                def.anchorOffsetX = st->workingSettings.anchorOffsetX;
                def.anchorOffsetY = st->workingSettings.anchorOffsetY;
                st->workingSettings = def;
                st->workingCscPolicy = NetCachePolicyState{};
                PopulateControlsFromSettings(hwnd, st);
                SendPreview(st, false);
                RefreshRttTarget(st);
                return 0;
            }
            if (id == IDC_BTN_RESET_POS) {
                if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_RESET_POS, 0, 0);
                }
                return 0;
            }
            if (id == IDC_BTN_CHECK_UPDATES) {
                if (st->demoMode) {
                    MessageBoxW(hwnd, L"Update check is unavailable in preview mode.",
                                L"Check for Updates", MB_OK | MB_ICONINFORMATION);
                } else if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_CHECK_UPDATES, 0, 0);
                }
                return 0;
            }

            bool isAppSettingChange =
                (code == CBN_SELCHANGE &&
                 (id == IDC_CB_DISPLAY_MODE || id == IDC_CB_BG_STYLE ||
                  id == IDC_CB_TEXT_COLOR || id == IDC_CB_CONFLICT)) ||
                (code == BN_CLICKED &&
                 (id == IDC_CHK_SHOW_LABEL || id == IDC_CHK_SHOW_COUNT ||
                  id == IDC_CHK_TEXT_SHADOW || id == IDC_CHK_SHOW_SPEED ||
                  id == IDC_CHK_SHOW_ETA || id == IDC_CHK_SYNC_STARTUP ||
                  id == IDC_CHK_SYNC_RECONNECT || id == IDC_CHK_INSTANT_UPLOAD ||
                  id == IDC_CHK_SYNC_CENTER_MANUAL || id == IDC_CHK_SHUTDOWN_GUARD ||
                  id == IDC_CHK_LOCK_POS || id == IDC_CHK_NOTIFICATIONS)) ||
                (code == EN_CHANGE &&
                 (id == IDC_ED_POLL_SEC || id == IDC_ED_MONITOR_PATH || id == IDC_ED_DEBOUNCE_SEC));

            bool isCscPolicyChange =
                (code == CBN_SELCHANGE &&
                 (id == IDC_CB_CSC_SLOWLINK || id == IDC_CB_CSC_BGSYNC)) ||
                (code == BN_CLICKED && id == IDC_CHK_CSC_METERED) ||
                (code == EN_CHANGE &&
                 (id == IDC_ED_CSC_LATENCY || id == IDC_ED_CSC_BGMIN));

            if (isAppSettingChange || isCscPolicyChange) {
                ReadControlsIntoWorking(hwnd, st);
                if (isAppSettingChange) {
                    SendPreview(st, false);
                    if (id == IDC_ED_MONITOR_PATH) {
                        RefreshRttTarget(st);
                    }
                }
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
            if (st) {
                if (st->rttStopEvent) SetEvent(st->rttStopEvent);
                if (st->rttWakeEvent) SetEvent(st->rttWakeEvent);
                if (st->rttThread) {
                    WaitForSingleObject(st->rttThread, 3500);
                    CloseHandle(st->rttThread);
                    st->rttThread = nullptr;
                }
                if (st->rttStopEvent) {
                    CloseHandle(st->rttStopEvent);
                    st->rttStopEvent = nullptr;
                }
                if (st->rttWakeEvent) {
                    CloseHandle(st->rttWakeEvent);
                    st->rttWakeEvent = nullptr;
                }
                if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_CLOSED, 0, 0);
                }
            }
            return 0;
        }

        case WM_NCDESTROY: {
            if (st) {
                if (st->rttCsInit) {
                    DeleteCriticalSection(&st->rttCs);
                    st->rttCsInit = false;
                }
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
                        const std::wstring &detectedSharesText,
                        const std::vector<std::wstring> &detectedHosts,
                        bool demoMode) {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    if (!RegisterSettingsClass(inst)) {
        return nullptr;
    }

    auto *st = new DialogState();
    st->ownerWidget = ownerWidget;
    st->originalSettings = currentSettings;
    st->workingSettings = currentSettings;
    st->detectedShares = detectedSharesText;
    st->detectedHosts = detectedHosts;
    st->demoMode = demoMode;

    UINT dpi = GetWindowDpiSafe(ownerWidget);
    RECT workArea{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);

    const int clientW = S(846, dpi);
    const int clientH = S(492, dpi);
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

void UpdateSettingsDialogSharesInfo(HWND settingsHwnd, const std::wstring &detectedSharesText,
                                    const std::vector<std::wstring> &detectedHosts) {
    if (!settingsHwnd || !IsWindow(settingsHwnd)) {
        return;
    }
    auto *st = reinterpret_cast<DialogState *>(GetWindowLongPtrW(settingsHwnd, GWLP_USERDATA));
    if (st) {
        st->detectedShares = detectedSharesText;
        st->detectedHosts = detectedHosts;
        SetDlgItemTextW(settingsHwnd, IDC_LBL_DETECTED_SHARES, detectedSharesText.c_str());
        RefreshRttTarget(st);
    }
}

}  // namespace synccrest
