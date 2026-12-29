#include <winsock2.h>
#include <windows.h>

#include "settings_dialog.h"

#include <commctrl.h>
#include <wchar.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include "../common/app_info.h"
#include "../common/theme_helper.h"
#include "../common/turnbuckle_client.h"
#include "../core/pin_dedup.h"
#include "sync_logic.h"
#include "sync_monitor.h"

#ifndef BCM_SETSHIELD
#define BCM_SETSHIELD 0x160C
#endif

namespace synccrest {

namespace {

constexpr UINT WM_APP_RTT_UPDATE = WM_APP + 210;

enum TabIndex : int {
    TAB_APPEARANCE = 0,
    TAB_SYNC_FOLDERS = 1,
    TAB_NETWORK = 2
};

enum ControlIds : int {
    // Tab bar buttons
    IDC_TAB_APPEARANCE = 1100,
    IDC_TAB_SYNC = 1101,
    IDC_TAB_NETWORK = 1102,

    // Tab 0: Appearance & Display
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
    IDC_CHK_LOCK_POS = 1030,
    IDC_BTN_RESET_POS = 1031,

    // Tab 1: Sync & Folders
    IDC_LV_FOLDERS = 1200,
    IDC_BTN_SETUP_WIZARD = 1201,
    IDC_ED_MONITOR_PATH = 1020,
    IDC_LBL_MONITOR_PATH = 1202,
    IDC_LV_PINNED = 1203,
    IDC_LBL_PINNED_HDR = 1204,
    IDC_BTN_UNPIN = 1205,
    IDC_ED_POLL_SEC = 1022,
    IDC_UD_POLL_SEC = 1023,
    IDC_CB_CONFLICT = 1024,
    IDC_CHK_SYNC_STARTUP = 1025,
    IDC_CHK_SYNC_RECONNECT = 1026,
    IDC_CHK_INSTANT_UPLOAD = 1027,
    IDC_ED_DEBOUNCE_SEC = 1028,
    IDC_UD_DEBOUNCE_SEC = 1029,
    IDC_CHK_SYNC_CENTER_MANUAL = 1035,
    IDC_CHK_USER_STARTUP = 1206,
    IDC_CHK_NOTIFICATIONS = 1032,
    IDC_CHK_SHUTDOWN_GUARD = 1033,

    // Tab 2: Network & Integrations
    IDC_LBL_MODE_SUMMARY = 1300,
    IDC_LBL_SMB_RTT = 1050,
    IDC_LBL_TUNNEL_SUMMARY = 1301,
    IDC_CHK_TB_USER_ENABLED = 1302,
    IDC_LBL_TB_STATUS = 1303,
    IDC_LBL_TB_HINT = 1304,
    IDC_BTN_ADMIN_SETTINGS = 1305,
    IDC_BTN_CHECK_UPDATES = 1044,

    // Footer buttons
    IDC_BTN_DEFAULTS = 1040,
    IDC_BTN_APPLY = 1041,
    IDC_BTN_OK = 1042,
    IDC_BTN_CANCEL = 1043
};

struct RttSharedState {
    CRITICAL_SECTION cs{};
    HANDLE stopEvent = nullptr;
    HANDLE wakeEvent = nullptr;
    HWND selfHwnd = nullptr;
    std::wstring targetHost;
    int targetPort = 445;
    bool enhancedMode = false;
    bool demoMode = false;
    std::wstring latestRttText = L"Measuring...";

    RttSharedState() {
        InitializeCriticalSection(&cs);
        stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        wakeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    }
    ~RttSharedState() {
        if (stopEvent) CloseHandle(stopEvent);
        if (wakeEvent) CloseHandle(wakeEvent);
        DeleteCriticalSection(&cs);
    }
};

struct DialogState {
    HWND ownerWidget = nullptr;
    HWND selfHwnd = nullptr;
    AppSettings originalSettings;
    AppSettings workingSettings;
    SettingsDialogContext ctx;

    int activeTab = TAB_APPEARANCE;
    std::vector<HWND> tabCtrls[3];

    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    UINT dpi = 96;
    bool initialized = false;
    bool committed = false;
    DialogTheme theme;

    // Last rendered list snapshots to avoid wiping selection on unchanged polls
    std::wstring lastFoldersKey;
    std::wstring lastPinnedKey;

    // Live 2s RTT background probe (shared ownership prevents UAF on slow DNS exit)
    std::shared_ptr<RttSharedState> rtt;
    HANDLE rttThread = nullptr;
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

std::wstring ResolveRttTargetHost(const AppSettings &s,
                                  const std::vector<std::wstring> &detectedHosts) {
    if (s.admin.operatingMode == MODE_ENHANCED) {
        return s.admin.serverHost;
    }
    std::wstring host = ExtractUncHost(s.monitoredPath);
    if (!host.empty() && host.find(L'%') == std::wstring::npos) {
        return host;
    }
    if (!detectedHosts.empty()) {
        return detectedHosts.front();
    }
    return L"";
}

DWORD WINAPI RttProbeThreadProc(LPVOID param) {
    std::unique_ptr<std::shared_ptr<RttSharedState>> holder(
        reinterpret_cast<std::shared_ptr<RttSharedState> *>(param));
    if (!holder || !*holder) return 0;
    std::shared_ptr<RttSharedState> rtt = *holder;

    while (WaitForSingleObject(rtt->stopEvent, 0) != WAIT_OBJECT_0) {
        std::wstring host;
        int port = 445;
        bool enhanced = false;
        bool demo = false;
        EnterCriticalSection(&rtt->cs);
        host = rtt->targetHost;
        port = rtt->targetPort;
        enhanced = rtt->enhancedMode;
        demo = rtt->demoMode;
        LeaveCriticalSection(&rtt->cs);

        std::wstring text;
        if (demo) {
            text = FormatSmbRttStatus(host.empty() ? L"fileserver" : host, true, 42.0);
        } else if (host.empty()) {
            text = L"No server host configured or detected";
        } else if (enhanced) {
            double rttMs = 0.0;
            bool ok = MeasureTcpPortRtt(host, port, 1100, rttMs);
            wchar_t buf[256]{};
            if (ok) {
                _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                             L"%ls:%d \u2014 %.0f ms (TLS Server)", host.c_str(), port, rttMs);
            } else {
                _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                             L"%ls:%d \u2014 Unreachable", host.c_str(), port);
            }
            text = buf;
        } else {
            double rttMs = 0.0;
            bool ok = MeasureSmbPort445Rtt(host, 1100, rttMs);
            text = FormatSmbRttStatus(host, ok, rttMs);
        }

        HWND notify = nullptr;
        EnterCriticalSection(&rtt->cs);
        rtt->latestRttText = text;
        notify = rtt->selfHwnd;
        LeaveCriticalSection(&rtt->cs);

        if (notify && IsWindow(notify)) {
            PostMessageW(notify, WM_APP_RTT_UPDATE, 0, 0);
        }

        HANDLE waitHandles[2] = {rtt->stopEvent, rtt->wakeEvent};
        DWORD w = WaitForMultipleObjects(2, waitHandles, FALSE, 2000);
        if (w == WAIT_OBJECT_0) break;
    }
    return 0;
}

void RefreshRttTarget(DialogState *st) {
    if (!st || !st->rtt) return;
    bool enhanced = (st->workingSettings.admin.operatingMode == MODE_ENHANCED);
    std::wstring host = ResolveRttTargetHost(st->workingSettings, st->ctx.detectedHosts);
    int port = enhanced ? st->workingSettings.admin.serverPort : 445;
    EnterCriticalSection(&st->rtt->cs);
    bool changed = (host != st->rtt->targetHost || port != st->rtt->targetPort ||
                    enhanced != st->rtt->enhancedMode);
    st->rtt->targetHost = host;
    st->rtt->targetPort = port;
    st->rtt->enhancedMode = enhanced;
    st->rtt->demoMode = st->ctx.demoMode;
    LeaveCriticalSection(&st->rtt->cs);
    if (changed && st->rtt->wakeEvent) {
        SetEvent(st->rtt->wakeEvent);
    }
}

void PopulateFoldersList(HWND dlg, DialogState *st, bool force = false) {
    HWND lv = GetDlgItem(dlg, IDC_LV_FOLDERS);
    if (!lv) return;

    std::wstring key = (st->workingSettings.admin.operatingMode == MODE_ENHANCED) ? L"E:" : L"C:";
    if (st->workingSettings.admin.operatingMode == MODE_ENHANCED) {
        for (const auto &p : st->workingSettings.folderPairs) {
            key += p.label + L"|" + p.remoteShareId + L"|" + p.localPath + L"|" +
                   std::to_wstring(p.hydrationPolicy) + L"\n";
        }
    } else {
        for (const auto &p : st->ctx.monitoredFolderPaths) {
            key += p + L"\n";
        }
        key += L"#" + st->ctx.detectedSharesText;
    }
    if (!force && key == st->lastFoldersKey) return;
    st->lastFoldersKey = key;

    ListView_DeleteAllItems(lv);

    int idx = 0;
    if (st->workingSettings.admin.operatingMode == MODE_ENHANCED) {
        for (const auto &p : st->workingSettings.folderPairs) {
            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = idx;
            item.pszText = const_cast<LPWSTR>(p.label.empty() ? p.remoteShareId.c_str() : p.label.c_str());
            ListView_InsertItem(lv, &item);
            ListView_SetItemText(lv, idx, 1, const_cast<LPWSTR>(p.localPath.c_str()));
            const wchar_t *modeTxt = (p.hydrationPolicy == HYDRATE_ON_DEMAND)
                                         ? L"On-Demand (Cloud)"
                                         : L"Keep Local";
            ListView_SetItemText(lv, idx, 2, const_cast<LPWSTR>(modeTxt));
            ++idx;
        }
        if (idx == 0) {
            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = 0;
            item.pszText = const_cast<LPWSTR>(L"(No folders configured)");
            ListView_InsertItem(lv, &item);
            ListView_SetItemText(lv, 0, 1, const_cast<LPWSTR>(L"Click \"Setup / Redirect Wizard...\" to add folders"));
            ListView_SetItemText(lv, 0, 2, const_cast<LPWSTR>(L"\u2014"));
        }
    } else {
        const auto &paths = st->ctx.monitoredFolderPaths;
        for (const auto &p : paths) {
            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = idx;
            item.pszText = const_cast<LPWSTR>(L"CSC Share");
            ListView_InsertItem(lv, &item);
            ListView_SetItemText(lv, idx, 1, const_cast<LPWSTR>(p.c_str()));
            ListView_SetItemText(lv, idx, 2, const_cast<LPWSTR>(L"Offline Files"));
            ++idx;
        }
        if (idx == 0) {
            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = 0;
            item.pszText = const_cast<LPWSTR>(L"Auto-detect");
            ListView_InsertItem(lv, &item);
            ListView_SetItemText(lv, 0, 1, const_cast<LPWSTR>(st->ctx.detectedSharesText.c_str()));
            ListView_SetItemText(lv, 0, 2, const_cast<LPWSTR>(L"Offline Files"));
        }
    }
}

void PopulatePinnedList(HWND dlg, DialogState *st, bool force = false) {
    HWND lv = GetDlgItem(dlg, IDC_LV_PINNED);
    if (!lv) return;

    std::vector<std::wstring> dedup = core::DeduplicatePinnedPaths(st->ctx.pinnedLocations);
    std::wstring key;
    for (const auto &p : dedup) {
        key += p + L"\n";
    }
    if (!force && key == st->lastPinnedKey) return;
    st->lastPinnedKey = key;

    ListView_DeleteAllItems(lv);

    for (int i = 0; i < static_cast<int>(dedup.size()); ++i) {
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = i;
        item.pszText = const_cast<LPWSTR>(dedup[i].c_str());
        ListView_InsertItem(lv, &item);
    }
    EnableWindow(GetDlgItem(dlg, IDC_BTN_UNPIN), !dedup.empty());
}

void PopulateNetworkTabText(HWND dlg, const DialogState *st) {
    std::wstring modeStr = std::wstring(L"Active Mode: ") +
                           OperatingModeLabel(st->workingSettings.admin.operatingMode);
    SetDlgItemTextW(dlg, IDC_LBL_MODE_SUMMARY, modeStr.c_str());

    const auto &tp = st->ctx.activeTunnelProfile;
    wchar_t tbuf[256]{};
    _snwprintf_s(tbuf, ARRAYSIZE(tbuf), _TRUNCATE,
                 L"Tunnel Profile: %hs  |  Chunk: %u KB  |  Streams: %u  |  LZ4: %ls",
                 tp.profileLabel.c_str(),
                 tp.chunkSizeBytes / 1024u,
                 tp.maxConcurrentStreams,
                 tp.enableCompression ? L"On" : L"Off");
    SetDlgItemTextW(dlg, IDC_LBL_TUNNEL_SUMMARY, tbuf);

    std::wstring tb = L"TurnBuckle Status: " + FormatTurnBuckleSummary(st->ctx.turnBuckle);
    SetDlgItemTextW(dlg, IDC_LBL_TB_STATUS, tb.c_str());
}

void ShowTab(HWND dlg, DialogState *st, int tabIdx) {
    st->activeTab = tabIdx;
    for (int t = 0; t < 3; ++t) {
        int cmd = (t == tabIdx) ? SW_SHOW : SW_HIDE;
        for (HWND h : st->tabCtrls[t]) {
            if (h && IsWindow(h)) {
                ShowWindow(h, cmd);
            }
        }
    }
    // Bold active tab button for clarity
    const int tabIds[3] = {IDC_TAB_APPEARANCE, IDC_TAB_SYNC, IDC_TAB_NETWORK};
    for (int t = 0; t < 3; ++t) {
        HWND b = GetDlgItem(dlg, tabIds[t]);
        if (b) {
            SendMessageW(b, WM_SETFONT,
                         reinterpret_cast<WPARAM>(t == tabIdx ? st->boldFont : st->uiFont), TRUE);
            EnableWindow(b, t != tabIdx);
        }
    }
    if (tabIdx == TAB_SYNC_FOLDERS) {
        bool enhanced = (st->workingSettings.admin.operatingMode == MODE_ENHANCED);
        ShowWindow(GetDlgItem(dlg, IDC_ED_MONITOR_PATH), enhanced ? SW_HIDE : SW_SHOW);
        ShowWindow(GetDlgItem(dlg, IDC_LBL_MONITOR_PATH), enhanced ? SW_HIDE : SW_SHOW);
        ShowWindow(GetDlgItem(dlg, IDC_CHK_SYNC_CENTER_MANUAL), enhanced ? SW_HIDE : SW_SHOW);
        ShowWindow(GetDlgItem(dlg, IDC_BTN_SETUP_WIZARD), enhanced ? SW_SHOW : SW_HIDE);
        ShowWindow(GetDlgItem(dlg, IDC_LV_PINNED), enhanced ? SW_SHOW : SW_HIDE);
        ShowWindow(GetDlgItem(dlg, IDC_LBL_PINNED_HDR), enhanced ? SW_SHOW : SW_HIDE);
        ShowWindow(GetDlgItem(dlg, IDC_BTN_UNPIN), enhanced ? SW_SHOW : SW_HIDE);
    }
}

void UpdateDependentControlStates(HWND dlg, const AppSettings &s) {
    bool hasDesktop = (s.displayMode != DISPLAY_TRAY);
    bool hasBg = hasDesktop && (s.bgStyle != BG_NONE);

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
}

void PopulateControls(HWND dlg, DialogState *st) {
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
    CheckDlgButton(dlg, IDC_CHK_TEXT_SHADOW, s.textShadow ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_SHOW_LABEL, s.showLabel ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_SHOW_COUNT, s.showCount ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_SHOW_SPEED, s.showTransferSpeed ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_SHOW_ETA, s.showTransferEta ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_LOCK_POS, s.lockPosition ? BST_CHECKED : BST_UNCHECKED);

    SetDlgItemTextW(dlg, IDC_ED_MONITOR_PATH, s.monitoredPath.c_str());
    SendDlgItemMessageW(dlg, IDC_UD_POLL_SEC, UDM_SETPOS32, 0, s.pollSeconds);
    SendDlgItemMessageW(dlg, IDC_CB_CONFLICT, CB_SETCURSEL, s.conflictPolicy, 0);
    CheckDlgButton(dlg, IDC_CHK_SYNC_STARTUP, s.syncOnStartup ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_SYNC_RECONNECT, s.syncOnReconnect ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_INSTANT_UPLOAD, s.instantUploadOnEdit ? BST_CHECKED : BST_UNCHECKED);
    SendDlgItemMessageW(dlg, IDC_UD_DEBOUNCE_SEC, UDM_SETPOS32, 0, s.uploadDebounceSeconds);
    CheckDlgButton(dlg, IDC_CHK_SYNC_CENTER_MANUAL, s.useSyncCenterForManualSync ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_USER_STARTUP, IsUserStartupEnabled() ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_NOTIFICATIONS, s.showNotifications ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_SHUTDOWN_GUARD, s.shutdownGuard ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dlg, IDC_CHK_TB_USER_ENABLED, s.turnBuckleUserEnabled ? BST_CHECKED : BST_UNCHECKED);

    PopulateFoldersList(dlg, st);
    PopulatePinnedList(dlg, st);
    PopulateNetworkTabText(dlg, st);
    UpdateDependentControlStates(dlg, s);
}

void ReadControls(HWND dlg, AppSettings &s) {
    int dm = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_DISPLAY_MODE, CB_GETCURSEL, 0, 0));
    if (dm >= 0) s.displayMode = dm;
    int bg = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_BG_STYLE, CB_GETCURSEL, 0, 0));
    if (bg >= 0) s.bgStyle = bg;
    s.bgOpacity = static_cast<int>(SendDlgItemMessageW(dlg, IDC_SL_OPACITY, TBM_GETPOS, 0, 0));
    s.cornerRadius = static_cast<int>(SendDlgItemMessageW(dlg, IDC_SL_RADIUS, TBM_GETPOS, 0, 0));
    s.scalePercent = static_cast<int>(SendDlgItemMessageW(dlg, IDC_SL_SCALE, TBM_GETPOS, 0, 0));
    s.arcThickness = static_cast<int>(SendDlgItemMessageW(dlg, IDC_SL_THICKNESS, TBM_GETPOS, 0, 0));
    int tc = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_TEXT_COLOR, CB_GETCURSEL, 0, 0));
    if (tc >= 0) s.textColorMode = tc;
    s.textShadow = (IsDlgButtonChecked(dlg, IDC_CHK_TEXT_SHADOW) == BST_CHECKED);
    s.showLabel = (IsDlgButtonChecked(dlg, IDC_CHK_SHOW_LABEL) == BST_CHECKED);
    s.showCount = (IsDlgButtonChecked(dlg, IDC_CHK_SHOW_COUNT) == BST_CHECKED);
    s.showTransferSpeed = (IsDlgButtonChecked(dlg, IDC_CHK_SHOW_SPEED) == BST_CHECKED);
    s.showTransferEta = (IsDlgButtonChecked(dlg, IDC_CHK_SHOW_ETA) == BST_CHECKED);
    s.lockPosition = (IsDlgButtonChecked(dlg, IDC_CHK_LOCK_POS) == BST_CHECKED);

    wchar_t pathBuf[1024]{};
    GetDlgItemTextW(dlg, IDC_ED_MONITOR_PATH, pathBuf, ARRAYSIZE(pathBuf));
    s.monitoredPath = pathBuf;
    s.pollSeconds = static_cast<int>(SendDlgItemMessageW(dlg, IDC_UD_POLL_SEC, UDM_GETPOS32, 0, 0));
    int cf = static_cast<int>(SendDlgItemMessageW(dlg, IDC_CB_CONFLICT, CB_GETCURSEL, 0, 0));
    if (cf >= 0) s.conflictPolicy = cf;
    s.syncOnStartup = (IsDlgButtonChecked(dlg, IDC_CHK_SYNC_STARTUP) == BST_CHECKED);
    s.syncOnReconnect = (IsDlgButtonChecked(dlg, IDC_CHK_SYNC_RECONNECT) == BST_CHECKED);
    s.instantUploadOnEdit = (IsDlgButtonChecked(dlg, IDC_CHK_INSTANT_UPLOAD) == BST_CHECKED);
    s.uploadDebounceSeconds = static_cast<int>(SendDlgItemMessageW(dlg, IDC_UD_DEBOUNCE_SEC, UDM_GETPOS32, 0, 0));
    s.useSyncCenterForManualSync = (IsDlgButtonChecked(dlg, IDC_CHK_SYNC_CENTER_MANUAL) == BST_CHECKED);
    s.userStartupEnabled = (IsDlgButtonChecked(dlg, IDC_CHK_USER_STARTUP) == BST_CHECKED);
    s.showNotifications = (IsDlgButtonChecked(dlg, IDC_CHK_NOTIFICATIONS) == BST_CHECKED);
    s.shutdownGuard = (IsDlgButtonChecked(dlg, IDC_CHK_SHUTDOWN_GUARD) == BST_CHECKED);
    s.turnBuckleUserEnabled = (IsDlgButtonChecked(dlg, IDC_CHK_TB_USER_ENABLED) == BST_CHECKED);
    s.Clamp();
}

void SendPreview(DialogState *st, bool persist) {
    if (!st->ownerWidget || !IsWindow(st->ownerWidget)) return;
    auto *copy = new AppSettings(st->workingSettings);
    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_PREVIEW, persist ? 1 : 0,
                 reinterpret_cast<LPARAM>(copy));
}

void CreateFonts(DialogState *st) {
    if (st->uiFont) DeleteObject(st->uiFont);
    if (st->boldFont) DeleteObject(st->boldFont);
    int lfH = -MulDiv(9, static_cast<int>(st->dpi), 72);
    st->uiFont = CreateFontW(lfH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    st->boldFont = CreateFontW(lfH, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
}

void BuildControls(HWND dlg, DialogState *st) {
    const UINT d = st->dpi;
    HINSTANCE inst = GetModuleHandleW(nullptr);
    int curTab = -1;

    auto track = [&](HWND h) -> HWND {
        if (curTab >= 0 && curTab < 3) st->tabCtrls[curTab].push_back(h);
        return h;
    };
    auto addGroup = [&](LPCWSTR text, int x, int y, int w, int h) {
        HWND hw = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                  S(x, d), S(y, d), S(w, d), S(h, d), dlg, nullptr, inst, nullptr);
        ApplyFont(hw, st->boldFont);
        return track(hw);
    };
    auto addLabel = [&](LPCWSTR text, int x, int y, int w, int h, int id = 0, DWORD extra = 0) {
        HWND hw = CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE | SS_LEFT | extra,
                                  S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hw, st->uiFont);
        return track(hw);
    };
    auto addCheck = [&](LPCWSTR text, int id, int x, int y, int w, int h) {
        HWND hw = CreateWindowExW(0, L"BUTTON", text,
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                  S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hw, st->uiFont);
        return track(hw);
    };
    auto addCombo = [&](int id, int x, int y, int w, int h) {
        HWND hw = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                                  S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hw, st->uiFont);
        return track(hw);
    };
    auto addSlider = [&](int id, int x, int y, int w, int h, int minV, int maxV, int freq) {
        HWND hw = CreateWindowExW(0, TRACKBAR_CLASSW, nullptr,
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | TBS_AUTOTICKS | TBS_HORZ,
                                  S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        SendMessageW(hw, TBM_SETRANGE, TRUE, MAKELPARAM(minV, maxV));
        SendMessageW(hw, TBM_SETTICFREQ, freq, 0);
        return track(hw);
    };
    auto addSpinNumber = [&](int edId, int udId, LPCWSTR defText, int x, int y, int w, int h, int minV, int maxV) {
        HWND ed = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", defText,
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER | ES_RIGHT,
                                  S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(edId)), inst, nullptr);
        ApplyFont(ed, st->uiFont);
        HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, nullptr,
                                  WS_CHILD | WS_VISIBLE | UDS_SETBUDDYINT | UDS_ALIGNRIGHT |
                                      UDS_ARROWKEYS | UDS_NOTHOUSANDS,
                                  0, 0, 0, 0, dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(udId)), inst, nullptr);
        SendMessageW(ud, UDM_SETBUDDY, reinterpret_cast<WPARAM>(ed), 0);
        SendMessageW(ud, UDM_SETRANGE32, minV, maxV);
        track(ed);
        return track(ud);
    };
    auto addButton = [&](LPCWSTR text, int id, int x, int y, int w, int h, DWORD style = 0) {
        HWND hw = CreateWindowExW(0, L"BUTTON", text,
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON | style,
                                  S(x, d), S(y, d), S(w, d), S(h, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
        ApplyFont(hw, st->uiFont);
        return track(hw);
    };

    // Header tab bar
    curTab = -1;
    addButton(L"Appearance", IDC_TAB_APPEARANCE, 14, 12, 130, 30);
    addButton(L"Sync && Folders", IDC_TAB_SYNC, 150, 12, 140, 30);
    addButton(L"Network && Integrations", IDC_TAB_NETWORK, 296, 12, 175, 30);

    // ==================== TAB 0: APPEARANCE ====================
    curTab = TAB_APPEARANCE;
    addGroup(L"Desktop Widget && System Tray (Live Preview)", 14, 52, 692, 296);

    addLabel(L"Display Mode:", 32, 82, 120, 20);
    HWND cbDisp = addCombo(IDC_CB_DISPLAY_MODE, 158, 78, 300, 120);
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Both Desktop Widget & System Tray"));
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Desktop Widget Only"));
    SendMessageW(cbDisp, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"System Tray Icon Only"));

    addLabel(L"Background:", 32, 114, 120, 20);
    HWND cbBg = addCombo(IDC_CB_BG_STYLE, 158, 110, 300, 120);
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Follow System Theme (Auto)"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"None (Transparent Icon Only)"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Dark Translucent Rounded Card"));
    SendMessageW(cbBg, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Light Translucent Rounded Card"));

    addLabel(L"Bg Opacity:", 32, 148, 120, 20);
    addSlider(IDC_SL_OPACITY, 154, 143, 250, 26, 0, 100, 10);
    addLabel(L"62%", 410, 148, 52, 20, IDC_LBL_OPACITY_VAL, SS_RIGHT);

    addLabel(L"Corner Radius:", 32, 178, 120, 20);
    addSlider(IDC_SL_RADIUS, 154, 173, 250, 26, 0, 32, 4);
    addLabel(L"16 px", 410, 178, 52, 20, IDC_LBL_RADIUS_VAL, SS_RIGHT);

    addLabel(L"Widget Size:", 32, 208, 120, 20);
    addSlider(IDC_SL_SCALE, 154, 203, 250, 26, 50, 250, 25);
    addLabel(L"100%", 410, 208, 52, 20, IDC_LBL_SCALE_VAL, SS_RIGHT);

    addLabel(L"Arc Thickness:", 32, 238, 120, 20);
    addSlider(IDC_SL_THICKNESS, 154, 233, 250, 26, 6, 18, 2);
    addLabel(L"10 px", 410, 238, 52, 20, IDC_LBL_THICKNESS_VAL, SS_RIGHT);

    addLabel(L"Label Color:", 32, 270, 120, 20);
    HWND cbTxt = addCombo(IDC_CB_TEXT_COLOR, 158, 266, 150, 110);
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Auto"));
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"White"));
    SendMessageW(cbTxt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Black"));
    addCheck(L"Text shadow", IDC_CHK_TEXT_SHADOW, 324, 269, 130, 22);

    addCheck(L"Show status label", IDC_CHK_SHOW_LABEL, 488, 82, 198, 22);
    addCheck(L"Show pending file count", IDC_CHK_SHOW_COUNT, 488, 108, 198, 22);
    addCheck(L"Show transfer speed (MB/s)", IDC_CHK_SHOW_SPEED, 488, 134, 198, 22);
    addCheck(L"Show transfer ETA", IDC_CHK_SHOW_ETA, 488, 160, 198, 22);

    addGroup(L"Widget Position", 14, 358, 692, 66);
    addCheck(L"Lock widget position (prevent dragging)", IDC_CHK_LOCK_POS, 32, 384, 320, 22);
    addButton(L"Reset Position", IDC_BTN_RESET_POS, 566, 380, 120, 26);

    // ==================== TAB 1: SYNC & FOLDERS ====================
    curTab = TAB_SYNC_FOLDERS;
    addGroup(L"Synced / Monitored Folders", 14, 52, 692, 178);
    HWND lvF = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, nullptr,
                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                               S(28, d), S(74, d), S(664, d), S(116, d), dlg,
                               reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LV_FOLDERS)), inst, nullptr);
    ApplyFont(lvF, st->uiFont);
    ListView_SetExtendedListViewStyle(lvF, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    LVCOLUMNW col{};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.pszText = const_cast<LPWSTR>(L"Label / Type");
    col.cx = S(130, d);
    ListView_InsertColumn(lvF, 0, &col);
    col.pszText = const_cast<LPWSTR>(L"Full Path");
    col.cx = S(400, d);
    ListView_InsertColumn(lvF, 1, &col);
    col.pszText = const_cast<LPWSTR>(L"Policy");
    col.cx = S(124, d);
    ListView_InsertColumn(lvF, 2, &col);
    track(lvF);

    addLabel(L"UNC Filter:", 28, 198, 76, 20, IDC_LBL_MONITOR_PATH);
    HWND edPath = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                  S(106, d), S(195, d), S(380, d), S(23, d), dlg,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_ED_MONITOR_PATH)), inst, nullptr);
    ApplyFont(edPath, st->uiFont);
    SendMessageW(edPath, EM_SETCUEBANNER, TRUE,
                 reinterpret_cast<LPARAM>(L"Blank = Auto-detect Offline Files shares"));
    track(edPath);
    addCheck(L"Use Sync Center for Sync Now", IDC_CHK_SYNC_CENTER_MANUAL, 498, 196, 196, 22);
    addButton(L"Setup / Redirect Wizard...", IDC_BTN_SETUP_WIZARD, 28, 194, 190, 26);

    addGroup(L"Sync Behavior, Startup && Alerts", 14, 238, 692, 186);
    addLabel(L"Poll (sec):", 30, 264, 68, 20);
    addSpinNumber(IDC_ED_POLL_SEC, IDC_UD_POLL_SEC, L"5", 100, 261, 56, 23, 2, 60);
    addLabel(L"Debounce (sec):", 172, 264, 96, 20);
    addSpinNumber(IDC_ED_DEBOUNCE_SEC, IDC_UD_DEBOUNCE_SEC, L"2", 270, 261, 56, 23, 1, 30);
    addLabel(L"Conflict Policy:", 344, 264, 92, 20);
    HWND cbConf = addCombo(IDC_CB_CONFLICT, 440, 261, 248, 120);
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Ask / Sync Center"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Latest"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Local"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Remote"));
    SendMessageW(cbConf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Keep Both"));

    addCheck(L"Catch-up sync at startup", IDC_CHK_SYNC_STARTUP, 30, 294, 210, 22);
    addCheck(L"Auto-sync on wake / VPN reconnect", IDC_CHK_SYNC_RECONNECT, 248, 294, 230, 22);
    addCheck(L"Instant debounced upload", IDC_CHK_INSTANT_UPLOAD, 486, 294, 200, 22);

    addCheck(L"Start SyncCrest when I sign in", IDC_CHK_USER_STARTUP, 30, 320, 230, 22);
    addCheck(L"Tray alerts & notifications", IDC_CHK_NOTIFICATIONS, 266, 320, 196, 22);
    addCheck(L"Block shutdown while uploads pending", IDC_CHK_SHUTDOWN_GUARD, 466, 320, 226, 22);

    addLabel(L"Always Available Offline (deduplicated by parent):", 30, 348, 420, 18, IDC_LBL_PINNED_HDR);
    HWND lvPin = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, nullptr,
                                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_NOCOLUMNHEADER,
                                 S(30, d), S(368, d), S(540, d), S(48, d), dlg,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LV_PINNED)), inst, nullptr);
    ApplyFont(lvPin, st->uiFont);
    ListView_SetExtendedListViewStyle(lvPin, LVS_EX_FULLROWSELECT);
    LVCOLUMNW pcol{};
    pcol.mask = LVCF_TEXT | LVCF_WIDTH;
    pcol.pszText = const_cast<LPWSTR>(L"Path");
    pcol.cx = S(520, d);
    ListView_InsertColumn(lvPin, 0, &pcol);
    track(lvPin);
    addButton(L"Remove / Free Space", IDC_BTN_UNPIN, 578, 376, 114, 28);

    // ==================== TAB 2: NETWORK & INTEGRATIONS ====================
    curTab = TAB_NETWORK;
    addGroup(L"Connection && Adaptive Tunnel Tuning", 14, 52, 692, 118);
    addLabel(L"Active Mode: Standard Client (CSC)", 30, 78, 650, 22, IDC_LBL_MODE_SUMMARY);
    addLabel(L"Measuring server RTT...", 30, 104, 650, 22, IDC_LBL_SMB_RTT);
    addLabel(L"Tunnel Profile: —", 30, 130, 650, 22, IDC_LBL_TUNNEL_SUMMARY);

    addGroup(L"TurnBuckle VPN / zTNA Integration", 14, 180, 692, 120);
    addCheck(L"Listen for live TurnBuckle VPN status (via local IPC pipe)",
             IDC_CHK_TB_USER_ENABLED, 30, 206, 460, 22);
    addLabel(L"TurnBuckle Status: Not detected", 30, 234, 650, 22, IDC_LBL_TB_STATUS);
    addLabel(L"When enabled in TurnBuckle admin config, SyncCrest reacts instantly to VPN connect/disconnect and tunes chunks for direct vs relay.",
             30, 260, 650, 32, IDC_LBL_TB_HINT);

    addGroup(L"Administration && Updates", 14, 310, 692, 114);
    addLabel(L"Machine-wide settings (Operating Mode, Server, Auth, CSC Policy, and Tunnel overrides) live in Administrator Settings.",
             30, 338, 650, 26);
    HWND btnAdmin = addButton(L"Administrator Settings...", IDC_BTN_ADMIN_SETTINGS, 30, 374, 200, 30);
    SendMessageW(btnAdmin, BCM_SETSHIELD, 0, TRUE);
    addButton(L"Check for Updates", IDC_BTN_CHECK_UPDATES, 244, 374, 150, 30);

    // Footer buttons (always visible)
    curTab = -1;
    addButton(L"Reset Defaults", IDC_BTN_DEFAULTS, 14, 438, 120, 30);
    addButton(L"OK", IDC_BTN_OK, 432, 438, 86, 30, BS_DEFPUSHBUTTON);
    addButton(L"Cancel", IDC_BTN_CANCEL, 526, 438, 86, 30);
    addButton(L"Apply", IDC_BTN_APPLY, 620, 438, 86, 30);
}

void HandleSave(HWND dlg, DialogState *st, bool closeAfter) {
    ReadControls(dlg, st->workingSettings);
    if (!st->ownerWidget || !IsWindow(st->ownerWidget)) {
        SaveSettings(st->workingSettings);
    }
    SetUserStartupEnabled(st->workingSettings.userStartupEnabled);
    st->originalSettings = st->workingSettings;
    st->committed = true;
    SendPreview(st, true);
    if (closeAfter) {
        DestroyWindow(dlg);
    }
}

LRESULT CALLBACK SettingsWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<DialogState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_NCCREATE: {
            auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
            st = reinterpret_cast<DialogState *>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            st->selfHwnd = hwnd;
            st->dpi = GetDpiForWindowCompat(hwnd);
            return TRUE;
        }

        case WM_CREATE: {
            if (!st) return -1;
            st->rtt = std::make_shared<RttSharedState>();
            st->rtt->selfHwnd = hwnd;
            CreateFonts(st);
            BuildControls(hwnd, st);
            PopulateControls(hwnd, st);
            ShowTab(hwnd, st, TAB_APPEARANCE);
            ApplyDialogDarkTheme(hwnd, st->theme);
            st->initialized = true;
            RefreshRttTarget(st);
            auto *param = new std::shared_ptr<RttSharedState>(st->rtt);
            st->rttThread = CreateThread(nullptr, 0, RttProbeThreadProc, param, 0, nullptr);
            if (!st->rttThread) delete param;
            return 0;
        }

        case WM_APP_RTT_UPDATE: {
            if (st && st->rtt) {
                std::wstring txt;
                EnterCriticalSection(&st->rtt->cs);
                txt = st->rtt->latestRttText;
                LeaveCriticalSection(&st->rtt->cs);
                SetDlgItemTextW(hwnd, IDC_LBL_SMB_RTT, txt.c_str());
            }
            return 0;
        }

        case WM_ERASEBKGND:
            if (st && HandleThemeEraseBkgnd(hwnd, reinterpret_cast<HDC>(wParam), st->theme)) {
                return 1;
            }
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
            break;
        }

        case WM_NOTIFY: {
            if (st) {
                LRESULT hdrRes = 0;
                if (HandleListViewHeaderCustomDraw(GetDlgItem(hwnd, IDC_LV_FOLDERS), lParam,
                                                   st->theme, hdrRes)) {
                    return hdrRes;
                }
                if (HandleListViewHeaderCustomDraw(GetDlgItem(hwnd, IDC_LV_PINNED), lParam,
                                                   st->theme, hdrRes)) {
                    return hdrRes;
                }
            }
            break;
        }

        case WM_HSCROLL: {
            if (st && st->initialized) {
                ReadControls(hwnd, st->workingSettings);
                SetValueLabelPercent(hwnd, IDC_LBL_OPACITY_VAL, st->workingSettings.bgOpacity);
                SetValueLabelPx(hwnd, IDC_LBL_RADIUS_VAL, st->workingSettings.cornerRadius);
                SetValueLabelPercent(hwnd, IDC_LBL_SCALE_VAL, st->workingSettings.scalePercent);
                SetValueLabelPx(hwnd, IDC_LBL_THICKNESS_VAL, st->workingSettings.arcThickness);
                SendPreview(st, false);
            }
            return 0;
        }

        case WM_COMMAND: {
            if (!st || !st->initialized) break;
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);

            if (id == IDC_TAB_APPEARANCE) { ShowTab(hwnd, st, TAB_APPEARANCE); return 0; }
            if (id == IDC_TAB_SYNC) { ShowTab(hwnd, st, TAB_SYNC_FOLDERS); return 0; }
            if (id == IDC_TAB_NETWORK) { ShowTab(hwnd, st, TAB_NETWORK); return 0; }

            if (id == IDC_BTN_OK) { HandleSave(hwnd, st, true); return 0; }
            if (id == IDC_BTN_APPLY) { HandleSave(hwnd, st, false); return 0; }
            if (id == IDC_BTN_CANCEL) {
                st->workingSettings = st->originalSettings;
                SendPreview(st, false);
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_BTN_DEFAULTS) {
                AdminSettings keepAdmin = st->workingSettings.admin;
                std::vector<SyncFolderPair> keepPairs = st->workingSettings.folderPairs;
                std::wstring keepRoot = st->workingSettings.enhancedRootPath;
                st->workingSettings = AppSettings{};
                st->workingSettings.admin = keepAdmin;
                st->workingSettings.folderPairs = std::move(keepPairs);
                st->workingSettings.enhancedRootPath = std::move(keepRoot);
                PopulateControls(hwnd, st);
                SendPreview(st, false);
                return 0;
            }
            if (id == IDC_BTN_RESET_POS) {
                if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_RESET_POS, 0, 0);
                }
                return 0;
            }
            if (id == IDC_BTN_CHECK_UPDATES) {
                if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_CHECK_UPDATES, 0, 0);
                }
                return 0;
            }
            if (id == IDC_BTN_ADMIN_SETTINGS) {
                if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_OPEN_ADMIN, 0, 0);
                }
                return 0;
            }
            if (id == IDC_BTN_SETUP_WIZARD) {
                if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_OPEN_WIZARD, 0, 0);
                }
                return 0;
            }
            if (id == IDC_BTN_UNPIN) {
                HWND lv = GetDlgItem(hwnd, IDC_LV_PINNED);
                int sel = lv ? ListView_GetNextItem(lv, -1, LVNI_SELECTED) : -1;
                if (sel >= 0 && st->ownerWidget && IsWindow(st->ownerWidget)) {
                    wchar_t buf[MAX_PATH * 2]{};
                    ListView_GetItemText(lv, sel, 0, buf, ARRAYSIZE(buf));
                    if (buf[0] != L'\0') {
                        auto *pathPtr = new std::wstring(buf);
                        PostMessageW(st->ownerWidget, WM_APP_SETTINGS_UNPIN_PATH, 0,
                                     reinterpret_cast<LPARAM>(pathPtr));
                    }
                }
                return 0;
            }

            if (code == CBN_SELCHANGE || code == BN_CLICKED || code == EN_CHANGE) {
                ReadControls(hwnd, st->workingSettings);
                UpdateDependentControlStates(hwnd, st->workingSettings);
                if (id == IDC_ED_MONITOR_PATH) {
                    RefreshRttTarget(st);
                }
                if (id == IDC_CB_DISPLAY_MODE || id == IDC_CB_BG_STYLE ||
                    id == IDC_CB_TEXT_COLOR || id == IDC_CHK_TEXT_SHADOW ||
                    id == IDC_CHK_SHOW_LABEL || id == IDC_CHK_SHOW_COUNT ||
                    id == IDC_CHK_SHOW_SPEED || id == IDC_CHK_SHOW_ETA ||
                    id == IDC_CHK_LOCK_POS) {
                    SendPreview(st, false);
                }
            }
            return 0;
        }

        case WM_CLOSE:
            if (st && !st->committed) {
                st->workingSettings = st->originalSettings;
                SendPreview(st, false);
            }
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (st) {
                if (st->rtt) {
                    EnterCriticalSection(&st->rtt->cs);
                    st->rtt->selfHwnd = nullptr;
                    LeaveCriticalSection(&st->rtt->cs);
                    if (st->rtt->stopEvent) SetEvent(st->rtt->stopEvent);
                    if (st->rtt->wakeEvent) SetEvent(st->rtt->wakeEvent);
                }
                if (st->rttThread) {
                    WaitForSingleObject(st->rttThread, 1500);
                    CloseHandle(st->rttThread);
                    st->rttThread = nullptr;
                }
                if (st->ownerWidget && IsWindow(st->ownerWidget)) {
                    PostMessageW(st->ownerWidget, WM_APP_SETTINGS_CLOSED, 0, 0);
                }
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

bool RegisterSettingsClass(HINSTANCE inst) {
    static bool registered = false;
    if (registered) return true;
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
                        const SettingsDialogContext &ctx) {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    if (!RegisterSettingsClass(inst)) return nullptr;

    auto *st = new DialogState();
    st->ownerWidget = ownerWidget;
    st->originalSettings = currentSettings;
    st->workingSettings = currentSettings;
    st->ctx = ctx;

    UINT dpi = GetDpiForWindowCompat(ownerWidget);
    RECT workArea{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);

    RECT rc{0, 0, S(720, dpi), S(482, dpi)};
    AdjustWindowRectEx(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE,
                       WS_EX_DLGMODALFRAME);
    int wndW = rc.right - rc.left;
    int wndH = rc.bottom - rc.top;
    int x = workArea.left + ((workArea.right - workArea.left) - wndW) / 2;
    int y = workArea.top + ((workArea.bottom - workArea.top) - wndH) / 2;

    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME, SETTINGS_WND_CLASS,
        L"SyncCrest - User Settings",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
        x, y, wndW, wndH, nullptr, nullptr, inst, st);
    if (!dlg) {
        delete st;
        return nullptr;
    }
    SetForegroundWindow(dlg);
    return dlg;
}

void UpdateSettingsDialogSharesInfo(HWND settingsHwnd, const SettingsDialogContext &ctx) {
    if (!settingsHwnd || !IsWindow(settingsHwnd)) return;
    auto *st = reinterpret_cast<DialogState *>(GetWindowLongPtrW(settingsHwnd, GWLP_USERDATA));
    if (!st) return;
    st->ctx = ctx;
    PopulateFoldersList(settingsHwnd, st, false);
    PopulatePinnedList(settingsHwnd, st, false);
    PopulateNetworkTabText(settingsHwnd, st);
    RefreshRttTarget(st);
}

void ReloadSettingsDialogData(HWND settingsHwnd, const AppSettings &freshSettings,
                              const SettingsDialogContext &ctx) {
    if (!settingsHwnd || !IsWindow(settingsHwnd)) return;
    auto *st = reinterpret_cast<DialogState *>(GetWindowLongPtrW(settingsHwnd, GWLP_USERDATA));
    if (!st) return;
    st->workingSettings.admin = freshSettings.admin;
    st->workingSettings.folderPairs = freshSettings.folderPairs;
    st->workingSettings.enhancedRootPath = freshSettings.enhancedRootPath;
    st->originalSettings.admin = freshSettings.admin;
    st->originalSettings.folderPairs = freshSettings.folderPairs;
    st->originalSettings.enhancedRootPath = freshSettings.enhancedRootPath;
    st->ctx = ctx;
    PopulateFoldersList(settingsHwnd, st, true);
    PopulatePinnedList(settingsHwnd, st, true);
    PopulateNetworkTabText(settingsHwnd, st);
    ShowTab(settingsHwnd, st, st->activeTab);
    RefreshRttTarget(st);
}

}  // namespace synccrest
