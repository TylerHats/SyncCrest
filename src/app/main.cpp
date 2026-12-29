#include <winsock2.h>
#include <windows.h>

#include <commctrl.h>
#include <gdiplus.h>
#include <objbase.h>
#include <shellapi.h>
#include <wchar.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>

#include "../common/app_info.h"
#include "../common/csc_helper.h"
#include "../common/netcache_policy.h"
#include "../common/theme_helper.h"
#include "../common/turnbuckle_client.h"
#include "../enhanced/enhanced_monitor.h"
#include "../enhanced/setup_wizard.h"
#include "../server/server_gui.h"
#include "activity_dialog.h"
#include "admin_settings_dialog.h"
#include "details_dialog.h"
#include "renderer.h"
#include "settings.h"
#include "settings_dialog.h"
#include "sync_monitor.h"
#include "update_checker.h"

namespace synccrest {

namespace {

constexpr UINT IDT_ANIM = 1;
constexpr UINT IDT_ZORDER_GUARD = 2;
constexpr UINT IDT_ZORDER_SETTLE = 3;
constexpr UINT IDT_DEMO_STEP = 4;

constexpr UINT WM_APP_TRAY_ICON = WM_APP + 105;
constexpr UINT WM_APP_NET_CHANGE = WM_APP + 106;
constexpr UINT WM_APP_TURNBUCKLE_UPDATE = WM_APP + 107;
constexpr UINT TRAY_ICON_ID = 1;

enum MenuCmds : UINT {
    IDM_STATUS_HEADER = 2001,
    IDM_SYNC_NOW = 2002,
    IDM_PAUSE_RESUME = 2003,
    IDM_DETAILS = 2004,
    IDM_ACTIVITY_LOG = 2010,
    IDM_COPY_DIAGNOSTICS = 2012,
    IDM_OPEN_SYNC_CENTER = 2005,
    IDM_LOCK_POS = 2006,
    IDM_SETTINGS = 2007,
    IDM_ADMIN_SETTINGS = 2013,
    IDM_CHECK_UPDATES = 2011,
    IDM_ABOUT = 2008,
    IDM_EXIT = 2009
};

struct TrayRenderKey {
    bool valid = false;
    uint32_t color = 0;
    int leftBucket = -1;
    int rightBucket = -1;
    bool paused = false;
    bool conflicts = false;
    bool lightTaskbar = false;
    UINT dpi = 96;

    bool operator==(const TrayRenderKey &o) const {
        return valid == o.valid && color == o.color && leftBucket == o.leftBucket &&
               rightBucket == o.rightBucket && paused == o.paused && conflicts == o.conflicts &&
               lightTaskbar == o.lightTaskbar && dpi == o.dpi;
    }
};

struct AppState {
    HWND hwnd = nullptr;
    HWND tooltipHwnd = nullptr;
    HWND settingsHwnd = nullptr;
    HWND detailsHwnd = nullptr;
    HWND activityHwnd = nullptr;
    HWINEVENTHOOK fgHook = nullptr;

    // Optional IP Helper interface-change registration handle
    HMODULE iphlpMod = nullptr;
    HANDLE netNotifyHandle = nullptr;

    // Optional WTS session lock/unlock notification state
    HMODULE wtsMod = nullptr;
    bool wtsRegistered = false;

    UINT msgShutdown = 0;
    UINT msgOpenSettings = 0;
    UINT msgTaskbarCreated = 0;

    AppSettings settings;
    SyncMonitor cscMonitor;
    enhanced::EnhancedSyncMonitor enhancedMonitor;
    ISyncBackend *activeMonitor() {
        return (settings.admin.operatingMode == MODE_ENHANCED)
                   ? static_cast<ISyncBackend *>(&enhancedMonitor)
                   : static_cast<ISyncBackend *>(&cscMonitor);
    }
    const ISyncBackend *activeMonitor() const {
        return (settings.admin.operatingMode == MODE_ENHANCED)
                   ? static_cast<const ISyncBackend *>(&enhancedMonitor)
                   : static_cast<const ISyncBackend *>(&cscMonitor);
    }
    TurnBuckleClient turnBuckle;
    core::TurnBuckleSnapshot latestTbSnap;
    SyncSnapshot latestSnap;

    // Animated render state
    RenderFrameState curFrame;
    float targetLeftFill = 0.15f;
    float targetRightFill = 1.0f;
    uint32_t targetColor = 0xFFF1C40Fu;
    bool animTimerActive = false;

    // Window position & dragging / click tracking
    int winX = 40;
    int winY = 40;
    UINT dpi = 96;
    bool trackingClick = false;
    bool dragMoved = false;
    POINT dragStartCursor{};
    POINT dragStartWin{};

    // Z-order guard for Show Desktop (Win+D)
    bool allowZOrderOverride = false;
    HWND cachedDesktopHost = nullptr;
    std::wstring lastTooltipText;

    // System tray icon & notification tracking
    bool trayAdded = false;
    HICON trayIcon = nullptr;
    TrayRenderKey lastTrayKey;
    std::wstring lastTrayTip;
    bool prevNotifySnapValid = false;
    bool prevSyncRunning = false;
    bool prevManualSyncRunning = false;
    bool prevHadTransfer = false;
    int prevDirtyCount = 0;
    int prevSparseCount = 0;
    int prevConflictCount = 0;

    // Shutdown Upload Guard
    bool shutdownBlocked = false;
    bool shutdownPendingUpload = false;

    // Demo showcase mode (--demo / --demo-state)
    bool demoMode = false;
    bool demoCycle = false;
    int demoPhase = 0;
    std::wstring demoFixedState;
};

AppState g_app;

typedef BOOL(WINAPI *PFN_ShutdownBlockReasonCreate)(HWND, LPCWSTR);
typedef BOOL(WINAPI *PFN_ShutdownBlockReasonDestroy)(HWND);

void SetShutdownGuardState(bool block, const std::wstring &reason) {
    static PFN_ShutdownBlockReasonCreate pCreate = []() -> PFN_ShutdownBlockReasonCreate {
        PFN_ShutdownBlockReasonCreate fn = nullptr;
        ResolveProc(GetModuleHandleW(L"user32.dll"), "ShutdownBlockReasonCreate", fn);
        return fn;
    }();
    static PFN_ShutdownBlockReasonDestroy pDestroy = []() -> PFN_ShutdownBlockReasonDestroy {
        PFN_ShutdownBlockReasonDestroy fn = nullptr;
        ResolveProc(GetModuleHandleW(L"user32.dll"), "ShutdownBlockReasonDestroy", fn);
        return fn;
    }();

    if (!g_app.hwnd || !IsWindow(g_app.hwnd)) {
        return;
    }
    if (block) {
        if (pCreate) {
            pCreate(g_app.hwnd, reason.c_str());
            g_app.shutdownBlocked = true;
        }
    } else if (g_app.shutdownBlocked) {
        if (pDestroy) {
            pDestroy(g_app.hwnd);
        }
        g_app.shutdownBlocked = false;
    }
}

void UpdateShutdownBlockReasonFromSnapshot(const SyncSnapshot &snap) {
    if (g_app.shutdownPendingUpload) {
        if (g_app.settings.shutdownGuard && snap.cscEnabled && snap.cscActive &&
            snap.dirtyCount > 0) {
            std::wstring reason;
            if (snap.serverReachable && !snap.paused) {
                wchar_t buf[256]{};
                _snwprintf_s(
                    buf, ARRAYSIZE(buf), _TRUNCATE,
                    L"Uploading %d modified offline file%s — shutdown will continue automatically when done.",
                    snap.dirtyCount, snap.dirtyCount == 1 ? L"" : L"s");
                reason = buf;
            } else if (snap.paused) {
                wchar_t buf[256]{};
                _snwprintf_s(
                    buf, ARRAYSIZE(buf), _TRUNCATE,
                    L"Sync is paused with %d modified offline file%s not uploaded yet.",
                    snap.dirtyCount, snap.dirtyCount == 1 ? L"" : L"s");
                reason = buf;
            } else {
                wchar_t buf[256]{};
                _snwprintf_s(
                    buf, ARRAYSIZE(buf), _TRUNCATE,
                    L"%d modified offline file%s pending upload (waiting for server).",
                    snap.dirtyCount, snap.dirtyCount == 1 ? L"" : L"s");
                reason = buf;
            }
            SetShutdownGuardState(true, reason);
            return;
        }

        // Pending uploads cleared while waiting on Windows Shutdown Guard — release block and exit
        // so Windows can automatically continue shutting down.
        g_app.shutdownPendingUpload = false;
        SetShutdownGuardState(false, L"");
        if (g_app.hwnd && IsWindow(g_app.hwnd)) {
            DestroyWindow(g_app.hwnd);
        }
        return;
    }

    if (g_app.settings.shutdownGuard && snap.cscEnabled && snap.cscActive && snap.dirtyCount > 0) {
        wchar_t msg[256]{};
        _snwprintf_s(
            msg, ARRAYSIZE(msg), _TRUNCATE,
            L"%d modified offline file%s not finished uploading to the server.",
            snap.dirtyCount, snap.dirtyCount == 1 ? L" has" : L"s have");
        SetShutdownGuardState(true, msg);
    } else {
        SetShutdownGuardState(false, L"");
    }
}

VOID WINAPI IpInterfaceChangeCallback(PVOID callerContext, PVOID, DWORD) {
    HWND target = reinterpret_cast<HWND>(callerContext);
    if (target && IsWindow(target)) {
        PostMessageW(target, WM_APP_NET_CHANGE, 0, 0);
    }
}

void RegisterNetworkChangeListener(HWND hwnd) {
    typedef DWORD(WINAPI *PFN_NotifyIpInterfaceChange)(
        ADDRESS_FAMILY, PVOID, PVOID, BOOLEAN, PHANDLE);
    HMODULE mod = LoadSystemLibrary(L"iphlpapi.dll");
    if (!mod) return;

    PFN_NotifyIpInterfaceChange pNotify = nullptr;
    if (ResolveProc(mod, "NotifyIpInterfaceChange", pNotify) && pNotify) {
        HANDLE hNotif = nullptr;
        if (pNotify(AF_UNSPEC, reinterpret_cast<PVOID>(IpInterfaceChangeCallback), hwnd, FALSE,
                    &hNotif) == NO_ERROR &&
            hNotif) {
            g_app.iphlpMod = mod;
            g_app.netNotifyHandle = hNotif;
            return;
        }
    }
    FreeLibrary(mod);
}

constexpr UINT SC_WM_WTSSESSION_CHANGE = 0x02B1u;
constexpr WPARAM SC_WTS_CONSOLE_CONNECT = 0x1u;
constexpr WPARAM SC_WTS_REMOTE_CONNECT = 0x3u;
constexpr WPARAM SC_WTS_SESSION_LOGON = 0x5u;
constexpr WPARAM SC_WTS_SESSION_UNLOCK = 0x8u;
constexpr WPARAM SC_PBT_APMSUSPEND = 0x0004u;

void RegisterSessionChangeListener(HWND hwnd) {
    typedef BOOL(WINAPI *PFN_WTSRegisterSessionNotification)(HWND, DWORD);
    HMODULE mod = LoadSystemLibrary(L"wtsapi32.dll");
    if (!mod) return;

    PFN_WTSRegisterSessionNotification pReg = nullptr;
    if (ResolveProc(mod, "WTSRegisterSessionNotification", pReg) && pReg &&
        pReg(hwnd, 0u)) {  // NOTIFY_FOR_THIS_SESSION = 0
        g_app.wtsMod = mod;
        g_app.wtsRegistered = true;
        return;
    }
    FreeLibrary(mod);
}

void UnregisterSessionChangeListener(HWND hwnd) {
    if (g_app.wtsRegistered && g_app.wtsMod) {
        typedef BOOL(WINAPI *PFN_WTSUnRegisterSessionNotification)(HWND);
        PFN_WTSUnRegisterSessionNotification pUnreg = nullptr;
        if (ResolveProc(g_app.wtsMod, "WTSUnRegisterSessionNotification", pUnreg) && pUnreg) {
            pUnreg(hwnd);
        }
        g_app.wtsRegistered = false;
    }
    if (g_app.wtsMod) {
        FreeLibrary(g_app.wtsMod);
        g_app.wtsMod = nullptr;
    }
}

void UnregisterNetworkChangeListener() {
    if (g_app.netNotifyHandle && g_app.iphlpMod) {
        typedef DWORD(WINAPI *PFN_CancelMibChangeNotify2)(HANDLE);
        PFN_CancelMibChangeNotify2 pCancel = nullptr;
        if (ResolveProc(g_app.iphlpMod, "CancelMibChangeNotify2", pCancel) && pCancel) {
            pCancel(g_app.netNotifyHandle);
        }
        g_app.netNotifyHandle = nullptr;
    }
    if (g_app.iphlpMod) {
        FreeLibrary(g_app.iphlpMod);
        g_app.iphlpMod = nullptr;
    }
}

void UpdateWindowPosZOrder(HWND targetInsertAfter) {
    if (!g_app.hwnd || !IsWindow(g_app.hwnd)) {
        return;
    }
    g_app.allowZOrderOverride = true;
    SetWindowPos(g_app.hwnd, targetInsertAfter, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    g_app.allowZOrderOverride = false;
}

HWND FindDesktopHostWindow() {
    HWND progman = FindWindowW(L"Progman", nullptr);
    if (progman && FindWindowExW(progman, nullptr, L"SHELLDLL_DefView", nullptr)) {
        return progman;
    }

    HWND found = nullptr;
    EnumWindows(
        [](HWND hwnd, LPARAM lp) -> BOOL {
            wchar_t cls[64]{};
            if (GetClassNameW(hwnd, cls, ARRAYSIZE(cls)) > 0 && _wcsicmp(cls, L"WorkerW") == 0) {
                if (FindWindowExW(hwnd, nullptr, L"SHELLDLL_DefView", nullptr)) {
                    *reinterpret_cast<HWND *>(lp) = hwnd;
                    return FALSE;
                }
            }
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&found));

    if (found) {
        return found;
    }
    return progman;
}

bool IsWindowBeforeInZOrder(HWND first, HWND second) {
    if (!first || !second || first == second) {
        return false;
    }
    HWND cur = GetWindow(first, GW_HWNDNEXT);
    while (cur) {
        if (cur == second) {
            return true;
        }
        cur = GetWindow(cur, GW_HWNDNEXT);
    }
    return false;
}

bool IsDesktopForegroundWindow(HWND fg, HWND desktopHost) {
    if (!fg) {
        return false;
    }
    if (desktopHost && (fg == desktopHost || IsChild(desktopHost, fg))) {
        return true;
    }
    wchar_t cls[64]{};
    if (GetClassNameW(fg, cls, ARRAYSIZE(cls)) > 0) {
        if (_wcsicmp(cls, L"Progman") == 0 || _wcsicmp(cls, L"WorkerW") == 0 ||
            _wcsicmp(cls, L"SHELLDLL_DefView") == 0) {
            return true;
        }
    }
    return false;
}

void EnforceDesktopZOrder() {
    if (!g_app.hwnd || !IsWindow(g_app.hwnd) || g_app.settings.displayMode == DISPLAY_TRAY) {
        return;
    }
    HWND fg = GetForegroundWindow();
    if (!g_app.cachedDesktopHost || !IsWindow(g_app.cachedDesktopHost)) {
        g_app.cachedDesktopHost = FindDesktopHostWindow();
    }
    HWND desktopHost = g_app.cachedDesktopHost;

    if (desktopHost && IsDesktopForegroundWindow(fg, desktopHost)) {
        if (IsWindowBeforeInZOrder(desktopHost, g_app.hwnd)) {
            g_app.allowZOrderOverride = true;
            SetWindowPos(g_app.hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            SetWindowPos(g_app.hwnd, HWND_NOTOPMOST, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            g_app.allowZOrderOverride = false;
        }
        return;
    }

    if (GetWindow(g_app.hwnd, GW_HWNDNEXT) != nullptr) {
        UpdateWindowPosZOrder(HWND_BOTTOM);
    }
}

void CALLBACK WinEventProc(HWINEVENTHOOK, DWORD event, HWND, LONG, LONG, DWORD, DWORD) {
    if (event == EVENT_SYSTEM_FOREGROUND && g_app.hwnd && IsWindow(g_app.hwnd)) {
        EnforceDesktopZOrder();
        SetTimer(g_app.hwnd, IDT_ZORDER_SETTLE, 150, nullptr);
    }
}

WidgetPixelSize CurrentWidgetPixelSize() {
    return ComputeWidgetPixelSize(g_app.settings, g_app.dpi, !g_app.curFrame.transferTagText.empty());
}

void ClampCoordinatesToVirtualScreen(int &x, int &y, int w, int h) {
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0 || vh <= 0) {
        return;
    }

    const int visibleMin = 32;
    int minX = vx - (std::max)(0, w - visibleMin);
    int maxX = vx + vw - visibleMin;
    int minY = vy - (std::max)(0, h - visibleMin);
    int maxY = vy + vh - visibleMin;

    x = (std::max)(minX, (std::min)(maxX, x));
    y = (std::max)(minY, (std::min)(maxY, y));
}

RECT GetWorkAreaForRect(const RECT &rc) {
    HMONITOR mon = MonitorFromRect(&rc, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (mon && GetMonitorInfoW(mon, &mi)) {
        return mi.rcWork;
    }
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    return work;
}

void CaptureEdgeAnchorFromCurrentPos() {
    WidgetPixelSize sz = CurrentWidgetPixelSize();
    RECT rc{g_app.winX, g_app.winY, g_app.winX + sz.width, g_app.winY + sz.height};
    RECT work = GetWorkAreaForRect(rc);

    int distLeft = g_app.winX - work.left;
    int distRight = work.right - (g_app.winX + sz.width);
    int distTop = g_app.winY - work.top;
    int distBottom = work.bottom - (g_app.winY + sz.height);

    bool anchorR = (distRight <= distLeft);
    bool anchorB = (distBottom <= distTop);
    int rawOffX = anchorR ? distRight : distLeft;
    int rawOffY = anchorB ? distBottom : distTop;

    g_app.settings.hasAnchor = true;
    g_app.settings.anchorRight = anchorR;
    g_app.settings.anchorBottom = anchorB;
    g_app.settings.anchorOffsetX =
        (std::max)(0, MulDiv(rawOffX, 96, static_cast<int>(g_app.dpi)));
    g_app.settings.anchorOffsetY =
        (std::max)(0, MulDiv(rawOffY, 96, static_cast<int>(g_app.dpi)));
    g_app.settings.hasSavedPos = true;
    g_app.settings.posX = g_app.winX;
    g_app.settings.posY = g_app.winY;
}

void ApplyAnchoredPosition() {
    WidgetPixelSize sz = CurrentWidgetPixelSize();
    RECT work{};
    if (g_app.settings.hasSavedPos) {
        POINT pt{g_app.settings.posX, g_app.settings.posY};
        HMONITOR mon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (mon && GetMonitorInfoW(mon, &mi)) {
            work = mi.rcWork;
        } else {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        }
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    }

    if (g_app.settings.hasAnchor) {
        int offX = MulDiv((std::max)(0, g_app.settings.anchorOffsetX),
                          static_cast<int>(g_app.dpi), 96);
        int offY = MulDiv((std::max)(0, g_app.settings.anchorOffsetY),
                          static_cast<int>(g_app.dpi), 96);
        int x = g_app.settings.anchorRight ? (work.right - sz.width - offX) : (work.left + offX);
        int y = g_app.settings.anchorBottom ? (work.bottom - sz.height - offY) : (work.top + offY);
        ClampCoordinatesToVirtualScreen(x, y, sz.width, sz.height);
        g_app.winX = x;
        g_app.winY = y;
        g_app.settings.posX = x;
        g_app.settings.posY = y;
        return;
    }

    if (g_app.settings.hasSavedPos) {
        int x = g_app.settings.posX;
        int y = g_app.settings.posY;
        ClampCoordinatesToVirtualScreen(x, y, sz.width, sz.height);
        g_app.winX = x;
        g_app.winY = y;
        CaptureEdgeAnchorFromCurrentPos();
        return;
    }

    g_app.winX = work.right - sz.width - MulDiv(36, static_cast<int>(g_app.dpi), 96);
    g_app.winY = work.top + MulDiv(28, static_cast<int>(g_app.dpi), 96);
    CaptureEdgeAnchorFromCurrentPos();
}

void DetermineInitialPosition() {
    ApplyAnchoredPosition();
}

bool UpdateTransferTagAndReposition(const SyncSnapshot &snap) {
    bool activeTransfer = !snap.paused &&
                          (snap.state == SyncVisualState::Uploading ||
                           snap.state == SyncVisualState::CatchingUp);
    std::wstring nextTag;
    if (activeTransfer && (g_app.settings.showTransferSpeed || g_app.settings.showTransferEta)) {
        nextTag = BuildTransferTagText(g_app.settings.showTransferSpeed,
                                       g_app.settings.showTransferEta,
                                       snap.transferBytesPerSec, snap.transferEtaSeconds);
    }

    bool hadTag = !g_app.curFrame.transferTagText.empty();
    bool hasTag = !nextTag.empty();
    g_app.curFrame.transferTagText = nextTag;
    if (hadTag != hasTag) {
        ApplyAnchoredPosition();
        return true;
    }
    return false;
}

void RefreshTooltip() {
    if (!g_app.tooltipHwnd || !IsWindow(g_app.tooltipHwnd)) {
        return;
    }
    if (g_app.lastTooltipText == g_app.latestSnap.tooltipText) {
        return;
    }
    g_app.lastTooltipText = g_app.latestSnap.tooltipText;

    TOOLINFOW ti{};
    ti.cbSize = sizeof(ti);
    ti.hwnd = g_app.hwnd;
    ti.uId = reinterpret_cast<UINT_PTR>(g_app.hwnd);
    ti.lpszText = const_cast<LPWSTR>(g_app.lastTooltipText.c_str());
    SendMessageW(g_app.tooltipHwnd, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&ti));
}

std::wstring BuildCompactTrayTooltip(const SyncSnapshot &snap) {
    wchar_t buf[128]{};
    _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE,
                 L"%s - %s | Up: %d | Down: %d | Conf: %d",
                 APP_NAME, snap.statusText.c_str(), snap.dirtyCount, snap.sparseCount,
                 snap.conflictCount);
    return buf;
}

void RemoveTrayIcon() {
    if (g_app.trayAdded && g_app.hwnd) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = g_app.hwnd;
        nid.uID = TRAY_ICON_ID;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        g_app.trayAdded = false;
    }
    if (g_app.trayIcon) {
        DestroyIcon(g_app.trayIcon);
        g_app.trayIcon = nullptr;
    }
    g_app.lastTrayKey = TrayRenderKey{};
    g_app.lastTrayTip.clear();
}

void UpdateTrayIcon(bool forceRecreate = false) {
    if (!g_app.hwnd || !IsWindow(g_app.hwnd)) {
        return;
    }
    bool wantTray = (g_app.settings.displayMode != DISPLAY_DESKTOP);
    if (!wantTray) {
        RemoveTrayIcon();
        return;
    }

    TrayRenderKey key;
    key.valid = true;
    key.color = g_app.curFrame.arcColorArgb;
    key.leftBucket = static_cast<int>(std::lround(g_app.curFrame.leftFill * 20.0f));
    key.rightBucket = static_cast<int>(std::lround(g_app.curFrame.rightFill * 20.0f));
    key.paused = g_app.curFrame.isPaused;
    key.conflicts = g_app.curFrame.hasConflicts;
    key.lightTaskbar = IsTaskbarLightTheme();
    key.dpi = g_app.dpi;

    std::wstring tip = BuildCompactTrayTooltip(g_app.latestSnap);
    bool iconChanged = forceRecreate || !g_app.trayAdded || !(key == g_app.lastTrayKey);
    bool tipChanged = (tip != g_app.lastTrayTip);

    if (!iconChanged && !tipChanged) {
        return;
    }

    HICON newIcon = nullptr;
    HICON oldIcon = g_app.trayIcon;
    if (iconChanged || !g_app.trayIcon) {
        newIcon = RenderTrayIcon(g_app.curFrame, g_app.dpi, key.lightTaskbar);
    }

    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_app.hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY_ICON;
    wcsncpy_s(nid.szTip, ARRAYSIZE(nid.szTip), tip.c_str(), _TRUNCATE);

    if (newIcon) {
        nid.uFlags |= NIF_ICON;
        nid.hIcon = newIcon;
    } else if (g_app.trayIcon) {
        nid.uFlags |= NIF_ICON;
        nid.hIcon = g_app.trayIcon;
    }

    BOOL ok = FALSE;
    if (!g_app.trayAdded || forceRecreate) {
        nid.uVersion = NOTIFYICON_VERSION_4;
        ok = Shell_NotifyIconW(NIM_ADD, &nid);
        if (ok) {
            Shell_NotifyIconW(NIM_SETVERSION, &nid);
            g_app.trayAdded = true;
        }
    } else {
        ok = Shell_NotifyIconW(NIM_MODIFY, &nid);
        if (!ok) {
            ok = Shell_NotifyIconW(NIM_ADD, &nid);
            if (ok) {
                Shell_NotifyIconW(NIM_SETVERSION, &nid);
            }
        }
    }

    if (newIcon) {
        if (ok) {
            g_app.trayIcon = newIcon;
            if (oldIcon) {
                DestroyIcon(oldIcon);
            }
            g_app.lastTrayKey = key;
        } else {
            DestroyIcon(newIcon);
        }
    }
    if (ok) {
        g_app.lastTrayTip = tip;
    }
}

void ShowTrayBalloon(LPCWSTR title, LPCWSTR body, DWORD infoFlags) {
    if (!g_app.settings.showNotifications || !g_app.trayAdded || !g_app.hwnd) {
        return;
    }
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_app.hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_INFO;
    wcsncpy_s(nid.szInfoTitle, ARRAYSIZE(nid.szInfoTitle), title, _TRUNCATE);
    wcsncpy_s(nid.szInfo, ARRAYSIZE(nid.szInfo), body, _TRUNCATE);
    nid.dwInfoFlags = infoFlags | NIIF_NOSOUND;
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void MaybeSendTransitionNotifications(const SyncSnapshot &snap) {
    if (!g_app.prevNotifySnapValid) {
        g_app.prevNotifySnapValid = true;
        g_app.prevSyncRunning = snap.syncRunning;
        g_app.prevManualSyncRunning = snap.manualSyncRunning;
        g_app.prevDirtyCount = snap.dirtyCount;
        g_app.prevSparseCount = snap.sparseCount;
        g_app.prevConflictCount = snap.conflictCount;
        g_app.prevHadTransfer =
            snap.syncRunning && (snap.transferBytesPerSec > 0.0 || snap.sparseCount > 0 ||
                                 snap.dirtyCount > 0);
        return;
    }

    if (snap.syncRunning &&
        (snap.transferBytesPerSec > 0.0 || snap.sparseCount > 0 || snap.dirtyCount > 0)) {
        g_app.prevHadTransfer = true;
    }

    if (g_app.settings.showNotifications && g_app.trayAdded && !g_app.demoMode) {
        if (snap.conflictCount > g_app.prevConflictCount && snap.conflictCount > 0) {
            wchar_t msg[256]{};
            _snwprintf_s(msg, ARRAYSIZE(msg), _TRUNCATE,
                         L"%d file conflict%s detected in Offline Files. Click to review.",
                         snap.conflictCount, snap.conflictCount == 1 ? L"" : L"s");
            ShowTrayBalloon(L"SyncCrest - Sync Conflict", msg, NIIF_WARNING);
        } else if (g_app.prevDirtyCount > 0 && snap.dirtyCount == 0 && !snap.paused &&
                   snap.cscActive) {
            ShowTrayBalloon(L"SyncCrest - Uploads Complete",
                            L"All local offline edits have finished uploading.", NIIF_INFO);
        } else if (g_app.prevSyncRunning && !snap.syncRunning && snap.dirtyCount == 0 &&
                   snap.conflictCount == 0 && !snap.paused && snap.cscActive &&
                   (g_app.prevManualSyncRunning || g_app.prevHadTransfer ||
                    g_app.prevSparseCount > 0)) {
            ShowTrayBalloon(L"SyncCrest - In Sync",
                            L"Offline files are caught up and up to date.", NIIF_INFO);
        }
    }

    if (!snap.syncRunning) {
        g_app.prevHadTransfer = false;
    }
    g_app.prevSyncRunning = snap.syncRunning;
    g_app.prevManualSyncRunning = snap.manualSyncRunning;
    g_app.prevDirtyCount = snap.dirtyCount;
    g_app.prevSparseCount = snap.sparseCount;
    g_app.prevConflictCount = snap.conflictCount;
}

void RenderNow(bool includePos) {
    if (g_app.settings.displayMode != DISPLAY_TRAY) {
        POINT pt{g_app.winX, g_app.winY};
        RenderWidgetToLayeredWindow(g_app.hwnd, g_app.settings, g_app.curFrame, g_app.dpi,
                                    includePos ? &pt : nullptr);
    }
    UpdateTrayIcon(false);
}

void ApplyDisplayModeVisibility() {
    if (!g_app.hwnd || !IsWindow(g_app.hwnd)) {
        return;
    }
    bool showDesktop = (g_app.settings.displayMode != DISPLAY_TRAY);
    if (showDesktop) {
        if (!IsWindowVisible(g_app.hwnd)) {
            ShowWindow(g_app.hwnd, SW_SHOWNOACTIVATE);
        }
        SetTimer(g_app.hwnd, IDT_ZORDER_GUARD, 5000, nullptr);
        RenderNow(true);
        EnforceDesktopZOrder();
    } else {
        KillTimer(g_app.hwnd, IDT_ZORDER_GUARD);
        if (IsWindowVisible(g_app.hwnd)) {
            ShowWindow(g_app.hwnd, SW_HIDE);
        }
    }
    UpdateTrayIcon(false);
}

void EnsureAnimTimer() {
    if (!g_app.animTimerActive && g_app.hwnd && IsWindow(g_app.hwnd)) {
        SetTimer(g_app.hwnd, IDT_ANIM, 30, nullptr);
        g_app.animTimerActive = true;
    }
}

void StopAnimTimer() {
    if (g_app.animTimerActive && g_app.hwnd && IsWindow(g_app.hwnd)) {
        KillTimer(g_app.hwnd, IDT_ANIM);
    }
    g_app.animTimerActive = false;
}

std::vector<SyncActivityEntry> MakeDemoActivityEntries() {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    auto makeEntry = [&](DWORD offsetSec, const wchar_t *trig, DWORD durMs, DWORD err, bool can,
                         const std::wstring &detail) {
        SyncActivityEntry e;
        FILETIME ft{};
        SystemTimeToFileTime(&now, &ft);
        ULARGE_INTEGER ui{};
        ui.LowPart = ft.dwLowDateTime;
        ui.HighPart = ft.dwHighDateTime;
        ui.QuadPart -= static_cast<ULONGLONG>(offsetSec) * 10000000ULL;
        ft.dwLowDateTime = ui.LowPart;
        ft.dwHighDateTime = ui.HighPart;
        FileTimeToSystemTime(&ft, &e.timestamp);
        e.trigger = trig;
        e.durationMs = durMs;
        e.errorCode = err;
        e.cancelled = can;
        e.detail = detail;
        return e;
    };
    return {
        makeEntry(480, L"Startup Catch-Up", 1840, 0, false, L"1 path"),
        makeEntry(310, L"VPN / Reconnect", 2420, 0x800704CFu, false,
                  FormatSyncErrorFriendly(0x800704CFu)),
        makeEntry(180, L"Instant Upload", 620, 0, false, L"2 paths"),
        makeEntry(45, L"Sync Center", 1150, 0, false, L"Sync Center handler"),
    };
}

std::vector<SyncActivityEntry> CurrentActivityEntries() {
    if (g_app.demoMode) {
        return MakeDemoActivityEntries();
    }
    return g_app.activeMonitor()->GetActivityLog();
}

SettingsDialogContext BuildSettingsContext(const SyncSnapshot &snap) {
    SettingsDialogContext ctx;
    ctx.detectedSharesText = snap.detectedSharesText;
    ctx.detectedHosts = snap.detectedHosts;
    ctx.monitoredFolderPaths = snap.monitoredFolderPaths;
    ctx.pinnedLocations = g_app.activeMonitor()->GetPinnedLocations();
    ctx.turnBuckle = g_app.latestTbSnap;
    ctx.activeTunnelProfile = snap.activeTunnelProfile;
    ctx.demoMode = g_app.demoMode;
    return ctx;
}

void ApplySnapshotToAnimationTargets(const SyncSnapshot &snap) {
    RenderFrameState prevFrame = g_app.curFrame;
    g_app.latestSnap = snap;
    g_app.targetLeftFill = snap.leftFill;
    g_app.targetRightFill = snap.rightFill;
    g_app.targetColor = GetTargetColorForState(snap.state);
    g_app.curFrame.isPaused = snap.paused;
    g_app.curFrame.hasConflicts = snap.hasConflicts;
    g_app.curFrame.conflictCount = snap.conflictCount;
    g_app.curFrame.statusText = snap.statusText;
    bool posUpdated = UpdateTransferTagAndReposition(snap);

    RefreshTooltip();
    UpdateShutdownBlockReasonFromSnapshot(snap);
    MaybeSendTransitionNotifications(snap);

    if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
        UpdateSettingsDialogSharesInfo(g_app.settingsHwnd, BuildSettingsContext(snap));
    }
    if (g_app.detailsHwnd && IsWindow(g_app.detailsHwnd)) {
        UpdateDetailsDialogSnapshot(g_app.detailsHwnd, snap);
    }
    if (g_app.activityHwnd && IsWindow(g_app.activityHwnd)) {
        UpdateActivityLogDialog(g_app.activityHwnd, CurrentActivityEntries());
    }

    bool animNeeded = (std::fabs(g_app.targetLeftFill - g_app.curFrame.leftFill) >= 0.004f) ||
                      (std::fabs(g_app.targetRightFill - g_app.curFrame.rightFill) >= 0.004f) ||
                      (g_app.targetColor != g_app.curFrame.arcColorArgb);
    bool frameChanged = posUpdated ||
                        (g_app.curFrame.isPaused != prevFrame.isPaused) ||
                        (g_app.curFrame.hasConflicts != prevFrame.hasConflicts) ||
                        (g_app.curFrame.conflictCount != prevFrame.conflictCount) ||
                        (g_app.curFrame.statusText != prevFrame.statusText) ||
                        (g_app.curFrame.transferTagText != prevFrame.transferTagText);

    if (animNeeded) {
        EnsureAnimTimer();
    }
    if (frameChanged || animNeeded) {
        RenderNow(posUpdated);
    }
}

void StepAnimation() {
    const float kRate = 0.24f;
    g_app.curFrame.leftFill += (g_app.targetLeftFill - g_app.curFrame.leftFill) * kRate;
    g_app.curFrame.rightFill += (g_app.targetRightFill - g_app.curFrame.rightFill) * kRate;
    uint32_t prevColor = g_app.curFrame.arcColorArgb;
    g_app.curFrame.arcColorArgb =
        LerpArgb(g_app.curFrame.arcColorArgb, g_app.targetColor, 0.28f);

    bool leftDone = std::fabs(g_app.targetLeftFill - g_app.curFrame.leftFill) < 0.004f;
    bool rightDone = std::fabs(g_app.targetRightFill - g_app.curFrame.rightFill) < 0.004f;
    bool colorDone = (g_app.curFrame.arcColorArgb == g_app.targetColor) ||
                     (g_app.curFrame.arcColorArgb == prevColor);

    if (leftDone) g_app.curFrame.leftFill = g_app.targetLeftFill;
    if (rightDone) g_app.curFrame.rightFill = g_app.targetRightFill;
    if (colorDone) g_app.curFrame.arcColorArgb = g_app.targetColor;

    RenderNow(false);

    if (leftDone && rightDone && colorDone) {
        StopAnimTimer();
    }
}

void OpenSyncCenter() {
    wchar_t sysDir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysDir, ARRAYSIZE(sysDir));
    if (n > 0 && n < ARRAYSIZE(sysDir)) {
        std::wstring exe = std::wstring(sysDir) + L"\\mobsync.exe";
        ShellExecuteW(nullptr, L"open", exe.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

void OpenOrFocusSettings() {
    if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
        if (IsIconic(g_app.settingsHwnd)) {
            ShowWindow(g_app.settingsHwnd, SW_RESTORE);
        }
        SetForegroundWindow(g_app.settingsHwnd);
        return;
    }
    g_app.settingsHwnd = OpenSettingsDialog(g_app.hwnd, g_app.settings,
                                            BuildSettingsContext(g_app.latestSnap));
}

void OpenOrFocusDetails() {
    if (g_app.detailsHwnd && IsWindow(g_app.detailsHwnd)) {
        if (IsIconic(g_app.detailsHwnd)) {
            ShowWindow(g_app.detailsHwnd, SW_RESTORE);
        }
        SetForegroundWindow(g_app.detailsHwnd);
        UpdateDetailsDialogSnapshot(g_app.detailsHwnd, g_app.latestSnap);
        return;
    }
    g_app.detailsHwnd = OpenDetailsDialog(g_app.hwnd, g_app.latestSnap);
}

void OpenOrFocusActivityLog() {
    auto entries = CurrentActivityEntries();
    if (g_app.activityHwnd && IsWindow(g_app.activityHwnd)) {
        if (IsIconic(g_app.activityHwnd)) {
            ShowWindow(g_app.activityHwnd, SW_RESTORE);
        }
        SetForegroundWindow(g_app.activityHwnd);
        UpdateActivityLogDialog(g_app.activityHwnd, entries);
        return;
    }
    g_app.activityHwnd = OpenActivityLogDialog(g_app.hwnd, entries);
}

std::wstring BuildDiagnosticsReportText() {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    wchar_t nowBuf[32]{};
    _snwprintf_s(nowBuf, ARRAYSIZE(nowBuf), _TRUNCATE, L"%04u-%02u-%02u %02u:%02u:%02u",
                 now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);

    const SyncSnapshot &snap = g_app.latestSnap;
    CscStatus csc = g_app.demoMode ? CscStatus{true, true} : QueryOfflineFilesStatus();

    const wchar_t *connStr = L"Unknown";
    if (snap.connectMode == ConnectMode::Online) connStr = L"Online";
    else if (snap.connectMode == ConnectMode::SlowLink) connStr = L"Slow-Link (VPN Cached)";
    else if (snap.connectMode == ConnectMode::Offline) connStr = L"Offline";

    std::wstring host = snap.detectedHosts.empty() ? L"" : snap.detectedHosts.front();
    std::wstring rttStr;
    if (g_app.demoMode) {
        rttStr = L"fileserver: 42 ms (VPN / Slow-Link)";
    } else if (host.empty()) {
        rttStr = L"No SMB share host detected";
    } else if (snap.lastSmbRttMs >= 0.0) {
        rttStr = FormatSmbRttStatus(host, true, snap.lastSmbRttMs);
    } else if (snap.serverReachable) {
        rttStr = host + L": Reachable";
    } else {
        rttStr = FormatSmbRttStatus(host, false, 0.0);
    }

    int uploadCount = 0, downloadCount = 0, conflictItems = 0;
    for (const auto &it : snap.pendingItems) {
        if (it.kind == PendingItemKind::Conflict) ++conflictItems;
        else if (it.kind == PendingItemKind::PendingDownload) ++downloadCount;
        else if (it.kind == PendingItemKind::PendingUpload) ++uploadCount;
    }

    std::wstring lastSyncStr =
        snap.hasCompletedSync ? FormatTimestampCompact(snap.lastSyncTime) : L"Pending";
    std::wstring errStr = L"None";
    if (snap.lastSyncError != 0) {
        errStr = snap.lastSyncErrorText.empty() ? FormatSyncErrorFriendly(snap.lastSyncError)
                                                : snap.lastSyncErrorText;
    }

    NetCachePolicyState pol = g_app.demoMode ? NetCachePolicyState{} : ReadNetCachePolicy();
    const wchar_t *slowStr = L"Windows Default (~35 ms)";
    if (pol.slowLinkMode == SLOWLINK_ALWAYS_OFFLINE) slowStr = L"Always Offline (Latency=1 ms)";
    else if (pol.slowLinkMode == SLOWLINK_CUSTOM) slowStr = L"Custom Threshold";
    else if (pol.slowLinkMode == SLOWLINK_DISABLED) slowStr = L"Disabled (Always Online)";

    const wchar_t *conflictPolStr = L"Sync Center";
    switch (g_app.settings.conflictPolicy) {
        case CONFLICT_KEEP_LATEST: conflictPolStr = L"Keep Latest"; break;
        case CONFLICT_KEEP_LOCAL: conflictPolStr = L"Keep Local"; break;
        case CONFLICT_KEEP_REMOTE: conflictPolStr = L"Keep Remote"; break;
        case CONFLICT_KEEP_ALL: conflictPolStr = L"Keep Both"; break;
        default: break;
    }

    wchar_t buf[2560]{};
    _snwprintf_s(
        buf, ARRAYSIZE(buf), _TRUNCATE,
        L"SyncCrest %ls Diagnostics Report\r\n"
        L"Generated: %ls\r\n"
        L"Operating Mode: %ls\r\n"
        L"Enhanced Server: %ls:%d\r\n"
        L"Tunnel Profile: %hs (Chunk=%u KB, Streams=%u, LZ4=%ls)\r\n"
        L"TurnBuckle Status: %ls\r\n"
        L"Windows Offline Files (CSC): %ls (%ls) | COM Events: %ls\r\n"
        L"Status: %ls | Connection: %ls | Server Reachable: %ls\r\n"
        L"Live RTT: %ls\r\n"
        L"Detected Shares: %ls\r\n"
        L"UNC Filter: %ls\r\n"
        L"Counts: Cached=%d | Uploads=%d | Downloads=%d | Sparse=%d | Conflicts=%d\r\n"
        L"Last Sync: %ls | Last Error: %ls\r\n"
        L"Settings: Poll=%ds | InstantUpload=%ls (%ds) | ManualViaSyncCenter=%ls | Conflict=%ls | ShutdownGuard=%ls\r\n"
        L"Windows CSC / NetCache Policy: SlowLink=%ls (Latency=%d ms) | BgSync=%ls (%d min) | MeteredSync=%ls\r\n",
        APP_VERSION_STR, nowBuf,
        OperatingModeLabel(g_app.settings.admin.operatingMode),
        g_app.settings.admin.serverHost.empty() ? L"(none)" : g_app.settings.admin.serverHost.c_str(),
        g_app.settings.admin.serverPort,
        snap.activeTunnelProfile.profileLabel.c_str(),
        snap.activeTunnelProfile.chunkSizeBytes / 1024u,
        snap.activeTunnelProfile.maxConcurrentStreams,
        snap.activeTunnelProfile.enableCompression ? L"On" : L"Off",
        FormatTurnBuckleSummary(g_app.latestTbSnap).c_str(),
        csc.enabled ? L"Enabled" : L"Disabled", csc.active ? L"Active" : L"Inactive",
        snap.comEventsActive ? L"Subscribed" : L"Polling",
        snap.statusText.c_str(), connStr, snap.serverReachable ? L"Yes" : L"No",
        rttStr.c_str(), snap.detectedSharesText.c_str(),
        g_app.settings.monitoredPath.empty() ? L"(Auto)" : g_app.settings.monitoredPath.c_str(),
        snap.totalItems, (std::max)(snap.dirtyCount, uploadCount), downloadCount,
        snap.sparseCount, (std::max)(snap.conflictCount, conflictItems),
        lastSyncStr.c_str(), errStr.c_str(),
        g_app.settings.pollSeconds,
        g_app.settings.instantUploadOnEdit ? L"On" : L"Off", g_app.settings.uploadDebounceSeconds,
        g_app.settings.useSyncCenterForManualSync ? L"On" : L"Off", conflictPolStr,
        g_app.settings.shutdownGuard ? L"On" : L"Off",
        slowStr, pol.slowLinkLatencyMs,
        (pol.bgSyncMode == BGSYNC_CUSTOM) ? L"Custom" : L"Windows Default (120 min)",
        pol.bgSyncIntervalMin, pol.allowMeteredSync ? L"Allowed" : L"Windows Default");

    std::wstring out = buf;
    auto entries = CurrentActivityEntries();
    out += L"Recent Activity:\r\n";
    if (entries.empty()) {
        out += L"  (No sync events recorded yet)\r\n";
    } else {
        size_t startIdx = (entries.size() > 25) ? (entries.size() - 25) : 0;
        for (size_t i = entries.size(); i > startIdx; --i) {
            const auto &e = entries[i - 1];
            SyncActivityRecord rec;
            if (e.timestamp.wYear >= 1900) {
                wchar_t tb[32]{};
                _snwprintf_s(tb, ARRAYSIZE(tb), _TRUNCATE, L"%02u:%02u:%02u",
                             e.timestamp.wHour, e.timestamp.wMinute, e.timestamp.wSecond);
                rec.timeText = tb;
            } else {
                rec.timeText = L"--:--:--";
            }
            rec.trigger = e.trigger;
            rec.durationMs = e.durationMs;
            rec.errorCode = e.errorCode;
            rec.cancelled = e.cancelled;
            rec.detail = e.detail;
            out += L"  " + FormatActivityLine(rec) + L"\r\n";
        }
    }
    return out;
}

void CopyDiagnosticsToClipboard(HWND feedbackParent) {
    HWND owner = (feedbackParent && IsWindow(feedbackParent)) ? feedbackParent : g_app.hwnd;
    std::wstring report = BuildDiagnosticsReportText();

    bool copied = false;
    if (OpenClipboard(owner)) {
        EmptyClipboard();
        size_t bytes = (report.size() + 1) * sizeof(wchar_t);
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (hMem) {
            void *dst = GlobalLock(hMem);
            if (dst) {
                std::memcpy(dst, report.c_str(), bytes);
                GlobalUnlock(hMem);
                if (SetClipboardData(CF_UNICODETEXT, hMem)) {
                    copied = true;
                } else {
                    GlobalFree(hMem);
                }
            } else {
                GlobalFree(hMem);
            }
        }
        CloseClipboard();
    }

    if (copied) {
        MessageBoxW(feedbackParent, L"SyncCrest diagnostics copied to the clipboard.",
                    L"SyncCrest - Copy Diagnostics",
                    MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    } else {
        MessageBoxW(feedbackParent, L"Unable to access the Windows clipboard.",
                    L"SyncCrest - Copy Diagnostics",
                    MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
    }
}

void TriggerCheckForUpdates(HWND feedbackParent) {
    if (g_app.demoMode) {
        MessageBoxW(feedbackParent, L"Update check is unavailable in preview mode.",
                    L"SyncCrest - Check for Updates", MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
        return;
    }
    if (!StartManualUpdateCheck(g_app.hwnd)) {
        MessageBoxW(feedbackParent, L"An update check is already running.",
                    L"SyncCrest - Check for Updates", MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    }
}

void HandleUpdateCheckDone(UpdateCheckResult *res) {
    if (!res) return;
    HWND parent = (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) ? g_app.settingsHwnd : nullptr;
    if (!res->ok) {
        std::wstring msg = L"Unable to check for updates right now.\n\n" + res->errorText +
                           L"\n\nOpen the GitHub releases page in your browser?";
        if (MessageBoxW(parent, msg.c_str(), L"SyncCrest - Check for Updates",
                        MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND) == IDYES) {
            std::wstring relUrl = std::wstring(APP_REPO_URL) + L"/releases";
            ShellExecuteW(nullptr, L"open", relUrl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
    } else if (!res->updateAvailable) {
        wchar_t msg[512]{};
        _snwprintf_s(
            msg, ARRAYSIZE(msg), _TRUNCATE,
            L"You are running the latest version of SyncCrest (v%ls).\n\n"
            L"Latest release on GitHub: %ls",
            res->currentVersion.c_str(), res->latestVersion.c_str());
        MessageBoxW(parent, msg, L"SyncCrest - Check for Updates",
                    MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    } else {
        wchar_t msg[768]{};
        _snwprintf_s(
            msg, ARRAYSIZE(msg), _TRUNCATE,
            L"A newer version of SyncCrest is available!\n\n"
            L"Current version: v%ls\n"
            L"Latest release: %ls\n\n"
            L"You can upgrade via WinGet:\n"
            L"  winget upgrade TylerHats.SyncCrest\n\n"
            L"Open the GitHub release page in your browser?",
            res->currentVersion.c_str(), res->latestVersion.c_str());
        if (MessageBoxW(parent, msg, L"SyncCrest - Update Available",
                        MB_YESNO | MB_ICONINFORMATION | MB_SETFOREGROUND) == IDYES) {
            const std::wstring trusted = L"https://github.com/TylerHats/SyncCrest/";
            if (res->releaseUrl.size() > trusted.size() &&
                res->releaseUrl.compare(0, trusted.size(), trusted) == 0) {
                ShellExecuteW(nullptr, L"open", res->releaseUrl.c_str(), nullptr, nullptr,
                              SW_SHOWNORMAL);
            }
        }
    }
    delete res;
}

void TogglePauseSync() {
    if (g_app.demoMode) {
        bool nextPaused = !g_app.latestSnap.paused;
        g_app.latestSnap.paused = nextPaused;
        g_app.latestSnap.state = nextPaused ? SyncVisualState::Paused : SyncVisualState::Synced;
        g_app.latestSnap.statusText = nextPaused ? L"Paused" : L"Synced";
        ApplySnapshotToAnimationTargets(g_app.latestSnap);
        return;
    }
    bool nextPaused = !g_app.activeMonitor()->IsPaused();
    g_app.activeMonitor()->SetPaused(nextPaused);

    SyncSnapshot opt = g_app.latestSnap;
    opt.paused = nextPaused;
    if (nextPaused) {
        opt.syncRunning = false;
        opt.manualSyncRunning = false;
        opt.state = SyncVisualState::Paused;
        opt.leftFill = 1.0f;
        if (opt.dirtyCount > 0) {
            opt.statusText = g_app.settings.showCount
                                 ? (L"Paused (" + std::to_wstring(opt.dirtyCount) + L")")
                                 : L"Paused";
        } else {
            opt.rightFill = 1.0f;
            opt.statusText = L"Paused";
        }
    } else {
        if (opt.dirtyCount > 0) {
            opt.state = opt.serverReachable ? SyncVisualState::Uploading
                                            : SyncVisualState::OfflineWaiting;
            opt.statusText = opt.serverReachable ? L"Resuming..." : L"Waiting for VPN";
        } else if (opt.hasConflicts) {
            opt.state = SyncVisualState::Conflict;
            opt.statusText = g_app.settings.showCount
                                 ? (L"Conflict (" + std::to_wstring(opt.conflictCount) + L")")
                                 : L"Sync Conflict";
        } else {
            opt.state = SyncVisualState::Synced;
            opt.statusText = L"Checking...";
        }
    }
    ApplySnapshotToAnimationTargets(opt);
}

void TriggerSyncNow() {
    if (g_app.demoMode) {
        g_app.demoFixedState.clear();
        g_app.demoCycle = true;
        g_app.demoPhase = 1;
        return;
    }
    g_app.activeMonitor()->TriggerManualSync();

    SyncSnapshot opt = g_app.latestSnap;
    opt.paused = false;
    opt.syncRunning = true;
    opt.manualSyncRunning = true;
    opt.lastSyncError = 0;
    opt.lastSyncErrorText.clear();
    if (opt.dirtyCount > 0 || opt.localDirtyBytes > 0) {
        opt.state = SyncVisualState::Uploading;
        opt.statusText = g_app.settings.showCount
                             ? (L"Uploading (" + std::to_wstring(opt.dirtyCount) + L")")
                             : L"Uploading...";
    } else {
        opt.state = SyncVisualState::CatchingUp;
        opt.statusText = L"Syncing...";
        opt.leftFill = (std::min)(opt.leftFill, 0.25f);
    }
    ApplySnapshotToAnimationTargets(opt);
}

void ShowAboutDialog() {
    CscStatus csc = QueryOfflineFilesStatus();
    wchar_t msg[1024]{};
    _snwprintf_s(
        msg, ARRAYSIZE(msg), _TRUNCATE,
        L"%s (%s)\nVersion %s\n\n"
        L"Published by %s\n"
        L"License: %s\n"
        L"Repository: %s\n\n"
        L"Mode: %s\n"
        L"Windows Offline Files (CSC): %s (%s)\n"
        L"COM Events: %s | Cached items: %d\n"
        L"Config Key: HKCU\\%s",
        APP_NAME, APP_TAGLINE, APP_VERSION_STR, APP_PUBLISHER, APP_LICENSE_STR, APP_REPO_URL,
        OperatingModeLabel(g_app.settings.admin.operatingMode),
        csc.enabled ? L"Enabled" : L"Disabled", csc.active ? L"Active" : L"Inactive",
        g_app.latestSnap.comEventsActive ? L"Subscribed" : L"Polling",
        g_app.latestSnap.totalItems, REG_SETTINGS_KEY);

    MessageBoxW(nullptr, msg, L"About SyncCrest",
                MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
}

void ShowContextMenu(POINT screenPt) {
    RefreshDarkModeMenuThemes();
    AllowDarkModeForWindowSafe(g_app.hwnd, IsSystemAppsDarkTheme());
    HMENU menu = CreatePopupMenu();
    if (!menu) {
        return;
    }

    std::wstring header = L"Status: " + g_app.latestSnap.statusText;
    if (g_app.latestSnap.hasCompletedSync) {
        header += L"  (Last: " + FormatTimestampCompact(g_app.latestSnap.lastSyncTime) + L")";
    }

    AppendMenuW(menu, MF_STRING | MF_DISABLED | MF_GRAYED, IDM_STATUS_HEADER, header.c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

    UINT syncFlags = MF_STRING;
    if (g_app.latestSnap.syncRunning || !g_app.latestSnap.cscEnabled ||
        !g_app.latestSnap.cscActive) {
        syncFlags |= MF_DISABLED | MF_GRAYED;
    }
    AppendMenuW(menu, syncFlags, IDM_SYNC_NOW,
                g_app.latestSnap.syncRunning ? L"Syncing..." : L"&Sync Now");

    AppendMenuW(menu, MF_STRING, IDM_PAUSE_RESUME,
                g_app.latestSnap.paused ? L"&Resume Sync" : L"&Pause Sync");

    AppendMenuW(menu, MF_STRING, IDM_DETAILS, L"Pending && &Conflicts...");
    AppendMenuW(menu, MF_STRING, IDM_ACTIVITY_LOG, L"Activity Lo&g...");
    AppendMenuW(menu, MF_STRING, IDM_COPY_DIAGNOSTICS, L"Copy &Diagnostics");
    bool isEnhanced = (g_app.settings.admin.operatingMode == MODE_ENHANCED);
    AppendMenuW(menu, MF_STRING, IDM_OPEN_SYNC_CENTER,
                isEnhanced ? L"Setup / &Redirect Wizard..." : L"Open Sync &Center...");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

    UINT lockFlags = MF_STRING | (g_app.settings.lockPosition ? MF_CHECKED : MF_UNCHECKED);
    if (g_app.settings.displayMode == DISPLAY_TRAY) {
        lockFlags |= MF_DISABLED | MF_GRAYED;
    }
    AppendMenuW(menu, lockFlags, IDM_LOCK_POS, L"&Lock Position");
    AppendMenuW(menu, MF_STRING, IDM_SETTINGS, L"Se&ttings...");
    AppendMenuW(menu, MF_STRING, IDM_ADMIN_SETTINGS, L"Ad&ministrator Settings...");
    AppendMenuW(menu, MF_STRING, IDM_CHECK_UPDATES, L"Check for &Updates...");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_ABOUT, L"&About...");
    AppendMenuW(menu, MF_STRING, IDM_EXIT, L"E&xit");

    SetForegroundWindow(g_app.hwnd);
    UINT cmd = TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                screenPt.x, screenPt.y, g_app.hwnd, nullptr);
    PostMessageW(g_app.hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);

    EnforceDesktopZOrder();

    switch (cmd) {
        case IDM_SYNC_NOW:
            TriggerSyncNow();
            break;
        case IDM_PAUSE_RESUME:
            TogglePauseSync();
            break;
        case IDM_DETAILS:
            OpenOrFocusDetails();
            break;
        case IDM_ACTIVITY_LOG:
            OpenOrFocusActivityLog();
            break;
        case IDM_COPY_DIAGNOSTICS:
            CopyDiagnosticsToClipboard(nullptr);
            break;
        case IDM_OPEN_SYNC_CENTER:
            if (g_app.settings.admin.operatingMode == MODE_ENHANCED) {
                enhanced::RunSetupWizardModal(g_app.hwnd);
                AppSettings fresh = LoadSettings();
                fresh.hasSavedPos = g_app.settings.hasSavedPos;
                fresh.posX = g_app.settings.posX;
                fresh.posY = g_app.settings.posY;
                fresh.hasAnchor = g_app.settings.hasAnchor;
                fresh.anchorRight = g_app.settings.anchorRight;
                fresh.anchorBottom = g_app.settings.anchorBottom;
                fresh.anchorOffsetX = g_app.settings.anchorOffsetX;
                fresh.anchorOffsetY = g_app.settings.anchorOffsetY;
                g_app.settings = fresh;
                if (!g_app.demoMode) {
                    g_app.activeMonitor()->UpdateSettings(g_app.settings);
                }
                if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
                    ReloadSettingsDialogData(g_app.settingsHwnd, g_app.settings,
                                             BuildSettingsContext(g_app.latestSnap));
                }
            } else {
                OpenSyncCenter();
            }
            break;
        case IDM_LOCK_POS:
            g_app.settings.lockPosition = !g_app.settings.lockPosition;
            SaveSettings(g_app.settings);
            break;
        case IDM_SETTINGS:
            OpenOrFocusSettings();
            break;
        case IDM_ADMIN_SETTINGS:
            OpenOrLaunchAdminSettings(g_app.hwnd);
            break;
        case IDM_CHECK_UPDATES:
            TriggerCheckForUpdates(nullptr);
            break;
        case IDM_ABOUT:
            ShowAboutDialog();
            break;
        case IDM_EXIT:
            DestroyWindow(g_app.hwnd);
            break;
        default:
            break;
    }
}

SyncSnapshot MakeDemoSnapshotForName(const std::wstring &name, bool includeSampleRows) {
    SyncSnapshot s;
    s.cscEnabled = true;
    s.cscActive = true;
    s.comEventsActive = true;
    s.totalItems = 42;
    s.connectMode = ConnectMode::SlowLink;
    s.serverReachable = true;
    s.detectedSharesText = L"\\\\fileserver\\RedirectedFolders\\alex";
    s.detectedHosts = {L"fileserver"};
    s.targetPaths = {L"\\\\fileserver\\RedirectedFolders\\alex"};
    GetLocalTime(&s.lastSyncTime);
    s.hasCompletedSync = true;

    if (_wcsicmp(name.c_str(), L"catching_up_1") == 0) {
        s.state = SyncVisualState::CatchingUp;
        s.leftFill = 0.25f;
        s.rightFill = 1.0f;
        s.remoteDirtyBytes = 104300000LL;
        s.transferBytesPerSec = 8.2 * 1024.0 * 1024.0;
        s.transferEtaSeconds = 84.0;
        s.statusText = L"Catching up...";
    } else if (_wcsicmp(name.c_str(), L"catching_up_2") == 0 ||
               _wcsicmp(name.c_str(), L"catching_up") == 0) {
        s.state = SyncVisualState::CatchingUp;
        s.leftFill = 0.58f;
        s.rightFill = 1.0f;
        s.remoteDirtyBytes = 58200000LL;
        s.transferBytesPerSec = 10.5 * 1024.0 * 1024.0;
        s.transferEtaSeconds = 36.0;
        s.statusText = L"Catching up...";
    } else if (_wcsicmp(name.c_str(), L"catching_up_3") == 0) {
        s.state = SyncVisualState::CatchingUp;
        s.leftFill = 0.86f;
        s.rightFill = 1.0f;
        s.remoteDirtyBytes = 14800000LL;
        s.transferBytesPerSec = 11.1 * 1024.0 * 1024.0;
        s.transferEtaSeconds = 8.0;
        s.statusText = L"Catching up...";
    } else if (_wcsicmp(name.c_str(), L"uploading_1") == 0 ||
               _wcsicmp(name.c_str(), L"uploading") == 0) {
        s.state = SyncVisualState::Uploading;
        s.leftFill = 1.0f;
        s.rightFill = 0.24f;
        s.dirtyCount = 4;
        s.localDirtyBytes = 520LL * 1024 * 1024;
        s.transferBytesPerSec = 12.4 * 1024.0 * 1024.0;
        s.transferEtaSeconds = 42.0;
        s.statusText = L"Uploading (4)";
    } else if (_wcsicmp(name.c_str(), L"uploading_2") == 0) {
        s.state = SyncVisualState::Uploading;
        s.leftFill = 1.0f;
        s.rightFill = 0.62f;
        s.dirtyCount = 2;
        s.localDirtyBytes = 266LL * 1024 * 1024;
        s.transferBytesPerSec = 14.8 * 1024.0 * 1024.0;
        s.transferEtaSeconds = 18.0;
        s.statusText = L"Uploading (2)";
    } else if (_wcsicmp(name.c_str(), L"uploading_3") == 0) {
        s.state = SyncVisualState::Uploading;
        s.leftFill = 1.0f;
        s.rightFill = 0.85f;
        s.dirtyCount = 1;
        s.localDirtyBytes = 38LL * 1024 * 1024;
        s.transferBytesPerSec = 9.6 * 1024.0 * 1024.0;
        s.transferEtaSeconds = 4.0;
        s.statusText = L"Uploading (1)";
    } else if (_wcsicmp(name.c_str(), L"conflict") == 0) {
        s.state = SyncVisualState::Conflict;
        s.leftFill = 1.0f;
        s.rightFill = 1.0f;
        s.conflictCount = 3;
        s.hasConflicts = true;
        s.statusText = L"Conflict (3)";
    } else if (_wcsicmp(name.c_str(), L"paused") == 0) {
        s.state = SyncVisualState::Paused;
        s.leftFill = 1.0f;
        s.rightFill = 0.62f;
        s.dirtyCount = 2;
        s.paused = true;
        s.statusText = L"Paused (2)";
    } else if (_wcsicmp(name.c_str(), L"offline") == 0) {
        s.state = SyncVisualState::Uploading;
        s.connectMode = ConnectMode::Offline;
        s.serverReachable = false;
        s.leftFill = 1.0f;
        s.rightFill = 0.20f;
        s.dirtyCount = 3;
        s.localDirtyBytes = 6 * 1024 * 1024;
        s.statusText = L"Offline (3)";
    } else {
        s.state = SyncVisualState::Synced;
        s.leftFill = 1.0f;
        s.rightFill = 1.0f;
        s.statusText = L"Synced";
    }

    if (includeSampleRows || s.dirtyCount > 0 || s.hasConflicts) {
        if (s.hasConflicts || includeSampleRows) {
            s.pendingItems.push_back({
                L"\\\\fileserver\\RedirectedFolders\\alex\\Documents\\Q4-Budget.xlsx",
                PendingItemKind::Conflict, 2412000, DescribeConflictSyncState(12), 12});
            s.pendingItems.push_back({
                L"\\\\fileserver\\RedirectedFolders\\alex\\Documents\\Notes-Archive.txt",
                PendingItemKind::Conflict, 128400, DescribeConflictSyncState(15), 15});
            s.pendingItems.push_back({
                L"\\\\fileserver\\RedirectedFolders\\alex\\Desktop\\Marketing-Assets",
                PendingItemKind::Conflict, 0, DescribeConflictSyncState(1), 1});
        }
        if (s.dirtyCount > 0 || includeSampleRows) {
            s.pendingItems.push_back({
                L"\\\\fileserver\\RedirectedFolders\\alex\\Documents\\Client-Proposal.docx",
                PendingItemKind::PendingUpload, 4820000, L"", 0});
            s.pendingItems.push_back({
                L"\\\\fileserver\\RedirectedFolders\\alex\\Desktop\\Site-Diagram.pdf",
                PendingItemKind::PendingUpload, 1650000, L"", 0});
        }
        if (includeSampleRows) {
            s.pendingItems.push_back({
                L"\\\\fileserver\\RedirectedFolders\\alex\\Documents\\Handbook-v4.pdf",
                PendingItemKind::PendingDownload, 3190000, L"", 0});
        }
    }
    if (includeSampleRows && s.conflictCount == 0) {
        s.conflictCount = 3;
        s.dirtyCount = (std::max)(s.dirtyCount, 2);
    }
    s.totalPendingCount = static_cast<int>(s.pendingItems.size());
    s.tooltipText = L"SyncCrest Demo Preview";
    return s;
}

void AdvanceDemoPhase() {
    static const wchar_t *kPhases[] = {
        L"synced",
        L"catching_up_1",
        L"catching_up_2",
        L"catching_up_3",
        L"synced",
        L"uploading_1",
        L"uploading_2",
        L"uploading_3",
        L"synced",
        L"conflict",
        L"paused",
        L"synced",
    };
    const int n = static_cast<int>(ARRAYSIZE(kPhases));
    const wchar_t *phaseName = kPhases[g_app.demoPhase % n];
    g_app.demoPhase = (g_app.demoPhase + 1) % n;
    SyncSnapshot snap = MakeDemoSnapshotForName(phaseName, false);
    ApplySnapshotToAnimationTargets(snap);
}

LRESULT CALLBACK WidgetWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg != 0 && msg == g_app.msgShutdown) {
        DestroyWindow(hwnd);
        return 0;
    }
    if (msg != 0 && msg == g_app.msgOpenSettings) {
        OpenOrFocusSettings();
        return 0;
    }
    if (msg != 0 && msg == g_app.msgTaskbarCreated) {
        g_app.cachedDesktopHost = nullptr;
        EnforceDesktopZOrder();
        UpdateTrayIcon(true);
        RenderNow(true);
        return 0;
    }

    switch (msg) {
        case WM_CREATE: {
            g_app.hwnd = hwnd;
            AllowDarkModeForWindowSafe(hwnd, IsSystemAppsDarkTheme());
            g_app.dpi = GetWindowDpiSafe(hwnd);
            DetermineInitialPosition();

            g_app.curFrame.leftFill = g_app.targetLeftFill;
            g_app.curFrame.rightFill = g_app.targetRightFill;
            g_app.curFrame.arcColorArgb = g_app.targetColor;
            g_app.curFrame.statusText =
                g_app.settings.syncOnStartup ? L"Catching up..." : L"Checking...";

            ApplyDisplayModeVisibility();

            // Create hover tooltip window (WS_EX_TRANSPARENT + TTF_TRANSPARENT)
            g_app.tooltipHwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TRANSPARENT, TOOLTIPS_CLASSW, nullptr,
                WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
                CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
            if (g_app.tooltipHwnd) {
                SendMessageW(g_app.tooltipHwnd, TTM_SETMAXTIPWIDTH, 0, 380);
                SendMessageW(g_app.tooltipHwnd, TTM_SETDELAYTIME, TTDT_AUTOPOP, 15000);
                TOOLINFOW ti{};
                ti.cbSize = sizeof(ti);
                ti.uFlags = TTF_SUBCLASS | TTF_IDISHWND | TTF_TRANSPARENT;
                ti.hwnd = hwnd;
                ti.uId = reinterpret_cast<UINT_PTR>(hwnd);
                ti.lpszText = const_cast<LPWSTR>(L"SyncCrest");
                SendMessageW(g_app.tooltipHwnd, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
            }

            g_app.fgHook = SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND,
                                           nullptr, WinEventProc, 0, 0,
                                           WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);

            if (g_app.settings.displayMode != DISPLAY_TRAY) {
                SetTimer(hwnd, IDT_ZORDER_GUARD, 5000, nullptr);
            }

            if (g_app.demoMode) {
                if (!g_app.demoFixedState.empty()) {
                    bool sampleRows = (_wcsicmp(g_app.demoFixedState.c_str(), L"conflict") == 0);
                    SyncSnapshot snap = MakeDemoSnapshotForName(g_app.demoFixedState, sampleRows);
                    ApplySnapshotToAnimationTargets(snap);
                    // Snap immediately for fixed frame captures
                    g_app.curFrame.leftFill = snap.leftFill;
                    g_app.curFrame.rightFill = snap.rightFill;
                    g_app.curFrame.arcColorArgb = GetTargetColorForState(snap.state);
                    RenderNow(true);
                } else {
                    AdvanceDemoPhase();
                    SetTimer(hwnd, IDT_DEMO_STEP, 750, nullptr);
                }
            } else {
                RegisterNetworkChangeListener(hwnd);
                RegisterSessionChangeListener(hwnd);
                g_app.activeMonitor()->Start(hwnd, g_app.settings);
                bool tbOn = g_app.settings.admin.turnBuckleEnabled &&
                            g_app.settings.turnBuckleUserEnabled;
                g_app.turnBuckle.Start(
                    tbOn, g_app.settings.admin.turnBucklePipeName,
                    [hwnd](const core::TurnBuckleSnapshot &tb) {
                        auto *copy = new core::TurnBuckleSnapshot(tb);
                        if (!PostMessageW(hwnd, WM_APP_TURNBUCKLE_UPDATE, 0,
                                          reinterpret_cast<LPARAM>(copy))) {
                            delete copy;
                        }
                    });
            }
            return 0;
        }

        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;

        case WM_WINDOWPOSCHANGING: {
            if (!g_app.allowZOrderOverride) {
                auto *wp = reinterpret_cast<WINDOWPOS *>(lParam);
                wp->hwndInsertAfter = HWND_BOTTOM;
                wp->flags &= ~SWP_NOZORDER;
                wp->flags |= SWP_NOACTIVATE;
            }
            return 0;
        }

        case WM_SETCURSOR: {
            if (LOWORD(lParam) == HTCLIENT) {
                SetCursor(LoadCursorW(nullptr, g_app.settings.lockPosition ? IDC_ARROW : IDC_SIZEALL));
                return TRUE;
            }
            break;
        }

        case WM_LBUTTONDOWN: {
            GetCursorPos(&g_app.dragStartCursor);
            g_app.dragStartWin.x = g_app.winX;
            g_app.dragStartWin.y = g_app.winY;
            g_app.trackingClick = true;
            g_app.dragMoved = false;
            SetCapture(hwnd);
            return 0;
        }

        case WM_MOUSEMOVE: {
            if (g_app.trackingClick && !g_app.settings.lockPosition) {
                POINT cur{};
                GetCursorPos(&cur);
                int dx = cur.x - g_app.dragStartCursor.x;
                int dy = cur.y - g_app.dragStartCursor.y;
                if (std::abs(dx) >= 3 || std::abs(dy) >= 3) {
                    g_app.dragMoved = true;
                }
                if (g_app.dragMoved) {
                    int nx = g_app.dragStartWin.x + dx;
                    int ny = g_app.dragStartWin.y + dy;
                    WidgetPixelSize sz = CurrentWidgetPixelSize();
                    ClampCoordinatesToVirtualScreen(nx, ny, sz.width, sz.height);
                    g_app.winX = nx;
                    g_app.winY = ny;

                    g_app.allowZOrderOverride = true;
                    SetWindowPos(hwnd, nullptr, nx, ny, 0, 0,
                                 SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                    g_app.allowZOrderOverride = false;
                }
            }
            return 0;
        }

        case WM_LBUTTONUP: {
            if (g_app.trackingClick) {
                bool wasMoved = g_app.dragMoved;
                g_app.trackingClick = false;
                ReleaseCapture();
                if (wasMoved && !g_app.settings.lockPosition) {
                    CaptureEdgeAnchorFromCurrentPos();
                    SaveSettings(g_app.settings);
                } else {
                    OpenOrFocusDetails();
                }
                EnforceDesktopZOrder();
            }
            return 0;
        }

        case WM_CAPTURECHANGED: {
            if (g_app.trackingClick) {
                g_app.trackingClick = false;
                if (g_app.dragMoved && !g_app.settings.lockPosition) {
                    CaptureEdgeAnchorFromCurrentPos();
                    SaveSettings(g_app.settings);
                }
            }
            return 0;
        }

        case WM_LBUTTONDBLCLK: {
            if (g_app.settings.admin.operatingMode == MODE_ENHANCED) {
                OpenOrFocusDetails();
            } else {
                OpenSyncCenter();
            }
            return 0;
        }

        case WM_RBUTTONUP: {
            POINT pt{};
            GetCursorPos(&pt);
            ShowContextMenu(pt);
            return 0;
        }

        case WM_CONTEXTMENU: {
            POINT pt{static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam))};
            if (pt.x == -1 && pt.y == -1) {
                pt.x = g_app.winX + 20;
                pt.y = g_app.winY + 20;
            }
            ShowContextMenu(pt);
            return 0;
        }

        case WM_APP_TRAY_ICON: {
            UINT ev = LOWORD(lParam);
            if (ev == WM_LBUTTONUP || ev == NIN_SELECT || ev == NIN_BALLOONUSERCLICK) {
                OpenOrFocusDetails();
            } else if (ev == WM_LBUTTONDBLCLK) {
                if (g_app.settings.admin.operatingMode == MODE_ENHANCED) {
                    OpenOrFocusDetails();
                } else {
                    OpenSyncCenter();
                }
            } else if (ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU) {
                POINT pt{};
                GetCursorPos(&pt);
                ShowContextMenu(pt);
            }
            return 0;
        }

        case WM_TIMER: {
            if (wParam == IDT_ANIM) {
                StepAnimation();
            } else if (wParam == IDT_ZORDER_GUARD) {
                if (!g_app.trackingClick) {
                    EnforceDesktopZOrder();
                }
            } else if (wParam == IDT_ZORDER_SETTLE) {
                KillTimer(hwnd, IDT_ZORDER_SETTLE);
                if (!g_app.trackingClick) {
                    EnforceDesktopZOrder();
                }
            } else if (wParam == IDT_DEMO_STEP) {
                AdvanceDemoPhase();
            }
            return 0;
        }

        case WM_SETTINGCHANGE: {
            if (lParam && _wcsicmp(reinterpret_cast<LPCWSTR>(lParam), L"ImmersiveColorSet") == 0) {
                RefreshDarkModeMenuThemes();
                AllowDarkModeForWindowSafe(hwnd, IsSystemAppsDarkTheme());
                RenderNow(false);
                if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
                    SendMessageW(g_app.settingsHwnd, WM_SETTINGCHANGE, wParam, lParam);
                }
                if (g_app.detailsHwnd && IsWindow(g_app.detailsHwnd)) {
                    SendMessageW(g_app.detailsHwnd, WM_SETTINGCHANGE, wParam, lParam);
                }
                if (g_app.activityHwnd && IsWindow(g_app.activityHwnd)) {
                    SendMessageW(g_app.activityHwnd, WM_SETTINGCHANGE, wParam, lParam);
                }
            }
            return 0;
        }

        case WM_POWERBROADCAST: {
            if (!g_app.demoMode) {
                if (wParam == SC_PBT_APMSUSPEND) {
                    g_app.activeMonitor()->OnSystemSuspend();
                } else if (wParam == PBT_APMRESUMEAUTOMATIC || wParam == PBT_APMRESUMESUSPEND) {
                    g_app.activeMonitor()->OnSystemWake();
                    EnforceDesktopZOrder();
                }
            }
            return TRUE;
        }

        case SC_WM_WTSSESSION_CHANGE: {
            if (!g_app.demoMode &&
                (wParam == SC_WTS_SESSION_UNLOCK || wParam == SC_WTS_SESSION_LOGON ||
                 wParam == SC_WTS_CONSOLE_CONNECT || wParam == SC_WTS_REMOTE_CONNECT)) {
                g_app.activeMonitor()->OnSessionUnlock();
                EnforceDesktopZOrder();
            }
            return 0;
        }

        case WM_APP_NET_CHANGE: {
            if (!g_app.demoMode) {
                g_app.activeMonitor()->OnNetworkInterfaceChanged();
            }
            return 0;
        }

        case WM_QUERYENDSESSION: {
            if (!g_app.demoMode && g_app.settings.shutdownGuard &&
                g_app.latestSnap.cscEnabled && g_app.latestSnap.cscActive &&
                g_app.latestSnap.dirtyCount > 0) {
                g_app.shutdownPendingUpload = true;
                if (!IsWindowVisible(hwnd)) {
                    ShowWindow(hwnd, SW_SHOWNA);
                }
                UpdateShutdownBlockReasonFromSnapshot(g_app.latestSnap);
                if (g_app.latestSnap.serverReachable) {
                    g_app.activeMonitor()->TriggerTargetedUploadNow();
                }
                return FALSE;
            }
            return TRUE;
        }

        case WM_ENDSESSION: {
            if (wParam) {
                g_app.shutdownPendingUpload = false;
                SetShutdownGuardState(false, L"");
                DestroyWindow(hwnd);
            } else {
                g_app.shutdownPendingUpload = false;
                ApplyDisplayModeVisibility();
                UpdateShutdownBlockReasonFromSnapshot(g_app.latestSnap);
            }
            return 0;
        }

        case WM_DISPLAYCHANGE: {
            g_app.dpi = GetWindowDpiSafe(hwnd);
            ApplyAnchoredPosition();
            RenderNow(true);
            EnforceDesktopZOrder();
            return 0;
        }

        case WM_DPICHANGED: {
            g_app.dpi = HIWORD(wParam) ? HIWORD(wParam) : GetWindowDpiSafe(hwnd);
            if (g_app.settings.hasAnchor) {
                ApplyAnchoredPosition();
            } else {
                const auto *suggested = reinterpret_cast<const RECT *>(lParam);
                if (suggested) {
                    g_app.winX = suggested->left;
                    g_app.winY = suggested->top;
                }
            }
            RenderNow(true);
            return 0;
        }

        case WM_APP_SYNC_UPDATE: {
            SyncSnapshot snap = g_app.activeMonitor()->GetSnapshot();
            ApplySnapshotToAnimationTargets(snap);
            return 0;
        }

        case WM_APP_DETAILS_SYNC_NOW: {
            TriggerSyncNow();
            return 0;
        }

        case WM_APP_DETAILS_TOGGLE_PAUSE: {
            TogglePauseSync();
            return 0;
        }

        case WM_APP_DETAILS_OPEN_SYNC_CENTER: {
            OpenSyncCenter();
            return 0;
        }

        case WM_APP_DETAILS_CLOSED: {
            g_app.detailsHwnd = nullptr;
            return 0;
        }

        case WM_APP_DETAILS_COPY_DIAGNOSTICS: {
            CopyDiagnosticsToClipboard(
                (g_app.detailsHwnd && IsWindow(g_app.detailsHwnd)) ? g_app.detailsHwnd : nullptr);
            return 0;
        }

        case WM_APP_DETAILS_OPEN_ACTIVITY_LOG: {
            OpenOrFocusActivityLog();
            return 0;
        }

        case WM_APP_ACTIVITY_REFRESH: {
            UpdateActivityLogDialog(g_app.activityHwnd, CurrentActivityEntries());
            return 0;
        }

        case WM_APP_ACTIVITY_CLOSED: {
            g_app.activityHwnd = nullptr;
            return 0;
        }

        case WM_APP_SETTINGS_CHECK_UPDATES: {
            TriggerCheckForUpdates(
                (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) ? g_app.settingsHwnd : nullptr);
            return 0;
        }

        case WM_APP_UPDATE_CHECK_DONE: {
            HandleUpdateCheckDone(reinterpret_cast<UpdateCheckResult *>(lParam));
            return 0;
        }

        case WM_APP_DETAILS_RESOLVE_CONFLICTS: {
            auto *req = reinterpret_cast<PendingResolveJob *>(lParam);
            if (req) {
                if (!g_app.demoMode) {
                    g_app.activeMonitor()->ResolveConflicts(req->paths, req->policy);
                } else {
                    SyncSnapshot snap = g_app.latestSnap;
                    bool checkSafe = (req->policy == CONFLICT_KEEP_LATEST ||
                                      req->policy == CONFLICT_KEEP_ALL);
                    snap.pendingItems.erase(
                        std::remove_if(
                            snap.pendingItems.begin(), snap.pendingItems.end(),
                            [&](const PendingFileItem &it) {
                                if (it.kind != PendingItemKind::Conflict) {
                                    return false;
                                }
                                if (checkSafe && !IsConflictSafeForKeepLatest(it.syncState)) {
                                    return false;
                                }
                                for (const auto &rp : req->paths) {
                                    if (EqualsInsensitive(it.path, rp)) {
                                        return true;
                                    }
                                }
                                return false;
                            }),
                        snap.pendingItems.end());

                    int remainingConf = 0;
                    for (const auto &it : snap.pendingItems) {
                        if (it.kind == PendingItemKind::Conflict) {
                            ++remainingConf;
                        }
                    }
                    snap.conflictCount = remainingConf;
                    snap.hasConflicts = (remainingConf > 0);
                    snap.totalPendingCount = static_cast<int>(snap.pendingItems.size());
                    if (!snap.paused && snap.dirtyCount == 0) {
                        if (remainingConf > 0) {
                            snap.state = SyncVisualState::Conflict;
                            snap.statusText = g_app.settings.showCount
                                                  ? (L"Conflict (" +
                                                     std::to_wstring(remainingConf) + L")")
                                                  : L"Sync Conflict";
                        } else {
                            snap.state = SyncVisualState::Synced;
                            snap.statusText = L"Synced";
                        }
                    }
                    ApplySnapshotToAnimationTargets(snap);
                }
                delete req;
            }
            return 0;
        }

        case WM_APP_SETTINGS_PREVIEW: {
            auto *incoming = reinterpret_cast<AppSettings *>(lParam);
            if (incoming) {
                incoming->hasSavedPos = g_app.settings.hasSavedPos;
                incoming->posX = g_app.settings.posX;
                incoming->posY = g_app.settings.posY;
                incoming->hasAnchor = g_app.settings.hasAnchor;
                incoming->anchorRight = g_app.settings.anchorRight;
                incoming->anchorBottom = g_app.settings.anchorBottom;
                incoming->anchorOffsetX = g_app.settings.anchorOffsetX;
                incoming->anchorOffsetY = g_app.settings.anchorOffsetY;
                g_app.settings = *incoming;
                delete incoming;

                g_app.settings.Clamp();
                UpdateTransferTagAndReposition(g_app.latestSnap);
                ApplyAnchoredPosition();
                ApplyDisplayModeVisibility();
                UpdateShutdownBlockReasonFromSnapshot(g_app.latestSnap);

                if (wParam != 0) {
                    SaveSettings(g_app.settings);
                    if (!g_app.demoMode) {
                        g_app.activeMonitor()->UpdateSettings(g_app.settings);
                        bool tbOn = g_app.settings.admin.turnBuckleEnabled &&
                                    g_app.settings.turnBuckleUserEnabled;
                        g_app.turnBuckle.UpdateConfig(tbOn, g_app.settings.admin.turnBucklePipeName);
                    }
                }
            }
            return 0;
        }

        case WM_APP_TURNBUCKLE_UPDATE: {
            auto *tb = reinterpret_cast<core::TurnBuckleSnapshot *>(lParam);
            if (tb) {
                g_app.latestTbSnap = *tb;
                delete tb;
                if (!g_app.demoMode) {
                    g_app.activeMonitor()->OnTurnBuckleUpdate(g_app.latestTbSnap);
                }
                if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
                    UpdateSettingsDialogSharesInfo(g_app.settingsHwnd,
                                                   BuildSettingsContext(g_app.latestSnap));
                }
            }
            return 0;
        }

        case WM_APP_SETTINGS_OPEN_ADMIN: {
            OpenOrLaunchAdminSettings(g_app.settingsHwnd ? g_app.settingsHwnd : hwnd);
            AppSettings fresh = LoadSettings();
            fresh.hasSavedPos = g_app.settings.hasSavedPos;
            fresh.posX = g_app.settings.posX;
            fresh.posY = g_app.settings.posY;
            fresh.hasAnchor = g_app.settings.hasAnchor;
            fresh.anchorRight = g_app.settings.anchorRight;
            fresh.anchorBottom = g_app.settings.anchorBottom;
            fresh.anchorOffsetX = g_app.settings.anchorOffsetX;
            fresh.anchorOffsetY = g_app.settings.anchorOffsetY;
            g_app.settings = fresh;
            if (!g_app.demoMode) {
                g_app.activeMonitor()->UpdateSettings(g_app.settings);
                bool tbOn = g_app.settings.admin.turnBuckleEnabled &&
                            g_app.settings.turnBuckleUserEnabled;
                g_app.turnBuckle.UpdateConfig(tbOn, g_app.settings.admin.turnBucklePipeName);
            }
            if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
                ReloadSettingsDialogData(g_app.settingsHwnd, g_app.settings,
                                         BuildSettingsContext(g_app.latestSnap));
            }
            return 0;
        }

        case WM_APP_SETTINGS_OPEN_WIZARD: {
            enhanced::RunSetupWizardModal(g_app.settingsHwnd ? g_app.settingsHwnd : hwnd);
            AppSettings fresh = LoadSettings();
            fresh.hasSavedPos = g_app.settings.hasSavedPos;
            fresh.posX = g_app.settings.posX;
            fresh.posY = g_app.settings.posY;
            fresh.hasAnchor = g_app.settings.hasAnchor;
            fresh.anchorRight = g_app.settings.anchorRight;
            fresh.anchorBottom = g_app.settings.anchorBottom;
            fresh.anchorOffsetX = g_app.settings.anchorOffsetX;
            fresh.anchorOffsetY = g_app.settings.anchorOffsetY;
            g_app.settings = fresh;
            if (!g_app.demoMode) {
                g_app.activeMonitor()->UpdateSettings(g_app.settings);
                bool tbOn = g_app.settings.admin.turnBuckleEnabled &&
                            g_app.settings.turnBuckleUserEnabled;
                g_app.turnBuckle.UpdateConfig(tbOn, g_app.settings.admin.turnBucklePipeName);
            }
            if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
                ReloadSettingsDialogData(g_app.settingsHwnd, g_app.settings,
                                         BuildSettingsContext(g_app.latestSnap));
            }
            return 0;
        }

        case WM_APP_SETTINGS_UNPIN_PATH: {
            auto *p = reinterpret_cast<std::wstring *>(lParam);
            if (p) {
                g_app.activeMonitor()->UnpinLocation(*p, true);
                delete p;
                if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
                    ReloadSettingsDialogData(g_app.settingsHwnd, g_app.settings,
                                             BuildSettingsContext(g_app.latestSnap));
                }
            }
            return 0;
        }

        case WM_APP_SETTINGS_RESET_POS: {
            g_app.settings.hasAnchor = true;
            g_app.settings.anchorRight = true;
            g_app.settings.anchorBottom = false;
            g_app.settings.anchorOffsetX = 36;
            g_app.settings.anchorOffsetY = 28;
            ApplyAnchoredPosition();
            g_app.settings.hasSavedPos = true;
            g_app.settings.posX = g_app.winX;
            g_app.settings.posY = g_app.winY;
            SaveSettings(g_app.settings);
            RenderNow(true);
            EnforceDesktopZOrder();
            return 0;
        }

        case WM_APP_SETTINGS_CLOSED: {
            g_app.settingsHwnd = nullptr;
            return 0;
        }

        case WM_DESTROY: {
            KillTimer(hwnd, IDT_ANIM);
            KillTimer(hwnd, IDT_ZORDER_GUARD);
            KillTimer(hwnd, IDT_ZORDER_SETTLE);
            KillTimer(hwnd, IDT_DEMO_STEP);
            SetShutdownGuardState(false, L"");
            UnregisterSessionChangeListener(hwnd);
            UnregisterNetworkChangeListener();
            RemoveTrayIcon();
            if (g_app.fgHook) {
                UnhookWinEvent(g_app.fgHook);
                g_app.fgHook = nullptr;
            }
            if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd)) {
                DestroyWindow(g_app.settingsHwnd);
                g_app.settingsHwnd = nullptr;
            }
            if (g_app.detailsHwnd && IsWindow(g_app.detailsHwnd)) {
                DestroyWindow(g_app.detailsHwnd);
                g_app.detailsHwnd = nullptr;
            }
            if (g_app.activityHwnd && IsWindow(g_app.activityHwnd)) {
                DestroyWindow(g_app.activityHwnd);
                g_app.activityHwnd = nullptr;
            }
            g_app.turnBuckle.Stop();
            g_app.activeMonitor()->Stop();
            PostQuitMessage(0);
            return 0;
        }
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool HasCmdFlag(int argc, LPWSTR *argv, LPCWSTR flag) {
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], flag) == 0) {
            return true;
        }
    }
    return false;
}

std::wstring GetCmdFlagValue(int argc, LPWSTR *argv, LPCWSTR flag) {
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], flag) == 0 && i + 1 < argc) {
            return argv[i + 1];
        }
    }
    return L"";
}

void WriteStdoutUtf8(const std::string &data) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    bool attached = false;
    if (!hOut || hOut == INVALID_HANDLE_VALUE || GetFileType(hOut) == FILE_TYPE_UNKNOWN) {
        if (AttachConsole(ATTACH_PARENT_PROCESS)) {
            attached = true;
            hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        }
    }
    if (hOut && hOut != INVALID_HANDLE_VALUE) {
        std::string line = data + "\n";
        DWORD written = 0;
        WriteFile(hOut, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    }
    if (attached) {
        FreeConsole();
    }
}

void InitAllCommonControls() {
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_WIN95_CLASSES | ICC_BAR_CLASSES | ICC_UPDOWN_CLASS |
                ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&icc);
}

}  // namespace

}  // namespace synccrest

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    using namespace synccrest;

    HardenProcessDllSearchPath();
    InitDarkModeMenuSupport();

    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    NetCachePolicyState cliCscPolicy;
    if (argv && TryParseApplyCscPolicyArgs(argc, argv, cliCscPolicy)) {
        LocalFree(argv);
        DWORD polErr = ERROR_SUCCESS;
        bool ok = ApplyNetCachePolicy(cliCscPolicy, polErr);
        return ok ? 0 : static_cast<int>(polErr ? polErr : ERROR_ACCESS_DENIED);
    }

    bool wantExit = argv && HasCmdFlag(argc, argv, L"--exit");
    bool wantSettings = argv && HasCmdFlag(argc, argv, L"--settings");
    bool wantAdminSettings = argv && HasCmdFlag(argc, argv, L"--admin-settings");
    bool wantServerUi = argv && HasCmdFlag(argc, argv, L"--server-ui");
    bool wantSetupWizard = argv && HasCmdFlag(argc, argv, L"--setup-wizard");
    bool wantDetailsDemo = argv && HasCmdFlag(argc, argv, L"--details-demo");
    bool wantActivityDemo = argv && HasCmdFlag(argc, argv, L"--activity-demo");
    bool wantStatusJson = argv && HasCmdFlag(argc, argv, L"--status-json");
    bool wantDemo = argv && HasCmdFlag(argc, argv, L"--demo");
    std::wstring demoStateArg = argv ? GetCmdFlagValue(argc, argv, L"--demo-state") : L"";
    if (!demoStateArg.empty() || wantDetailsDemo || wantActivityDemo) {
        wantDemo = true;
    }
    if (wantDetailsDemo && demoStateArg.empty()) {
        demoStateArg = L"conflict";
    }
    if (wantActivityDemo && demoStateArg.empty()) {
        demoStateArg = L"synced";
    }
    if (argv) {
        LocalFree(argv);
    }

    if (wantExit) {
        StopRunningWidgetInstances(3500);
        return 0;
    }

    if (wantAdminSettings) {
        HRESULT comHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        InitAllCommonControls();
        InitDarkModeMenuSupport();
        int rc = RunAdminSettingsDialogModal(nullptr);
        if (SUCCEEDED(comHr)) CoUninitialize();
        return rc;
    }

    if (wantSetupWizard) {
        HRESULT comHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        WSADATA wsaData{};
        bool wsaInit = (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0);
        InitAllCommonControls();
        InitDarkModeMenuSupport();
        int rc = enhanced::RunSetupWizardModal(nullptr);
        if (wsaInit) WSACleanup();
        if (SUCCEEDED(comHr)) CoUninitialize();
        return rc;
    }

    if (wantStatusJson) {
        HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        WSADATA wsaData{};
        bool wsaInit = (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0);

        AppSettings cfg = LoadSettings();
        std::string json;
        QueryOneShotStatusJson(cfg, json);
        WriteStdoutUtf8(json);

        if (wsaInit) WSACleanup();
        if (SUCCEEDED(comHr)) CoUninitialize();
        return 0;
    }

    if (wantServerUi || LoadAdminSettings().operatingMode == MODE_SERVER) {
        HRESULT comHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        InitAllCommonControls();
        InitDarkModeMenuSupport();
        int rc = server::RunServerGuiApp(hInstance);
        if (SUCCEEDED(comHr)) CoUninitialize();
        return rc;
    }

    HANDLE mutex = CreateMutexW(nullptr, TRUE, APP_MUTEX_NAME);
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        if (wantSettings) {
            UINT openMsg = RegisterWindowMessageW(APP_SETTINGS_MSG_NAME);
            HWND existing = FindWindowW(APP_WND_CLASS, nullptr);
            if (existing && openMsg) {
                PostMessageW(existing, openMsg, 0, 0);
            }
        }
        CloseHandle(mutex);
        return 0;
    }

    SetProcessShutdownParameters(0x3FF, 0);

    HRESULT comHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WSADATA wsaData{};
    bool wsaInit = (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0);

    InitAllCommonControls();

    Gdiplus::GdiplusStartupInput gdiInput;
    ULONG_PTR gdiToken = 0;
    Gdiplus::GdiplusStartup(&gdiToken, &gdiInput, nullptr);

    g_app.demoMode = wantDemo;
    g_app.demoFixedState = demoStateArg;
    g_app.settings = LoadSettings();
    if (!g_app.settings.syncOnStartup) {
        g_app.targetLeftFill = 1.0f;
        g_app.targetRightFill = 1.0f;
        g_app.targetColor = 0xFF2ECC71u;
    }
    g_app.msgShutdown = RegisterWindowMessageW(APP_SHUTDOWN_MSG_NAME);
    g_app.msgOpenSettings = RegisterWindowMessageW(APP_SETTINGS_MSG_NAME);
    g_app.msgTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = WidgetWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = APP_WND_CLASS;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    if (!RegisterClassExW(&wc)) {
        if (gdiToken) Gdiplus::GdiplusShutdown(gdiToken);
        if (wsaInit) WSACleanup();
        if (SUCCEEDED(comHr)) CoUninitialize();
        if (mutex) CloseHandle(mutex);
        return 1;
    }

    DWORD initialStyle = WS_POPUP;
    if (g_app.settings.displayMode != DISPLAY_TRAY) {
        initialStyle |= WS_VISIBLE;
    }

    HWND hwnd = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        APP_WND_CLASS, APP_NAME, initialStyle,
        40, 40, 136, 108, nullptr, nullptr, hInstance, nullptr);

    if (!hwnd) {
        if (gdiToken) Gdiplus::GdiplusShutdown(gdiToken);
        if (wsaInit) WSACleanup();
        if (SUCCEEDED(comHr)) CoUninitialize();
        if (mutex) CloseHandle(mutex);
        return 1;
    }

    if (wantSettings) {
        OpenOrFocusSettings();
    }
    if (wantDetailsDemo) {
        OpenOrFocusDetails();
    }
    if (wantActivityDemo) {
        OpenOrFocusActivityLog();
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (g_app.settingsHwnd && IsWindow(g_app.settingsHwnd) &&
            IsDialogMessageW(g_app.settingsHwnd, &msg)) {
            continue;
        }
        if (g_app.detailsHwnd && IsWindow(g_app.detailsHwnd) &&
            IsDialogMessageW(g_app.detailsHwnd, &msg)) {
            continue;
        }
        if (g_app.activityHwnd && IsWindow(g_app.activityHwnd) &&
            IsDialogMessageW(g_app.activityHwnd, &msg)) {
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (gdiToken) Gdiplus::GdiplusShutdown(gdiToken);
    if (wsaInit) WSACleanup();
    if (SUCCEEDED(comHr)) CoUninitialize();
    if (mutex) CloseHandle(mutex);
    return static_cast<int>(msg.wParam);
}
