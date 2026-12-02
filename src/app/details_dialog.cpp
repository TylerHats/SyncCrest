#include "details_dialog.h"

#include <commctrl.h>
#include <shellapi.h>
#include <windows.h>
#include <wchar.h>

#include <algorithm>
#include <string>

#include "../common/app_info.h"
#include "renderer.h"

namespace synccrest {

namespace {

enum CtrlIds : int {
    IDC_LBL_SUMMARY = 3101,
    IDC_LV_ITEMS = 3102,
    IDC_BTN_SYNC_NOW = 3103,
    IDC_BTN_PAUSE_RESUME = 3104,
    IDC_BTN_OPEN_FOLDER = 3105,
    IDC_BTN_SYNC_CENTER = 3106,
    IDC_BTN_CLOSE = 3107
};

struct DetailsState {
    HWND ownerWidget = nullptr;
    SyncSnapshot snap;
    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    UINT dpi = 96;
};

int S(int px, UINT dpi) {
    return MulDiv(px, static_cast<int>(dpi), 96);
}

void ApplyFont(HWND ctrl, HFONT font) {
    if (ctrl && font) {
        SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
}

std::wstring FormatBytes(int64_t bytes) {
    if (bytes <= 0) return L"--";
    wchar_t buf[64]{};
    if (bytes < 1024) {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%lld B", static_cast<long long>(bytes));
    } else if (bytes < 1024LL * 1024LL) {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%.1f KB", bytes / 1024.0);
    } else if (bytes < 1024LL * 1024LL * 1024LL) {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%.1f MB", bytes / (1024.0 * 1024.0));
    } else {
        _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

LPCWSTR PendingKindLabel(PendingItemKind kind) {
    switch (kind) {
        case PendingItemKind::Conflict:
            return L"Sync Conflict";
        case PendingItemKind::PendingUpload:
            return L"Pending Upload";
        case PendingItemKind::PendingDownload:
            return L"Pending Download";
        case PendingItemKind::SyncingNow:
            return L"Syncing";
        default:
            return L"Pending";
    }
}

std::wstring BuildSummaryText(const SyncSnapshot &snap) {
    std::wstring conn = L"Unknown";
    if (snap.connectMode == ConnectMode::Online) conn = L"Online";
    else if (snap.connectMode == ConnectMode::SlowLink) conn = L"Slow-Link (VPN Cached)";
    else if (snap.connectMode == ConnectMode::Offline) conn = L"Offline";

    std::wstring lastSync = L"Pending";
    if (snap.hasCompletedSync) {
        wchar_t tb[48]{};
        GetTimeFormatW(LOCALE_USER_DEFAULT, TIME_NOSECONDS, &snap.lastSyncTime, nullptr, tb,
                       ARRAYSIZE(tb));
        lastSync = tb;
    }

    wchar_t buf[1024]{};
    _snwprintf_s(
        buf, ARRAYSIZE(buf), _TRUNCATE,
        L"Status: %s   |   Connection: %s   |   Last Sync: %s\r\n"
        L"Monitored Shares: %s   |   Items: %d   |   Uploads: %d   |   Conflicts: %d",
        snap.statusText.c_str(), conn.c_str(), lastSync.c_str(),
        snap.detectedSharesText.c_str(), snap.totalItems, snap.dirtyCount, snap.conflictCount);
    return buf;
}

void PopulateListAndButtons(HWND dlg, DetailsState *st) {
    SetDlgItemTextW(dlg, IDC_LBL_SUMMARY, BuildSummaryText(st->snap).c_str());
    SetDlgItemTextW(dlg, IDC_BTN_PAUSE_RESUME, st->snap.paused ? L"Resume Sync" : L"Pause Sync");

    HWND btnSync = GetDlgItem(dlg, IDC_BTN_SYNC_NOW);
    if (btnSync) {
        BOOL canSync = !st->snap.paused && !st->snap.syncRunning && st->snap.cscEnabled &&
                       st->snap.cscActive;
        EnableWindow(btnSync, canSync);
        SetWindowTextW(btnSync, st->snap.syncRunning ? L"Syncing..." : L"Sync Now");
    }

    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    if (!lv) return;

    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(lv);

    if (st->snap.pendingItems.empty()) {
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = 0;
        item.pszText = const_cast<LPWSTR>(
            st->snap.paused ? L"Paused" : (st->snap.syncRunning ? L"Syncing" : L"Up to date"));
        ListView_InsertItem(lv, &item);

        std::wstring emptyMsg = L"All monitored offline files are in sync.";
        if (!st->snap.currentSyncFile.empty() && st->snap.syncRunning) {
            emptyMsg = st->snap.currentSyncFile;
        } else if (!st->snap.cscEnabled || !st->snap.cscActive) {
            emptyMsg = L"Windows Offline Files (CSC) is disabled or not yet active.";
        } else if (st->snap.totalItems == 0) {
            emptyMsg = L"No Always Available Offline shares or redirected folders detected.";
        }
        ListView_SetItemText(lv, 0, 1, const_cast<LPWSTR>(emptyMsg.c_str()));
        ListView_SetItemText(lv, 0, 2, const_cast<LPWSTR>(L"--"));
    } else {
        int idx = 0;
        for (const auto &entry : st->snap.pendingItems) {
            std::wstring stLbl = PendingKindLabel(entry.kind);
            std::wstring path = entry.path;
            std::wstring szStr = FormatBytes(entry.bytes);

            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = idx;
            item.pszText = const_cast<LPWSTR>(stLbl.c_str());
            ListView_InsertItem(lv, &item);
            ListView_SetItemText(lv, idx, 1, const_cast<LPWSTR>(path.c_str()));
            ListView_SetItemText(lv, idx, 2, const_cast<LPWSTR>(szStr.c_str()));
            ++idx;
        }
    }

    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(lv, nullptr, FALSE);
}

void OpenSelectedOrDefaultFolder(HWND dlg, const DetailsState *st) {
    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    std::wstring targetPath;
    bool hasFileSelection = false;

    if (lv && !st->snap.pendingItems.empty()) {
        int sel = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
        if (sel >= 0 && sel < static_cast<int>(st->snap.pendingItems.size())) {
            targetPath = st->snap.pendingItems[static_cast<size_t>(sel)].path;
            hasFileSelection = true;
        } else {
            targetPath = st->snap.pendingItems.front().path;
            hasFileSelection = true;
        }
    } else if (!st->snap.targetPaths.empty()) {
        targetPath = st->snap.targetPaths.front();
    }

    if (targetPath.empty()) {
        return;
    }
    if (hasFileSelection) {
        std::wstring args = L"/select,\"" + targetPath + L"\"";
        ShellExecuteW(dlg, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    } else {
        ShellExecuteW(dlg, L"open", targetPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

void LayoutControls(HWND dlg, DetailsState *st, int clientW, int clientH) {
    UINT d = st->dpi;
    int margin = S(14, d);
    int summaryH = S(38, d);
    int btnH = S(28, d);
    int btnGap = S(8, d);
    int listTop = margin + summaryH + S(8, d);
    int listH = (std::max)(S(80, d), clientH - listTop - btnH - margin * 2);

    MoveWindow(GetDlgItem(dlg, IDC_LBL_SUMMARY), margin, margin,
               (std::max)(100, clientW - margin * 2), summaryH, TRUE);

    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    MoveWindow(lv, margin, listTop, (std::max)(100, clientW - margin * 2), listH, TRUE);
    int lvW = (std::max)(260, clientW - margin * 2 - GetSystemMetrics(SM_CXVSCROLL) - S(6, d));
    ListView_SetColumnWidth(lv, 0, S(116, d));
    ListView_SetColumnWidth(lv, 2, S(78, d));
    ListView_SetColumnWidth(lv, 1, (std::max)(120, lvW - S(194, d)));

    int btnY = clientH - margin - btnH;
    int x = margin;
    int wSync = S(88, d);
    int wPause = S(96, d);
    int wOpen = S(94, d);
    int wMobsync = S(124, d);
    int wClose = S(78, d);

    MoveWindow(GetDlgItem(dlg, IDC_BTN_SYNC_NOW), x, btnY, wSync, btnH, TRUE);
    x += wSync + btnGap;
    MoveWindow(GetDlgItem(dlg, IDC_BTN_PAUSE_RESUME), x, btnY, wPause, btnH, TRUE);
    x += wPause + btnGap;
    MoveWindow(GetDlgItem(dlg, IDC_BTN_OPEN_FOLDER), x, btnY, wOpen, btnH, TRUE);
    x += wOpen + btnGap;
    MoveWindow(GetDlgItem(dlg, IDC_BTN_SYNC_CENTER), x, btnY, wMobsync, btnH, TRUE);

    MoveWindow(GetDlgItem(dlg, IDC_BTN_CLOSE),
               (std::max)(x + wMobsync + btnGap, clientW - margin - wClose),
               btnY, wClose, btnH, TRUE);
}

LRESULT CALLBACK DetailsWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<DetailsState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_CREATE: {
            auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
            st = reinterpret_cast<DetailsState *>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            st->dpi = GetWindowDpiSafe(hwnd);
            UINT d = st->dpi;
            HINSTANCE inst = GetModuleHandleW(nullptr);

            int lfH = -MulDiv(9, static_cast<int>(d), 72);
            st->uiFont = CreateFontW(lfH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                     DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                     CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            st->boldFont = CreateFontW(lfH, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            HWND lbl = CreateWindowExW(0, L"STATIC", L"",
                                       WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                                       0, 0, 100, 30, hwnd,
                                       reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_SUMMARY)),
                                       inst, nullptr);
            ApplyFont(lbl, st->uiFont);

            HWND lv = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT |
                                          LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                      0, 0, 100, 100, hwnd,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LV_ITEMS)),
                                      inst, nullptr);
            ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
            ApplyFont(lv, st->uiFont);

            LVCOLUMNW col{};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.cx = S(116, d);
            col.pszText = const_cast<LPWSTR>(L"Status");
            ListView_InsertColumn(lv, 0, &col);
            col.cx = S(310, d);
            col.pszText = const_cast<LPWSTR>(L"File / Folder Path");
            ListView_InsertColumn(lv, 1, &col);
            col.cx = S(78, d);
            col.pszText = const_cast<LPWSTR>(L"Size");
            ListView_InsertColumn(lv, 2, &col);

            auto addBtn = [&](LPCWSTR text, int id, DWORD extra = 0) {
                HWND b = CreateWindowExW(0, L"BUTTON", text,
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON | extra,
                                         0, 0, 80, 26, hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                         inst, nullptr);
                ApplyFont(b, st->uiFont);
                return b;
            };

            addBtn(L"Sync Now", IDC_BTN_SYNC_NOW);
            addBtn(L"Pause Sync", IDC_BTN_PAUSE_RESUME);
            addBtn(L"Open Folder", IDC_BTN_OPEN_FOLDER);
            addBtn(L"Open Sync Center", IDC_BTN_SYNC_CENTER);
            HWND btnClose = addBtn(L"Close", IDC_BTN_CLOSE, BS_DEFPUSHBUTTON);

            RECT cr{};
            GetClientRect(hwnd, &cr);
            LayoutControls(hwnd, st, cr.right - cr.left, cr.bottom - cr.top);
            PopulateListAndButtons(hwnd, st);
            SetFocus(btnClose);
            return 0;
        }

        case DM_GETDEFID:
            return MAKELRESULT(IDC_BTN_CLOSE, DC_HASDEFID);

        case WM_SIZE: {
            if (st) {
                LayoutControls(hwnd, st, LOWORD(lParam), HIWORD(lParam));
            }
            return 0;
        }

        case WM_GETMINMAXINFO: {
            if (st) {
                auto *mmi = reinterpret_cast<MINMAXINFO *>(lParam);
                mmi->ptMinTrackSize.x = S(560, st->dpi);
                mmi->ptMinTrackSize.y = S(300, st->dpi);
            }
            return 0;
        }

        case WM_NOTIFY: {
            if (st && reinterpret_cast<NMHDR *>(lParam)->idFrom == IDC_LV_ITEMS &&
                reinterpret_cast<NMHDR *>(lParam)->code == NM_DBLCLK) {
                OpenSelectedOrDefaultFolder(hwnd, st);
                return 0;
            }
            break;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_BTN_CLOSE || id == IDCANCEL) {
                DestroyWindow(hwnd);
                return 0;
            }
            if (!st) break;
            if (id == IDC_BTN_SYNC_NOW && st->ownerWidget) {
                PostMessageW(st->ownerWidget, WM_APP_DETAILS_SYNC_NOW, 0, 0);
                return 0;
            }
            if (id == IDC_BTN_PAUSE_RESUME && st->ownerWidget) {
                PostMessageW(st->ownerWidget, WM_APP_DETAILS_TOGGLE_PAUSE, 0, 0);
                return 0;
            }
            if (id == IDC_BTN_OPEN_FOLDER) {
                OpenSelectedOrDefaultFolder(hwnd, st);
                return 0;
            }
            if (id == IDC_BTN_SYNC_CENTER && st->ownerWidget) {
                PostMessageW(st->ownerWidget, WM_APP_DETAILS_OPEN_SYNC_CENTER, 0, 0);
                return 0;
            }
            break;
        }

        case WM_DESTROY: {
            if (st && st->ownerWidget && IsWindow(st->ownerWidget)) {
                PostMessageW(st->ownerWidget, WM_APP_DETAILS_CLOSED, 0, 0);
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

bool RegisterDetailsClass(HINSTANCE inst) {
    static bool registered = false;
    if (registered) return true;
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DetailsWndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = DETAILS_WND_CLASS;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    registered = (RegisterClassExW(&wc) != 0);
    return registered;
}

}  // namespace

HWND OpenDetailsDialog(HWND ownerWidget, const SyncSnapshot &initialSnapshot) {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    if (!RegisterDetailsClass(inst)) {
        return nullptr;
    }

    auto *st = new DetailsState();
    st->ownerWidget = ownerWidget;
    st->snap = initialSnapshot;

    UINT dpi = GetWindowDpiSafe(ownerWidget);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);

    int cw = S(600, dpi);
    int ch = S(360, dpi);
    RECT rc{0, 0, cw, ch};
    AdjustWindowRectEx(&rc, WS_OVERLAPPEDWINDOW, FALSE, 0);
    int ww = rc.right - rc.left;
    int wh = rc.bottom - rc.top;
    int x = work.left + ((work.right - work.left) - ww) / 2;
    int y = work.top + ((work.bottom - work.top) - wh) / 2;

    HWND dlg = CreateWindowExW(
        0, DETAILS_WND_CLASS,
        L"SyncCrest - Pending & Conflicted Files",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        x, y, ww, wh, nullptr, nullptr, inst, st);
    if (!dlg) {
        delete st;
        return nullptr;
    }
    SetForegroundWindow(dlg);
    return dlg;
}

void UpdateDetailsDialogSnapshot(HWND detailsHwnd, const SyncSnapshot &snapshot) {
    if (!detailsHwnd || !IsWindow(detailsHwnd)) {
        return;
    }
    auto *st = reinterpret_cast<DetailsState *>(GetWindowLongPtrW(detailsHwnd, GWLP_USERDATA));
    if (st) {
        st->snap = snapshot;
        PopulateListAndButtons(detailsHwnd, st);
    }
}

}  // namespace synccrest
