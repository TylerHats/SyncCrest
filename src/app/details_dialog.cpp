#include "details_dialog.h"

#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <windows.h>
#include <wchar.h>

#include <algorithm>
#include <string>
#include <vector>

#include "../common/app_info.h"
#include "../common/csc_helper.h"
#include "../common/theme_helper.h"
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
    IDC_BTN_CLOSE = 3107,
    IDC_LBL_FILTER = 3108,
    IDC_CB_FILTER = 3109,
    IDC_LBL_LIST_HINT = 3110,
    IDC_BTN_RESOLVE_CONFLICT = 3111,
    IDC_BTN_ACTIVITY_LOG = 3112,
    IDC_BTN_COPY_DIAG = 3113
};

enum ResolveMenuCmds : UINT {
    IDM_RES_LOCAL = 4101,
    IDM_RES_REMOTE = 4102,
    IDM_RES_LATEST = 4103,
    IDM_RES_KEEP_ALL = 4104,
    IDM_SEL_ALL_CONFLICTS = 4105,
    IDM_SEL_SAME_TYPE = 4106,
    IDM_CTX_OPEN_FOLDER = 4107
};

enum FilterMode : int {
    FILTER_ALL = 0,
    FILTER_CONFLICTS = 1,
    FILTER_UPLOADS = 2,
    FILTER_DOWNLOADS = 3
};

struct DetailsState {
    HWND ownerWidget = nullptr;
    SyncSnapshot snap;
    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    UINT dpi = 96;
    DialogTheme theme;

    int filterMode = FILTER_ALL;
    int sortCol = 0;
    bool sortAsc = true;
    std::vector<PendingFileItem> displayedItems;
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

std::wstring PendingStatusText(const PendingFileItem &entry) {
    switch (entry.kind) {
        case PendingItemKind::Conflict:
            if (!entry.detail.empty()) {
                return L"Conflict: " + entry.detail;
            }
            if (entry.syncState != 0) {
                return std::wstring(L"Conflict: ") + DescribeConflictSyncState(entry.syncState);
            }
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

bool MatchesFilter(const PendingFileItem &entry, int filterMode) {
    switch (filterMode) {
        case FILTER_CONFLICTS:
            return entry.kind == PendingItemKind::Conflict;
        case FILTER_UPLOADS:
            return entry.kind == PendingItemKind::PendingUpload;
        case FILTER_DOWNLOADS:
            return entry.kind == PendingItemKind::PendingDownload;
        case FILTER_ALL:
        default:
            return true;
    }
}

std::wstring BuildSummaryText(const SyncSnapshot &snap) {
    std::wstring conn = L"Unknown";
    if (snap.connectMode == ConnectMode::Online) conn = L"Online";
    else if (snap.connectMode == ConnectMode::SlowLink) conn = L"Slow-Link (VPN Cached)";
    else if (snap.connectMode == ConnectMode::Offline) conn = L"Offline";

    std::wstring lastSync = L"Pending";
    if (snap.hasCompletedSync) {
        lastSync = FormatTimestampCompact(snap.lastSyncTime);
    }

    std::wstring errStr;
    if (snap.lastSyncError != 0 &&
        snap.lastSyncError != static_cast<DWORD>(HRESULT_FROM_WIN32(ERROR_CANCELLED))) {
        std::wstring msg = snap.lastSyncErrorText.empty()
                               ? FormatSyncErrorFriendly(snap.lastSyncError)
                               : snap.lastSyncErrorText;
        if (!msg.empty()) {
            errStr = L"   |   Last Error: " + msg;
        }
    }

    std::wstring xferStr;
    if (!snap.paused && (snap.transferBytesPerSec > 0.0 || snap.transferEtaSeconds >= 0.0)) {
        std::wstring tag = BuildTransferTagText(snap.transferBytesPerSec > 0.0,
                                                snap.transferEtaSeconds >= 0.0,
                                                snap.transferBytesPerSec, snap.transferEtaSeconds);
        if (!tag.empty()) {
            xferStr = L"   |   Rate: " + tag;
        }
    }

    wchar_t buf[1024]{};
    _snwprintf_s(
        buf, ARRAYSIZE(buf), _TRUNCATE,
        L"Status: %s   |   Connection: %s   |   Last Sync: %s%s%s\r\n"
        L"Shares: %s   |   Cached: %d   |   Uploads: %d   |   Downloads: %d   |   Conflicts: %d",
        snap.statusText.c_str(), conn.c_str(), lastSync.c_str(), errStr.c_str(), xferStr.c_str(),
        snap.detectedSharesText.c_str(), snap.totalItems, snap.dirtyCount, snap.sparseCount,
        snap.conflictCount);
    return buf;
}

void UpdateColumnHeaderSortIndicators(HWND lv, int sortCol, bool sortAsc) {
    if (!lv) return;
    static const LPCWSTR kBaseHeaders[3] = {
        L"Status / Type", L"File / Folder Path", L"Size"};
    wchar_t buf[64]{};
    for (int col = 0; col < 3; ++col) {
        if (col == sortCol) {
            _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%s %s", kBaseHeaders[col],
                         sortAsc ? L"\u25B2" : L"\u25BC");
        } else {
            _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%s", kBaseHeaders[col]);
        }
        LVCOLUMNW lvc{};
        lvc.mask = LVCF_TEXT;
        lvc.pszText = buf;
        ListView_SetColumn(lv, col, &lvc);
    }
}

void UpdateSelectionHint(HWND dlg, const DetailsState *st) {
    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    int selectedTotal = lv ? ListView_GetSelectedCount(lv) : 0;
    int selectedConflicts = 0;
    if (lv && !st->displayedItems.empty()) {
        int idx = -1;
        while ((idx = ListView_GetNextItem(lv, idx, LVNI_SELECTED)) != -1) {
            if (idx >= 0 && idx < static_cast<int>(st->displayedItems.size()) &&
                st->displayedItems[static_cast<size_t>(idx)].kind == PendingItemKind::Conflict) {
                ++selectedConflicts;
            }
        }
    }

    wchar_t hint[256]{};
    if (st->displayedItems.empty()) {
        if (st->snap.pendingItems.empty()) {
            _snwprintf_s(hint, ARRAYSIZE(hint), _TRUNCATE, L"0 pending items");
        } else {
            _snwprintf_s(hint, ARRAYSIZE(hint), _TRUNCATE, L"0 matching filter (%zu total)",
                         st->snap.pendingItems.size());
        }
    } else if (selectedConflicts > 0) {
        _snwprintf_s(hint, ARRAYSIZE(hint), _TRUNCATE,
                     L"%d conflict%s selected (Right-click or Resolve Conflict...)",
                     selectedConflicts, selectedConflicts == 1 ? L"" : L"s");
    } else if (selectedTotal > 0) {
        _snwprintf_s(hint, ARRAYSIZE(hint), _TRUNCATE, L"%d of %zu shown selected",
                     selectedTotal, st->displayedItems.size());
    } else if (st->snap.totalPendingCount > static_cast<int>(st->snap.pendingItems.size())) {
        _snwprintf_s(hint, ARRAYSIZE(hint), _TRUNCATE, L"Showing %zu of %d items",
                     st->displayedItems.size(), st->snap.totalPendingCount);
    } else {
        _snwprintf_s(hint, ARRAYSIZE(hint), _TRUNCATE,
                     L"%zu shown (Ctrl+A / Click headers to sort)", st->displayedItems.size());
    }
    SetDlgItemTextW(dlg, IDC_LBL_LIST_HINT, hint);
}

void PopulateListAndButtons(HWND dlg, DetailsState *st) {
    SetDlgItemTextW(dlg, IDC_LBL_SUMMARY, BuildSummaryText(st->snap).c_str());
    SetDlgItemTextW(dlg, IDC_BTN_PAUSE_RESUME, st->snap.paused ? L"Resume Sync" : L"Pause Sync");

    HWND btnSyncCenter = GetDlgItem(dlg, IDC_BTN_SYNC_CENTER);
    if (btnSyncCenter) {
        ShowWindow(btnSyncCenter, (st->snap.operatingMode == MODE_ENHANCED) ? SW_HIDE : SW_SHOW);
    }

    HWND btnSync = GetDlgItem(dlg, IDC_BTN_SYNC_NOW);
    if (btnSync) {
        BOOL canSync = !st->snap.paused && !st->snap.syncRunning && st->snap.cscEnabled &&
                       st->snap.cscActive;
        EnableWindow(btnSync, canSync);
        SetWindowTextW(btnSync, st->snap.syncRunning ? L"Syncing..." : L"Sync Now");
    }

    bool anyConflicts = (st->snap.conflictCount > 0);
    if (!anyConflicts) {
        for (const auto &it : st->snap.pendingItems) {
            if (it.kind == PendingItemKind::Conflict) {
                anyConflicts = true;
                break;
            }
        }
    }
    HWND btnResolve = GetDlgItem(dlg, IDC_BTN_RESOLVE_CONFLICT);
    if (btnResolve) {
        EnableWindow(btnResolve, anyConflicts ? TRUE : FALSE);
    }

    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    if (!lv) return;

    // Capture current selection by path so live poll refreshes don't discard user multi-select
    std::vector<std::wstring> prevSelectedPaths;
    std::wstring prevFocusedPath;
    if (!st->displayedItems.empty()) {
        int idx = -1;
        while ((idx = ListView_GetNextItem(lv, idx, LVNI_SELECTED)) != -1) {
            if (idx >= 0 && idx < static_cast<int>(st->displayedItems.size())) {
                prevSelectedPaths.push_back(st->displayedItems[static_cast<size_t>(idx)].path);
            }
        }
        int foc = ListView_GetNextItem(lv, -1, LVNI_FOCUSED);
        if (foc >= 0 && foc < static_cast<int>(st->displayedItems.size())) {
            prevFocusedPath = st->displayedItems[static_cast<size_t>(foc)].path;
        }
    }

    st->displayedItems.clear();
    for (const auto &entry : st->snap.pendingItems) {
        if (MatchesFilter(entry, st->filterMode)) {
            st->displayedItems.push_back(entry);
        }
    }

    const int sortCol = st->sortCol;
    const bool sortAsc = st->sortAsc;
    std::stable_sort(st->displayedItems.begin(), st->displayedItems.end(),
                     [sortCol, sortAsc](const PendingFileItem &a, const PendingFileItem &b) {
                         int cmp = 0;
                         if (sortCol == 0) {
                             int ka = static_cast<int>(a.kind);
                             int kb = static_cast<int>(b.kind);
                             if (ka != kb) {
                                 cmp = (ka < kb) ? -1 : 1;
                             } else {
                                 std::wstring sa = PendingStatusText(a);
                                 std::wstring sb = PendingStatusText(b);
                                 cmp = _wcsicmp(sa.c_str(), sb.c_str());
                             }
                         } else if (sortCol == 2) {
                             if (a.bytes != b.bytes) {
                                 cmp = (a.bytes < b.bytes) ? -1 : 1;
                             }
                         }
                         if (cmp == 0) {
                             cmp = _wcsicmp(a.path.c_str(), b.path.c_str());
                         }
                         return sortAsc ? (cmp < 0) : (cmp > 0);
                     });

    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(lv);

    if (st->displayedItems.empty()) {
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = 0;
        LPCWSTR statusCell = L"Up to date";
        if (!st->snap.pendingItems.empty()) {
            statusCell = L"Filtered";
        } else if (st->snap.paused) {
            statusCell = L"Paused";
        } else if (st->snap.syncRunning) {
            statusCell = L"Syncing";
        }
        item.pszText = const_cast<LPWSTR>(statusCell);
        ListView_InsertItem(lv, &item);

        std::wstring emptyMsg = (st->snap.operatingMode == MODE_ENHANCED)
                                    ? L"All monitored Enhanced Client folders are in sync."
                                    : L"All monitored offline files are in sync.";
        if (!st->snap.pendingItems.empty()) {
            emptyMsg = L"No items match the current filter.";
        } else if (!st->snap.currentSyncFile.empty() && st->snap.syncRunning) {
            emptyMsg = st->snap.currentSyncFile;
        } else if (st->snap.operatingMode == MODE_ENHANCED) {
            if (!st->snap.serverReachable && st->snap.targetPaths.empty()) {
                emptyMsg = L"Configure an Enhanced Server in Settings / Setup Wizard.";
            }
        } else if (!st->snap.cscEnabled || !st->snap.cscActive) {
            emptyMsg = L"Windows Offline Files (CSC) is disabled or not yet active.";
        } else if (st->snap.totalItems == 0) {
            emptyMsg = L"No Always Available Offline shares or redirected folders detected.";
        }
        ListView_SetItemText(lv, 0, 1, const_cast<LPWSTR>(emptyMsg.c_str()));
        ListView_SetItemText(lv, 0, 2, const_cast<LPWSTR>(L"--"));
    } else {
        int idx = 0;
        for (const auto &entry : st->displayedItems) {
            std::wstring stLbl = PendingStatusText(entry);
            std::wstring path = entry.path;
            std::wstring szStr = FormatBytes(entry.bytes);

            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = idx;
            item.pszText = const_cast<LPWSTR>(stLbl.c_str());
            ListView_InsertItem(lv, &item);
            ListView_SetItemText(lv, idx, 1, const_cast<LPWSTR>(path.c_str()));
            ListView_SetItemText(lv, idx, 2, const_cast<LPWSTR>(szStr.c_str()));

            bool reselect = false;
            for (const auto &sp : prevSelectedPaths) {
                if (EqualsInsensitive(sp, entry.path)) {
                    reselect = true;
                    break;
                }
            }
            bool refocus = (!prevFocusedPath.empty() && EqualsInsensitive(prevFocusedPath, entry.path));
            if (reselect || refocus) {
                UINT state = (reselect ? LVIS_SELECTED : 0u) | (refocus ? LVIS_FOCUSED : 0u);
                ListView_SetItemState(lv, idx, state, LVIS_SELECTED | LVIS_FOCUSED);
            }
            ++idx;
        }
    }

    UpdateColumnHeaderSortIndicators(lv, st->sortCol, st->sortAsc);
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(lv, nullptr, FALSE);
    UpdateSelectionHint(dlg, st);
}

void RevealItemSafely(HWND dlg, const std::wstring &targetPath, bool isDirectoryRoot) {
    if (targetPath.empty()) {
        return;
    }

    if (!isDirectoryRoot) {
        PIDLIST_ABSOLUTE pidl = ILCreateFromPathW(targetPath.c_str());
        if (pidl) {
            SHOpenFolderAndSelectItems(pidl, 0, nullptr, 0);
            ILFree(pidl);
            return;
        }
        // Fallback when file doesn't exist locally yet: open its existing parent directory safely
        size_t slash = targetPath.find_last_of(L"\\/");
        if (slash != std::wstring::npos && slash > 0) {
            std::wstring parentDir = targetPath.substr(0, slash);
            DWORD pAttr = GetFileAttributesW(parentDir.c_str());
            if (pAttr != INVALID_FILE_ATTRIBUTES && (pAttr & FILE_ATTRIBUTE_DIRECTORY)) {
                ShellExecuteW(dlg, L"explore", parentDir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
        }
        return;
    }

    DWORD attr = GetFileAttributesW(targetPath.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        ShellExecuteW(dlg, L"explore", targetPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

void OpenSelectedOrDefaultFolder(HWND dlg, const DetailsState *st) {
    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    std::wstring targetPath;
    bool isFileEntry = false;

    if (lv && !st->displayedItems.empty()) {
        int sel = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
        if (sel >= 0 && sel < static_cast<int>(st->displayedItems.size())) {
            targetPath = st->displayedItems[static_cast<size_t>(sel)].path;
            isFileEntry = true;
        } else {
            targetPath = st->displayedItems.front().path;
            isFileEntry = true;
        }
    } else if (!st->snap.targetPaths.empty()) {
        targetPath = st->snap.targetPaths.front();
        isFileEntry = false;
    }

    if (isFileEntry) {
        DWORD attr = GetFileAttributesW(targetPath.c_str());
        bool isDir = (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY));
        RevealItemSafely(dlg, targetPath, isDir);
    } else {
        RevealItemSafely(dlg, targetPath, true);
    }
}

std::vector<PendingFileItem> GatherTargetConflicts(HWND dlg, const DetailsState *st,
                                                   bool fallbackToAll) {
    std::vector<PendingFileItem> out;
    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    auto addUnique = [&](const PendingFileItem &it) {
        for (const auto &e : out) {
            if (EqualsInsensitive(e.path, it.path)) {
                return;
            }
        }
        out.push_back(it);
    };

    if (lv && !st->displayedItems.empty()) {
        int idx = -1;
        while ((idx = ListView_GetNextItem(lv, idx, LVNI_SELECTED)) != -1) {
            if (idx >= 0 && idx < static_cast<int>(st->displayedItems.size())) {
                const auto &it = st->displayedItems[static_cast<size_t>(idx)];
                if (it.kind == PendingItemKind::Conflict) {
                    addUnique(it);
                }
            }
        }
    }

    if (out.empty() && fallbackToAll) {
        for (const auto &it : st->displayedItems) {
            if (it.kind == PendingItemKind::Conflict) {
                addUnique(it);
            }
        }
        if (out.empty()) {
            for (const auto &it : st->snap.pendingItems) {
                if (it.kind == PendingItemKind::Conflict) {
                    addUnique(it);
                }
            }
        }
    }
    return out;
}

void SelectConflictsMatching(HWND dlg, DetailsState *st, const std::wstring *matchDetail) {
    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    if (!lv || st->displayedItems.empty()) return;

    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    int firstHit = -1;
    for (int i = 0; i < static_cast<int>(st->displayedItems.size()); ++i) {
        const auto &it = st->displayedItems[static_cast<size_t>(i)];
        bool match = (it.kind == PendingItemKind::Conflict);
        if (match && matchDetail) {
            match = EqualsInsensitive(PendingStatusText(it), *matchDetail);
        }
        ListView_SetItemState(lv, i, match ? LVIS_SELECTED : 0u, LVIS_SELECTED);
        if (match && firstHit < 0) {
            firstHit = i;
        }
    }
    if (firstHit >= 0) {
        ListView_EnsureVisible(lv, firstHit, FALSE);
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    UpdateSelectionHint(dlg, st);
}

void PostResolveRequest(HWND dlg, DetailsState *st, const std::vector<PendingFileItem> &targets,
                        int policy) {
    if (!st || !st->ownerWidget || !IsWindow(st->ownerWidget) || targets.empty()) {
        return;
    }
    auto *req = new PendingResolveJob();
    req->policy = policy;
    req->paths.reserve(targets.size());
    for (const auto &t : targets) {
        req->paths.push_back(t.path);
    }
    if (!PostMessageW(st->ownerWidget, WM_APP_DETAILS_RESOLVE_CONFLICTS, 0,
                      reinterpret_cast<LPARAM>(req))) {
        delete req;
        return;
    }
    SetDlgItemTextW(dlg, IDC_LBL_LIST_HINT, L"Applying conflict resolution...");
}

void ShowResolveConflictMenu(HWND dlg, DetailsState *st, POINT screenPt, bool fromContextMenu) {
    if (!st) return;

    std::vector<PendingFileItem> targets = GatherTargetConflicts(dlg, st, !fromContextMenu);
    size_t totalTargets = targets.size();
    size_t unsafeCount = 0;
    for (const auto &t : targets) {
        if (!IsConflictSafeForKeepLatest(t.syncState)) {
            ++unsafeCount;
        }
    }
    size_t safeCount = (totalTargets >= unsafeCount) ? (totalTargets - unsafeCount) : 0;

    RefreshDarkModeMenuThemes();
    AllowDarkModeForWindowSafe(dlg, IsSystemAppsDarkTheme());
    HMENU menu = CreatePopupMenu();
    if (!menu) return;

    if (totalTargets > 0) {
        wchar_t lblLocal[128]{};
        wchar_t lblRemote[128]{};
        wchar_t lblLatest[160]{};
        wchar_t lblBoth[160]{};

        _snwprintf_s(lblLocal, ARRAYSIZE(lblLocal), _TRUNCATE,
                     L"Keep &Local Copy (%zu)", totalTargets);
        _snwprintf_s(lblRemote, ARRAYSIZE(lblRemote), _TRUNCATE,
                     L"Keep &Server Copy (%zu)", totalTargets);

        UINT latestFlags = MF_STRING;
        if (unsafeCount == 0) {
            _snwprintf_s(lblLatest, ARRAYSIZE(lblLatest), _TRUNCATE,
                         L"Keep &Newer by Timestamp (%zu)", totalTargets);
        } else if (safeCount > 0) {
            _snwprintf_s(lblLatest, ARRAYSIZE(lblLatest), _TRUNCATE,
                         L"Keep &Newer (%zu modified files; %zu delete/type skipped)",
                         safeCount, unsafeCount);
        } else {
            _snwprintf_s(lblLatest, ARRAYSIZE(lblLatest), _TRUNCATE,
                         L"Keep &Newer (N/A for delete / folder conflicts)");
            latestFlags |= MF_GRAYED;
        }

        UINT bothFlags = MF_STRING;
        if (unsafeCount == 0) {
            _snwprintf_s(lblBoth, ARRAYSIZE(lblBoth), _TRUNCATE,
                         L"Keep &Both — Rename Copy (%zu)", totalTargets);
        } else if (safeCount > 0) {
            _snwprintf_s(lblBoth, ARRAYSIZE(lblBoth), _TRUNCATE,
                         L"Keep &Both (%zu file conflicts; %zu skipped)",
                         safeCount, unsafeCount);
        } else {
            _snwprintf_s(lblBoth, ARRAYSIZE(lblBoth), _TRUNCATE,
                         L"Keep &Both (N/A for delete / folder conflicts)");
            bothFlags |= MF_GRAYED;
        }

        AppendMenuW(menu, MF_STRING, IDM_RES_LOCAL, lblLocal);
        AppendMenuW(menu, MF_STRING, IDM_RES_REMOTE, lblRemote);
        AppendMenuW(menu, latestFlags, IDM_RES_LATEST, lblLatest);
        AppendMenuW(menu, bothFlags, IDM_RES_KEEP_ALL, lblBoth);
    }

    std::wstring focusedDetail;
    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    if (fromContextMenu) {
        if (totalTargets > 0) {
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        }
        bool hasAnyConflicts = (st->snap.conflictCount > 0);
        if (!hasAnyConflicts) {
            for (const auto &it : st->displayedItems) {
                if (it.kind == PendingItemKind::Conflict) {
                    hasAnyConflicts = true;
                    break;
                }
            }
        }
        AppendMenuW(menu, MF_STRING | (hasAnyConflicts ? 0u : MF_GRAYED),
                    IDM_SEL_ALL_CONFLICTS, L"Select &All Conflicts");

        if (lv && !st->displayedItems.empty()) {
            int sel = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
            if (sel >= 0 && sel < static_cast<int>(st->displayedItems.size()) &&
                st->displayedItems[static_cast<size_t>(sel)].kind == PendingItemKind::Conflict) {
                focusedDetail = PendingStatusText(st->displayedItems[static_cast<size_t>(sel)]);
                std::wstring sameLbl = L"Select Same Type (" + focusedDetail + L")";
                AppendMenuW(menu, MF_STRING, IDM_SEL_SAME_TYPE, sameLbl.c_str());
            }
        }
        AppendMenuW(menu, MF_STRING, IDM_CTX_OPEN_FOLDER, L"&Open Containing Folder");
    }

    if (GetMenuItemCount(menu) == 0) {
        DestroyMenu(menu);
        return;
    }

    SetForegroundWindow(dlg);
    UINT cmd = TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                screenPt.x, screenPt.y, dlg, nullptr);
    PostMessageW(dlg, WM_NULL, 0, 0);
    DestroyMenu(menu);

    switch (cmd) {
        case IDM_RES_LOCAL:
            PostResolveRequest(dlg, st, targets, CONFLICT_KEEP_LOCAL);
            break;
        case IDM_RES_REMOTE:
            PostResolveRequest(dlg, st, targets, CONFLICT_KEEP_REMOTE);
            break;
        case IDM_RES_LATEST:
            PostResolveRequest(dlg, st, targets, CONFLICT_KEEP_LATEST);
            break;
        case IDM_RES_KEEP_ALL:
            PostResolveRequest(dlg, st, targets, CONFLICT_KEEP_ALL);
            break;
        case IDM_SEL_ALL_CONFLICTS:
            SelectConflictsMatching(dlg, st, nullptr);
            break;
        case IDM_SEL_SAME_TYPE:
            if (!focusedDetail.empty()) {
                SelectConflictsMatching(dlg, st, &focusedDetail);
            }
            break;
        case IDM_CTX_OPEN_FOLDER:
            OpenSelectedOrDefaultFolder(dlg, st);
            break;
        default:
            break;
    }
}

void LayoutControls(HWND dlg, DetailsState *st, int clientW, int clientH) {
    UINT d = st->dpi;
    int margin = S(14, d);
    int summaryH = S(36, d);
    int filterH = S(24, d);
    int btnH = S(28, d);
    int btnGap = S(6, d);

    MoveWindow(GetDlgItem(dlg, IDC_LBL_SUMMARY), margin, margin,
               (std::max)(100, clientW - margin * 2), summaryH, TRUE);

    int filterY = margin + summaryH + S(6, d);
    int filterLblW = S(38, d);
    int filterCbW = S(148, d);
    MoveWindow(GetDlgItem(dlg, IDC_LBL_FILTER), margin, filterY + S(3, d), filterLblW, S(20, d), TRUE);
    MoveWindow(GetDlgItem(dlg, IDC_CB_FILTER), margin + filterLblW + S(4, d), filterY,
               filterCbW, S(160, d), TRUE);

    int wCopyDiag = S(112, d);
    int wActLog = S(96, d);
    int copyX = clientW - margin - wCopyDiag;
    int actX = copyX - btnGap - wActLog;
    MoveWindow(GetDlgItem(dlg, IDC_BTN_ACTIVITY_LOG), actX, filterY - S(1, d), wActLog,
               filterH + S(1, d), TRUE);
    MoveWindow(GetDlgItem(dlg, IDC_BTN_COPY_DIAG), copyX, filterY - S(1, d), wCopyDiag,
               filterH + S(1, d), TRUE);

    int hintX = margin + filterLblW + S(4, d) + filterCbW + S(8, d);
    int hintW = (std::max)(40, actX - S(8, d) - hintX);
    MoveWindow(GetDlgItem(dlg, IDC_LBL_LIST_HINT), hintX, filterY + S(3, d), hintW, S(20, d), TRUE);

    int listTop = filterY + filterH + S(8, d);
    int listH = (std::max)(S(80, d), clientH - listTop - btnH - margin * 2);

    HWND lv = GetDlgItem(dlg, IDC_LV_ITEMS);
    MoveWindow(lv, margin, listTop, (std::max)(100, clientW - margin * 2), listH, TRUE);
    int lvW = (std::max)(280, clientW - margin * 2 - GetSystemMetrics(SM_CXVSCROLL) - S(6, d));
    int wStatus = S(156, d);
    int wSize = S(78, d);
    ListView_SetColumnWidth(lv, 0, wStatus);
    ListView_SetColumnWidth(lv, 2, wSize);
    ListView_SetColumnWidth(lv, 1, (std::max)(140, lvW - wStatus - wSize));

    int btnY = clientH - margin - btnH;
    int x = margin;
    int wSync = S(84, d);
    int wPause = S(92, d);
    int wResolve = S(126, d);
    int wOpen = S(90, d);
    int wMobsync = S(90, d);
    int wClose = S(72, d);

    MoveWindow(GetDlgItem(dlg, IDC_BTN_SYNC_NOW), x, btnY, wSync, btnH, TRUE);
    x += wSync + btnGap;
    MoveWindow(GetDlgItem(dlg, IDC_BTN_PAUSE_RESUME), x, btnY, wPause, btnH, TRUE);
    x += wPause + btnGap;
    MoveWindow(GetDlgItem(dlg, IDC_BTN_RESOLVE_CONFLICT), x, btnY, wResolve, btnH, TRUE);
    x += wResolve + btnGap;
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

            HWND lblFilter = CreateWindowExW(
                0, L"STATIC", L"Filter:",
                WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                0, 0, 40, 20, hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_FILTER)),
                inst, nullptr);
            ApplyFont(lblFilter, st->uiFont);

            HWND cbFilter = CreateWindowExW(
                0, L"COMBOBOX", nullptr,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
                0, 0, 156, 160, hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_CB_FILTER)),
                inst, nullptr);
            ApplyFont(cbFilter, st->uiFont);
            SendMessageW(cbFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"All Pending"));
            SendMessageW(cbFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Conflicts Only"));
            SendMessageW(cbFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Pending Uploads"));
            SendMessageW(cbFilter, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Pending Downloads"));
            SendMessageW(cbFilter, CB_SETCURSEL, 0, 0);

            HWND lblHint = CreateWindowExW(
                0, L"STATIC", L"",
                WS_CHILD | WS_VISIBLE | SS_RIGHT | SS_NOPREFIX,
                0, 0, 100, 20, hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_LIST_HINT)),
                inst, nullptr);
            ApplyFont(lblHint, st->uiFont);

            HWND lv = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT |
                                          LVS_SHOWSELALWAYS,
                                      0, 0, 100, 100, hwnd,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LV_ITEMS)),
                                      inst, nullptr);
            ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
            ApplyFont(lv, st->uiFont);

            LVCOLUMNW col{};
            col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
            col.fmt = LVCFMT_LEFT;
            col.cx = S(156, d);
            col.pszText = const_cast<LPWSTR>(L"Status / Type");
            ListView_InsertColumn(lv, 0, &col);
            col.cx = S(390, d);
            col.pszText = const_cast<LPWSTR>(L"File / Folder Path");
            ListView_InsertColumn(lv, 1, &col);
            col.fmt = LVCFMT_RIGHT;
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
            addBtn(L"Resolve Conflict...", IDC_BTN_RESOLVE_CONFLICT);
            addBtn(L"Open Folder", IDC_BTN_OPEN_FOLDER);
            addBtn(L"Sync Center", IDC_BTN_SYNC_CENTER);
            addBtn(L"Activity Log...", IDC_BTN_ACTIVITY_LOG);
            addBtn(L"Copy Diagnostics", IDC_BTN_COPY_DIAG);
            HWND btnClose = addBtn(L"Close", IDC_BTN_CLOSE, BS_DEFPUSHBUTTON);

            RECT cr{};
            GetClientRect(hwnd, &cr);
            LayoutControls(hwnd, st, cr.right - cr.left, cr.bottom - cr.top);
            PopulateListAndButtons(hwnd, st);
            ApplyDialogDarkTheme(hwnd, st->theme);
            SetFocus(btnClose);
            return 0;
        }

        case DM_GETDEFID:
            return MAKELRESULT(IDC_BTN_CLOSE, DC_HASDEFID);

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

        case WM_SIZE: {
            if (st) {
                LayoutControls(hwnd, st, LOWORD(lParam), HIWORD(lParam));
            }
            return 0;
        }

        case WM_GETMINMAXINFO: {
            if (st) {
                auto *mmi = reinterpret_cast<MINMAXINFO *>(lParam);
                mmi->ptMinTrackSize.x = S(680, st->dpi);
                mmi->ptMinTrackSize.y = S(340, st->dpi);
            }
            return 0;
        }

        case WM_NOTIFY: {
            if (!st) break;
            HWND lv = GetDlgItem(hwnd, IDC_LV_ITEMS);
            LRESULT hdrRes = 0;
            if (HandleListViewHeaderCustomDraw(lv, lParam, st->theme, hdrRes)) {
                return hdrRes;
            }

            auto *nmhdr = reinterpret_cast<NMHDR *>(lParam);
            if (nmhdr->idFrom == IDC_LV_ITEMS) {
                if (nmhdr->code == NM_DBLCLK) {
                    OpenSelectedOrDefaultFolder(hwnd, st);
                    return 0;
                }
                if (nmhdr->code == NM_RCLICK) {
                    POINT pt{};
                    GetCursorPos(&pt);
                    ShowResolveConflictMenu(hwnd, st, pt, true);
                    return 0;
                }
                if (nmhdr->code == LVN_COLUMNCLICK) {
                    auto *nmlv = reinterpret_cast<NMLISTVIEW *>(lParam);
                    if (st->sortCol == nmlv->iSubItem) {
                        st->sortAsc = !st->sortAsc;
                    } else {
                        st->sortCol = nmlv->iSubItem;
                        st->sortAsc = true;
                    }
                    PopulateListAndButtons(hwnd, st);
                    return 0;
                }
                if (nmhdr->code == LVN_ITEMCHANGED) {
                    auto *nmlv = reinterpret_cast<NMLISTVIEW *>(lParam);
                    if (nmlv->uChanged & LVIF_STATE) {
                        UpdateSelectionHint(hwnd, st);
                    }
                    return 0;
                }
                if (nmhdr->code == LVN_KEYDOWN) {
                    auto *kd = reinterpret_cast<NMLVKEYDOWN *>(lParam);
                    if (kd->wVKey == 'A' && (GetKeyState(VK_CONTROL) & 0x8000)) {
                        if (lv && !st->displayedItems.empty()) {
                            ListView_SetItemState(lv, -1, LVIS_SELECTED, LVIS_SELECTED);
                            UpdateSelectionHint(hwnd, st);
                        }
                        return 0;
                    }
                }
            }
            break;
        }

        case WM_CONTEXTMENU: {
            if (st && reinterpret_cast<HWND>(wParam) == GetDlgItem(hwnd, IDC_LV_ITEMS)) {
                POINT pt{static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam))};
                if (pt.x == -1 && pt.y == -1) {
                    RECT rc{};
                    GetWindowRect(GetDlgItem(hwnd, IDC_LV_ITEMS), &rc);
                    pt.x = rc.left + S(40, st->dpi);
                    pt.y = rc.top + S(40, st->dpi);
                }
                ShowResolveConflictMenu(hwnd, st, pt, true);
                return 0;
            }
            break;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (id == IDC_BTN_CLOSE || id == IDCANCEL) {
                DestroyWindow(hwnd);
                return 0;
            }
            if (!st) break;
            if (id == IDC_CB_FILTER && code == CBN_SELCHANGE) {
                int sel = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_CB_FILTER, CB_GETCURSEL, 0, 0));
                if (sel >= 0 && sel <= FILTER_DOWNLOADS) {
                    st->filterMode = sel;
                    PopulateListAndButtons(hwnd, st);
                }
                return 0;
            }
            if (id == IDC_BTN_SYNC_NOW && st->ownerWidget) {
                PostMessageW(st->ownerWidget, WM_APP_DETAILS_SYNC_NOW, 0, 0);
                return 0;
            }
            if (id == IDC_BTN_PAUSE_RESUME && st->ownerWidget) {
                PostMessageW(st->ownerWidget, WM_APP_DETAILS_TOGGLE_PAUSE, 0, 0);
                return 0;
            }
            if (id == IDC_BTN_RESOLVE_CONFLICT) {
                RECT rc{};
                GetWindowRect(GetDlgItem(hwnd, IDC_BTN_RESOLVE_CONFLICT), &rc);
                POINT pt{rc.left, rc.bottom};
                ShowResolveConflictMenu(hwnd, st, pt, false);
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
            if (id == IDC_BTN_ACTIVITY_LOG && st->ownerWidget) {
                PostMessageW(st->ownerWidget, WM_APP_DETAILS_OPEN_ACTIVITY_LOG, 0, 0);
                return 0;
            }
            if (id == IDC_BTN_COPY_DIAG && st->ownerWidget) {
                PostMessageW(st->ownerWidget, WM_APP_DETAILS_COPY_DIAGNOSTICS, 0, 0);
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

    int cw = S(740, dpi);
    int ch = S(410, dpi);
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
