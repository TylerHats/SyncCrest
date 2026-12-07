#include "activity_dialog.h"

#include <commctrl.h>
#include <commdlg.h>
#include <wchar.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "../common/app_info.h"
#include "../common/theme_helper.h"
#include "sync_logic.h"

namespace synccrest {

namespace {

enum CtrlIds : int {
    IDC_LBL_ACT_SUMMARY = 3301,
    IDC_LV_ACT = 3302,
    IDC_BTN_ACT_REFRESH = 3303,
    IDC_BTN_ACT_COPY = 3304,
    IDC_BTN_ACT_EXPORT = 3305,
    IDC_BTN_ACT_CLOSE = 3306
};

struct ActivityDlgState {
    HWND ownerWidget = nullptr;
    std::vector<SyncActivityEntry> entriesNewestFirst;
    HFONT uiFont = nullptr;
    UINT dpi = 96;
    DialogTheme theme;
};

int S(int px, UINT dpi) {
    return MulDiv(px, static_cast<int>(dpi), 96);
}

void ApplyFont(HWND ctrl, HFONT font) {
    if (ctrl && font) {
        SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
}

std::wstring FormatActivityTime(const SYSTEMTIME &st) {
    if (st.wYear < 1900) {
        return L"--:--:--";
    }
    wchar_t buf[48]{};
    if (GetTimeFormatW(LOCALE_USER_DEFAULT, 0, &st, nullptr, buf, ARRAYSIZE(buf)) > 0) {
        return buf;
    }
    _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%02u:%02u:%02u",
                 st.wHour, st.wMinute, st.wSecond);
    return buf;
}

SyncActivityRecord ToLogicRecord(const SyncActivityEntry &e) {
    SyncActivityRecord rec;
    rec.timeText = FormatActivityTime(e.timestamp);
    rec.trigger = e.trigger;
    rec.durationMs = e.durationMs;
    rec.errorCode = e.errorCode;
    rec.cancelled = e.cancelled;
    rec.detail = e.detail;
    return rec;
}

std::wstring BuildExportText(const ActivityDlgState *st) {
    std::wstring text = L"SyncCrest Activity Log (Version ";
    text += APP_VERSION_STR;
    text += L")\r\n";
    text += L"Entries (newest first): " + std::to_wstring(st->entriesNewestFirst.size()) +
            L"\r\n\r\n";
    if (st->entriesNewestFirst.empty()) {
        text += L"(No sync activity recorded yet in this session.)\r\n";
    } else {
        for (const auto &e : st->entriesNewestFirst) {
            text += FormatActivityLine(ToLogicRecord(e)) + L"\r\n";
        }
    }
    return text;
}

void PopulateList(HWND dlg, ActivityDlgState *st, const std::vector<SyncActivityEntry> &chronEntries) {
    st->entriesNewestFirst.clear();
    st->entriesNewestFirst.reserve(chronEntries.size());
    for (auto it = chronEntries.rbegin(); it != chronEntries.rend(); ++it) {
        st->entriesNewestFirst.push_back(*it);
    }

    wchar_t summary[128]{};
    _snwprintf_s(summary, ARRAYSIZE(summary), _TRUNCATE,
                 L"Recent Sync Activity: %zu event%s (in-memory session log, max 100, newest first)",
                 st->entriesNewestFirst.size(),
                 st->entriesNewestFirst.size() == 1 ? L"" : L"s");
    SetDlgItemTextW(dlg, IDC_LBL_ACT_SUMMARY, summary);

    HWND lv = GetDlgItem(dlg, IDC_LV_ACT);
    if (!lv) return;

    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(lv);

    int row = 0;
    for (const auto &entry : st->entriesNewestFirst) {
        std::wstring timeStr = FormatActivityTime(entry.timestamp);
        std::wstring durStr = FormatDurationCompact(entry.durationMs);
        std::wstring resStr = FormatActivityOutcome(entry.errorCode, entry.cancelled);

        LVITEMW lvi{};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = row;
        lvi.pszText = const_cast<LPWSTR>(timeStr.c_str());
        int inserted = ListView_InsertItem(lv, &lvi);
        if (inserted >= 0) {
            ListView_SetItemText(lv, inserted, 1, const_cast<LPWSTR>(entry.trigger.c_str()));
            ListView_SetItemText(lv, inserted, 2, const_cast<LPWSTR>(durStr.c_str()));
            ListView_SetItemText(lv, inserted, 3, const_cast<LPWSTR>(resStr.c_str()));
            ListView_SetItemText(lv, inserted, 4, const_cast<LPWSTR>(entry.detail.c_str()));
        }
        ++row;
    }

    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(lv, nullptr, FALSE);
}

bool CopyTextClipboard(HWND owner, const std::wstring &text) {
    if (!OpenClipboard(owner)) {
        return false;
    }
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hMem) {
        CloseClipboard();
        return false;
    }
    void *dst = GlobalLock(hMem);
    if (dst) {
        std::memcpy(dst, text.c_str(), bytes);
        GlobalUnlock(hMem);
        if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
            GlobalFree(hMem);
            CloseClipboard();
            return false;
        }
    } else {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }
    CloseClipboard();
    return true;
}

void ExportActivityLogFile(HWND dlg, const ActivityDlgState *st) {
    wchar_t filePath[MAX_PATH * 2] = L"SyncCrest-Activity-Log.txt";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = dlg;
    ofn.lpstrFilter = L"Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = filePath;
    ofn.nMaxFile = ARRAYSIZE(filePath);
    ofn.lpstrDefExt = L"txt";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) {
        return;
    }

    std::wstring content = BuildExportText(st);
    int utf8Len = WideCharToMultiByte(CP_UTF8, 0, content.c_str(), static_cast<int>(content.size()),
                                      nullptr, 0, nullptr, nullptr);
    std::string utf8;
    if (utf8Len > 0) {
        utf8.resize(static_cast<size_t>(utf8Len));
        WideCharToMultiByte(CP_UTF8, 0, content.c_str(), static_cast<int>(content.size()),
                            &utf8[0], utf8Len, nullptr, nullptr);
    }

    HANDLE hFile = CreateFileW(filePath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        MessageBoxW(dlg, L"Could not create the selected export file.", L"Export Activity Log",
                    MB_OK | MB_ICONERROR);
        return;
    }
    const BYTE bom[3] = {0xEF, 0xBB, 0xBF};
    DWORD w = 0;
    BOOL ok = WriteFile(hFile, bom, sizeof(bom), &w, nullptr);
    if (ok && !utf8.empty()) {
        ok = WriteFile(hFile, utf8.data(), static_cast<DWORD>(utf8.size()), &w, nullptr);
    }
    CloseHandle(hFile);

    if (ok) {
        MessageBoxW(dlg, L"Activity log exported successfully.", L"Export Activity Log",
                    MB_OK | MB_ICONINFORMATION);
    } else {
        MessageBoxW(dlg, L"Failed while writing the activity log file.", L"Export Activity Log",
                    MB_OK | MB_ICONERROR);
    }
}

void LayoutControls(HWND dlg, ActivityDlgState *st, int clientW, int clientH) {
    UINT d = st->dpi;
    int margin = S(14, d);
    int summaryH = S(20, d);
    int btnH = S(28, d);
    int gap = S(8, d);

    MoveWindow(GetDlgItem(dlg, IDC_LBL_ACT_SUMMARY), margin, margin,
               (std::max)(120, clientW - margin * 2), summaryH, TRUE);

    int listTop = margin + summaryH + S(8, d);
    int listH = (std::max)(S(100, d), clientH - listTop - btnH - margin * 2);

    HWND lv = GetDlgItem(dlg, IDC_LV_ACT);
    MoveWindow(lv, margin, listTop, (std::max)(120, clientW - margin * 2), listH, TRUE);

    int lvW = (std::max)(340, clientW - margin * 2 - GetSystemMetrics(SM_CXVSCROLL) - S(6, d));
    int wTime = S(84, d);
    int wTrig = S(122, d);
    int wDur = S(68, d);
    int wRes = S(212, d);
    int wDetail = (std::max)(140, lvW - wTime - wTrig - wDur - wRes);
    ListView_SetColumnWidth(lv, 0, wTime);
    ListView_SetColumnWidth(lv, 1, wTrig);
    ListView_SetColumnWidth(lv, 2, wDur);
    ListView_SetColumnWidth(lv, 3, wRes);
    ListView_SetColumnWidth(lv, 4, wDetail);

    int btnY = clientH - margin - btnH;
    int x = margin;
    int wRefresh = S(84, d);
    int wCopy = S(96, d);
    int wExport = S(104, d);
    int wClose = S(76, d);

    MoveWindow(GetDlgItem(dlg, IDC_BTN_ACT_REFRESH), x, btnY, wRefresh, btnH, TRUE);
    x += wRefresh + gap;
    MoveWindow(GetDlgItem(dlg, IDC_BTN_ACT_COPY), x, btnY, wCopy, btnH, TRUE);
    x += wCopy + gap;
    MoveWindow(GetDlgItem(dlg, IDC_BTN_ACT_EXPORT), x, btnY, wExport, btnH, TRUE);

    MoveWindow(GetDlgItem(dlg, IDC_BTN_ACT_CLOSE),
               (std::max)(x + wExport + gap, clientW - margin - wClose),
               btnY, wClose, btnH, TRUE);
}

LRESULT CALLBACK ActivityWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<ActivityDlgState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_CREATE: {
            auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
            st = reinterpret_cast<ActivityDlgState *>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            st->dpi = GetDpiForWindowCompat(hwnd);
            UINT d = st->dpi;
            HINSTANCE inst = GetModuleHandleW(nullptr);

            st->uiFont = CreateFontW(-MulDiv(9, static_cast<int>(d), 72), 0, 0, 0, FW_NORMAL,
                                     FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                     CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                     DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            HWND lbl = CreateWindowExW(0, L"STATIC", L"",
                                       WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                                       0, 0, 200, 20, hwnd,
                                       reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LBL_ACT_SUMMARY)),
                                       inst, nullptr);
            ApplyFont(lbl, st->uiFont);

            HWND lv = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT |
                                          LVS_SHOWSELALWAYS,
                                      0, 0, 200, 200, hwnd,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_LV_ACT)),
                                      inst, nullptr);
            ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
            ApplyFont(lv, st->uiFont);

            auto addCol = [&](int idx, LPCWSTR name, int width, int fmt = LVCFMT_LEFT) {
                LVCOLUMNW col{};
                col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
                col.fmt = fmt;
                col.cx = S(width, d);
                col.pszText = const_cast<LPWSTR>(name);
                ListView_InsertColumn(lv, idx, &col);
            };
            addCol(0, L"Time", 84);
            addCol(1, L"Trigger", 122);
            addCol(2, L"Duration", 68, LVCFMT_RIGHT);
            addCol(3, L"Result", 212);
            addCol(4, L"Details", 240);

            auto addBtn = [&](LPCWSTR text, int id, DWORD extra = 0) {
                HWND b = CreateWindowExW(0, L"BUTTON", text,
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON | extra,
                                         0, 0, 84, 28, hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                         inst, nullptr);
                ApplyFont(b, st->uiFont);
                return b;
            };
            addBtn(L"Refresh", IDC_BTN_ACT_REFRESH);
            addBtn(L"Copy All", IDC_BTN_ACT_COPY);
            addBtn(L"Export .txt...", IDC_BTN_ACT_EXPORT);
            HWND btnClose = addBtn(L"Close", IDC_BTN_ACT_CLOSE, BS_DEFPUSHBUTTON);

            RECT cr{};
            GetClientRect(hwnd, &cr);
            LayoutControls(hwnd, st, cr.right - cr.left, cr.bottom - cr.top);
            // Entries passed reversed temporarily inside entriesNewestFirst -> restore chronological
            std::vector<SyncActivityEntry> initialChron;
            initialChron.assign(st->entriesNewestFirst.rbegin(), st->entriesNewestFirst.rend());
            PopulateList(hwnd, st, initialChron);
            ApplyDialogDarkTheme(hwnd, st->theme);
            SetFocus(btnClose);
            return 0;
        }

        case DM_GETDEFID:
            return MAKELRESULT(IDC_BTN_ACT_CLOSE, DC_HASDEFID);

        case WM_ERASEBKGND:
            if (st && HandleThemeEraseBkgnd(hwnd, reinterpret_cast<HDC>(wParam), st->theme)) {
                return 1;
            }
            break;

        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN: {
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

        case WM_NOTIFY: {
            if (st) {
                LRESULT hdrRes = 0;
                if (HandleListViewHeaderCustomDraw(GetDlgItem(hwnd, IDC_LV_ACT), lParam, st->theme,
                                                   hdrRes)) {
                    return hdrRes;
                }
            }
            break;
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
                mmi->ptMinTrackSize.x = S(640, st->dpi);
                mmi->ptMinTrackSize.y = S(300, st->dpi);
            }
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_BTN_ACT_CLOSE || id == IDCANCEL) {
                DestroyWindow(hwnd);
                return 0;
            }
            if (!st) break;
            if (id == IDC_BTN_ACT_REFRESH && st->ownerWidget && IsWindow(st->ownerWidget)) {
                PostMessageW(st->ownerWidget, WM_APP_ACTIVITY_REFRESH, 0, 0);
                return 0;
            }
            if (id == IDC_BTN_ACT_COPY) {
                if (CopyTextClipboard(hwnd, BuildExportText(st))) {
                    SetDlgItemTextW(hwnd, IDC_LBL_ACT_SUMMARY,
                                    L"Copied activity log to clipboard.");
                } else {
                    MessageBoxW(hwnd, L"Could not copy activity log to the clipboard.",
                                L"Activity Log", MB_OK | MB_ICONWARNING);
                }
                return 0;
            }
            if (id == IDC_BTN_ACT_EXPORT) {
                ExportActivityLogFile(hwnd, st);
                return 0;
            }
            break;
        }

        case WM_DESTROY: {
            if (st && st->ownerWidget && IsWindow(st->ownerWidget)) {
                PostMessageW(st->ownerWidget, WM_APP_ACTIVITY_CLOSED, 0, 0);
            }
            return 0;
        }

        case WM_NCDESTROY: {
            if (st) {
                if (st->uiFont) DeleteObject(st->uiFont);
                delete st;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            return 0;
        }
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool RegisterActivityClass(HINSTANCE inst) {
    static bool registered = false;
    if (registered) return true;
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = ActivityWndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = ACTIVITY_WND_CLASS;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    registered = (RegisterClassExW(&wc) != 0);
    return registered;
}

}  // namespace

HWND OpenActivityLogDialog(HWND ownerWidget, const std::vector<SyncActivityEntry> &entries) {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    if (!RegisterActivityClass(inst)) {
        return nullptr;
    }

    auto *st = new ActivityDlgState();
    st->ownerWidget = ownerWidget;
    st->entriesNewestFirst.assign(entries.rbegin(), entries.rend());

    UINT dpi = GetDpiForWindowCompat(ownerWidget);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);

    int cw = S(780, dpi);
    int ch = S(380, dpi);
    RECT rc{0, 0, cw, ch};
    AdjustWindowRectEx(&rc, WS_OVERLAPPEDWINDOW, FALSE, 0);
    int ww = rc.right - rc.left;
    int wh = rc.bottom - rc.top;
    int x = work.left + ((work.right - work.left) - ww) / 2;
    int y = work.top + ((work.bottom - work.top) - wh) / 2;

    HWND dlg = CreateWindowExW(
        0, ACTIVITY_WND_CLASS,
        L"SyncCrest - Activity Log",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        x, y, ww, wh, nullptr, nullptr, inst, st);
    if (!dlg) {
        delete st;
        return nullptr;
    }
    SetForegroundWindow(dlg);
    return dlg;
}

void UpdateActivityLogDialog(HWND activityHwnd, const std::vector<SyncActivityEntry> &entries) {
    if (!activityHwnd || !IsWindow(activityHwnd)) {
        return;
    }
    auto *st = reinterpret_cast<ActivityDlgState *>(GetWindowLongPtrW(activityHwnd, GWLP_USERDATA));
    if (st) {
        PopulateList(activityHwnd, st, entries);
    }
}

}  // namespace synccrest
