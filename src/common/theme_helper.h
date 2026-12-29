#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <commctrl.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <wchar.h>

#include <algorithm>

#include "csc_helper.h"

namespace synccrest {

inline bool IsSystemAppsDarkTheme() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                        0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD val = 1;
    DWORD type = 0;
    DWORD size = sizeof(val);
    bool isDark = false;
    if (RegQueryValueExW(hKey, L"AppsUseLightTheme", nullptr, &type,
                         reinterpret_cast<LPBYTE>(&val), &size) == ERROR_SUCCESS &&
        type == REG_DWORD) {
        isDark = (val == 0);
    }
    RegCloseKey(hKey);
    return isDark;
}

namespace detail {

inline HMODULE GetUxThemeModule() {
    static HMODULE s_ux = LoadSystemLibrary(L"uxtheme.dll");
    return s_ux;
}

template <typename Fn>
inline Fn ResolveOrdinal(HMODULE mod, WORD ordinal) {
    if (!mod) return nullptr;
    FARPROC p = GetProcAddress(mod, MAKEINTRESOURCEA(ordinal));
    if (!p) return nullptr;
    Fn out = nullptr;
    std::memcpy(&out, &p, sizeof(out));
    return out;
}

}  // namespace detail

inline void RefreshDarkModeMenuThemes() {
    HMODULE ux = detail::GetUxThemeModule();
    if (!ux) return;

    // Ordinal 135: SetPreferredAppMode(AllowDark = 1)
    typedef int(WINAPI *PFN_SetPreferredAppMode)(int);
    auto fn135 = detail::ResolveOrdinal<PFN_SetPreferredAppMode>(ux, 135);
    if (fn135) {
        fn135(1);
    }

    // Ordinal 104: RefreshImmersiveColorPolicyState() — reloads cached policy after theme switch
    typedef void(WINAPI *PFN_RefreshImmersiveColorPolicyState)();
    auto fn104 = detail::ResolveOrdinal<PFN_RefreshImmersiveColorPolicyState>(ux, 104);
    if (fn104) {
        fn104();
    }

    // Ordinal 136: FlushMenuThemes()
    typedef void(WINAPI *PFN_FlushMenuThemes)();
    auto fn136 = detail::ResolveOrdinal<PFN_FlushMenuThemes>(ux, 136);
    if (fn136) {
        fn136();
    }
}

inline void InitDarkModeMenuSupport() {
    RefreshDarkModeMenuThemes();
}

inline void AllowDarkModeForWindowSafe(HWND hwnd, bool allow) {
    if (!hwnd) return;
    HMODULE ux = detail::GetUxThemeModule();
    if (!ux) return;
    typedef BOOL(WINAPI *PFN_AllowDarkModeForWindow)(HWND, BOOL);
    auto fn133 = detail::ResolveOrdinal<PFN_AllowDarkModeForWindow>(ux, 133);
    if (fn133) {
        fn133(hwnd, allow ? TRUE : FALSE);
    }
}

struct DialogTheme {
    bool dark = false;
    COLORREF bgColor = 0;
    COLORREF surfaceColor = 0;
    COLORREF headerBgColor = 0;
    COLORREF textColor = 0;
    COLORREF mutedTextColor = 0;
    HBRUSH bgBrush = nullptr;
    HBRUSH surfaceBrush = nullptr;
    HBRUSH headerBgBrush = nullptr;

    DialogTheme() = default;
    DialogTheme(const DialogTheme &) = delete;
    DialogTheme &operator=(const DialogTheme &) = delete;

    ~DialogTheme() { ReleaseBrushes(); }

    void ReleaseBrushes() {
        if (bgBrush) {
            DeleteObject(bgBrush);
            bgBrush = nullptr;
        }
        if (surfaceBrush) {
            DeleteObject(surfaceBrush);
            surfaceBrush = nullptr;
        }
        if (headerBgBrush) {
            DeleteObject(headerBgBrush);
            headerBgBrush = nullptr;
        }
    }
};

inline void UpdateDialogThemeResources(DialogTheme &theme) {
    theme.ReleaseBrushes();
    theme.dark = IsSystemAppsDarkTheme();

    if (theme.dark) {
        theme.bgColor = RGB(28, 32, 40);
        theme.surfaceColor = RGB(38, 43, 54);
        theme.headerBgColor = RGB(32, 37, 48);
        theme.textColor = RGB(241, 245, 249);
        theme.mutedTextColor = RGB(148, 163, 184);
    } else {
        theme.bgColor = GetSysColor(COLOR_BTNFACE);
        theme.surfaceColor = GetSysColor(COLOR_WINDOW);
        theme.headerBgColor = GetSysColor(COLOR_BTNFACE);
        theme.textColor = GetSysColor(COLOR_WINDOWTEXT);
        theme.mutedTextColor = GetSysColor(COLOR_GRAYTEXT);
    }

    theme.bgBrush = CreateSolidBrush(theme.bgColor);
    theme.surfaceBrush = CreateSolidBrush(theme.surfaceColor);
    theme.headerBgBrush = CreateSolidBrush(theme.headerBgColor);
}

inline LRESULT CALLBACK ListViewDarkHeaderSubclassProc(
    HWND lv, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData);

inline void ApplyControlDarkTheme(HWND child, const DialogTheme &theme) {
    if (!child || !IsWindow(child)) return;

    wchar_t cls[64]{};
    if (GetClassNameW(child, cls, ARRAYSIZE(cls)) <= 0) {
        return;
    }

    AllowDarkModeForWindowSafe(child, theme.dark);

    if (_wcsicmp(cls, L"Button") == 0) {
        LONG_PTR style = GetWindowLongPtrW(child, GWL_STYLE);
        LONG_PTR btype = style & BS_TYPEMASK;
        if (btype == BS_GROUPBOX || btype == BS_CHECKBOX || btype == BS_AUTOCHECKBOX ||
            btype == BS_3STATE || btype == BS_AUTO3STATE || btype == BS_RADIOBUTTON ||
            btype == BS_AUTORADIOBUTTON) {
            SetWindowTheme(child, theme.dark ? L"" : nullptr, theme.dark ? L"" : nullptr);
        } else {
            SetWindowTheme(child, theme.dark ? L"DarkMode_Explorer" : L"Explorer", nullptr);
        }
    } else if (_wcsicmp(cls, L"ComboBox") == 0) {
        SetWindowTheme(child, theme.dark ? L"DarkMode_CFD" : L"Explorer", nullptr);
        COMBOBOXINFO cbi{};
        cbi.cbSize = sizeof(cbi);
        if (GetComboBoxInfo(child, &cbi) && cbi.hwndList) {
            AllowDarkModeForWindowSafe(cbi.hwndList, theme.dark);
            SetWindowTheme(cbi.hwndList, theme.dark ? L"DarkMode_Explorer" : L"Explorer", nullptr);
        }
    } else if (_wcsicmp(cls, L"Edit") == 0) {
        SetWindowTheme(child, theme.dark ? L"DarkMode_CFD" : L"Explorer", nullptr);
    } else if (_wcsicmp(cls, L"SysListView32") == 0) {
        SetWindowTheme(child, theme.dark ? L"DarkMode_Explorer" : L"Explorer", nullptr);
        ListView_SetBkColor(child, theme.dark ? theme.surfaceColor : GetSysColor(COLOR_WINDOW));
        ListView_SetTextBkColor(child, theme.dark ? theme.surfaceColor : GetSysColor(COLOR_WINDOW));
        ListView_SetTextColor(child, theme.dark ? theme.textColor : GetSysColor(COLOR_WINDOWTEXT));
        SetWindowSubclass(child, ListViewDarkHeaderSubclassProc, 1,
                          reinterpret_cast<DWORD_PTR>(&theme));
        HWND hdr = ListView_GetHeader(child);
        if (hdr) {
            AllowDarkModeForWindowSafe(hdr, theme.dark);
            SetWindowTheme(hdr, theme.dark ? L"DarkMode_ItemsView" : L"ItemsView", nullptr);
            InvalidateRect(hdr, nullptr, TRUE);
        }
    } else if (_wcsicmp(cls, L"SysHeader32") == 0) {
        SetWindowTheme(child, theme.dark ? L"DarkMode_ItemsView" : L"ItemsView", nullptr);
    } else if (_wcsicmp(cls, L"msctls_updown32") == 0 ||
               _wcsicmp(cls, L"msctls_trackbar32") == 0) {
        SetWindowTheme(child, theme.dark ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    } else if (_wcsicmp(cls, L"msctls_progress32") == 0) {
        SetWindowTheme(child, L"Explorer", nullptr);
    }
}

inline void ApplyDialogDarkTheme(HWND hwnd, DialogTheme &theme) {
    if (!hwnd || !IsWindow(hwnd)) return;

    UpdateDialogThemeResources(theme);
    AllowDarkModeForWindowSafe(hwnd, theme.dark);

    BOOL useDark = theme.dark ? TRUE : FALSE;
    // Attribute 20: DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 20H1+ & Win11); 19 for earlier 1903/1909
    if (FAILED(DwmSetWindowAttribute(hwnd, 20, &useDark, sizeof(useDark)))) {
        DwmSetWindowAttribute(hwnd, 19, &useDark, sizeof(useDark));
    }

    EnumChildWindows(
        hwnd,
        [](HWND child, LPARAM lp) -> BOOL {
            ApplyControlDarkTheme(child, *reinterpret_cast<const DialogTheme *>(lp));
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&theme));

    RedrawWindow(hwnd, nullptr, nullptr,
                 RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
}

inline bool HandleThemeEraseBkgnd(HWND hwnd, HDC hdc, const DialogTheme &theme) {
    if (!theme.dark || !theme.bgBrush || !hdc) {
        return false;
    }
    RECT rc{};
    GetClientRect(hwnd, &rc);
    FillRect(hdc, &rc, theme.bgBrush);
    return true;
}

inline bool HandleThemeCtlColor(UINT msg, HDC hdc, HWND ctrl, const DialogTheme &theme,
                                  LRESULT &outResult) {
    if (!theme.dark || !hdc) {
        return false;
    }

    if (msg == WM_CTLCOLORSTATIC || msg == WM_CTLCOLORBTN) {
        bool enabled = !ctrl || IsWindowEnabled(ctrl) != FALSE;
        SetTextColor(hdc, enabled ? theme.textColor : theme.mutedTextColor);
        SetBkColor(hdc, theme.bgColor);
        outResult = reinterpret_cast<LRESULT>(theme.bgBrush);
        return true;
    }

    if (msg == WM_CTLCOLOREDIT || msg == WM_CTLCOLORLISTBOX) {
        SetTextColor(hdc, theme.textColor);
        SetBkColor(hdc, theme.surfaceColor);
        outResult = reinterpret_cast<LRESULT>(theme.surfaceBrush);
        return true;
    }

    return false;
}

inline bool HandleListViewHeaderCustomDraw(HWND listView, LPARAM lParam, const DialogTheme &theme,
                                           LRESULT &outResult) {
    if (!theme.dark || !listView || !lParam) {
        return false;
    }
    auto *nmhdr = reinterpret_cast<NMHDR *>(lParam);
    HWND hdr = ListView_GetHeader(listView);
    if (!hdr || nmhdr->hwndFrom != hdr || nmhdr->code != NM_CUSTOMDRAW) {
        return false;
    }

    auto *cd = reinterpret_cast<NMCUSTOMDRAW *>(lParam);
    if (cd->dwDrawStage == CDDS_PREPAINT) {
        if (theme.headerBgBrush && cd->hdc) {
            RECT hrc{};
            GetClientRect(hdr, &hrc);
            FillRect(cd->hdc, &hrc, theme.headerBgBrush);
            HBRUSH lineBr = CreateSolidBrush(RGB(55, 65, 81));
            if (lineBr) {
                RECT bot{hrc.left, (std::max)(hrc.top, hrc.bottom - 1), hrc.right, hrc.bottom};
                FillRect(cd->hdc, &bot, lineBr);
                DeleteObject(lineBr);
            }
        }
        outResult = CDRF_NOTIFYITEMDRAW;
        return true;
    }
    if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
        SetTextColor(cd->hdc, theme.textColor);
        SetBkColor(cd->hdc, theme.headerBgColor);
        if (theme.headerBgBrush) {
            FillRect(cd->hdc, &cd->rc, theme.headerBgBrush);
        }
        HBRUSH divBr = CreateSolidBrush(RGB(55, 65, 81));
        if (divBr) {
            RECT rightSep{(std::max)(cd->rc.left, cd->rc.right - 1), cd->rc.top + 3,
                          cd->rc.right, (std::max)(cd->rc.top + 3, cd->rc.bottom - 3)};
            RECT botSep{cd->rc.left, (std::max)(cd->rc.top, cd->rc.bottom - 1),
                        cd->rc.right, cd->rc.bottom};
            FillRect(cd->hdc, &rightSep, divBr);
            FillRect(cd->hdc, &botSep, divBr);
            DeleteObject(divBr);
        }
        HFONT hdrFont = reinterpret_cast<HFONT>(SendMessageW(hdr, WM_GETFONT, 0, 0));
        HGDIOBJ oldFont = hdrFont ? SelectObject(cd->hdc, hdrFont) : nullptr;
        wchar_t text[128]{};
        HDITEMW hdi{};
        hdi.mask = HDI_TEXT | HDI_FORMAT;
        hdi.pszText = text;
        hdi.cchTextMax = ARRAYSIZE(text);
        if (Header_GetItem(hdr, static_cast<int>(cd->dwItemSpec), &hdi)) {
            RECT tr = cd->rc;
            tr.left += 6;
            tr.right -= 6;
            SetBkMode(cd->hdc, TRANSPARENT);
            UINT align = ((hdi.fmt & HDF_RIGHT) != 0) ? DT_RIGHT : DT_LEFT;
            DrawTextW(cd->hdc, text, -1, &tr, align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
        if (oldFont) {
            SelectObject(cd->hdc, oldFont);
        }
        outResult = CDRF_SKIPDEFAULT;
        return true;
    }
    return false;
}

inline LRESULT CALLBACK ListViewDarkHeaderSubclassProc(
    HWND lv, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData) {
    if (msg == WM_NOTIFY && dwRefData) {
        const auto *theme = reinterpret_cast<const DialogTheme *>(dwRefData);
        LRESULT res = 0;
        if (HandleListViewHeaderCustomDraw(lv, lParam, *theme, res)) {
            return res;
        }
    } else if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(lv, ListViewDarkHeaderSubclassProc, uIdSubclass);
    }
    return DefSubclassProc(lv, msg, wParam, lParam);
}

}  // namespace synccrest
