#include "settings.h"

#include <windows.h>
#include <algorithm>

#include "../common/app_info.h"

namespace synccrest {

namespace {

constexpr wchar_t REG_PERSONALIZE_KEY[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";

int ClampInt(int v, int lo, int hi) {
    return (std::max)(lo, (std::min)(hi, v));
}

bool ReadDword(HKEY hKey, LPCWSTR name, int &outVal) {
    DWORD type = 0;
    DWORD data = 0;
    DWORD size = sizeof(data);
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&data), &size) ==
            ERROR_SUCCESS &&
        type == REG_DWORD) {
        outVal = static_cast<int>(data);
        return true;
    }
    return false;
}

bool ReadBool(HKEY hKey, LPCWSTR name, bool &outVal) {
    int tmp = 0;
    if (ReadDword(hKey, name, tmp)) {
        outVal = (tmp != 0);
        return true;
    }
    return false;
}

bool ReadString(HKEY hKey, LPCWSTR name, std::wstring &outVal) {
    DWORD type = 0;
    DWORD size = 0;
    if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || size < sizeof(wchar_t)) {
        return false;
    }
    std::wstring buf(size / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&buf[0]), &size) ==
        ERROR_SUCCESS) {
        size_t nul = buf.find(L'\0');
        if (nul != std::wstring::npos) {
            buf.resize(nul);
        }
        outVal = buf;
        return true;
    }
    return false;
}

void ReadSettingsFromKey(HKEY root, LPCWSTR subkey, AppSettings &s, REGSAM extraFlags = 0) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | extraFlags, &hKey) != ERROR_SUCCESS) {
        return;
    }

    ReadDword(hKey, L"DisplayMode", s.displayMode);
    bool gotSavedPos = ReadBool(hKey, L"HasSavedPos", s.hasSavedPos);
    ReadDword(hKey, L"PosX", s.posX);
    ReadDword(hKey, L"PosY", s.posY);
    bool gotAnchor = ReadBool(hKey, L"HasAnchor", s.hasAnchor);
    if (gotSavedPos && s.hasSavedPos && !gotAnchor) {
        s.hasAnchor = false;
    }
    ReadBool(hKey, L"AnchorRight", s.anchorRight);
    ReadBool(hKey, L"AnchorBottom", s.anchorBottom);
    ReadDword(hKey, L"AnchorOffsetX", s.anchorOffsetX);
    ReadDword(hKey, L"AnchorOffsetY", s.anchorOffsetY);
    ReadBool(hKey, L"LockPosition", s.lockPosition);

    ReadDword(hKey, L"BgStyle", s.bgStyle);
    ReadDword(hKey, L"BgOpacity", s.bgOpacity);
    ReadDword(hKey, L"CornerRadius", s.cornerRadius);
    ReadDword(hKey, L"ScalePercent", s.scalePercent);
    ReadDword(hKey, L"ArcThickness", s.arcThickness);
    ReadDword(hKey, L"TextColorMode", s.textColorMode);
    ReadBool(hKey, L"TextShadow", s.textShadow);
    ReadBool(hKey, L"ShowLabel", s.showLabel);
    ReadBool(hKey, L"ShowCount", s.showCount);
    ReadBool(hKey, L"ShowTransferSpeed", s.showTransferSpeed);
    ReadBool(hKey, L"ShowTransferEta", s.showTransferEta);

    ReadString(hKey, L"MonitoredPath", s.monitoredPath);
    ReadDword(hKey, L"PollSeconds", s.pollSeconds);
    ReadBool(hKey, L"SyncOnStartup", s.syncOnStartup);
    ReadBool(hKey, L"SyncOnReconnect", s.syncOnReconnect);
    ReadBool(hKey, L"InstantUploadOnEdit", s.instantUploadOnEdit);
    ReadDword(hKey, L"UploadDebounceSeconds", s.uploadDebounceSeconds);
    ReadBool(hKey, L"UseSyncCenterForManualSync", s.useSyncCenterForManualSync);
    ReadDword(hKey, L"ConflictPolicy", s.conflictPolicy);
    ReadBool(hKey, L"ShutdownGuard", s.shutdownGuard);
    ReadBool(hKey, L"ShowNotifications", s.showNotifications);

    RegCloseKey(hKey);
}

void WriteDword(HKEY hKey, LPCWSTR name, int val) {
    DWORD d = static_cast<DWORD>(val);
    RegSetValueExW(hKey, name, 0, REG_DWORD, reinterpret_cast<const BYTE *>(&d), sizeof(d));
}

void WriteBool(HKEY hKey, LPCWSTR name, bool val) {
    WriteDword(hKey, name, val ? 1 : 0);
}

void WriteString(HKEY hKey, LPCWSTR name, const std::wstring &val) {
    DWORD bytes = static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t));
    RegSetValueExW(hKey, name, 0, REG_SZ, reinterpret_cast<const BYTE *>(val.c_str()), bytes);
}

}  // namespace

void AppSettings::Clamp() {
    displayMode = ClampInt(displayMode, DISPLAY_BOTH, DISPLAY_TRAY);
    anchorOffsetX = ClampInt(anchorOffsetX, -2000, 10000);
    anchorOffsetY = ClampInt(anchorOffsetY, -2000, 10000);
    bgStyle = ClampInt(bgStyle, BG_AUTO, BG_LIGHT);
    bgOpacity = ClampInt(bgOpacity, 0, 100);
    cornerRadius = ClampInt(cornerRadius, 0, 32);
    scalePercent = ClampInt(scalePercent, 50, 250);
    arcThickness = ClampInt(arcThickness, 6, 18);
    textColorMode = ClampInt(textColorMode, TEXT_AUTO, TEXT_BLACK);
    pollSeconds = ClampInt(pollSeconds, 2, 60);
    uploadDebounceSeconds = ClampInt(uploadDebounceSeconds, 1, 30);
    conflictPolicy = ClampInt(conflictPolicy, CONFLICT_LOG, CONFLICT_KEEP_ALL);
}

bool IsSystemLightTheme() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_PERSONALIZE_KEY, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    int val = 0;
    bool ok = ReadDword(hKey, L"AppsUseLightTheme", val);
    if (!ok) {
        ok = ReadDword(hKey, L"SystemUsesLightTheme", val);
    }
    RegCloseKey(hKey);
    return ok ? (val != 0) : false;
}

bool IsTaskbarLightTheme() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_PERSONALIZE_KEY, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    int val = 0;
    bool ok = ReadDword(hKey, L"SystemUsesLightTheme", val);
    if (!ok) {
        ok = ReadDword(hKey, L"AppsUseLightTheme", val);
    }
    RegCloseKey(hKey);
    return ok ? (val != 0) : false;
}

int ResolveEffectiveBgStyle(int bgStyle) {
    if (bgStyle == BG_AUTO) {
        return IsSystemLightTheme() ? BG_LIGHT : BG_DARK;
    }
    return ClampInt(bgStyle, BG_NONE, BG_LIGHT);
}

AppSettings LoadSettings() {
    AppSettings s;
    // Layer order: HKLM installer/IT defaults -> HKCU user prefs -> GPO Policy keys
    ReadSettingsFromKey(HKEY_LOCAL_MACHINE, REG_SETTINGS_KEY, s, KEY_WOW64_64KEY);
    ReadSettingsFromKey(HKEY_CURRENT_USER, REG_SETTINGS_KEY, s);
    ReadSettingsFromKey(HKEY_LOCAL_MACHINE, REG_POLICY_KEY, s, KEY_WOW64_64KEY);
    ReadSettingsFromKey(HKEY_CURRENT_USER, REG_POLICY_KEY, s);
    s.Clamp();
    return s;
}

bool SaveSettings(const AppSettings &input) {
    AppSettings s = input;
    s.Clamp();

    HKEY hKey = nullptr;
    DWORD disp = 0;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, REG_SETTINGS_KEY, 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, &disp) != ERROR_SUCCESS) {
        return false;
    }

    WriteDword(hKey, L"DisplayMode", s.displayMode);
    WriteBool(hKey, L"HasSavedPos", s.hasSavedPos);
    WriteDword(hKey, L"PosX", s.posX);
    WriteDword(hKey, L"PosY", s.posY);
    WriteBool(hKey, L"HasAnchor", s.hasAnchor);
    WriteBool(hKey, L"AnchorRight", s.anchorRight);
    WriteBool(hKey, L"AnchorBottom", s.anchorBottom);
    WriteDword(hKey, L"AnchorOffsetX", s.anchorOffsetX);
    WriteDword(hKey, L"AnchorOffsetY", s.anchorOffsetY);
    WriteBool(hKey, L"LockPosition", s.lockPosition);

    WriteDword(hKey, L"BgStyle", s.bgStyle);
    WriteDword(hKey, L"BgOpacity", s.bgOpacity);
    WriteDword(hKey, L"CornerRadius", s.cornerRadius);
    WriteDword(hKey, L"ScalePercent", s.scalePercent);
    WriteDword(hKey, L"ArcThickness", s.arcThickness);
    WriteDword(hKey, L"TextColorMode", s.textColorMode);
    WriteBool(hKey, L"TextShadow", s.textShadow);
    WriteBool(hKey, L"ShowLabel", s.showLabel);
    WriteBool(hKey, L"ShowCount", s.showCount);
    WriteBool(hKey, L"ShowTransferSpeed", s.showTransferSpeed);
    WriteBool(hKey, L"ShowTransferEta", s.showTransferEta);

    WriteString(hKey, L"MonitoredPath", s.monitoredPath);
    WriteDword(hKey, L"PollSeconds", s.pollSeconds);
    WriteBool(hKey, L"SyncOnStartup", s.syncOnStartup);
    WriteBool(hKey, L"SyncOnReconnect", s.syncOnReconnect);
    WriteBool(hKey, L"InstantUploadOnEdit", s.instantUploadOnEdit);
    WriteDword(hKey, L"UploadDebounceSeconds", s.uploadDebounceSeconds);
    WriteBool(hKey, L"UseSyncCenterForManualSync", s.useSyncCenterForManualSync);
    WriteDword(hKey, L"ConflictPolicy", s.conflictPolicy);
    WriteBool(hKey, L"ShutdownGuard", s.shutdownGuard);
    WriteBool(hKey, L"ShowNotifications", s.showNotifications);

    RegCloseKey(hKey);
    return true;
}

}  // namespace synccrest
