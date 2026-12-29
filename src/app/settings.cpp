#include "settings.h"

#include <windows.h>
#include <knownfolders.h>
#include <shlobj.h>
#include <wincrypt.h>

#include <algorithm>
#include <fstream>
#include <sstream>

#include "../common/app_info.h"
#include "../core/json_lite.h"

namespace synccrest {

namespace {

constexpr wchar_t REG_PERSONALIZE_KEY[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";

int ClampInt(int v, int lo, int hi) {
    return (std::max)(lo, (std::min)(hi, v));
}

std::string WideToUtf8(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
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

std::wstring ProtectTokenDpapi(const std::wstring &plain, bool machineScope) {
    if (plain.empty()) return L"";
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(plain.size() * sizeof(wchar_t));
    in.pbData = reinterpret_cast<BYTE *>(const_cast<wchar_t *>(plain.data()));
    DATA_BLOB out{};
    DWORD flags = CRYPTPROTECT_UI_FORBIDDEN | (machineScope ? CRYPTPROTECT_LOCAL_MACHINE : 0u);
    if (!CryptProtectData(&in, L"SyncCrestToken", nullptr, nullptr, nullptr,
                          flags, &out)) {
        return L"";
    }
    static const char kHex[] = "0123456789abcdef";
    std::wstring res = L"dpapi:";
    res.reserve(6 + out.cbData * 2);
    for (DWORD i = 0; i < out.cbData; ++i) {
        res.push_back(static_cast<wchar_t>(kHex[(out.pbData[i] >> 4) & 0xF]));
        res.push_back(static_cast<wchar_t>(kHex[out.pbData[i] & 0xF]));
    }
    LocalFree(out.pbData);
    return res;
}

std::wstring UnprotectTokenDpapi(const std::wstring &stored) {
    if (stored.rfind(L"dpapi:", 0) != 0) {
        return stored;
    }
    std::wstring hex = stored.substr(6);
    if (hex.empty() || (hex.size() % 2) != 0) return L"";
    std::vector<BYTE> raw;
    raw.reserve(hex.size() / 2);
    auto nib = [](wchar_t c) -> int {
        if (c >= L'0' && c <= L'9') return c - L'0';
        if (c >= L'a' && c <= L'f') return 10 + (c - L'a');
        if (c >= L'A' && c <= L'F') return 10 + (c - L'A');
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]);
        int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return L"";
        raw.push_back(static_cast<BYTE>((hi << 4) | lo));
    }
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(raw.size());
    in.pbData = raw.data();
    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return L"";
    }
    std::wstring plain(reinterpret_cast<const wchar_t *>(out.pbData),
                       out.cbData / sizeof(wchar_t));
    LocalFree(out.pbData);
    return plain;
}

void ReadAdminFromKey(HKEY root, LPCWSTR subkey, AdminSettings &a, REGSAM extraFlags = 0) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | extraFlags, &hKey) != ERROR_SUCCESS) {
        return;
    }
    ReadDword(hKey, L"OperatingMode", a.operatingMode);
    ReadBool(hKey, L"ServerHeadless", a.serverHeadless);
    ReadString(hKey, L"ServerHost", a.serverHost);
    ReadDword(hKey, L"ServerPort", a.serverPort);
    ReadString(hKey, L"ServerTlsFingerprint", a.serverTlsFingerprint);
    ReadDword(hKey, L"ServerAuthMode", a.serverAuthMode);
    std::wstring rawTok;
    if (ReadString(hKey, L"ServerAuthToken", rawTok)) {
        a.serverAuthToken = UnprotectTokenDpapi(rawTok);
    }
    ReadDword(hKey, L"TunnelTuningMode", a.tunnelTuningMode);
    ReadDword(hKey, L"ManualChunkSizeKb", a.manualChunkSizeKb);
    ReadDword(hKey, L"ManualMaxStreams", a.manualMaxStreams);
    ReadBool(hKey, L"CompressionEnabled", a.compressionEnabled);
    ReadDword(hKey, L"BandwidthLimitMbps", a.bandwidthLimitMbps);
    ReadBool(hKey, L"TurnBuckleEnabled", a.turnBuckleEnabled);
    ReadString(hKey, L"TurnBucklePipeName", a.turnBucklePipeName);
    ReadBool(hKey, L"CscDisabledBySyncCrest", a.cscDisabledBySyncCrest);
    RegCloseKey(hKey);
}

void ReadUserServerOverridesFromKey(HKEY root, LPCWSTR subkey, AdminSettings &a) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }
    std::wstring host;
    if (ReadString(hKey, L"ServerHost", host) && !host.empty()) {
        a.serverHost = host;
    }
    ReadDword(hKey, L"ServerPort", a.serverPort);
    std::wstring fp;
    if (ReadString(hKey, L"ServerTlsFingerprint", fp) && !fp.empty()) {
        a.serverTlsFingerprint = fp;
    }
    std::wstring rawTok;
    if (ReadString(hKey, L"ServerAuthToken", rawTok) && !rawTok.empty()) {
        std::wstring dec = UnprotectTokenDpapi(rawTok);
        if (!dec.empty()) {
            a.serverAuthToken = dec;
        }
    }
    RegCloseKey(hKey);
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

    ReadBool(hKey, L"UserStartupEnabled", s.userStartupEnabled);
    ReadString(hKey, L"EnhancedRootPath", s.enhancedRootPath);
    ReadBool(hKey, L"TurnBuckleUserEnabled", s.turnBuckleUserEnabled);

    RegCloseKey(hKey);
}

}  // namespace

void AdminSettings::Clamp() {
    operatingMode = ClampInt(operatingMode, MODE_CSC, MODE_SERVER);
    serverPort = ClampInt(serverPort, 1, 65535);
    serverAuthMode = ClampInt(serverAuthMode, AUTH_SSPI, AUTH_BOTH);
    tunnelTuningMode = ClampInt(tunnelTuningMode, 0, 1);
    manualChunkSizeKb = static_cast<int>(core::ClampChunkSizeKb(static_cast<uint32_t>(
        (std::max)(64, manualChunkSizeKb))));
    manualMaxStreams = static_cast<int>(core::ClampStreams(static_cast<uint32_t>(
        (std::max)(1, manualMaxStreams))));
    bandwidthLimitMbps = ClampInt(bandwidthLimitMbps, 0, 10000);
    if (turnBucklePipeName.empty()) {
        turnBucklePipeName = core::kTurnBuckleDefaultPipeW;
    }
}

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
    if (enhancedRootPath.empty()) {
        enhancedRootPath = GetDefaultEnhancedRootPath();
    }
    admin.Clamp();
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

std::wstring GetDefaultEnhancedRootPath() {
    PWSTR profile = nullptr;
    std::wstring base = L"C:\\Users\\Default";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile, 0, nullptr, &profile)) && profile) {
        base = profile;
        CoTaskMemFree(profile);
    }
    return base + L"\\SyncCrest";
}

std::wstring GetUserSyncPairsJsonPath() {
    PWSTR localApp = nullptr;
    std::wstring base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localApp)) && localApp) {
        base = localApp;
        CoTaskMemFree(localApp);
    }
    if (base.empty()) return L"";
    return base + L"\\SyncCrest\\sync_pairs.json";
}

std::vector<SyncFolderPair> LoadUserFolderPairs() {
    std::vector<SyncFolderPair> pairs;
    std::wstring path = GetUserSyncPairsJsonPath();
    if (path.empty()) return pairs;

    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return pairs;
    DWORD size = GetFileSize(h, nullptr);
    if (size == INVALID_FILE_SIZE || size == 0 || size > 4u * 1024u * 1024u) {
        CloseHandle(h);
        return pairs;
    }
    std::string raw(size, '\0');
    DWORD readBytes = 0;
    bool ok = ReadFile(h, &raw[0], size, &readBytes, nullptr) != FALSE;
    CloseHandle(h);
    if (!ok) return pairs;
    raw.resize(readBytes);

    core::JsonValue root;
    if (!core::ParseJson(raw, root) || !root.IsObject()) return pairs;
    const core::JsonValue *arr = root.Get("pairs");
    if (!arr || !arr->IsArray()) return pairs;

    for (const auto &item : arr->arrayVal) {
        if (!item.IsObject()) continue;
        SyncFolderPair p;
        p.id = Utf8ToWide(item.GetString("id"));
        p.label = Utf8ToWide(item.GetString("label"));
        p.knownFolderId = Utf8ToWide(item.GetString("known_folder_id"));
        p.remoteShareId = Utf8ToWide(item.GetString("remote_share_id"));
        p.remoteSubpath = Utf8ToWide(item.GetString("remote_subpath"));
        p.localPath = Utf8ToWide(item.GetString("local_path"));
        p.hydrationPolicy = static_cast<int>(item.GetInt("hydration_policy", HYDRATE_KEEP_LOCAL));
        p.enabled = item.GetBool("enabled", true);
        if (!p.localPath.empty()) {
            pairs.push_back(std::move(p));
        }
    }
    return pairs;
}

bool SaveUserFolderPairs(const std::vector<SyncFolderPair> &pairs) {
    std::wstring path = GetUserSyncPairsJsonPath();
    if (path.empty()) return false;
    size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        CreateDirectoryW(path.substr(0, slash).c_str(), nullptr);
    }

    core::JsonValue root = core::JsonValue::MakeObject();
    core::JsonValue arr = core::JsonValue::MakeArray();
    for (const auto &p : pairs) {
        core::JsonValue item = core::JsonValue::MakeObject();
        item["id"] = WideToUtf8(p.id);
        item["label"] = WideToUtf8(p.label);
        item["known_folder_id"] = WideToUtf8(p.knownFolderId);
        item["remote_share_id"] = WideToUtf8(p.remoteShareId);
        item["remote_subpath"] = WideToUtf8(p.remoteSubpath);
        item["local_path"] = WideToUtf8(p.localPath);
        item["hydration_policy"] = p.hydrationPolicy;
        item["enabled"] = p.enabled;
        arr.arrayVal.push_back(std::move(item));
    }
    root["pairs"] = std::move(arr);
    std::string text = core::SerializeJson(root, true);

    std::wstring tmpPath = path + L".tmp";
    HANDLE h = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    CloseHandle(h);
    if (!ok || written != static_cast<DWORD>(text.size())) {
        DeleteFileW(tmpPath.c_str());
        return false;
    }
    return MoveFileExW(tmpPath.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
}

constexpr wchar_t REG_STARTUP_APPROVED_RUN[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";

bool IsUserStartupEnabled() {
    HKEY hApp = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_STARTUP_APPROVED_RUN, 0, KEY_READ, &hApp) ==
        ERROR_SUCCESS) {
        BYTE data[12]{};
        DWORD type = 0;
        DWORD sz = sizeof(data);
        if (RegQueryValueExW(hApp, REG_RUN_VALUE, nullptr, &type, data, &sz) == ERROR_SUCCESS &&
            type == REG_BINARY && sz >= 1) {
            RegCloseKey(hApp);
            // Windows Task Manager convention: odd byte (0x03) = disabled, even byte (0x02) = enabled.
            return (data[0] & 0x01u) == 0u;
        }
        RegCloseKey(hApp);
    }

    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_RUN_KEY, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        std::wstring val;
        bool exists = ReadString(hKey, REG_RUN_VALUE, val) && !val.empty();
        RegCloseKey(hKey);
        if (exists) return true;
    }

    HKEY hPref = nullptr;
    bool pref = true;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_SETTINGS_KEY, 0, KEY_READ, &hPref) == ERROR_SUCCESS) {
        ReadBool(hPref, L"UserStartupEnabled", pref);
        RegCloseKey(hPref);
    }
    return pref;
}

bool SetUserStartupEnabled(bool enabled, const std::wstring & /*exePathWithArgs*/) {
    // Update Windows' native per-user StartupApproved\Run override so disabling
    // works even when SyncCrest is registered machine-wide in HKLM\...\Run.
    HKEY hApp = nullptr;
    bool ok = false;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, REG_STARTUP_APPROVED_RUN, 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &hApp, nullptr) ==
        ERROR_SUCCESS) {
        BYTE val[12]{};
        val[0] = enabled ? 0x02u : 0x03u;
        ok = (RegSetValueExW(hApp, REG_RUN_VALUE, 0, REG_BINARY, val, sizeof(val)) == ERROR_SUCCESS);
        RegCloseKey(hApp);
    }

    HKEY hPref = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, REG_SETTINGS_KEY, 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hPref, nullptr) ==
        ERROR_SUCCESS) {
        WriteBool(hPref, L"UserStartupEnabled", enabled);
        RegCloseKey(hPref);
    }
    return ok;
}

AdminSettings LoadAdminSettings() {
    AdminSettings a;
    ReadAdminFromKey(HKEY_LOCAL_MACHINE, REG_SETTINGS_KEY, a, KEY_WOW64_64KEY);
    ReadUserServerOverridesFromKey(HKEY_CURRENT_USER, REG_SETTINGS_KEY, a);
    ReadAdminFromKey(HKEY_LOCAL_MACHINE, REG_POLICY_KEY, a, KEY_WOW64_64KEY);
    a.Clamp();
    return a;
}

bool SaveUserServerOverride(const std::wstring &host, int port,
                            const std::wstring &tlsFingerprint,
                            const std::wstring &authToken) {
    HKEY hKey = nullptr;
    DWORD disp = 0;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, REG_SETTINGS_KEY, 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, &disp) != ERROR_SUCCESS) {
        return false;
    }
    WriteString(hKey, L"ServerHost", host);
    WriteDword(hKey, L"ServerPort", ClampInt(port, 1, 65535));
    if (!tlsFingerprint.empty()) {
        WriteString(hKey, L"ServerTlsFingerprint", tlsFingerprint);
    }
    if (!authToken.empty()) {
        std::wstring protectedTok = ProtectTokenDpapi(authToken, false);
        if (!protectedTok.empty()) {
            WriteString(hKey, L"ServerAuthToken", protectedTok);
        }
    }
    RegCloseKey(hKey);
    return true;
}

bool SaveAdminSettings(const AdminSettings &input) {
    AdminSettings a = input;
    a.Clamp();

    HKEY hKey = nullptr;
    DWORD disp = 0;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_SETTINGS_KEY, 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_WRITE | KEY_WOW64_64KEY,
                        nullptr, &hKey, &disp) != ERROR_SUCCESS) {
        return false;
    }

    WriteDword(hKey, L"OperatingMode", a.operatingMode);
    WriteBool(hKey, L"ServerHeadless", a.serverHeadless);
    WriteString(hKey, L"ServerHost", a.serverHost);
    WriteDword(hKey, L"ServerPort", a.serverPort);
    WriteString(hKey, L"ServerTlsFingerprint", a.serverTlsFingerprint);
    WriteDword(hKey, L"ServerAuthMode", a.serverAuthMode);
    WriteString(hKey, L"ServerAuthToken", ProtectTokenDpapi(a.serverAuthToken, true));
    WriteDword(hKey, L"TunnelTuningMode", a.tunnelTuningMode);
    WriteDword(hKey, L"ManualChunkSizeKb", a.manualChunkSizeKb);
    WriteDword(hKey, L"ManualMaxStreams", a.manualMaxStreams);
    WriteBool(hKey, L"CompressionEnabled", a.compressionEnabled);
    WriteDword(hKey, L"BandwidthLimitMbps", a.bandwidthLimitMbps);
    WriteBool(hKey, L"TurnBuckleEnabled", a.turnBuckleEnabled);
    WriteString(hKey, L"TurnBucklePipeName", a.turnBucklePipeName);
    WriteBool(hKey, L"CscDisabledBySyncCrest", a.cscDisabledBySyncCrest);

    RegCloseKey(hKey);
    return true;
}

AppSettings LoadSettings() {
    AppSettings s;
    s.admin = LoadAdminSettings();
    // Layer order: HKLM installer/IT defaults -> HKCU user prefs -> GPO Policy keys
    ReadSettingsFromKey(HKEY_LOCAL_MACHINE, REG_SETTINGS_KEY, s, KEY_WOW64_64KEY);
    ReadSettingsFromKey(HKEY_CURRENT_USER, REG_SETTINGS_KEY, s);
    ReadSettingsFromKey(HKEY_LOCAL_MACHINE, REG_POLICY_KEY, s, KEY_WOW64_64KEY);
    ReadSettingsFromKey(HKEY_CURRENT_USER, REG_POLICY_KEY, s);
    s.folderPairs = LoadUserFolderPairs();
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

    WriteBool(hKey, L"UserStartupEnabled", s.userStartupEnabled);
    WriteString(hKey, L"EnhancedRootPath", s.enhancedRootPath);
    WriteBool(hKey, L"TurnBuckleUserEnabled", s.turnBuckleUserEnabled);

    RegCloseKey(hKey);
    return true;
}

const wchar_t *OperatingModeLabel(int mode) {
    switch (mode) {
        case MODE_ENHANCED: return L"Enhanced Client (SyncCrest Server)";
        case MODE_SERVER: return L"SyncCrest Server";
        default: return L"Standard Client (Offline Files / CSC)";
    }
}

std::wstring GetModeSwitchExeArgs() {
    wchar_t exeBuf[MAX_PATH * 2]{};
    DWORD len = GetModuleFileNameW(nullptr, exeBuf, ARRAYSIZE(exeBuf));
    return L"\"" + std::wstring(exeBuf, len) + L"\"";
}

}  // namespace synccrest
