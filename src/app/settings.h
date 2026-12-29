#pragma once

#include <string>
#include <vector>

#include "../core/tunnel_tuner.h"
#include "../core/turnbuckle_protocol.h"

namespace synccrest {

enum OperatingMode : int {
    MODE_CSC = 0,       // Standard Client (Windows Offline Files / CSC — default)
    MODE_ENHANCED = 1,  // Enhanced Client (CfApi placeholders + SyncCrest Server)
    MODE_SERVER = 2     // SyncCrest Server (always-on indexer + streaming TLS server)
};

enum HydrationPolicy : int {
    HYDRATE_KEEP_LOCAL = 0,
    HYDRATE_ON_DEMAND = 1
};

enum ServerAuthMode : int {
    AUTH_SSPI = 0,
    AUTH_TOKEN = 1,
    AUTH_BOTH = 2
};

enum DisplayMode : int {
    DISPLAY_BOTH = 0,
    DISPLAY_DESKTOP = 1,
    DISPLAY_TRAY = 2
};

enum BgStyle : int {
    BG_AUTO = 0,
    BG_NONE = 1,
    BG_DARK = 2,
    BG_LIGHT = 3
};

enum TextColorMode : int {
    TEXT_AUTO = 0,
    TEXT_WHITE = 1,
    TEXT_BLACK = 2
};

enum ConflictPolicy : int {
    CONFLICT_LOG = 0,
    CONFLICT_KEEP_LATEST = 1,
    CONFLICT_KEEP_LOCAL = 2,
    CONFLICT_KEEP_REMOTE = 3,
    CONFLICT_KEEP_ALL = 4
};

struct SyncFolderPair {
    std::wstring id;
    std::wstring label;
    std::wstring knownFolderId;   // Optional: "Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos"
    std::wstring remoteShareId;
    std::wstring remoteSubpath;
    std::wstring localPath;
    int hydrationPolicy = HYDRATE_KEEP_LOCAL;
    bool enabled = true;
};

struct AdminSettings {
    int operatingMode = MODE_CSC;
    bool serverHeadless = false;

    // Enhanced Client server connection & auth
    std::wstring serverHost;
    int serverPort = 9443;
    std::wstring serverTlsFingerprint;
    int serverAuthMode = AUTH_BOTH;
    std::wstring serverAuthToken;  // Stored DPAPI-encrypted in HKLM when possible

    // Adaptive Tunnel Tuning & Compression
    int tunnelTuningMode = static_cast<int>(core::TunnelTuningMode::Auto);
    int manualChunkSizeKb = 1024;  // 64..8192
    int manualMaxStreams = 6;      // 1..16
    bool compressionEnabled = true;
    int bandwidthLimitMbps = 0;    // 0 = unlimited

    // TurnBuckle VPN/zTNA IPC integration
    bool turnBuckleEnabled = true;
    std::wstring turnBucklePipeName = core::kTurnBuckleDefaultPipeW;

    // Rollback tracking
    bool cscDisabledBySyncCrest = false;

    void Clamp();
};

struct AppSettings {
    // Placement, visibility & edge-relative corner anchor
    int displayMode = DISPLAY_BOTH;  // 0=Both, 1=Desktop Only, 2=Tray Only
    bool hasSavedPos = false;
    int posX = 40;
    int posY = 40;
    bool hasAnchor = true;
    bool anchorRight = true;
    bool anchorBottom = false;
    int anchorOffsetX = 36;
    int anchorOffsetY = 28;
    bool lockPosition = false;

    // Visual appearance
    int bgStyle = BG_AUTO;         // 0=Follow System, 1=None, 2=Dark, 3=Light
    int bgOpacity = 62;            // 0..100
    int cornerRadius = 16;         // 0..32 logical px
    int scalePercent = 100;        // 50..250
    int arcThickness = 10;         // 6..18 logical px
    int textColorMode = TEXT_AUTO; // 0=Auto, 1=White, 2=Black
    bool textShadow = true;
    bool showLabel = true;
    bool showCount = true;
    bool showTransferSpeed = true;   // Desktop widget transfer speed (MB/s)
    bool showTransferEta = true;     // Desktop widget ETA

    // Monitoring, sync & protection
    std::wstring monitoredPath;    // Blank = Auto-detect; supports %USERNAME%
    int pollSeconds = 5;           // 2..60
    bool syncOnStartup = true;
    bool syncOnReconnect = true;
    bool instantUploadOnEdit = true;
    int uploadDebounceSeconds = 2; // 1..30
    bool useSyncCenterForManualSync = true;
    int conflictPolicy = CONFLICT_LOG;
    bool shutdownGuard = true;
    bool showNotifications = true;

    // Per-user Enhanced Client & TurnBuckle preferences
    bool userStartupEnabled = true;
    std::wstring enhancedRootPath;
    bool turnBuckleUserEnabled = true;
    std::vector<SyncFolderPair> folderPairs;

    // Machine/admin defaults loaded alongside user settings
    AdminSettings admin;

    void Clamp();
};

bool IsSystemLightTheme();
bool IsTaskbarLightTheme();
int ResolveEffectiveBgStyle(int bgStyle);

std::wstring GetDefaultEnhancedRootPath();
std::wstring GetUserSyncPairsJsonPath();
std::vector<SyncFolderPair> LoadUserFolderPairs();
bool SaveUserFolderPairs(const std::vector<SyncFolderPair> &pairs);

bool IsUserStartupEnabled();
bool SetUserStartupEnabled(bool enabled, const std::wstring &exePathWithArgs = L"");

AdminSettings LoadAdminSettings();
bool SaveAdminSettings(const AdminSettings &s);
bool SaveUserServerOverride(const std::wstring &host, int port,
                            const std::wstring &tlsFingerprint,
                            const std::wstring &authToken);

AppSettings LoadSettings();
bool SaveSettings(const AppSettings &s);

const wchar_t *OperatingModeLabel(int mode);
std::wstring GetModeSwitchExeArgs();

}  // namespace synccrest
