#pragma once

#include <string>

namespace synccrest {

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
    bool showTransferSpeed = false;  // Desktop widget only, default OFF
    bool showTransferEta = false;    // Desktop widget only, default OFF

    // Monitoring, sync & protection
    std::wstring monitoredPath;    // Blank = Auto-detect; supports %USERNAME%
    int pollSeconds = 5;           // 2..60
    bool syncOnStartup = true;
    bool syncOnReconnect = true;
    bool instantUploadOnEdit = true;
    int uploadDebounceSeconds = 3; // 1..30
    bool useSyncCenterForManualSync = true;
    int conflictPolicy = CONFLICT_LOG;
    bool shutdownGuard = true;
    bool showNotifications = true;

    void Clamp();
};

bool IsSystemLightTheme();
bool IsTaskbarLightTheme();
int ResolveEffectiveBgStyle(int bgStyle);

AppSettings LoadSettings();
bool SaveSettings(const AppSettings &s);

}  // namespace synccrest
