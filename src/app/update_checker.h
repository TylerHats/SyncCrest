#pragma once

#include <windows.h>
#include <string>

namespace synccrest {

constexpr UINT WM_APP_UPDATE_CHECK_DONE = WM_APP + 220;

struct UpdateCheckResult {
    bool ok = false;
    bool updateAvailable = false;
    std::wstring currentVersion;
    std::wstring latestVersion;
    std::wstring releaseUrl;
    std::wstring errorText;
};

bool StartManualUpdateCheck(HWND notifyHwnd);

}  // namespace synccrest
