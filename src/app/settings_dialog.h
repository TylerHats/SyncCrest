#pragma once

#include <windows.h>
#include <string>
#include <vector>

#include "settings.h"

namespace synccrest {

constexpr UINT WM_APP_SETTINGS_PREVIEW = WM_APP + 201;    // wParam: 1=persist, 0=preview; lParam: AppSettings*
constexpr UINT WM_APP_SETTINGS_RESET_POS = WM_APP + 202;
constexpr UINT WM_APP_SETTINGS_CLOSED = WM_APP + 203;
constexpr UINT WM_APP_SETTINGS_CHECK_UPDATES = WM_APP + 204;

HWND OpenSettingsDialog(HWND ownerWidget, const AppSettings &currentSettings,
                        const std::wstring &detectedSharesText,
                        const std::vector<std::wstring> &detectedHosts,
                        bool demoMode = false);

void UpdateSettingsDialogSharesInfo(HWND settingsHwnd, const std::wstring &detectedSharesText,
                                    const std::vector<std::wstring> &detectedHosts);

}  // namespace synccrest
