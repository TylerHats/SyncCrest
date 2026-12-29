#pragma once

#include <windows.h>
#include <string>
#include <vector>

#include "../core/tunnel_tuner.h"
#include "../core/turnbuckle_protocol.h"
#include "settings.h"

namespace synccrest {

constexpr UINT WM_APP_SETTINGS_PREVIEW = WM_APP + 201;    // wParam: 1=persist, 0=preview; lParam: AppSettings*
constexpr UINT WM_APP_SETTINGS_RESET_POS = WM_APP + 202;
constexpr UINT WM_APP_SETTINGS_CLOSED = WM_APP + 203;
constexpr UINT WM_APP_SETTINGS_CHECK_UPDATES = WM_APP + 204;
constexpr UINT WM_APP_SETTINGS_OPEN_ADMIN = WM_APP + 205;
constexpr UINT WM_APP_SETTINGS_OPEN_WIZARD = WM_APP + 206;
constexpr UINT WM_APP_SETTINGS_UNPIN_PATH = WM_APP + 207; // lParam: std::wstring* (callee deletes)

struct SettingsDialogContext {
    std::wstring detectedSharesText;
    std::vector<std::wstring> detectedHosts;
    std::vector<std::wstring> monitoredFolderPaths;
    std::vector<std::wstring> pinnedLocations;
    core::TurnBuckleSnapshot turnBuckle;
    core::TunnelProfile activeTunnelProfile;
    bool demoMode = false;
};

HWND OpenSettingsDialog(HWND ownerWidget, const AppSettings &currentSettings,
                        const SettingsDialogContext &ctx);

void UpdateSettingsDialogSharesInfo(HWND settingsHwnd, const SettingsDialogContext &ctx);
void ReloadSettingsDialogData(HWND settingsHwnd, const AppSettings &freshSettings,
                              const SettingsDialogContext &ctx);

}  // namespace synccrest
