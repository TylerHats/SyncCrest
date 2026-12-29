#pragma once

#include <windows.h>

namespace synccrest {

constexpr wchar_t APP_NAME[] = L"SyncCrest";
constexpr wchar_t APP_TAGLINE[] = L"Windows Offline Files Sync Indicator";
constexpr wchar_t APP_VERSION_STR[] = L"2.0.0";
constexpr wchar_t APP_VERSION_FULL[] = L"2.0.0.0";
constexpr int APP_VERSION_MAJOR = 2;
constexpr int APP_VERSION_MINOR = 0;
constexpr int APP_VERSION_PATCH = 0;
constexpr wchar_t APP_PUBLISHER[] = L"TylerHats";
constexpr wchar_t APP_REPO_URL[] = L"https://github.com/TylerHats/SyncCrest";
constexpr wchar_t APP_LICENSE_STR[] = L"GNU GPL v3 or later (GPL-3.0-or-later)";

constexpr wchar_t APP_EXE_NAME[] = L"SyncCrest.exe";
constexpr wchar_t SVC_EXE_NAME[] = L"SyncCrestSvc.exe";
constexpr wchar_t UNINSTALL_EXE_NAME[] = L"Uninstall.exe";
constexpr wchar_t INSTALLER_EXE_NAME[] = L"SyncCrest-Setup-2.0.0.exe";

constexpr wchar_t SVC_NAME[] = L"SyncCrestSvc";
constexpr wchar_t SVC_DISPLAY_NAME[] = L"SyncCrest Control & Sync Service";
constexpr wchar_t SVC_PIPE_NAME[] = LR"(\\.\pipe\SyncCrest\v1\svc)";

constexpr wchar_t INSTALL_SUBDIR[] = L"SyncCrest";
constexpr wchar_t STARTMENU_SUBDIR[] = L"SyncCrest";
constexpr wchar_t SHORTCUT_NAME[] = L"SyncCrest.lnk";
constexpr wchar_t UNINSTALL_SHORTCUT_NAME[] = L"Uninstall SyncCrest.lnk";

constexpr wchar_t REG_SETTINGS_KEY[] = L"Software\\SyncCrest";
constexpr wchar_t REG_POLICY_KEY[] = L"Software\\Policies\\SyncCrest";
constexpr wchar_t REG_ROLLBACK_KEY[] = L"Software\\SyncCrest\\Rollback";
constexpr wchar_t REG_RUN_KEY[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t REG_RUN_VALUE[] = L"SyncCrest";
constexpr wchar_t REG_UNINSTALL_KEY[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\SyncCrest";

constexpr wchar_t APP_WND_CLASS[] = L"SyncCrest_WidgetWnd";
constexpr wchar_t SETTINGS_WND_CLASS[] = L"SyncCrest_SettingsWnd";
constexpr wchar_t ADMIN_SETTINGS_WND_CLASS[] = L"SyncCrest_AdminSettingsWnd";
constexpr wchar_t WIZARD_WND_CLASS[] = L"SyncCrest_SetupWizardWnd";
constexpr wchar_t SERVER_GUI_WND_CLASS[] = L"SyncCrest_ServerGuiWnd";
constexpr wchar_t DETAILS_WND_CLASS[] = L"SyncCrest_DetailsWnd";
constexpr wchar_t ACTIVITY_WND_CLASS[] = L"SyncCrest_ActivityWnd";
constexpr wchar_t INSTALLER_WND_CLASS[] = L"SyncCrest_InstallerWnd";
constexpr wchar_t UNINSTALLER_WND_CLASS[] = L"SyncCrest_UninstallerWnd";

constexpr wchar_t APP_MUTEX_NAME[] = L"Local\\SyncCrest_SingleInstance";
constexpr wchar_t APP_SHUTDOWN_MSG_NAME[] = L"SyncCrest_Shutdown";
constexpr wchar_t APP_SETTINGS_MSG_NAME[] = L"SyncCrest_OpenSettings";

constexpr int IDI_APP_ICON = 101;
constexpr int IDR_PAYLOAD_CAB = 201;

}  // namespace synccrest
