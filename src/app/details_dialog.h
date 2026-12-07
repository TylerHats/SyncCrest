#pragma once

#include <windows.h>

#include "sync_monitor.h"

namespace synccrest {

constexpr UINT WM_APP_DETAILS_SYNC_NOW = WM_APP + 210;
constexpr UINT WM_APP_DETAILS_TOGGLE_PAUSE = WM_APP + 211;
constexpr UINT WM_APP_DETAILS_OPEN_SYNC_CENTER = WM_APP + 212;
constexpr UINT WM_APP_DETAILS_CLOSED = WM_APP + 213;
constexpr UINT WM_APP_DETAILS_RESOLVE_CONFLICTS = WM_APP + 214;
constexpr UINT WM_APP_DETAILS_COPY_DIAGNOSTICS = WM_APP + 215;
constexpr UINT WM_APP_DETAILS_OPEN_ACTIVITY_LOG = WM_APP + 216;

HWND OpenDetailsDialog(HWND ownerWidget, const SyncSnapshot &initialSnapshot);
void UpdateDetailsDialogSnapshot(HWND detailsHwnd, const SyncSnapshot &snapshot);

}  // namespace synccrest
