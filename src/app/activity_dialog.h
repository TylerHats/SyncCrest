#pragma once

#include <windows.h>
#include <vector>

#include "sync_monitor.h"

namespace synccrest {

constexpr UINT WM_APP_ACTIVITY_REFRESH = WM_APP + 221;
constexpr UINT WM_APP_ACTIVITY_CLOSED = WM_APP + 222;

HWND OpenActivityLogDialog(HWND ownerWidget, const std::vector<SyncActivityEntry> &entries);
void UpdateActivityLogDialog(HWND activityHwnd, const std::vector<SyncActivityEntry> &entries);

}  // namespace synccrest
