#pragma once

#include <windows.h>
#include <string>
#include <vector>

#include "../core/tunnel_tuner.h"
#include "../core/turnbuckle_protocol.h"
#include "settings.h"
#include "sync_logic.h"

namespace synccrest {

struct SyncSnapshot;
struct SyncActivityEntry;

class ISyncBackend {
public:
    virtual ~ISyncBackend() = default;

    virtual bool Start(HWND notifyHwnd, const AppSettings &initialSettings) = 0;
    virtual void Stop() = 0;

    virtual void UpdateSettings(const AppSettings &settings) = 0;
    virtual void TriggerManualSync() = 0;
    virtual void TriggerTargetedUploadNow() = 0;
    virtual void ResolveConflicts(const std::vector<std::wstring> &paths, int policy) = 0;
    virtual void SetPaused(bool paused) = 0;
    virtual bool IsPaused() const = 0;

    virtual void OnSystemSuspend() = 0;
    virtual void OnSystemWake() = 0;
    virtual void OnSessionUnlock() = 0;
    virtual void OnNetworkInterfaceChanged() = 0;
    virtual void OnTurnBuckleUpdate(const core::TurnBuckleSnapshot &snap) = 0;

    virtual SyncSnapshot GetSnapshot() const = 0;
    virtual std::vector<SyncActivityEntry> GetActivityLog() const = 0;

    virtual std::vector<std::wstring> GetPinnedLocations() const { return {}; }
    virtual bool UnpinLocation(const std::wstring & /*path*/, bool /*dehydrate*/) { return false; }
};

}  // namespace synccrest
