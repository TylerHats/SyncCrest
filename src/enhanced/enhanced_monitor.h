#pragma once

#include "sync_client.h"
#include "cfapi_provider.h"
#include "../app/sync_backend.h"
#include "../app/sync_monitor.h"

#include <atomic>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace synccrest::enhanced {

class EnhancedSyncMonitor : public ISyncBackend {
public:
    EnhancedSyncMonitor();
    ~EnhancedSyncMonitor() override;

    bool Start(HWND notifyHwnd, const AppSettings &initialSettings) override;
    void Stop() override;

    void UpdateSettings(const AppSettings &settings) override;
    void TriggerManualSync() override;
    void TriggerTargetedUploadNow() override;
    void ResolveConflicts(const std::vector<std::wstring> &paths, int policy) override;
    void SetPaused(bool paused) override;
    bool IsPaused() const override;

    void OnSystemSuspend() override;
    void OnSystemWake() override;
    void OnSessionUnlock() override;
    void OnNetworkInterfaceChanged() override;
    void OnTurnBuckleUpdate(const core::TurnBuckleSnapshot &snap) override;

    SyncSnapshot GetSnapshot() const override;
    std::vector<SyncActivityEntry> GetActivityLog() const override;

    std::vector<std::wstring> GetPinnedLocations() const override;
    bool UnpinLocation(const std::wstring &path, bool dehydrate) override;

private:
    static DWORD WINAPI WorkerThreadProc(LPVOID param);
    static DWORD WINAPI WatchThreadProc(LPVOID param);
    void RunLoop();
    void RunWatchLoop();
    void ProcessDirtyUploads(const AppSettings &cfg, const core::TunnelProfile &profile, bool forceImmediate);
    void UpdateTunnelProfileLocked();
    void PostUiUpdate();
    void RecordActivityLocked(const std::wstring &trigger, DWORD durationMs,
                              DWORD err, const std::wstring &detail);

    HWND notifyHwnd_ = nullptr;
    mutable CRITICAL_SECTION cs_{};
    AppSettings settings_;
    SyncSnapshot snapshot_;
    core::TurnBuckleSnapshot tbSnap_;
    std::vector<SyncActivityEntry> activityLog_;
    std::map<std::wstring, ULONGLONG> dirtyFiles_;       // full local path -> last write tick
    std::map<std::wstring, ULONGLONG> recentDownloads_;  // self-upload suppression map
    std::map<std::wstring, int64_t> conflictRemoteMtime_;
    std::set<std::wstring> forceRedownload_;
    CfApiProvider cfApi_;
    SyncClient client_;
    HANDLE stopEvent_ = nullptr;
    HANDLE wakeEvent_ = nullptr;
    HANDLE workerThread_ = nullptr;
    HANDLE watchThread_ = nullptr;
    std::atomic<bool> paused_{false};
    std::atomic<bool> manualSyncRequested_{false};
    std::atomic<bool> forceUploadNow_{false};
    std::atomic<bool> resetCursors_{false};
    bool prevTbConnected_ = false;
};

}  // namespace synccrest::enhanced
