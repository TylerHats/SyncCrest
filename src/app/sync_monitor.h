#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

#include "../core/tunnel_tuner.h"
#include "../core/turnbuckle_protocol.h"
#include "settings.h"
#include "sync_backend.h"
#include "sync_logic.h"

namespace synccrest {

constexpr UINT WM_APP_SYNC_UPDATE = WM_APP + 101;

enum class PendingItemKind {
    PendingUpload = 0,
    Conflict,
    PendingDownload,
    SyncingNow
};

struct PendingFileItem {
    std::wstring path;
    PendingItemKind kind = PendingItemKind::PendingUpload;
    int64_t bytes = 0;
    std::wstring detail;
    int syncState = 0;
};

struct EventConflictEntry {
    std::wstring path;
    int syncState = 0;
};

struct PendingResolveJob {
    std::vector<std::wstring> paths;
    int policy = CONFLICT_LOG;
};

struct RecentPathEntry {
    std::wstring path;
    ULONGLONG tick = 0;
};

struct SyncActivityEntry {
    SYSTEMTIME timestamp{};
    std::wstring trigger;
    DWORD durationMs = 0;
    DWORD errorCode = 0;
    bool cancelled = false;
    std::wstring detail;
};

struct SyncSnapshot {
    SyncVisualState state = SyncVisualState::CatchingUp;
    float leftFill = 0.15f;
    float rightFill = 1.0f;

    bool cscEnabled = false;
    bool cscActive = false;
    int totalItems = 0;
    int dirtyCount = 0;
    int sparseCount = 0;
    int conflictCount = 0;
    int totalPendingCount = 0;
    int64_t localDirtyBytes = 0;
    int64_t remoteDirtyBytes = 0;
    double transferBytesPerSec = 0.0;
    double transferEtaSeconds = -1.0;

    ConnectMode connectMode = ConnectMode::Unknown;
    bool serverReachable = false;
    double lastSmbRttMs = -1.0;

    bool syncRunning = false;
    bool manualSyncRunning = false;
    bool paused = false;
    bool hasConflicts = false;
    bool comEventsActive = false;
    bool hasCompletedSync = false;
    SYSTEMTIME lastSyncTime{};
    DWORD lastSyncError = 0;
    std::wstring lastSyncErrorText;

    std::wstring statusText = L"Checking...";
    std::wstring tooltipText = L"SyncCrest";
    std::wstring detectedSharesText = L"Auto-detecting...";
    std::wstring currentSyncFile;
    std::vector<std::wstring> detectedHosts;
    std::vector<std::wstring> targetPaths;
    std::vector<std::wstring> monitoredFolderPaths;
    std::vector<PendingFileItem> pendingItems;

    // v2.0 mode, TurnBuckle & adaptive tunnel telemetry
    int operatingMode = MODE_CSC;
    core::TurnBuckleSnapshot turnBuckle;
    core::TunnelProfile activeTunnelProfile;
};

class SyncMonitor : public ISyncBackend {
public:
    SyncMonitor();
    ~SyncMonitor() override;

    SyncMonitor(const SyncMonitor &) = delete;
    SyncMonitor &operator=(const SyncMonitor &) = delete;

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

private:
    friend class CscEventsSink;
    friend class CscSyncProgressSink;

    static DWORD WINAPI PollThreadProc(LPVOID param);
    static DWORD WINAPI SyncThreadProc(LPVOID param);
    static DWORD WINAPI WatchThreadProc(LPVOID param);

    void RunPollLoop();
    void RunSyncLoop();
    void RunWatchLoop();
    void PostUpdate();
    void RefreshSyncCenterTimeLocked();
    void ArmDeferredSync(const wchar_t *triggerReason);
    void OnComEventWake(bool networkOrReconnect, LPCWSTR conflictPathAdded = nullptr,
                        LPCWSTR conflictPathRemoved = nullptr, int conflictSyncState = 0);
    void OnComSyncBegin(bool isBackground = false);
    void OnComSyncEnd(HRESULT hrResult, bool isBackground = false);
    void OnComSyncProgress(int completed, int total, LPCWSTR currentFile);
    void OnComSyncBytesCompleted(int64_t deltaBytes);
    void OnComSyncItemBytesCompleted(LPCWSTR pszFile, int64_t reportedBytes);
    void RecordRecentDownloadPathLocked(const std::wstring &path);
    bool ShouldAcceptEventsSinkProgress() const;
    void OnLocalFileTouched(LPCWSTR path);
    void RecordActivityLocked(const std::wstring &trigger, DWORD durationMs, DWORD errorCode,
                              bool cancelled, const std::wstring &detail);

    HWND notifyHwnd_ = nullptr;
    mutable CRITICAL_SECTION cs_{};
    AppSettings settings_;
    SyncSnapshot snapshot_;
    PeakTracker peaks_;
    TransferRateEstimator rateEstimator_;
    std::vector<EventConflictEntry> eventConflicts_;
    std::vector<PendingResolveJob> resolveQueue_;
    std::vector<std::wstring> watchRoots_;
    std::vector<std::wstring> pendingEditPaths_;
    std::vector<std::wstring> targetedUploadPaths_;
    std::vector<std::wstring> testedCr5Paths_;
    std::vector<RecentPathEntry> recentDownloadPaths_;
    std::vector<PendingFileItem> preSyncSizeHints_;
    std::vector<SyncActivityEntry> activityLog_;
    std::vector<std::wstring> cachedPinnedRoots_;
    int cachedTotalItems_ = 0;
    std::wstring pendingSyncTrigger_;
    std::wstring deferredSyncTrigger_;
    ULONGLONG deferredSyncArmedTick_ = 0;
    ULONGLONG lastFullDiscoveryTick_ = 0;
    ULONGLONG externalSyncStartTick_ = 0;
    bool externalSyncIsBackground_ = false;
    UINT64 syncStartCacheUsedBytes_ = 0;
    int64_t syncCompletedBytes_ = 0;

    HANDLE stopEvent_ = nullptr;
    HANDLE pollWakeEvent_ = nullptr;
    HANDLE syncWakeEvent_ = nullptr;
    HANDLE watchReconfigEvent_ = nullptr;
    HANDLE pollThread_ = nullptr;
    HANDLE syncThread_ = nullptr;
    HANDLE watchThread_ = nullptr;

    volatile LONG syncRequested_ = 0;
    volatile LONG manualRequested_ = 0;
    volatile LONG targetedUploadRequested_ = 0;
    volatile LONG forceImmediateUpload_ = 0;
    volatile LONG syncRunning_ = 0;
    volatile LONG externalSyncRunning_ = 0;
    volatile LONG syncViaSyncCenter_ = 0;
    volatile LONG manualSyncRunning_ = 0;
    volatile LONG paused_ = 0;
    volatile LONG forceCheckSync_ = 0;
    volatile LONG forceProbe_ = 1;
    volatile LONG forceFullScan_ = 1;
    volatile LONG postSyncScanNeeded_ = 0;
    volatile LONG postUploadCatchUpNeeded_ = 0;
    volatile LONG comEventDirty_ = 1;
    volatile LONG syncDirection_ = 0;  // 0=none, 1=upload, 2=download
    volatile LONG watchSuspended_ = 0;
    volatile LONG comItemsCompleted_ = 0;
    volatile LONG comItemsTotal_ = 0;
    ULONGLONG syncStartTick_ = 0;
    ULONGLONG lastProgressWakeTick_ = 0;
    ULONGLONG lastLocalEditTick_ = 0;
    ULONGLONG lastUploadAttemptTick_ = 0;
    ULONGLONG lastDownloadSyncEndTick_ = 0;
    ULONGLONG uploadBackoffMs_ = 0;
    ULONGLONG lastProbeTick_ = 0;
    bool lastProbeReachable_ = false;
    bool hasProbeResult_ = false;

    std::wstring activeSyncFile_;
    core::TurnBuckleSnapshot turnBuckle_;
    bool prevTurnBuckleConnected_ = false;
    bool awaitingInitialCatchUp_ = true;
    bool prevReachable_ = false;
    bool hasPrevReachable_ = false;
    ULONGLONG lastAutoSyncTick_ = 0;
};

bool MeasureTcpPortRtt(const std::wstring &host, int port, DWORD timeoutMs, double &outRttMs);
bool MeasureSmbPort445Rtt(const std::wstring &host, DWORD timeoutMs, double &outRttMs);
std::wstring FormatTimestampCompact(const SYSTEMTIME &localTime);
bool QueryOneShotStatusJson(const AppSettings &settings, std::string &outJson);

}  // namespace synccrest
