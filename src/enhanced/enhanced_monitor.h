#pragma once

#include "../app/sync_backend.h"
#include "../app/sync_monitor.h"

#include <atomic>
#include <string>
#include <vector>

namespace synccrest::enhanced {

// Thin C++ IPC proxy implementing ISyncBackend by delegating the Enhanced Client
// sync engine (QUIC/TLS 1.3, CfApi placeholders, Zstd/LZ4, BLAKE3) to the Rust
// helper process: `SyncCrestSvc.exe --user-agent --parent-pid <pid>`.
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
    static DWORD WINAPI WaitThreadProc(LPVOID param);
    void RunWaitLoop();
    bool EnsureAgentRunning();
    bool SendAgentRequest(const core::JsonValue &req, core::JsonValue &outResp,
                          DWORD timeoutMs = 4000) const;
    void SendConfigure();
    void ApplySnapshotJson(const core::JsonValue &j);
    void PostUiUpdate();

    HWND notifyHwnd_ = nullptr;
    mutable CRITICAL_SECTION cs_{};
    AppSettings settings_;
    SyncSnapshot snapshot_;
    std::wstring pipeName_;
    HANDLE agentProc_ = nullptr;
    HANDLE stopEvent_ = nullptr;
    HANDLE waitThread_ = nullptr;
    uint64_t lastGen_ = 0;
    std::atomic<bool> paused_{false};
};

// Helper for Setup Wizard / CLI: invokes `SyncCrestSvc.exe <flag>` passing JSON
// over stdin (never exposes tokens on command line) and reading JSON from stdout.
bool RunSvcHelperJson(const wchar_t *flag, const core::JsonValue &req,
                      core::JsonValue &outResp, DWORD timeoutMs = 10000);

}  // namespace synccrest::enhanced
