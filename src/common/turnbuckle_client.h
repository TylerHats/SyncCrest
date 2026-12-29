#pragma once

#include <windows.h>
#include <functional>
#include <string>

#include "../core/turnbuckle_protocol.h"

namespace synccrest {

class TurnBuckleClient {
public:
    using SnapshotCallback = std::function<void(const core::TurnBuckleSnapshot &)>;

    TurnBuckleClient();
    ~TurnBuckleClient();

    TurnBuckleClient(const TurnBuckleClient &) = delete;
    TurnBuckleClient &operator=(const TurnBuckleClient &) = delete;

    void Start(bool enabled, const std::wstring &pipeName, SnapshotCallback onUpdate);
    void Stop();
    void UpdateConfig(bool enabled, const std::wstring &pipeName);

    core::TurnBuckleSnapshot GetSnapshot() const;
    core::TurnBuckleTargetStatus QueryTargetReachability(const std::string &host, int port,
                                                         DWORD timeoutMs = 1500) const;

private:
    enum class ReadLineStatus {
        Ok = 0,
        Timeout,
        Disconnected
    };

    static DWORD WINAPI WorkerThreadProc(LPVOID param);
    void RunWorkerLoop();
    void SetSnapshot(const core::TurnBuckleSnapshot &snap, bool notify);
    bool WriteAll(HANDLE pipe, const std::string &data) const;
    ReadLineStatus ReadLine(HANDLE pipe, std::string &carry, std::string &outLine, DWORD waitMs) const;

    mutable CRITICAL_SECTION cs_{};
    bool enabled_ = true;
    std::wstring pipeName_ = core::kTurnBuckleDefaultPipeW;
    SnapshotCallback callback_;
    core::TurnBuckleSnapshot snapshot_;

    HANDLE stopEvent_ = nullptr;
    HANDLE configWakeEvent_ = nullptr;
    HANDLE workerThread_ = nullptr;
    int nextReqId_ = 1;
};

std::wstring FormatTurnBuckleSummary(const core::TurnBuckleSnapshot &snap);

}  // namespace synccrest
