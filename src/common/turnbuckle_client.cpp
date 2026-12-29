#include "turnbuckle_client.h"

#include <algorithm>
#include <sstream>

#include "app_info.h"

namespace synccrest {

namespace {

std::wstring Utf8ToWideLocal(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

std::string WideToUtf8Local(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

}  // namespace

TurnBuckleClient::TurnBuckleClient() {
    InitializeCriticalSection(&cs_);
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    configWakeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    snapshot_.state = core::TurnBuckleState::NotInstalled;
}

TurnBuckleClient::~TurnBuckleClient() {
    Stop();
    if (stopEvent_) CloseHandle(stopEvent_);
    if (configWakeEvent_) CloseHandle(configWakeEvent_);
    DeleteCriticalSection(&cs_);
}

void TurnBuckleClient::Start(bool enabled, const std::wstring &pipeName, SnapshotCallback onUpdate) {
    Stop();
    EnterCriticalSection(&cs_);
    enabled_ = enabled;
    pipeName_ = pipeName.empty() ? core::kTurnBuckleDefaultPipeW : pipeName;
    callback_ = std::move(onUpdate);
    if (!enabled_) {
        snapshot_ = core::TurnBuckleSnapshot{};
        snapshot_.state = core::TurnBuckleState::Disabled;
    }
    LeaveCriticalSection(&cs_);

    ResetEvent(stopEvent_);
    ResetEvent(configWakeEvent_);
    workerThread_ = CreateThread(nullptr, 0, WorkerThreadProc, this, 0, nullptr);
}

void TurnBuckleClient::Stop() {
    if (stopEvent_) {
        SetEvent(stopEvent_);
    }
    if (configWakeEvent_) {
        SetEvent(configWakeEvent_);
    }
    if (workerThread_) {
        WaitForSingleObject(workerThread_, 3000);
        CloseHandle(workerThread_);
        workerThread_ = nullptr;
    }
}

void TurnBuckleClient::UpdateConfig(bool enabled, const std::wstring &pipeName) {
    EnterCriticalSection(&cs_);
    enabled_ = enabled;
    pipeName_ = pipeName.empty() ? core::kTurnBuckleDefaultPipeW : pipeName;
    if (!enabled_) {
        snapshot_ = core::TurnBuckleSnapshot{};
        snapshot_.state = core::TurnBuckleState::Disabled;
    }
    LeaveCriticalSection(&cs_);
    if (configWakeEvent_) {
        SetEvent(configWakeEvent_);
    }
}

core::TurnBuckleSnapshot TurnBuckleClient::GetSnapshot() const {
    EnterCriticalSection(&cs_);
    core::TurnBuckleSnapshot copy = snapshot_;
    LeaveCriticalSection(&cs_);
    return copy;
}

void TurnBuckleClient::SetSnapshot(const core::TurnBuckleSnapshot &snap, bool notify) {
    SnapshotCallback cb;
    EnterCriticalSection(&cs_);
    snapshot_ = snap;
    if (notify) {
        cb = callback_;
    }
    LeaveCriticalSection(&cs_);
    if (cb) {
        cb(snap);
    }
}

bool TurnBuckleClient::WriteAll(HANDLE pipe, const std::string &data) const {
    size_t sent = 0;
    while (sent < data.size()) {
        if (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) {
            return false;
        }
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD written = 0;
        DWORD chunk = static_cast<DWORD>((std::min<size_t>)(data.size() - sent, 65536u));
        BOOL ok = WriteFile(pipe, data.data() + sent, chunk, &written, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                HANDLE waitH[2] = {ov.hEvent, stopEvent_};
                DWORD w = WaitForMultipleObjects(2, waitH, FALSE, 2000);
                if (w != WAIT_OBJECT_0) {
                    CancelIo(pipe);
                    DWORD dummy = 0;
                    GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    CloseHandle(ov.hEvent);
                    return false;
                }
                if (!GetOverlappedResult(pipe, &ov, &written, FALSE)) {
                    CloseHandle(ov.hEvent);
                    return false;
                }
            } else {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        sent += written;
    }
    return true;
}

TurnBuckleClient::ReadLineStatus TurnBuckleClient::ReadLine(HANDLE pipe, std::string &carry,
                                                             std::string &outLine,
                                                             DWORD waitMs) const {
    outLine.clear();
    auto popLine = [&]() -> bool {
        size_t nl = carry.find('\n');
        if (nl == std::string::npos) return false;
        outLine = carry.substr(0, nl);
        if (!outLine.empty() && outLine.back() == '\r') outLine.pop_back();
        carry.erase(0, nl + 1);
        return true;
    };
    if (popLine()) return ReadLineStatus::Ok;

    ULONGLONG start = GetTickCount64();
    while (true) {
        if (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) {
            return ReadLineStatus::Disconnected;
        }
        ULONGLONG elapsed = GetTickCount64() - start;
        if (elapsed >= waitMs) {
            return ReadLineStatus::Timeout;
        }
        DWORD rem = static_cast<DWORD>(waitMs - elapsed);

        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return ReadLineStatus::Disconnected;

        char buf[4096]{};
        DWORD readBytes = 0;
        BOOL ok = ReadFile(pipe, buf, sizeof(buf), &readBytes, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                HANDLE waitH[3] = {ov.hEvent, stopEvent_, configWakeEvent_};
                DWORD w = WaitForMultipleObjects(3, waitH, FALSE, rem);
                if (w != WAIT_OBJECT_0) {
                    CancelIo(pipe);
                    DWORD dummy = 0;
                    GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    CloseHandle(ov.hEvent);
                    return (w == WAIT_TIMEOUT) ? ReadLineStatus::Timeout
                                                 : ReadLineStatus::Disconnected;
                }
                if (!GetOverlappedResult(pipe, &ov, &readBytes, FALSE)) {
                    CloseHandle(ov.hEvent);
                    return ReadLineStatus::Disconnected;
                }
            } else {
                CloseHandle(ov.hEvent);
                return ReadLineStatus::Disconnected;
            }
        }
        CloseHandle(ov.hEvent);
        if (readBytes == 0) {
            return ReadLineStatus::Disconnected;
        }
        carry.append(buf, readBytes);
        if (carry.size() > 262144u) {
            // Hostile/runaway line guard.
            carry.clear();
            return ReadLineStatus::Disconnected;
        }
        if (popLine()) return ReadLineStatus::Ok;
    }
}

DWORD WINAPI TurnBuckleClient::WorkerThreadProc(LPVOID param) {
    auto *self = reinterpret_cast<TurnBuckleClient *>(param);
    if (self) {
        self->RunWorkerLoop();
    }
    return 0;
}

void TurnBuckleClient::RunWorkerLoop() {
    const DWORD kBackoffsMs[4] = {2000, 5000, 15000, 30000};
    int backoffIdx = 0;

    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        bool enabled = false;
        std::wstring pipeName;
        EnterCriticalSection(&cs_);
        enabled = enabled_;
        pipeName = pipeName_;
        LeaveCriticalSection(&cs_);

        if (!enabled) {
            core::TurnBuckleSnapshot snap;
            snap.state = core::TurnBuckleState::Disabled;
            SetSnapshot(snap, true);
            HANDLE waitH[2] = {stopEvent_, configWakeEvent_};
            WaitForMultipleObjects(2, waitH, FALSE, INFINITE);
            backoffIdx = 0;
            continue;
        }

        HANDLE pipe = CreateFileW(
            pipeName.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            nullptr);

        if (pipe == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            core::TurnBuckleSnapshot snap;
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                snap.state = core::TurnBuckleState::NotInstalled;
            } else if (err == ERROR_ACCESS_DENIED) {
                snap.state = core::TurnBuckleState::Disabled;
                snap.errorMessage = "IPC access denied by TurnBuckle ACL";
            } else {
                snap.state = core::TurnBuckleState::Disconnected;
                snap.errorMessage = "Pipe unavailable (" + std::to_string(err) + ")";
            }
            SetSnapshot(snap, true);

            DWORD delay = kBackoffsMs[(std::min)(backoffIdx, 3)];
            if (backoffIdx < 3) ++backoffIdx;
            HANDLE waitH[2] = {stopEvent_, configWakeEvent_};
            WaitForMultipleObjects(2, waitH, FALSE, delay);
            continue;
        }

        // Connected to TurnBuckle pipe.
        backoffIdx = 0;
        std::string carry;
        std::string line;
        std::string appVer = WideToUtf8Local(APP_VERSION_STR);
        if (!WriteAll(pipe, core::BuildTbHelloRequest(nextReqId_++, "SyncCrest", appVer))) {
            CloseHandle(pipe);
            continue;
        }

        core::TurnBuckleSnapshot snap;
        snap.state = core::TurnBuckleState::Disconnected;
        if (ReadLine(pipe, carry, line, 3000) == ReadLineStatus::Ok) {
            core::TbParsedMessage msg;
            if (core::ParseTbMessageLine(line, msg) && msg.kind == core::TbMsgKind::HelloOk) {
                core::ApplyTbStatusFields(msg.raw, snap);
            }
        }

        WriteAll(pipe, core::BuildTbSimpleRequest(nextReqId_++, "get_status"));
        WriteAll(pipe, core::BuildTbSimpleRequest(nextReqId_++, "subscribe"));

        ULONGLONG lastPingTick = GetTickCount64();
        while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
            bool curEnabled = true;
            std::wstring curPipe;
            EnterCriticalSection(&cs_);
            curEnabled = enabled_;
            curPipe = pipeName_;
            LeaveCriticalSection(&cs_);
            if (!curEnabled || curPipe != pipeName) {
                break;
            }

            ReadLineStatus rs = ReadLine(pipe, carry, line, 5000);
            if (rs == ReadLineStatus::Ok) {
                core::TbParsedMessage msg;
                if (core::ParseTbMessageLine(line, msg)) {
                    if (msg.kind == core::TbMsgKind::Status ||
                        msg.kind == core::TbMsgKind::Event) {
                        core::ApplyTbStatusFields(msg.raw, snap);
                        SetSnapshot(snap, true);
                    }
                }
            } else if (rs == ReadLineStatus::Disconnected) {
                break;
            } else {
                // Periodically ping to keep connection lively and detect silent drop.
                if (GetTickCount64() - lastPingTick >= 20000ULL) {
                    if (!WriteAll(pipe, core::BuildTbSimpleRequest(nextReqId_++, "ping"))) {
                        break;
                    }
                    lastPingTick = GetTickCount64();
                }
            }
        }

        CloseHandle(pipe);
    }
}

core::TurnBuckleTargetStatus TurnBuckleClient::QueryTargetReachability(
    const std::string &host, int port, DWORD timeoutMs) const {
    core::TurnBuckleTargetStatus res;
    res.host = host;
    res.port = port;

    bool enabled = false;
    std::wstring pipeName;
    EnterCriticalSection(&cs_);
    enabled = enabled_;
    pipeName = pipeName_;
    LeaveCriticalSection(&cs_);
    if (!enabled) {
        res.reason = "disabled";
        return res;
    }

    HANDLE pipe = CreateFileW(
        pipeName.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED,
        nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        res.reason = "pipe_unavailable";
        return res;
    }

    std::string appVer = WideToUtf8Local(APP_VERSION_STR);
    std::string hello = core::BuildTbHelloRequest(9000, "SyncCrest", appVer);
    std::string req = core::BuildTbCheckTargetRequest(9001, host, port);
    std::string carry;
    std::string line;
    if (WriteAll(pipe, hello) &&
        ReadLine(pipe, carry, line, timeoutMs) == ReadLineStatus::Ok &&
        WriteAll(pipe, req)) {
        ULONGLONG start = GetTickCount64();
        while (GetTickCount64() - start < timeoutMs) {
            DWORD rem = timeoutMs - static_cast<DWORD>(GetTickCount64() - start);
            ReadLineStatus rs = ReadLine(pipe, carry, line, rem);
            if (rs != ReadLineStatus::Ok) break;
            core::TbParsedMessage msg;
            if (core::ParseTbMessageLine(line, msg) &&
                msg.kind == core::TbMsgKind::TargetStatus &&
                msg.id == 9001) {
                res = core::ParseTbTargetStatus(msg.raw);
                break;
            }
        }
    }
    CloseHandle(pipe);
    return res;
}

std::wstring FormatTurnBuckleSummary(const core::TurnBuckleSnapshot &snap) {
    switch (snap.state) {
        case core::TurnBuckleState::NotInstalled:
            return L"Not detected (TurnBuckle IPC pipe absent)";
        case core::TurnBuckleState::Disabled:
            return L"Disabled";
        case core::TurnBuckleState::Disconnected:
            return L"Disconnected";
        case core::TurnBuckleState::Connecting:
            return L"Connecting...";
        case core::TurnBuckleState::Reconnecting:
            return L"Reconnecting...";
        case core::TurnBuckleState::Error:
            return snap.errorMessage.empty()
                       ? L"Error"
                       : (L"Error: " + Utf8ToWideLocal(snap.errorMessage));
        case core::TurnBuckleState::Connected: {
            std::wstringstream ss;
            ss << L"Connected";
            if (!snap.profileName.empty()) {
                ss << L" (" << Utf8ToWideLocal(snap.profileName) << L")";
            }
            if (!snap.transportMode.empty() && snap.transportMode != "unknown") {
                ss << L" \u2022 " << Utf8ToWideLocal(snap.transportMode);
            }
            if (snap.rttMs >= 0.0) {
                ss << L" \u2022 " << static_cast<long long>(snap.rttMs + 0.5) << L" ms";
            }
            if (snap.isMetered) {
                ss << L" \u2022 metered";
            }
            return ss.str();
        }
    }
    return L"Unknown";
}

}  // namespace synccrest
