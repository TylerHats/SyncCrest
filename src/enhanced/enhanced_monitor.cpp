#include "enhanced_monitor.h"

#include <sddl.h>

#include "../common/app_info.h"
#include "../common/svc_ipc.h"
#include "../core/json_lite.h"

namespace synccrest::enhanced {

namespace {

std::string WToU8(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring U8ToW(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

std::wstring GetCurrentUserSidW() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return L"default";
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
    std::wstring sid = L"default";
    if (needed > 0) {
        std::vector<BYTE> buf(needed);
        if (GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed)) {
            auto *tu = reinterpret_cast<TOKEN_USER *>(buf.data());
            LPWSTR sidStr = nullptr;
            if (ConvertSidToStringSidW(tu->User.Sid, &sidStr) && sidStr) {
                sid = sidStr;
                LocalFree(sidStr);
            }
        }
    }
    CloseHandle(tok);
    return sid;
}

std::wstring GetSvcExePath() {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(ARRAYSIZE(buf)));
    if (n == 0 || n >= ARRAYSIZE(buf)) return L"";
    std::wstring dir(buf, n);
    size_t sl = dir.find_last_of(L"\\/");
    if (sl != std::wstring::npos) dir.resize(sl);
    return dir + L"\\" + SVC_EXE_NAME;
}

bool SendPipeJson(const std::wstring &pipeName, const core::JsonValue &req,
                  core::JsonValue &outResp, DWORD timeoutMs) {
    std::string wire = core::SerializeJson(req, false) + "\n";

    HANDLE pipe = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_PIPE_BUSY) {
            if (!WaitNamedPipeW(pipeName.c_str(), timeoutMs)) return false;
            pipe = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        }
        if (pipe == INVALID_HANDLE_VALUE) return false;
    }

    auto writeAllOv = [&](const char *data, size_t len) -> bool {
        size_t sent = 0;
        ULONGLONG start = GetTickCount64();
        while (sent < len) {
            ULONGLONG el = GetTickCount64() - start;
            if (el >= timeoutMs) return false;
            DWORD rem = static_cast<DWORD>(timeoutMs - el);
            OVERLAPPED ov{};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!ov.hEvent) return false;
            DWORD written = 0;
            DWORD chunk = static_cast<DWORD>((std::min<size_t>)(len - sent, 65536u));
            BOOL ok = WriteFile(pipe, data + sent, chunk, &written, &ov);
            if (!ok) {
                if (GetLastError() == ERROR_IO_PENDING) {
                    DWORD w = WaitForSingleObject(ov.hEvent, rem);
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
            if (written == 0) return false;
            sent += written;
        }
        return true;
    };

    if (!writeAllOv(wire.data(), wire.size())) {
        CloseHandle(pipe);
        return false;
    }

    std::string resp;
    char buf[4096]{};
    ULONGLONG start = GetTickCount64();
    while (GetTickCount64() - start < timeoutMs) {
        DWORD rem = static_cast<DWORD>(timeoutMs - (GetTickCount64() - start));
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) break;
        DWORD rd = 0;
        BOOL ok = ReadFile(pipe, buf, sizeof(buf), &rd, &ov);
        if (!ok) {
            if (GetLastError() == ERROR_IO_PENDING) {
                DWORD w = WaitForSingleObject(ov.hEvent, rem);
                if (w != WAIT_OBJECT_0) {
                    CancelIo(pipe);
                    DWORD dummy = 0;
                    GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    CloseHandle(ov.hEvent);
                    break;
                }
                if (!GetOverlappedResult(pipe, &ov, &rd, FALSE)) {
                    CloseHandle(ov.hEvent);
                    break;
                }
            } else {
                CloseHandle(ov.hEvent);
                break;
            }
        }
        CloseHandle(ov.hEvent);
        if (rd == 0) break;
        resp.append(buf, rd);
        size_t nl = resp.find('\n');
        if (nl != std::string::npos) {
            resp.resize(nl);
            break;
        }
        if (resp.size() > 2u * 1024u * 1024u) {
            CloseHandle(pipe);
            return false;
        }
    }
    CloseHandle(pipe);
    if (resp.empty()) return false;
    return core::ParseJson(resp, outResp) && outResp.IsObject();
}

}  // namespace

bool RunSvcHelperJson(const wchar_t *flag, const core::JsonValue &req,
                      core::JsonValue &outResp, DWORD timeoutMs) {
    std::wstring svcExe = GetSvcExePath();
    if (svcExe.empty() || !flag) return false;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE inRead = nullptr, inWrite = nullptr;
    HANDLE outRead = nullptr, outWrite = nullptr;
    if (!CreatePipe(&inRead, &inWrite, &sa, 0)) return false;
    if (!CreatePipe(&outRead, &outWrite, &sa, 65536)) {
        CloseHandle(inRead);
        CloseHandle(inWrite);
        return false;
    }
    SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = inRead;
    si.hStdOutput = outWrite;
    si.hStdError = outWrite;

    std::wstring cmdLine = L"\"" + svcExe + L"\" " + flag;
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(svcExe.c_str(), &cmdLine[0], nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(inRead);
    CloseHandle(outWrite);
    if (!ok) {
        CloseHandle(inWrite);
        CloseHandle(outRead);
        return false;
    }

    std::string wire = core::SerializeJson(req, false) + "\n";
    DWORD wr = 0;
    WriteFile(inWrite, wire.data(), static_cast<DWORD>(wire.size()), &wr, nullptr);
    CloseHandle(inWrite);

    std::string out;
    char buf[4096]{};
    DWORD rd = 0;
    DWORD avail = 0;
    ULONGLONG startTick = GetTickCount64();
    bool exited = false;
    while (true) {
        while (PeekNamedPipe(outRead, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            if (!ReadFile(outRead, buf, sizeof(buf), &rd, nullptr) || rd == 0) break;
            if (out.size() < 1024u * 1024u) {
                out.append(buf, rd);
            }
        }
        if (exited) break;
        DWORD w = WaitForSingleObject(pi.hProcess, 50);
        if (w == WAIT_OBJECT_0) {
            exited = true;
            continue;
        }
        if (GetTickCount64() - startTick >= timeoutMs) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 500);
            break;
        }
    }
    CloseHandle(outRead);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    size_t nl = out.find('\n');
    if (nl != std::string::npos) out.resize(nl);
    if (out.empty()) return false;
    return core::ParseJson(out, outResp) && outResp.IsObject();
}

EnhancedSyncMonitor::EnhancedSyncMonitor() {
    InitializeCriticalSection(&cs_);
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    pipeName_ = LR"(\\.\pipe\SyncCrest\v1\agent-)" + GetCurrentUserSidW();
    snapshot_.operatingMode = MODE_ENHANCED;
    snapshot_.cscEnabled = true;
    snapshot_.cscActive = true;
    snapshot_.state = SyncVisualState::OfflineWaiting;
    snapshot_.statusText = L"Connecting...";
}

EnhancedSyncMonitor::~EnhancedSyncMonitor() {
    Stop();
    if (stopEvent_) CloseHandle(stopEvent_);
    DeleteCriticalSection(&cs_);
}

bool EnhancedSyncMonitor::EnsureAgentRunning() {
    core::JsonValue ping = core::JsonValue::MakeObject();
    ping["cmd"] = "get_snapshot";
    core::JsonValue resp;
    if (SendPipeJson(pipeName_, ping, resp, 400)) {
        return true;
    }

    std::wstring svcExe = GetSvcExePath();
    if (svcExe.empty()) return false;

    DWORD myPid = GetCurrentProcessId();
    std::wstring cmdLine =
        L"\"" + svcExe + L"\" --user-agent --parent-pid " + std::to_wstring(myPid);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(svcExe.c_str(), &cmdLine[0], nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    CloseHandle(pi.hThread);
    if (agentProc_) CloseHandle(agentProc_);
    agentProc_ = pi.hProcess;

    for (int i = 0; i < 20; ++i) {
        if (WaitForSingleObject(stopEvent_, 200) == WAIT_OBJECT_0) return false;
        if (SendPipeJson(pipeName_, ping, resp, 300)) return true;
    }
    return false;
}

bool EnhancedSyncMonitor::SendAgentRequest(const core::JsonValue &req,
                                           core::JsonValue &outResp,
                                           DWORD timeoutMs) const {
    return SendPipeJson(pipeName_, req, outResp, timeoutMs);
}

void EnhancedSyncMonitor::SendConfigure() {
    AppSettings cfg;
    EnterCriticalSection(&cs_);
    cfg = settings_;
    LeaveCriticalSection(&cs_);

    core::JsonValue jc = core::JsonValue::MakeObject();
    jc["server_host"] = WToU8(cfg.admin.serverHost);
    jc["server_port"] = cfg.admin.serverPort;
    jc["server_tls_fingerprint"] = WToU8(cfg.admin.serverTlsFingerprint);
    jc["server_auth_token"] = WToU8(cfg.admin.serverAuthToken);
    jc["enhanced_root_path"] = WToU8(cfg.enhancedRootPath);
    jc["poll_seconds"] = cfg.pollSeconds;
    jc["upload_debounce_seconds"] = cfg.uploadDebounceSeconds;
    jc["instant_upload_on_edit"] = cfg.instantUploadOnEdit;
    jc["tunnel_tuning_mode"] = cfg.admin.tunnelTuningMode;
    jc["manual_chunk_size_kb"] = cfg.admin.manualChunkSizeKb;
    jc["manual_max_streams"] = cfg.admin.manualMaxStreams;
    jc["compression_enabled"] = cfg.admin.compressionEnabled;

    core::JsonValue pairs = core::JsonValue::MakeArray();
    for (const auto &p : cfg.folderPairs) {
        core::JsonValue jp = core::JsonValue::MakeObject();
        jp["id"] = WToU8(p.id);
        jp["label"] = WToU8(p.label);
        jp["known_folder_id"] = WToU8(p.knownFolderId);
        jp["remote_share_id"] = WToU8(p.remoteShareId);
        jp["remote_subpath"] = WToU8(p.remoteSubpath);
        jp["local_path"] = WToU8(p.localPath);
        jp["hydration_policy"] = p.hydrationPolicy;
        jp["enabled"] = p.enabled;
        pairs.arrayVal.push_back(std::move(jp));
    }
    jc["folder_pairs"] = std::move(pairs);

    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "configure";
    req["config"] = std::move(jc);
    core::JsonValue resp;
    SendAgentRequest(req, resp, 3000);
}

bool EnhancedSyncMonitor::Start(HWND notifyHwnd, const AppSettings &initialSettings) {
    Stop();
    EnterCriticalSection(&cs_);
    notifyHwnd_ = notifyHwnd;
    settings_ = initialSettings;
    snapshot_.operatingMode = MODE_ENHANCED;
    snapshot_.cscEnabled = true;
    snapshot_.cscActive = true;
    LeaveCriticalSection(&cs_);

    ResetEvent(stopEvent_);
    waitThread_ = CreateThread(nullptr, 0, WaitThreadProc, this, 0, nullptr);
    return waitThread_ != nullptr;
}

void EnhancedSyncMonitor::Stop() {
    if (stopEvent_) SetEvent(stopEvent_);
    core::JsonValue sd = core::JsonValue::MakeObject();
    sd["cmd"] = "shutdown";
    core::JsonValue resp;
    SendAgentRequest(sd, resp, 500);
    if (waitThread_) {
        WaitForSingleObject(waitThread_, 2500);
        CloseHandle(waitThread_);
        waitThread_ = nullptr;
    }
    if (agentProc_) {
        CloseHandle(agentProc_);
        agentProc_ = nullptr;
    }
}

void EnhancedSyncMonitor::UpdateSettings(const AppSettings &settings) {
    EnterCriticalSection(&cs_);
    settings_ = settings;
    LeaveCriticalSection(&cs_);
    SendConfigure();
}

void EnhancedSyncMonitor::TriggerManualSync() {
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "trigger_manual_sync";
    core::JsonValue resp;
    SendAgentRequest(req, resp, 1500);
}

void EnhancedSyncMonitor::TriggerTargetedUploadNow() {
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "trigger_upload_now";
    core::JsonValue resp;
    SendAgentRequest(req, resp, 1500);
}

void EnhancedSyncMonitor::ResolveConflicts(const std::vector<std::wstring> &paths, int policy) {
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "resolve_conflicts";
    req["policy"] = policy;
    core::JsonValue arr = core::JsonValue::MakeArray();
    for (const auto &p : paths) arr.arrayVal.push_back(core::JsonValue(WToU8(p)));
    req["paths"] = std::move(arr);
    core::JsonValue resp;
    SendAgentRequest(req, resp, 2500);
}

void EnhancedSyncMonitor::SetPaused(bool paused) {
    paused_.store(paused);
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "set_paused";
    req["paused"] = paused;
    core::JsonValue resp;
    SendAgentRequest(req, resp, 1500);
}

bool EnhancedSyncMonitor::IsPaused() const {
    return paused_.load();
}

void EnhancedSyncMonitor::OnSystemSuspend() {}

void EnhancedSyncMonitor::OnSystemWake() {
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "system_wake";
    core::JsonValue resp;
    SendAgentRequest(req, resp, 1000);
}

void EnhancedSyncMonitor::OnSessionUnlock() {
    OnSystemWake();
}

void EnhancedSyncMonitor::OnNetworkInterfaceChanged() {
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "network_changed";
    core::JsonValue resp;
    SendAgentRequest(req, resp, 1000);
}

void EnhancedSyncMonitor::OnTurnBuckleUpdate(const core::TurnBuckleSnapshot &snap) {
    EnterCriticalSection(&cs_);
    snapshot_.turnBuckle = snap;
    LeaveCriticalSection(&cs_);

    core::JsonValue tb = core::JsonValue::MakeObject();
    tb["state"] = core::TurnBuckleStateToString(snap.state);
    tb["profile_name"] = snap.profileName;
    tb["transport_mode"] = snap.transportMode;
    tb["rtt_ms"] = snap.rttMs;
    tb["is_metered"] = snap.isMetered;

    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "turnbuckle_update";
    req["snapshot"] = std::move(tb);
    core::JsonValue resp;
    SendAgentRequest(req, resp, 1000);
}

SyncSnapshot EnhancedSyncMonitor::GetSnapshot() const {
    EnterCriticalSection(&cs_);
    SyncSnapshot copy = snapshot_;
    LeaveCriticalSection(&cs_);
    return copy;
}

std::vector<SyncActivityEntry> EnhancedSyncMonitor::GetActivityLog() const {
    std::vector<SyncActivityEntry> out;
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "get_activity_log";
    core::JsonValue resp;
    if (!SendAgentRequest(req, resp, 1500)) return out;
    if (const auto *arr = resp.Get("entries"); arr && arr->IsArray()) {
        for (const auto &it : arr->arrayVal) {
            if (!it.IsObject()) continue;
            SyncActivityEntry e;
            GetLocalTime(&e.timestamp);
            e.trigger = U8ToW(it.GetString("trigger"));
            e.durationMs = static_cast<DWORD>(it.GetInt("duration_ms", 0));
            e.errorCode = static_cast<DWORD>(it.GetInt("error_code", 0));
            e.detail = U8ToW(it.GetString("detail"));
            out.push_back(std::move(e));
        }
    }
    return out;
}

std::vector<std::wstring> EnhancedSyncMonitor::GetPinnedLocations() const {
    std::vector<std::wstring> out;
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "get_pinned_locations";
    core::JsonValue resp;
    if (!SendAgentRequest(req, resp, 2000)) return out;
    if (const auto *arr = resp.Get("paths"); arr && arr->IsArray()) {
        for (const auto &it : arr->arrayVal) {
            if (it.IsString()) out.push_back(U8ToW(it.stringVal));
        }
    }
    return out;
}

bool EnhancedSyncMonitor::UnpinLocation(const std::wstring &path, bool dehydrate) {
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "unpin_location";
    req["path"] = WToU8(path);
    req["dehydrate"] = dehydrate;
    core::JsonValue resp;
    return SendAgentRequest(req, resp, 2500) && resp.GetBool("ok", false);
}

void EnhancedSyncMonitor::ApplySnapshotJson(const core::JsonValue &j) {
    EnterCriticalSection(&cs_);
    lastGen_ = static_cast<uint64_t>(j.GetInt("generation", static_cast<int64_t>(lastGen_)));
    int vs = static_cast<int>(j.GetInt("visual_state", 4));
    snapshot_.state = static_cast<SyncVisualState>(vs);
    snapshot_.leftFill = static_cast<float>(j.GetDouble("left_fill", 0.15));
    snapshot_.rightFill = static_cast<float>(j.GetDouble("right_fill", 1.0));
    snapshot_.totalItems = static_cast<int>(j.GetInt("total_items", 0));
    snapshot_.dirtyCount = static_cast<int>(j.GetInt("dirty_count", 0));
    snapshot_.sparseCount = static_cast<int>(j.GetInt("sparse_count", 0));
    snapshot_.conflictCount = static_cast<int>(j.GetInt("conflict_count", 0));
    snapshot_.totalPendingCount = static_cast<int>(j.GetInt("total_pending_count", 0));
    snapshot_.localDirtyBytes = j.GetInt("local_dirty_bytes", 0);
    snapshot_.remoteDirtyBytes = j.GetInt("remote_dirty_bytes", 0);
    snapshot_.transferBytesPerSec = j.GetDouble("transfer_bytes_per_sec", 0.0);
    snapshot_.transferEtaSeconds = j.GetDouble("transfer_eta_seconds", -1.0);
    snapshot_.serverReachable = j.GetBool("server_reachable", false);
    snapshot_.lastSmbRttMs = j.GetDouble("last_rtt_ms", -1.0);
    snapshot_.syncRunning = j.GetBool("sync_running", false);
    snapshot_.paused = j.GetBool("paused", false);
    snapshot_.hasConflicts = j.GetBool("has_conflicts", false);
    snapshot_.hasCompletedSync = j.GetBool("has_completed_sync", false);
    int64_t lastSyncMs = j.GetInt("last_sync_unix_ms", 0);
    if (lastSyncMs > 0) {
        constexpr uint64_t kEpochDiff = 116444736000000000ULL;
        ULARGE_INTEGER uli{};
        uli.QuadPart = static_cast<uint64_t>(lastSyncMs) * 10000ULL + kEpochDiff;
        FILETIME ftUtc{};
        ftUtc.dwLowDateTime = uli.LowPart;
        ftUtc.dwHighDateTime = uli.HighPart;
        FILETIME ftLocal{};
        if (FileTimeToLocalFileTime(&ftUtc, &ftLocal)) {
            FileTimeToSystemTime(&ftLocal, &snapshot_.lastSyncTime);
        }
    }
    snapshot_.statusText = U8ToW(j.GetString("status_text"));
    snapshot_.currentSyncFile = U8ToW(j.GetString("current_sync_file"));
    snapshot_.tooltipText = L"SyncCrest (Enhanced) — " + snapshot_.statusText;

    if (const auto *prof = j.Get("active_profile"); prof && prof->IsObject()) {
        snapshot_.activeTunnelProfile.chunkSizeBytes =
            static_cast<uint32_t>(prof->GetInt("chunk_size_bytes", 1024 * 1024));
        snapshot_.activeTunnelProfile.maxConcurrentStreams =
            static_cast<uint32_t>(prof->GetInt("max_concurrent_streams", 6));
        snapshot_.activeTunnelProfile.enableCompression =
            prof->GetBool("enable_compression", true);
        snapshot_.activeTunnelProfile.profileLabel = prof->GetString("profile_label");
    }

    snapshot_.pendingItems.clear();
    if (const auto *arr = j.Get("pending_items"); arr && arr->IsArray()) {
        for (const auto &it : arr->arrayVal) {
            if (!it.IsObject()) continue;
            PendingFileItem pi;
            pi.path = U8ToW(it.GetString("path"));
            pi.kind = static_cast<PendingItemKind>(it.GetInt("kind", 0));
            pi.bytes = it.GetInt("bytes", 0);
            pi.detail = U8ToW(it.GetString("detail"));
            pi.syncState = static_cast<int>(it.GetInt("sync_state", 0));
            snapshot_.pendingItems.push_back(std::move(pi));
        }
    }
    LeaveCriticalSection(&cs_);
}

void EnhancedSyncMonitor::PostUiUpdate() {
    if (notifyHwnd_ && IsWindow(notifyHwnd_)) {
        PostMessageW(notifyHwnd_, WM_APP_SYNC_UPDATE, 0, 0);
    }
}

DWORD WINAPI EnhancedSyncMonitor::WaitThreadProc(LPVOID param) {
    static_cast<EnhancedSyncMonitor *>(param)->RunWaitLoop();
    return 0;
}

void EnhancedSyncMonitor::RunWaitLoop() {
    if (!EnsureAgentRunning()) {
        EnterCriticalSection(&cs_);
        snapshot_.state = SyncVisualState::OfflineWaiting;
        snapshot_.statusText = L"Enhanced agent unavailable";
        LeaveCriticalSection(&cs_);
        PostUiUpdate();
        return;
    }

    SendConfigure();

    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        core::JsonValue req = core::JsonValue::MakeObject();
        req["cmd"] = "wait_snapshot";
        req["since_gen"] = static_cast<int64_t>(lastGen_);
        req["timeout_ms"] = 10000;
        core::JsonValue resp;
        if (SendAgentRequest(req, resp, 12000) && resp.GetBool("ok", false)) {
            if (const auto *snap = resp.Get("snapshot"); snap && snap->IsObject()) {
                ApplySnapshotJson(*snap);
                PostUiUpdate();
            }
        } else {
            if (WaitForSingleObject(stopEvent_, 1000) == WAIT_OBJECT_0) break;
            EnsureAgentRunning();
            SendConfigure();
        }
    }
}

}  // namespace synccrest::enhanced
