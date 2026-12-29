#include "enhanced_monitor.h"

#include <algorithm>
#include <map>

#include "../core/tunnel_tuner.h"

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

void EnsureDirs(const std::wstring &filePath) {
    size_t pos = 0;
    while ((pos = filePath.find(L'\\', pos)) != std::wstring::npos) {
        if (pos > 2) CreateDirectoryW(filePath.substr(0, pos).c_str(), nullptr);
        ++pos;
    }
}

}  // namespace

EnhancedSyncMonitor::EnhancedSyncMonitor() {
    InitializeCriticalSection(&cs_);
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    wakeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    snapshot_.operatingMode = MODE_ENHANCED;
    snapshot_.cscEnabled = true;
    snapshot_.cscActive = true;
    snapshot_.state = SyncVisualState::OfflineWaiting;
    snapshot_.statusText = L"Connecting...";
}

EnhancedSyncMonitor::~EnhancedSyncMonitor() {
    Stop();
    if (stopEvent_) CloseHandle(stopEvent_);
    if (wakeEvent_) CloseHandle(wakeEvent_);
    DeleteCriticalSection(&cs_);
}

bool EnhancedSyncMonitor::Start(HWND notifyHwnd, const AppSettings &initialSettings) {
    Stop();
    EnterCriticalSection(&cs_);
    notifyHwnd_ = notifyHwnd;
    settings_ = initialSettings;
    snapshot_.operatingMode = MODE_ENHANCED;
    snapshot_.cscEnabled = true;
    snapshot_.cscActive = true;
    UpdateTunnelProfileLocked();
    LeaveCriticalSection(&cs_);

    ResetEvent(stopEvent_);
    ResetEvent(wakeEvent_);
    if (!initialSettings.enhancedRootPath.empty()) {
        cfApi_.ConnectSyncRoot(
            initialSettings.enhancedRootPath,
            [this](const std::string &identityUtf8, uint64_t offset, uint64_t length,
                   std::vector<uint8_t> &outData) -> bool {
                size_t nl = identityUtf8.find('\n');
                if (nl == std::string::npos || !client_.IsConnected()) return false;
                std::string shareId = identityUtf8.substr(0, nl);
                std::string relPath = identityUtf8.substr(nl + 1);
                return client_.FetchChunkBytes(shareId, relPath, offset,
                                               static_cast<uint32_t>(length), outData);
            });
    }
    workerThread_ = CreateThread(nullptr, 0, WorkerThreadProc, this, 0, nullptr);
    watchThread_ = CreateThread(nullptr, 0, WatchThreadProc, this, 0, nullptr);
    return workerThread_ != nullptr;
}

void EnhancedSyncMonitor::Stop() {
    if (stopEvent_) SetEvent(stopEvent_);
    if (wakeEvent_) SetEvent(wakeEvent_);
    cfApi_.DisconnectSyncRoot();
    client_.Disconnect();
    if (watchThread_) {
        WaitForSingleObject(watchThread_, 2500);
        CloseHandle(watchThread_);
        watchThread_ = nullptr;
    }
    if (workerThread_) {
        WaitForSingleObject(workerThread_, 3500);
        CloseHandle(workerThread_);
        workerThread_ = nullptr;
    }
}

void EnhancedSyncMonitor::UpdateSettings(const AppSettings &settings) {
    bool rootChanged = false;
    std::wstring newRoot;
    EnterCriticalSection(&cs_);
    rootChanged = (_wcsicmp(settings.enhancedRootPath.c_str(), settings_.enhancedRootPath.c_str()) != 0);
    settings_ = settings;
    newRoot = settings_.enhancedRootPath;
    UpdateTunnelProfileLocked();
    LeaveCriticalSection(&cs_);
    if (rootChanged) {
        cfApi_.SetRootPath(newRoot);
        if (!newRoot.empty() && workerThread_) {
            cfApi_.ConnectSyncRoot(
                newRoot,
                [this](const std::string &identityUtf8, uint64_t offset, uint64_t length,
                       std::vector<uint8_t> &outData) -> bool {
                    size_t nl = identityUtf8.find('\n');
                    if (nl == std::string::npos || !client_.IsConnected()) return false;
                    std::string shareId = identityUtf8.substr(0, nl);
                    std::string relPath = identityUtf8.substr(nl + 1);
                    return client_.FetchChunkBytes(shareId, relPath, offset,
                                                   static_cast<uint32_t>(length), outData);
                });
        }
    }
    if (wakeEvent_) SetEvent(wakeEvent_);
}

void EnhancedSyncMonitor::TriggerManualSync() {
    manualSyncRequested_.store(true);
    if (wakeEvent_) SetEvent(wakeEvent_);
}

void EnhancedSyncMonitor::TriggerTargetedUploadNow() {
    forceUploadNow_.store(true);
    if (wakeEvent_) SetEvent(wakeEvent_);
}

void EnhancedSyncMonitor::ResolveConflicts(const std::vector<std::wstring> &paths, int policy) {
    if (paths.empty()) return;
    bool needUpload = false;
    bool needRedownload = false;

    for (const auto &path : paths) {
        int effPolicy = policy;
        int64_t remoteMs = 0;
        EnterCriticalSection(&cs_);
        auto mtIt = conflictRemoteMtime_.find(path);
        if (mtIt != conflictRemoteMtime_.end()) {
            remoteMs = mtIt->second;
        }
        LeaveCriticalSection(&cs_);

        if (effPolicy == CONFLICT_KEEP_LATEST) {
            int64_t localMs = 0;
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) {
                ULARGE_INTEGER uli{};
                uli.LowPart = fad.ftLastWriteTime.dwLowDateTime;
                uli.HighPart = fad.ftLastWriteTime.dwHighDateTime;
                constexpr uint64_t kEpochDiff = 116444736000000000ULL;
                if (uli.QuadPart >= kEpochDiff) {
                    localMs = static_cast<int64_t>((uli.QuadPart - kEpochDiff) / 10000ULL);
                }
            }
            effPolicy = (localMs >= remoteMs) ? CONFLICT_KEEP_LOCAL : CONFLICT_KEEP_REMOTE;
        }

        if (effPolicy == CONFLICT_KEEP_ALL) {
            SYSTEMTIME st{};
            GetLocalTime(&st);
            wchar_t stamp[32]{};
            _snwprintf_s(stamp, ARRAYSIZE(stamp), _TRUNCATE,
                         L"%04u%02u%02u-%02u%02u%02u",
                         st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            size_t slash = path.find_last_of(L"\\/");
            size_t dot = path.find_last_of(L'.');
            std::wstring copyPath;
            if (dot != std::wstring::npos && (slash == std::wstring::npos || dot > slash)) {
                copyPath = path.substr(0, dot) + L" (Conflict copy " + stamp + L")" + path.substr(dot);
            } else {
                copyPath = path + L" (Conflict copy " + stamp + L")";
            }
            CopyFileW(path.c_str(), copyPath.c_str(), FALSE);
            effPolicy = CONFLICT_KEEP_REMOTE;
        }

        EnterCriticalSection(&cs_);
        if (effPolicy == CONFLICT_KEEP_LOCAL) {
            dirtyFiles_[path] = 0;
            forceRedownload_.erase(path);
            needUpload = true;
        } else if (effPolicy == CONFLICT_KEEP_REMOTE) {
            dirtyFiles_.erase(path);
            forceRedownload_.insert(path);
            needRedownload = true;
        }
        snapshot_.pendingItems.erase(
            std::remove_if(snapshot_.pendingItems.begin(), snapshot_.pendingItems.end(),
                           [&](const PendingFileItem &it) {
                               return _wcsicmp(it.path.c_str(), path.c_str()) == 0;
                           }),
            snapshot_.pendingItems.end());
        conflictRemoteMtime_.erase(path);
        int remConf = 0;
        for (const auto &it : snapshot_.pendingItems) {
            if (it.kind == PendingItemKind::Conflict) ++remConf;
        }
        snapshot_.conflictCount = remConf;
        snapshot_.hasConflicts = (remConf > 0);
        snapshot_.totalPendingCount = static_cast<int>(snapshot_.pendingItems.size());
        LeaveCriticalSection(&cs_);
    }

    if (needUpload) forceUploadNow_.store(true);
    if (needRedownload) resetCursors_.store(true);
    PostUiUpdate();
    if (wakeEvent_) SetEvent(wakeEvent_);
}

void EnhancedSyncMonitor::SetPaused(bool paused) {
    paused_.store(paused);
    EnterCriticalSection(&cs_);
    snapshot_.paused = paused;
    if (paused) {
        snapshot_.state = SyncVisualState::Paused;
        snapshot_.statusText = L"Paused";
    }
    LeaveCriticalSection(&cs_);
    PostUiUpdate();
    if (!paused && wakeEvent_) SetEvent(wakeEvent_);
}

bool EnhancedSyncMonitor::IsPaused() const {
    return paused_.load();
}

void EnhancedSyncMonitor::OnSystemSuspend() {}

void EnhancedSyncMonitor::OnSystemWake() {
    if (wakeEvent_) SetEvent(wakeEvent_);
}

void EnhancedSyncMonitor::OnSessionUnlock() {
    if (wakeEvent_) SetEvent(wakeEvent_);
}

void EnhancedSyncMonitor::OnNetworkInterfaceChanged() {
    if (wakeEvent_) SetEvent(wakeEvent_);
}

void EnhancedSyncMonitor::OnTurnBuckleUpdate(const core::TurnBuckleSnapshot &snap) {
    bool wake = false;
    EnterCriticalSection(&cs_);
    bool nowConn = snap.IsConnected();
    if (nowConn && !prevTbConnected_) wake = true;
    prevTbConnected_ = nowConn;
    tbSnap_ = snap;
    snapshot_.turnBuckle = snap;
    UpdateTunnelProfileLocked();
    LeaveCriticalSection(&cs_);
    if (wake && wakeEvent_) SetEvent(wakeEvent_);
    PostUiUpdate();
}

void EnhancedSyncMonitor::UpdateTunnelProfileLocked() {
    core::TunnelMetrics tm;
    tm.rttMs = snapshot_.lastSmbRttMs >= 0.0 ? snapshot_.lastSmbRttMs : tbSnap_.rttMs;
    tm.throughputBytesPerSec = snapshot_.transferBytesPerSec;
    tm.isVpn = tbSnap_.IsConnected();
    tm.isRelayed = tbSnap_.IsRelayed();
    tm.isMetered = tbSnap_.isMetered;

    core::TunnelManualOverrides ov;
    ov.mode = static_cast<core::TunnelTuningMode>(settings_.admin.tunnelTuningMode);
    ov.chunkSizeKb = static_cast<uint32_t>(settings_.admin.manualChunkSizeKb);
    ov.maxConcurrentStreams = static_cast<uint32_t>(settings_.admin.manualMaxStreams);
    ov.enableCompression = settings_.admin.compressionEnabled;

    snapshot_.activeTunnelProfile = core::ComputeTunnelProfile(tm, ov);
}

void EnhancedSyncMonitor::PostUiUpdate() {
    if (notifyHwnd_ && IsWindow(notifyHwnd_)) {
        PostMessageW(notifyHwnd_, WM_APP_SYNC_UPDATE, 0, 0);
    }
}

void EnhancedSyncMonitor::RecordActivityLocked(const std::wstring &trigger, DWORD durationMs,
                                               DWORD err, const std::wstring &detail) {
    SyncActivityEntry e;
    GetLocalTime(&e.timestamp);
    e.trigger = trigger;
    e.durationMs = durationMs;
    e.errorCode = err;
    e.detail = detail;
    activityLog_.push_back(std::move(e));
    if (activityLog_.size() > 100) activityLog_.erase(activityLog_.begin());
}

SyncSnapshot EnhancedSyncMonitor::GetSnapshot() const {
    EnterCriticalSection(&cs_);
    SyncSnapshot copy = snapshot_;
    copy.operatingMode = MODE_ENHANCED;
    copy.turnBuckle = tbSnap_;
    copy.monitoredFolderPaths.clear();
    for (const auto &p : settings_.folderPairs) {
        if (p.enabled) copy.monitoredFolderPaths.push_back(p.localPath);
    }
    LeaveCriticalSection(&cs_);
    return copy;
}

std::vector<SyncActivityEntry> EnhancedSyncMonitor::GetActivityLog() const {
    EnterCriticalSection(&cs_);
    std::vector<SyncActivityEntry> copy = activityLog_;
    LeaveCriticalSection(&cs_);
    return copy;
}

std::vector<std::wstring> EnhancedSyncMonitor::GetPinnedLocations() const {
    return cfApi_.GetDeduplicatedPinnedPaths();
}

bool EnhancedSyncMonitor::UnpinLocation(const std::wstring &path, bool dehydrate) {
    bool ok = cfApi_.SetPinState(path, false, true);
    if (ok && dehydrate) {
        cfApi_.DehydrateFile(path);
    }
    return ok;
}

DWORD WINAPI EnhancedSyncMonitor::WatchThreadProc(LPVOID param) {
    auto *self = reinterpret_cast<EnhancedSyncMonitor *>(param);
    if (self) self->RunWatchLoop();
    return 0;
}

void EnhancedSyncMonitor::RunWatchLoop() {
    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        std::wstring watchRoot;
        EnterCriticalSection(&cs_);
        watchRoot = settings_.enhancedRootPath;
        LeaveCriticalSection(&cs_);
        if (watchRoot.empty() || GetFileAttributesW(watchRoot.c_str()) == INVALID_FILE_ATTRIBUTES) {
            if (WaitForSingleObject(stopEvent_, 3000) == WAIT_OBJECT_0) break;
            continue;
        }

        HANDLE hDir = CreateFileW(
            watchRoot.c_str(), FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
        if (hDir == INVALID_HANDLE_VALUE) {
            if (WaitForSingleObject(stopEvent_, 3000) == WAIT_OBJECT_0) break;
            continue;
        }

        std::vector<BYTE> buf(65536u);
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
            ResetEvent(ov.hEvent);
            DWORD bytes = 0;
            BOOL ok = ReadDirectoryChangesW(
                hDir, buf.data(), static_cast<DWORD>(buf.size()), TRUE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE |
                    FILE_NOTIFY_CHANGE_SIZE,
                &bytes, &ov, nullptr);
            if (!ok) break;
            HANDLE waits[2] = {ov.hEvent, stopEvent_};
            DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (w != WAIT_OBJECT_0) {
                CancelIo(hDir);
                DWORD dummy = 0;
                GetOverlappedResult(hDir, &ov, &dummy, TRUE);
                break;
            }
            if (!GetOverlappedResult(hDir, &ov, &bytes, FALSE) || bytes == 0) continue;

            ULONGLONG nowTick = GetTickCount64();
            bool anyAdded = false;
            auto *fni = reinterpret_cast<FILE_NOTIFY_INFORMATION *>(buf.data());
            while (fni) {
                std::wstring rel(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
                if (!ShouldIgnoreWatchFileName(rel)) {
                    std::wstring full = watchRoot;
                    if (!full.empty() && full.back() != L'\\') full.push_back(L'\\');
                    full += rel;
                    DWORD attr = GetFileAttributesW(full.c_str());
                    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                        EnterCriticalSection(&cs_);
                        bool suppress = false;
                        auto rIt = recentDownloads_.find(full);
                        if (rIt != recentDownloads_.end()) {
                            if (nowTick - rIt->second < 4000ULL) {
                                suppress = true;
                            } else {
                                recentDownloads_.erase(rIt);
                            }
                        }
                        if (!suppress) {
                            dirtyFiles_[full] = nowTick;
                            snapshot_.dirtyCount = static_cast<int>(dirtyFiles_.size());
                        }
                        LeaveCriticalSection(&cs_);
                        if (!suppress) anyAdded = true;
                    }
                }
                if (fni->NextEntryOffset == 0) break;
                fni = reinterpret_cast<FILE_NOTIFY_INFORMATION *>(
                    reinterpret_cast<BYTE *>(fni) + fni->NextEntryOffset);
            }
            if (anyAdded && wakeEvent_) SetEvent(wakeEvent_);
        }
        if (ov.hEvent) CloseHandle(ov.hEvent);
        CloseHandle(hDir);
    }
}

void EnhancedSyncMonitor::ProcessDirtyUploads(const AppSettings &cfg,
                                              const core::TunnelProfile &profile,
                                              bool forceImmediate) {
    ULONGLONG nowTick = GetTickCount64();
    ULONGLONG debounceMs = static_cast<ULONGLONG>((std::max)(1, cfg.uploadDebounceSeconds)) * 1000ULL;
    std::vector<std::wstring> ready;

    EnterCriticalSection(&cs_);
    for (const auto &kv : dirtyFiles_) {
        if (forceImmediate || (nowTick - kv.second >= debounceMs)) {
            ready.push_back(kv.first);
        }
    }
    LeaveCriticalSection(&cs_);
    if (ready.empty()) return;

    EnterCriticalSection(&cs_);
    snapshot_.state = SyncVisualState::Uploading;
    snapshot_.dirtyCount = static_cast<int>(ready.size());
    snapshot_.statusText = L"Uploading (" + std::to_wstring(ready.size()) + L")";
    LeaveCriticalSection(&cs_);
    PostUiUpdate();

    for (const auto &localFile : ready) {
        if (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) break;
        for (const auto &pair : cfg.folderPairs) {
            if (!pair.enabled || pair.remoteShareId.empty() || pair.localPath.empty()) continue;
            size_t plen = pair.localPath.size();
            bool hasSlash = !pair.localPath.empty() &&
                            (pair.localPath.back() == L'\\' || pair.localPath.back() == L'/');
            if (localFile.size() <= plen) continue;
            if (_wcsnicmp(localFile.c_str(), pair.localPath.c_str(), plen) != 0) continue;
            if (!hasSlash && localFile[plen] != L'\\' && localFile[plen] != L'/') continue;
            std::wstring relW = localFile.substr(plen);
            if (!relW.empty() && relW.front() == L'\\') relW.erase(relW.begin());
            for (wchar_t &c : relW) if (c == L'\\') c = L'/';
            std::string remoteRel = WToU8(relW);
            if (!pair.remoteSubpath.empty()) {
                std::string sub = WToU8(pair.remoteSubpath);
                for (char &c : sub) if (c == '\\') c = '/';
                while (!sub.empty() && sub.back() == '/') sub.pop_back();
                if (!sub.empty()) remoteRel = sub + "/" + remoteRel;
            }
            bool ok = client_.UploadFile(WToU8(pair.remoteShareId), remoteRel,
                                         localFile, profile, nullptr);
            if (ok) {
                cfApi_.MarkInSync(localFile);
                EnterCriticalSection(&cs_);
                dirtyFiles_.erase(localFile);
                snapshot_.dirtyCount = static_cast<int>(dirtyFiles_.size());
                RecordActivityLocked(L"Uploaded", 0, 0, localFile);
                LeaveCriticalSection(&cs_);
            }
            break;
        }
    }
}

DWORD WINAPI EnhancedSyncMonitor::WorkerThreadProc(LPVOID param) {
    auto *self = reinterpret_cast<EnhancedSyncMonitor *>(param);
    if (self) self->RunLoop();
    return 0;
}

void EnhancedSyncMonitor::RunLoop() {
    std::map<std::string, uint64_t> cursors;

    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        if (paused_.load()) {
            HANDLE waits[2] = {stopEvent_, wakeEvent_};
            if (WaitForMultipleObjects(2, waits, FALSE, 2000) == WAIT_OBJECT_0) break;
            continue;
        }

        AppSettings cfg;
        core::TunnelProfile profile;
        EnterCriticalSection(&cs_);
        cfg = settings_;
        profile = snapshot_.activeTunnelProfile;
        LeaveCriticalSection(&cs_);

        if (cfg.admin.serverHost.empty()) {
            EnterCriticalSection(&cs_);
            snapshot_.state = SyncVisualState::NoShares;
            snapshot_.statusText = L"Run Setup Wizard";
            snapshot_.detectedSharesText = L"No Enhanced Server configured";
            LeaveCriticalSection(&cs_);
            PostUiUpdate();
            HANDLE waits[2] = {stopEvent_, wakeEvent_};
            if (WaitForMultipleObjects(2, waits, FALSE, 5000) == WAIT_OBJECT_0) break;
            continue;
        }

        if (!client_.IsConnected()) {
            std::string err;
            bool ok = client_.ConnectAndAuthenticate(
                cfg.admin.serverHost, cfg.admin.serverPort,
                WToU8(cfg.admin.serverTlsFingerprint),
                WToU8(cfg.admin.serverAuthToken), err);
            EnterCriticalSection(&cs_);
            snapshot_.serverReachable = ok;
            snapshot_.cscEnabled = true;
            snapshot_.cscActive = true;
            if (!ok) {
                snapshot_.state = SyncVisualState::OfflineWaiting;
                snapshot_.statusText = (tbSnap_.state == core::TurnBuckleState::Disconnected ||
                                        tbSnap_.state == core::TurnBuckleState::Reconnecting)
                                           ? L"Waiting for TurnBuckle VPN"
                                           : L"Server unreachable";
                snapshot_.lastSyncErrorText = U8ToW(err);
                snapshot_.detectedSharesText = cfg.admin.serverHost + L":" +
                                               std::to_wstring(cfg.admin.serverPort) + L" (offline)";
            } else {
                snapshot_.lastSyncErrorText.clear();
                snapshot_.detectedSharesText = cfg.admin.serverHost + L":" +
                                               std::to_wstring(cfg.admin.serverPort);
                RecordActivityLocked(L"Connected", 0, 0, snapshot_.detectedSharesText);
            }
            LeaveCriticalSection(&cs_);
            PostUiUpdate();
            if (!ok) {
                HANDLE waits[2] = {stopEvent_, wakeEvent_};
                if (WaitForMultipleObjects(2, waits, FALSE, 4000) == WAIT_OBJECT_0) break;
                continue;
            }
        }

        double rttMs = -1.0;
        if (client_.Ping(rttMs)) {
            EnterCriticalSection(&cs_);
            snapshot_.lastSmbRttMs = rttMs;
            snapshot_.serverReachable = true;
            UpdateTunnelProfileLocked();
            profile = snapshot_.activeTunnelProfile;
            LeaveCriticalSection(&cs_);
        } else {
            client_.Disconnect();
            continue;
        }

        bool didManual = manualSyncRequested_.exchange(false);
        bool forceUp = forceUploadNow_.exchange(false);
        if (resetCursors_.exchange(false)) {
            cursors.clear();
        }
        ProcessDirtyUploads(cfg, profile, forceUp);
        ULONGLONG tStart = GetTickCount64();

        for (const auto &pair : cfg.folderPairs) {
            if (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) break;
            if (!pair.enabled || pair.remoteShareId.empty() || pair.localPath.empty()) continue;

            std::string shareId = WToU8(pair.remoteShareId);
            std::string subPrefix = WToU8(pair.remoteSubpath);
            for (char &c : subPrefix) if (c == '\\') c = '/';
            while (!subPrefix.empty() && subPrefix.back() == '/') subPrefix.pop_back();
            std::string subPrefixSlash = subPrefix.empty() ? "" : (subPrefix + "/");
            std::string cursorKey = pair.id.empty() ? (shareId + "\n" + subPrefix) : WToU8(pair.id);

            std::vector<RemoteDeltaEntry> entries;
            uint64_t nextCursor = cursors[cursorKey];
            if (!client_.GetTreeDelta(shareId, cursors[cursorKey], entries, nextCursor)) {
                client_.Disconnect();
                break;
            }
            cursors[cursorKey] = nextCursor;

            int totalPending = 0;
            uint64_t totalBytes = 0;
            for (const auto &e : entries) {
                if (e.deleted || e.isDir) continue;
                if (!subPrefix.empty()) {
                    if (e.relPath.size() <= subPrefixSlash.size() ||
                        e.relPath.compare(0, subPrefixSlash.size(), subPrefixSlash) != 0) {
                        continue;
                    }
                }
                ++totalPending;
                totalBytes += e.size;
            }

            if (totalPending > 0) {
                EnterCriticalSection(&cs_);
                snapshot_.syncRunning = true;
                snapshot_.sparseCount = totalPending;
                snapshot_.remoteDirtyBytes = static_cast<int64_t>(totalBytes);
                snapshot_.state = SyncVisualState::CatchingUp;
                snapshot_.statusText = L"Syncing (" + std::to_wstring(totalPending) + L")";
                LeaveCriticalSection(&cs_);
                PostUiUpdate();
            }

            int remaining = totalPending;
            uint64_t remBytes = totalBytes;
            ULONGLONG rateStart = GetTickCount64();
            uint64_t xferTotal = 0;

            for (const auto &e : entries) {
                if (WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) break;
                if (e.deleted) continue;

                std::string localRelU8 = e.relPath;
                if (!subPrefix.empty()) {
                    if (e.relPath.size() <= subPrefixSlash.size() ||
                        e.relPath.compare(0, subPrefixSlash.size(), subPrefixSlash) != 0) {
                        continue;
                    }
                    localRelU8 = e.relPath.substr(subPrefixSlash.size());
                }

                std::wstring relW = U8ToW(localRelU8);
                for (wchar_t &c : relW) if (c == L'/') c = L'\\';
                std::wstring fullLocal = pair.localPath;
                if (!fullLocal.empty() && fullLocal.back() != L'\\') fullLocal.push_back(L'\\');
                fullLocal += relW;

                if (e.isDir) {
                    CreateDirectoryW(fullLocal.c_str(), nullptr);
                    continue;
                }

                bool forceRedl = false;
                EnterCriticalSection(&cs_);
                if (forceRedownload_.erase(fullLocal) > 0) {
                    forceRedl = true;
                }
                LeaveCriticalSection(&cs_);

                WIN32_FILE_ATTRIBUTE_DATA fad{};
                bool exists = GetFileAttributesExW(fullLocal.c_str(), GetFileExInfoStandard, &fad) != FALSE;
                bool shouldDownload = forceRedl || !exists;
                if (!forceRedl && exists && pair.hydrationPolicy == HYDRATE_KEEP_LOCAL) {
                    ULARGE_INTEGER uli{};
                    uli.LowPart = fad.ftLastWriteTime.dwLowDateTime;
                    uli.HighPart = fad.ftLastWriteTime.dwHighDateTime;
                    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
                    int64_t localMs = uli.QuadPart >= kEpochDiff
                                          ? static_cast<int64_t>((uli.QuadPart - kEpochDiff) / 10000ULL)
                                          : 0;
                    uint64_t localSize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
                    if (e.mtimeUnixMs > localMs + 2000 || (e.mtimeUnixMs >= localMs && e.size != localSize)) {
                        EnterCriticalSection(&cs_);
                        bool isDirty = (dirtyFiles_.find(fullLocal) != dirtyFiles_.end());
                        if (isDirty) {
                            conflictRemoteMtime_[fullLocal] = e.mtimeUnixMs;
                            bool already = false;
                            for (const auto &it : snapshot_.pendingItems) {
                                if (it.kind == PendingItemKind::Conflict &&
                                    _wcsicmp(it.path.c_str(), fullLocal.c_str()) == 0) {
                                    already = true;
                                    break;
                                }
                            }
                            if (!already) {
                                PendingFileItem ci;
                                ci.path = fullLocal;
                                ci.kind = PendingItemKind::Conflict;
                                ci.bytes = static_cast<int64_t>(e.size);
                                ci.detail = L"Modified Both";
                                snapshot_.pendingItems.push_back(std::move(ci));
                            }
                            int confCount = 0;
                            for (const auto &it : snapshot_.pendingItems) {
                                if (it.kind == PendingItemKind::Conflict) ++confCount;
                            }
                            snapshot_.conflictCount = confCount;
                            snapshot_.hasConflicts = (confCount > 0);
                            snapshot_.totalPendingCount = static_cast<int>(snapshot_.pendingItems.size());
                        }
                        LeaveCriticalSection(&cs_);
                        shouldDownload = !isDirty;
                    }
                }

                if (shouldDownload) {
                    EnsureDirs(fullLocal);
                    EnterCriticalSection(&cs_);
                    recentDownloads_[fullLocal] = GetTickCount64();
                    LeaveCriticalSection(&cs_);
                    if (pair.hydrationPolicy == HYDRATE_ON_DEMAND && !exists && !forceRedl) {
                        std::string identity = shareId + "\n" + e.relPath;
                        cfApi_.CreatePlaceholderFile(pair.localPath, relW, e.size,
                                                     e.mtimeUnixMs, false, identity);
                    } else {
                        client_.DownloadFile(
                            shareId, e.relPath, fullLocal, e.size, profile,
                            [&](uint64_t delta, const std::string &) {
                                xferTotal += delta;
                                ULONGLONG el = GetTickCount64() - rateStart;
                                double bps = el > 50 ? (static_cast<double>(xferTotal) * 1000.0 / el) : 0.0;
                                double eta = bps > 512.0 && remBytes > 0 ? (static_cast<double>(remBytes) / bps) : -1.0;
                                EnterCriticalSection(&cs_);
                                snapshot_.transferBytesPerSec = bps;
                                snapshot_.transferEtaSeconds = eta;
                                snapshot_.currentSyncFile = fullLocal;
                                LeaveCriticalSection(&cs_);
                                PostUiUpdate();
                            },
                            e.mtimeUnixMs);
                    }
                    EnterCriticalSection(&cs_);
                    recentDownloads_[fullLocal] = GetTickCount64();
                    LeaveCriticalSection(&cs_);
                }
                if (remaining > 0) --remaining;
                remBytes = remBytes > e.size ? (remBytes - e.size) : 0;
                EnterCriticalSection(&cs_);
                snapshot_.sparseCount = remaining;
                snapshot_.remoteDirtyBytes = static_cast<int64_t>(remBytes);
                LeaveCriticalSection(&cs_);
            }

            if (totalPending > 0 || didManual) {
                DWORD dur = static_cast<DWORD>(GetTickCount64() - tStart);
                EnterCriticalSection(&cs_);
                RecordActivityLocked(didManual ? L"Manual Sync" : L"Delta Sync",
                                     dur, 0, pair.label.empty() ? pair.remoteShareId : pair.label);
                LeaveCriticalSection(&cs_);
            }
        }

        EnterCriticalSection(&cs_);
        snapshot_.syncRunning = false;
        snapshot_.sparseCount = 0;
        snapshot_.remoteDirtyBytes = 0;
        snapshot_.transferBytesPerSec = 0.0;
        snapshot_.transferEtaSeconds = -1.0;
        snapshot_.leftFill = 1.0f;
        snapshot_.rightFill = 1.0f;
        snapshot_.hasCompletedSync = true;
        GetLocalTime(&snapshot_.lastSyncTime);
        if (snapshot_.conflictCount > 0) {
            snapshot_.state = SyncVisualState::Conflict;
            snapshot_.statusText = cfg.showCount
                                       ? (L"Conflict (" + std::to_wstring(snapshot_.conflictCount) + L")")
                                       : L"Sync Conflict";
        } else if (!dirtyFiles_.empty()) {
            snapshot_.state = SyncVisualState::Uploading;
            snapshot_.dirtyCount = static_cast<int>(dirtyFiles_.size());
            snapshot_.statusText = cfg.showCount
                                       ? (L"Uploading (" + std::to_wstring(dirtyFiles_.size()) + L")")
                                       : L"Uploading...";
        } else {
            snapshot_.state = SyncVisualState::Synced;
            snapshot_.statusText = L"Synced";
        }
        LeaveCriticalSection(&cs_);
        PostUiUpdate();

        HANDLE waits[2] = {stopEvent_, wakeEvent_};
        DWORD delay = static_cast<DWORD>((std::max)(2, cfg.pollSeconds) * 1000);
        if (WaitForMultipleObjects(2, waits, FALSE, delay) == WAIT_OBJECT_0) break;
    }
}

}  // namespace synccrest::enhanced
