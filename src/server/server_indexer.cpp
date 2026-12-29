#include "../common/tls_schannel.h"
#include "server_indexer.h"

#include <winioctl.h>
#include <algorithm>

namespace synccrest::server {

namespace {

std::string WideToUtf8Idx(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

bool CheckUsnJournalAvailable(const std::wstring &dirPath) {
    if (dirPath.size() < 3 || dirPath[1] != L':') return false;
    wchar_t volPath[8] = {L'\\', L'\\', L'.', L'\\', dirPath[0], L':', L'\0'};
    HANDLE hVol = CreateFileW(volPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, 0, nullptr);
    if (hVol == INVALID_HANDLE_VALUE) return false;
    USN_JOURNAL_DATA jd{};
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0,
                              &jd, sizeof(jd), &ret, nullptr);
    CloseHandle(hVol);
    return ok != FALSE;
}

}  // namespace

int64_t ServerIndexer::FileTimeToUnixMs(const FILETIME &ft) {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff) return 0;
    return static_cast<int64_t>((uli.QuadPart - kEpochDiff) / 10000ULL);
}

void ServerIndexer::WalkDirectoryLive(const std::wstring &root, const std::string &relPrefix,
                                      uint64_t seq, std::vector<IndexEntry> &out) {
    std::wstring pattern = root;
    if (!pattern.empty() && pattern.back() != L'\\') pattern.push_back(L'\\');
    pattern.push_back(L'*');

    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &fd,
                                    FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::string nameU8 = WideToUtf8Idx(fd.cFileName);
        if (nameU8.empty()) continue;
        std::string rel = relPrefix.empty() ? nameU8 : (relPrefix + "/" + nameU8);

        IndexEntry e;
        e.relPath = rel;
        e.isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        e.size = e.isDir ? 0u : ((static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow);
        e.mtimeUnixMs = FileTimeToUnixMs(fd.ftLastWriteTime);
        e.attrs = fd.dwFileAttributes;
        e.deleted = false;
        e.rev = seq;
        out.push_back(e);

        if (e.isDir && (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            std::wstring sub = root;
            if (!sub.empty() && sub.back() != L'\\') sub.push_back(L'\\');
            sub += fd.cFileName;
            WalkDirectoryLive(sub, rel, seq, out);
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

ServerIndexer::ServerIndexer() {
    InitializeCriticalSection(&cs_);
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
}

ServerIndexer::~ServerIndexer() {
    Stop();
    if (stopEvent_) CloseHandle(stopEvent_);
    DeleteCriticalSection(&cs_);
}

void ServerIndexer::Start(const std::vector<ServerShareConfig> &shares, ChangeCallback onChange) {
    Stop();
    ResetEvent(stopEvent_);
    EnterCriticalSection(&cs_);
    onChange_ = std::move(onChange);
    for (const auto &cfg : shares) {
        auto *ss = new ShareState();
        ss->cfg = cfg;
        ss->stopEvent = stopEvent_;
        if (cfg.indexingEnabled && cfg.localPath.find(L"{username}") == std::wstring::npos) {
            ss->usnActive = CheckUsnJournalAvailable(cfg.localPath);
            FullScanLocked(ss);
            ss->watchThread = CreateThread(nullptr, 0, WatchShareThreadProc, ss, 0, nullptr);
        }
        shares_.push_back(ss);
    }
    LeaveCriticalSection(&cs_);
}

void ServerIndexer::Stop() {
    if (stopEvent_) SetEvent(stopEvent_);
    std::vector<ShareState *> toDelete;
    EnterCriticalSection(&cs_);
    toDelete.swap(shares_);
    LeaveCriticalSection(&cs_);

    for (ShareState *ss : toDelete) {
        if (ss->watchThread) {
            WaitForSingleObject(ss->watchThread, 2500);
            CloseHandle(ss->watchThread);
        }
        delete ss;
    }
}

void ServerIndexer::FullScanLocked(ShareState *ss) {
    if (!ss || !ss->cfg.indexingEnabled) return;
    ++ss->changeSeq;
    std::vector<IndexEntry> walked;
    WalkDirectoryLive(ss->cfg.localPath, "", ss->changeSeq, walked);
    ss->entries.clear();
    for (auto &e : walked) {
        ss->entries[e.relPath] = std::move(e);
    }
}

void ServerIndexer::TriggerReindexAll() {
    EnterCriticalSection(&cs_);
    for (ShareState *ss : shares_) {
        if (ss->cfg.indexingEnabled && ss->cfg.localPath.find(L"{username}") == std::wstring::npos) {
            FullScanLocked(ss);
        }
    }
    LeaveCriticalSection(&cs_);
}

struct WatchParam {
    ServerIndexer *self;
    void *sharePtr;
};

DWORD WINAPI ServerIndexer::WatchShareThreadProc(LPVOID param) {
    auto *ss = reinterpret_cast<ShareState *>(param);
    if (!ss || !ss->cfg.indexingEnabled) return 0;

    HANDLE dir = CreateFileW(
        ss->cfg.localPath.c_str(),
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
        nullptr);
    if (dir == INVALID_HANDLE_VALUE) return 0;

    std::vector<BYTE> buf(65536u);
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    while (WaitForSingleObject(ss->stopEvent, 0) != WAIT_OBJECT_0) {
        ResetEvent(ov.hEvent);
        DWORD bytes = 0;
        BOOL ok = ReadDirectoryChangesW(
            dir, buf.data(), static_cast<DWORD>(buf.size()), TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE,
            &bytes, &ov, nullptr);
        if (!ok) break;
        HANDLE waits[2] = {ov.hEvent, ss->stopEvent};
        DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (w != WAIT_OBJECT_0) {
            CancelIo(dir);
            break;
        }
        if (!GetOverlappedResult(dir, &ov, &bytes, FALSE)) continue;
        // Increment sequence on change notifications; full stat happens on delta fetch.
        ++ss->changeSeq;
    }
    if (ov.hEvent) CloseHandle(ov.hEvent);
    CloseHandle(dir);
    return 0;
}

std::vector<IndexEntry> ServerIndexer::GetDeltaSince(const ServerShareConfig &share,
                                                     const std::wstring &resolvedRoot,
                                                     uint64_t sinceSeq,
                                                     uint64_t &outCurrentSeq) {
    std::vector<IndexEntry> result;
    if (!share.indexingEnabled || resolvedRoot != share.localPath) {
        outCurrentSeq = sinceSeq + 1;
        WalkDirectoryLive(resolvedRoot, "", outCurrentSeq, result);
        return result;
    }

    EnterCriticalSection(&cs_);
    ShareState *target = nullptr;
    for (ShareState *ss : shares_) {
        if (ss->cfg.id == share.id) {
            target = ss;
            break;
        }
    }
    if (!target) {
        LeaveCriticalSection(&cs_);
        outCurrentSeq = sinceSeq + 1;
        WalkDirectoryLive(resolvedRoot, "", outCurrentSeq, result);
        return result;
    }
    outCurrentSeq = target->changeSeq;
    if (sinceSeq == 0 || sinceSeq < target->changeSeq) {
        result.reserve(target->entries.size());
        for (const auto &kv : target->entries) {
            result.push_back(kv.second);
        }
    }
    LeaveCriticalSection(&cs_);
    return result;
}

std::vector<ShareIndexStatus> ServerIndexer::GetStatuses() const {
    std::vector<ShareIndexStatus> out;
    EnterCriticalSection(&cs_);
    out.reserve(shares_.size());
    for (const ShareState *ss : shares_) {
        ShareIndexStatus st;
        st.shareId = ss->cfg.id;
        st.indexingEnabled = ss->cfg.indexingEnabled;
        st.indexedCount = ss->entries.size();
        st.changeSeq = ss->changeSeq;
        st.usnActive = ss->usnActive;
        out.push_back(std::move(st));
    }
    LeaveCriticalSection(&cs_);
    return out;
}

}  // namespace synccrest::server
