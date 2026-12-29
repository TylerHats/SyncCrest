#pragma once

#include <windows.h>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "server_config.h"

namespace synccrest::server {

struct IndexEntry {
    std::string relPath;      // forward-slash UTF-8 relative path
    bool isDir = false;
    uint64_t size = 0;
    int64_t mtimeUnixMs = 0;
    uint32_t attrs = 0;
    std::string sha256;
    bool deleted = false;
    uint64_t rev = 0;         // monotonic change sequence number
};

struct ShareIndexStatus {
    std::string shareId;
    bool indexingEnabled = true;
    uint64_t indexedCount = 0;
    uint64_t changeSeq = 0;
    bool usnActive = false;
};

class ServerIndexer {
public:
    using ChangeCallback = std::function<void(const std::string &shareId, const IndexEntry &entry)>;

    ServerIndexer();
    ~ServerIndexer();

    void Start(const std::vector<ServerShareConfig> &shares, ChangeCallback onChange);
    void Stop();
    void TriggerReindexAll();
    void NotifyFileChanged(const std::string &shareId, const std::string &relPath);

    // Returns entries with rev > sinceSeq and sets outCurrentSeq.
    // For shares with indexingEnabled == false, walks live directory on demand.
    std::vector<IndexEntry> GetDeltaSince(const ServerShareConfig &share,
                                          const std::wstring &resolvedRoot,
                                          uint64_t sinceSeq,
                                          uint64_t &outCurrentSeq);

    std::vector<ShareIndexStatus> GetStatuses() const;

    static int64_t FileTimeToUnixMs(const FILETIME &ft);
    static void WalkDirectoryLive(const std::wstring &root, const std::string &relPrefix,
                                  uint64_t seq, std::vector<IndexEntry> &out);

private:
    struct ShareState {
        ServerIndexer *owner = nullptr;
        ServerShareConfig cfg;
        uint64_t changeSeq = 0;
        bool usnActive = false;
        std::map<std::string, IndexEntry> entries;
        HANDLE watchThread = nullptr;
        HANDLE stopEvent = nullptr;
    };

    static DWORD WINAPI WatchShareThreadProc(LPVOID param);
    void RunShareWatcher(ShareState *ss);
    void FullScanLocked(ShareState *ss);

    mutable CRITICAL_SECTION cs_{};
    ChangeCallback onChange_;
    std::vector<ShareState *> shares_;
    HANDLE stopEvent_ = nullptr;
};

}  // namespace synccrest::server
