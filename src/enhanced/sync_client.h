#pragma once

#include "../common/tls_schannel.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "../core/tunnel_tuner.h"
#include "../core/turnbuckle_protocol.h"

namespace synccrest::enhanced {

struct ServerShareSummary {
    std::string id;
    std::string name;
    bool indexingEnabled = true;
    bool readOnly = false;
};

struct ServerDiscoveryInfo {
    bool ok = false;
    std::string version;
    std::string authMode;
    std::string tlsFingerprint;
    bool autoTune = true;
    bool compression = true;
    int maxStreams = 8;
    int maxChunkKb = 1024;
    std::string error;
};

struct RemoteDeltaEntry {
    std::string relPath;
    bool isDir = false;
    uint64_t size = 0;
    int64_t mtimeUnixMs = 0;
    bool deleted = false;
    uint64_t rev = 0;
};

class SyncClient {
public:
    using BytesProgressCb = std::function<void(uint64_t deltaBytes, const std::string &relPath)>;

    SyncClient();
    ~SyncClient();

    bool ConnectAndAuthenticate(const std::wstring &host, int port,
                                const std::string &expectedFingerprint,
                                const std::string &authToken,
                                std::string &outError);
    void Disconnect();
    bool IsConnected() const { return connected_.load(); }

    // One-shot discovery (HELLO -> SERVER_INFO) for installer & Setup Wizard.
    static ServerDiscoveryInfo ProbeServerInfo(const std::wstring &host, int port,
                                               DWORD timeoutMs = 4000);

    bool ListShares(std::vector<ServerShareSummary> &outShares);
    bool GetTreeDelta(const std::string &shareId, uint64_t sinceSeq,
                      std::vector<RemoteDeltaEntry> &outEntries, uint64_t &outCursor);
    bool FetchChunkBytes(const std::string &shareId, const std::string &relPath,
                         uint64_t offset, uint32_t length,
                         std::vector<uint8_t> &outBytes);
    bool DownloadFile(const std::string &shareId, const std::string &relPath,
                      const std::wstring &destPath, uint64_t expectedSize,
                      const core::TunnelProfile &profile, BytesProgressCb onProgress,
                      int64_t mtimeUnixMs = 0);
    bool UploadFile(const std::string &shareId, const std::string &relPath,
                    const std::wstring &srcPath, const core::TunnelProfile &profile,
                    BytesProgressCb onProgress);
    bool Ping(double &outRttMs);

    const ServerDiscoveryInfo &GetServerInfo() const { return serverInfo_; }

private:
    TlsSocket tls_;
    std::atomic<bool> connected_{false};
    uint32_t nextStreamId_ = 1;
    ServerDiscoveryInfo serverInfo_;
    mutable CRITICAL_SECTION txCs_{};
    mutable CRITICAL_SECTION cs_{};
};

}  // namespace synccrest::enhanced
