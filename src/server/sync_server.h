#pragma once

#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#include "server_config.h"
#include "server_indexer.h"

namespace synccrest::server {

struct ServerMetrics {
    int connectedClients = 0;
    uint64_t bytesSent = 0;
    uint64_t bytesRecv = 0;
    std::string tlsFingerprint;
    int listenPort = 9443;
    std::vector<ShareIndexStatus> shareStatuses;
};

class SyncServer {
public:
    SyncServer();
    ~SyncServer();

    SyncServer(const SyncServer &) = delete;
    SyncServer &operator=(const SyncServer &) = delete;

    bool Start(const ServerConfig &cfg, std::string &outError);
    void Stop();
    void ReloadConfig(const ServerConfig &cfg);
    void TriggerReindex();

    ServerMetrics GetMetrics() const;
    bool IsRunning() const { return running_.load(); }

private:
    static DWORD WINAPI AcceptThreadProc(LPVOID param);
    static DWORD WINAPI ClientThreadProc(LPVOID param);
    void HandleClientSocket(SOCKET sock);

    mutable CRITICAL_SECTION cs_{};
    ServerConfig cfg_;
    ServerIndexer indexer_;
    PCCERT_CONTEXT cert_ = nullptr;
    std::string tlsFingerprint_;

    SOCKET listenSock_ = INVALID_SOCKET;
    HANDLE acceptThread_ = nullptr;
    HANDLE stopEvent_ = nullptr;
    std::atomic<bool> running_{false};
    std::atomic<int> connectedClients_{0};
    std::atomic<uint64_t> bytesSent_{0};
    std::atomic<uint64_t> bytesRecv_{0};
};

}  // namespace synccrest::server
