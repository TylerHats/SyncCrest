#include "sync_server.h"

#include <ws2tcpip.h>

#include <algorithm>
#include <map>

#include "../common/app_info.h"
#include "../common/tls_schannel.h"
#include "../core/json_lite.h"
#include "../core/protocol.h"

namespace synccrest::server {

namespace {

std::string WideToUtf8Srv(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWideSrv(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

std::wstring JoinSharePathSafe(const std::wstring &root, const std::string &relPathUtf8) {
    if (!core::IsSafeRelativePath(relPathUtf8)) return L"";
    std::wstring rel = Utf8ToWideSrv(relPathUtf8);
    for (wchar_t &c : rel) {
        if (c == L'/') c = L'\\';
    }
    std::wstring full = root;
    if (!full.empty() && full.back() != L'\\') full.push_back(L'\\');
    full += rel;
    return full;
}

void EnsureParentDirs(const std::wstring &filePath) {
    size_t pos = 0;
    while ((pos = filePath.find(L'\\', pos)) != std::wstring::npos) {
        if (pos > 2) {
            CreateDirectoryW(filePath.substr(0, pos).c_str(), nullptr);
        }
        ++pos;
    }
}

struct ClientCtx {
    SyncServer *server = nullptr;
    SOCKET sock = INVALID_SOCKET;
};

}  // namespace

SyncServer::SyncServer() {
    InitializeCriticalSection(&cs_);
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
}

SyncServer::~SyncServer() {
    Stop();
    if (stopEvent_) CloseHandle(stopEvent_);
    DeleteCriticalSection(&cs_);
}

bool SyncServer::Start(const ServerConfig &cfg, std::string &outError) {
    Stop();
    outError.clear();
    cfg_ = cfg;

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        outError = "WSAStartup failed";
        return false;
    }

    std::wstring outThumb;
    cert_ = EnsureServerTlsCert(cfg_.tlsCertThumbprint, outThumb, tlsFingerprint_);
    if (!cert_) {
        outError = "Failed to initialize server TLS certificate";
        return false;
    }
    if (!outThumb.empty() && outThumb != cfg_.tlsCertThumbprint) {
        cfg_.tlsCertThumbprint = outThumb;
        SaveServerConfig(cfg_);
    }

    SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    } else {
        DWORD v6only = 0;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char *>(&v6only), sizeof(v6only));
    }
    if (s == INVALID_SOCKET) {
        outError = "Failed to create listen socket";
        return false;
    }

    int reuse = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&reuse), sizeof(reuse));

    sockaddr_in6 addr6{};
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = in6addr_any;
    addr6.sin6_port = htons(static_cast<u_short>(cfg_.listenPort));
    if (bind(s, reinterpret_cast<sockaddr *>(&addr6), sizeof(addr6)) != 0) {
        sockaddr_in addr4{};
        addr4.sin_family = AF_INET;
        addr4.sin_addr.s_addr = INADDR_ANY;
        addr4.sin_port = htons(static_cast<u_short>(cfg_.listenPort));
        if (bind(s, reinterpret_cast<sockaddr *>(&addr4), sizeof(addr4)) != 0) {
            closesocket(s);
            outError = "Failed to bind port " + std::to_string(cfg_.listenPort);
            return false;
        }
    }

    if (listen(s, SOMAXCONN) != 0) {
        closesocket(s);
        outError = "Failed to listen on socket";
        return false;
    }

    listenSock_ = s;
    ResetEvent(stopEvent_);
    indexer_.Start(cfg_.shares, nullptr);
    running_.store(true);
    acceptThread_ = CreateThread(nullptr, 0, AcceptThreadProc, this, 0, nullptr);
    return true;
}

void SyncServer::Stop() {
    running_.store(false);
    if (stopEvent_) SetEvent(stopEvent_);
    if (listenSock_ != INVALID_SOCKET) {
        closesocket(listenSock_);
        listenSock_ = INVALID_SOCKET;
    }
    if (acceptThread_) {
        WaitForSingleObject(acceptThread_, 3000);
        CloseHandle(acceptThread_);
        acceptThread_ = nullptr;
    }
    indexer_.Stop();
    if (cert_) {
        CertFreeCertificateContext(cert_);
        cert_ = nullptr;
    }
}

void SyncServer::ReloadConfig(const ServerConfig &cfg) {
    int oldPort = 0;
    EnterCriticalSection(&cs_);
    oldPort = cfg_.listenPort;
    cfg_ = cfg;
    LeaveCriticalSection(&cs_);
    if (running_.load() && oldPort != cfg.listenPort) {
        std::string err;
        Start(cfg, err);
        return;
    }
    indexer_.Start(cfg.shares, nullptr);
}

void SyncServer::TriggerReindex() {
    indexer_.TriggerReindexAll();
}

ServerMetrics SyncServer::GetMetrics() const {
    ServerMetrics m;
    m.connectedClients = connectedClients_.load();
    m.bytesSent = bytesSent_.load();
    m.bytesRecv = bytesRecv_.load();
    m.tlsFingerprint = tlsFingerprint_;
    m.listenPort = cfg_.listenPort;
    m.shareStatuses = indexer_.GetStatuses();
    return m;
}

DWORD WINAPI SyncServer::AcceptThreadProc(LPVOID param) {
    auto *self = reinterpret_cast<SyncServer *>(param);
    while (self->running_.load()) {
        SOCKET clientSock = accept(self->listenSock_, nullptr, nullptr);
        if (clientSock == INVALID_SOCKET) {
            if (!self->running_.load()) break;
            Sleep(50);
            continue;
        }
        if (self->connectedClients_.load() >= 128) {
            closesocket(clientSock);
            continue;
        }
        auto *ctx = new ClientCtx{self, clientSock};
        HANDLE th = CreateThread(nullptr, 0, ClientThreadProc, ctx, 0, nullptr);
        if (th) {
            CloseHandle(th);
        } else {
            closesocket(clientSock);
            delete ctx;
        }
    }
    return 0;
}

DWORD WINAPI SyncServer::ClientThreadProc(LPVOID param) {
    auto *ctx = reinterpret_cast<ClientCtx *>(param);
    if (ctx && ctx->server) {
        ctx->server->connectedClients_.fetch_add(1);
        ctx->server->HandleClientSocket(ctx->sock);
        ctx->server->connectedClients_.fetch_sub(1);
    }
    delete ctx;
    return 0;
}

void SyncServer::HandleClientSocket(SOCKET sock) {
    TlsSocket tls;
    std::string tlsErr;
    if (!tls.AcceptServer(sock, cert_, tlsErr)) {
        // AcceptServer already calls Close() which closes sock on failure.
        return;
    }

    bool authed = false;
    bool authedViaSspi = false;
    std::string authUser;
    CredHandle sspiCred{};
    bool hasSspiCred = false;
    CtxtHandle sspiCtx{};
    bool hasSspiCtx = false;
    SecInvalidateHandle(&sspiCred);
    SecInvalidateHandle(&sspiCtx);
    struct ActiveUpload {
        std::wstring tmpPath;
        std::wstring finalPath;
        std::string shareId;
        std::string relPath;
        bool corrupt = false;
    };
    std::map<uint32_t, ActiveUpload> activeUploads;

    auto cleanupSspi = [&]() {
        if (hasSspiCtx) {
            DeleteSecurityContext(&sspiCtx);
            SecInvalidateHandle(&sspiCtx);
            hasSspiCtx = false;
        }
        if (hasSspiCred) {
            FreeCredentialsHandle(&sspiCred);
            SecInvalidateHandle(&sspiCred);
            hasSspiCred = false;
        }
    };

    auto runImpersonated = [&](auto &&fn) -> bool {
        if (authedViaSspi) {
            if (!hasSspiCtx || ImpersonateSecurityContext(&sspiCtx) != SEC_E_OK) {
                return false;
            }
            fn();
            RevertSecurityContext(&sspiCtx);
            return true;
        }
        fn();
        return true;
    };

    core::WireFrame f;
    while (running_.load() && tls.RecvFrame(f)) {
        bytesRecv_.fetch_add(f.payload.size() + core::kFrameHeaderSize);

        ServerConfig localCfg;
        EnterCriticalSection(&cs_);
        localCfg = cfg_;
        LeaveCriticalSection(&cs_);

        auto sendJson = [&](core::FrameType t, uint32_t sid, const core::JsonValue &j, uint8_t flags = 0) {
            core::WireFrame resp = core::BuildJsonFrame(t, sid, j, flags, localCfg.compressionEnabled);
            bytesSent_.fetch_add(resp.payload.size() + core::kFrameHeaderSize);
            return tls.SendFrame(resp);
        };

        if (f.header.type == core::FrameType::Hello) {
            core::JsonValue info = core::JsonValue::MakeObject();
            info["version"] = WideToUtf8Srv(APP_VERSION_STR);
            info["auth_mode"] = localCfg.authMode;
            info["tls_fingerprint"] = tlsFingerprint_;
            info["auto_tune"] = localCfg.autoTuneDefaults;
            info["compression"] = localCfg.compressionEnabled;
            info["max_streams"] = localCfg.maxStreamsPerClient;
            info["max_chunk_kb"] = localCfg.maxChunkSizeKb;
            sendJson(core::FrameType::ServerInfo, f.header.streamId, info);
            continue;
        }

        if (f.header.type == core::FrameType::Ping) {
            core::WireFrame pong = core::BuildFrame(core::FrameType::Pong, f.header.streamId,
                                                    f.payload.data(), f.payload.size());
            tls.SendFrame(pong);
            continue;
        }

        if (f.header.type == core::FrameType::AuthSspiStep) {
            if (localCfg.authMode != "sspi" && localCfg.authMode != "both") {
                core::JsonValue err = core::JsonValue::MakeObject();
                err["ok"] = false;
                err["error"] = "sspi_disabled";
                sendJson(core::FrameType::AuthErr, f.header.streamId, err, core::FLAG_ERROR);
                continue;
            }
            if (!hasSspiCred) {
                TimeStamp ts{};
                SECURITY_STATUS st = AcquireCredentialsHandleW(
                    nullptr, const_cast<LPWSTR>(L"Negotiate"), SECPKG_CRED_INBOUND,
                    nullptr, nullptr, nullptr, nullptr, &sspiCred, &ts);
                if (st != SEC_E_OK) {
                    core::JsonValue err = core::JsonValue::MakeObject();
                    err["ok"] = false;
                    err["error"] = "sspi_acquire_failed";
                    sendJson(core::FrameType::AuthErr, f.header.streamId, err, core::FLAG_ERROR);
                    continue;
                }
                hasSspiCred = true;
            }

            SecBuffer inBuf{static_cast<DWORD>(f.payload.size()), SECBUFFER_TOKEN,
                            f.payload.empty() ? nullptr : f.payload.data()};
            SecBufferDesc inDesc{SECBUFFER_VERSION, 1, &inBuf};
            SecBuffer outBuf{0, SECBUFFER_TOKEN, nullptr};
            SecBufferDesc outDesc{SECBUFFER_VERSION, 1, &outBuf};
            ULONG ctxAttr = 0;
            TimeStamp ts{};
            SECURITY_STATUS st = AcceptSecurityContext(
                &sspiCred, hasSspiCtx ? &sspiCtx : nullptr, &inDesc,
                ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONNECTION,
                SECURITY_NATIVE_DREP, &sspiCtx, &outDesc, &ctxAttr, &ts);

            if (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_OK) {
                hasSspiCtx = true;
            }
            if (st == SEC_I_CONTINUE_NEEDED) {
                core::WireFrame stepF = core::BuildFrame(
                    core::FrameType::AuthSspiStep, f.header.streamId,
                    static_cast<const uint8_t *>(outBuf.pvBuffer), outBuf.cbBuffer);
                if (outBuf.pvBuffer) FreeContextBuffer(outBuf.pvBuffer);
                tls.SendFrame(stepF);
                continue;
            }
            if (outBuf.pvBuffer) FreeContextBuffer(outBuf.pvBuffer);
            if (st == SEC_E_OK) {
                SecPkgContext_NamesW names{};
                if (QueryContextAttributesW(&sspiCtx, SECPKG_ATTR_NAMES, &names) == SEC_E_OK &&
                    names.sUserName) {
                    std::wstring fullUser = names.sUserName;
                    FreeContextBuffer(names.sUserName);
                    size_t bs = fullUser.find_last_of(L'\\');
                    std::wstring shortUser = (bs == std::wstring::npos) ? fullUser : fullUser.substr(bs + 1);
                    authUser = WideToUtf8Srv(shortUser);
                }
                authed = true;
                authedViaSspi = true;
                core::JsonValue ok = core::JsonValue::MakeObject();
                ok["ok"] = true;
                ok["username"] = authUser;
                ok["method"] = "sspi";
                sendJson(core::FrameType::AuthOk, f.header.streamId, ok);
                continue;
            }
            cleanupSspi();
            core::JsonValue err = core::JsonValue::MakeObject();
            err["ok"] = false;
            err["error"] = "sspi_rejected";
            sendJson(core::FrameType::AuthErr, f.header.streamId, err, core::FLAG_ERROR);
            continue;
        }

        if (f.header.type == core::FrameType::AuthToken) {
            core::JsonValue req;
            core::JsonValue resp = core::JsonValue::MakeObject();
            if (core::DecodeJsonFrame(f, req) &&
                (localCfg.authMode == "token" || localCfg.authMode == "both")) {
                std::string token = req.GetString("token");
                if (VerifyServerToken(localCfg, token, authUser)) {
                    authed = true;
                    resp["ok"] = true;
                    resp["username"] = authUser;
                    sendJson(core::FrameType::AuthOk, f.header.streamId, resp);
                    continue;
                }
            }
            resp["ok"] = false;
            resp["error"] = "invalid_token";
            sendJson(core::FrameType::AuthErr, f.header.streamId, resp, core::FLAG_ERROR);
            continue;
        }

        if (!authed) {
            core::JsonValue err = core::JsonValue::MakeObject();
            err["error"] = "unauthorized";
            sendJson(core::FrameType::AuthErr, f.header.streamId, err, core::FLAG_ERROR);
            continue;
        }

        if (f.header.type == core::FrameType::ListShares) {
            core::JsonValue arr = core::JsonValue::MakeArray();
            for (const auto &sc : localCfg.shares) {
                core::JsonValue it = core::JsonValue::MakeObject();
                it["id"] = sc.id;
                it["name"] = sc.name;
                it["indexing_enabled"] = sc.indexingEnabled;
                it["read_only"] = sc.readOnly;
                arr.arrayVal.push_back(std::move(it));
            }
            core::JsonValue resp = core::JsonValue::MakeObject();
            resp["shares"] = std::move(arr);
            sendJson(core::FrameType::SharesList, f.header.streamId, resp);
            continue;
        }

        auto findShare = [&](const std::string &id, ServerShareConfig &outSc, std::wstring &outRoot) -> bool {
            for (const auto &sc : localCfg.shares) {
                if (sc.id == id) {
                    if (!ExpandSharePathForUser(sc.localPath, authUser, outRoot)) return false;
                    outSc = sc;
                    return true;
                }
            }
            return false;
        };

        if (f.header.type == core::FrameType::GetTreeDelta) {
            core::JsonValue req;
            if (!core::DecodeJsonFrame(f, req)) continue;
            std::string shareId = req.GetString("share_id");
            uint64_t sinceSeq = static_cast<uint64_t>(req.GetInt("since_seq", 0));

            ServerShareConfig sc;
            std::wstring root;
            if (!findShare(shareId, sc, root)) {
                core::JsonValue err = core::JsonValue::MakeObject();
                err["error"] = "share_not_found";
                sendJson(core::FrameType::OpAck, f.header.streamId, err, core::FLAG_ERROR);
                continue;
            }
            uint64_t curSeq = 0;
            std::vector<IndexEntry> entries;
            if (!runImpersonated([&]() {
                    entries = indexer_.GetDeltaSince(sc, root, sinceSeq, curSeq);
                })) {
                core::JsonValue err = core::JsonValue::MakeObject();
                err["error"] = "impersonation_failed";
                sendJson(core::FrameType::OpAck, f.header.streamId, err, core::FLAG_ERROR);
                continue;
            }
            core::JsonValue resp = core::JsonValue::MakeObject();
            resp["share_id"] = shareId;
            resp["cursor"] = curSeq;
            core::JsonValue arr = core::JsonValue::MakeArray();
            for (const auto &e : entries) {
                core::JsonValue je = core::JsonValue::MakeObject();
                je["rel_path"] = e.relPath;
                je["is_dir"] = e.isDir;
                je["size"] = e.size;
                je["mtime_unix_ms"] = e.mtimeUnixMs;
                je["attrs"] = static_cast<int64_t>(e.attrs);
                je["deleted"] = e.deleted;
                je["rev"] = e.rev;
                arr.arrayVal.push_back(std::move(je));
            }
            resp["entries"] = std::move(arr);
            sendJson(core::FrameType::TreeDelta, f.header.streamId, resp);
            continue;
        }

        if (f.header.type == core::FrameType::DownloadChunk) {
            core::JsonValue req;
            if (!core::DecodeJsonFrame(f, req)) continue;
            std::string shareId = req.GetString("share_id");
            std::string relPath = req.GetString("rel_path");
            uint64_t offset = static_cast<uint64_t>(req.GetInt("offset", 0));
            uint32_t length = static_cast<uint32_t>((std::min<int64_t>)(req.GetInt("length", 1048576), 8 * 1024 * 1024));

            ServerShareConfig sc;
            std::wstring root;
            if (!findShare(shareId, sc, root)) continue;
            std::wstring full = JoinSharePathSafe(root, relPath);
            if (full.empty()) continue;

            HANDLE h = INVALID_HANDLE_VALUE;
            std::vector<uint8_t> buf(core::kChunkMetaSize + length);
            DWORD rd = 0;
            bool impOk = runImpersonated([&]() {
                h = CreateFileW(full.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (h != INVALID_HANDLE_VALUE) {
                    LARGE_INTEGER li{};
                    li.QuadPart = static_cast<LONGLONG>(offset);
                    SetFilePointerEx(h, li, nullptr, FILE_BEGIN);
                    ReadFile(h, buf.data() + core::kChunkMetaSize, length, &rd, nullptr);
                    CloseHandle(h);
                }
            });
            if (!impOk || h == INVALID_HANDLE_VALUE) {
                core::JsonValue err = core::JsonValue::MakeObject();
                err["error"] = impOk ? "open_failed" : "impersonation_failed";
                sendJson(core::FrameType::OpAck, f.header.streamId, err, core::FLAG_ERROR);
                continue;
            }

            core::ChunkDataMeta meta;
            meta.offset = offset;
            meta.rawLen = rd;
            ComputeSha256Bytes(buf.data() + core::kChunkMetaSize, rd, meta.sha256);
            core::EncodeChunkMeta(meta, buf.data());

            bool tryComp = localCfg.compressionEnabled && !core::ShouldSkipCompression(relPath);
            core::WireFrame outF = core::BuildFrame(
                core::FrameType::ChunkData, f.header.streamId,
                buf.data(), core::kChunkMetaSize + rd, core::FLAG_END_STREAM, tryComp);
            bytesSent_.fetch_add(outF.payload.size() + core::kFrameHeaderSize);
            tls.SendFrame(outF);
            continue;
        }

        if (f.header.type == core::FrameType::UploadBegin) {
            core::JsonValue req;
            if (!core::DecodeJsonFrame(f, req)) continue;
            std::string shareId = req.GetString("share_id");
            std::string relPath = req.GetString("rel_path");
            ServerShareConfig sc;
            std::wstring root;
            if (!findShare(shareId, sc, root) || sc.readOnly) {
                core::JsonValue err = core::JsonValue::MakeObject();
                err["error"] = sc.readOnly ? "read_only" : "share_not_found";
                sendJson(core::FrameType::UploadAck, f.header.streamId, err, core::FLAG_ERROR);
                continue;
            }
            std::wstring finalPath = JoinSharePathSafe(root, relPath);
            if (finalPath.empty()) continue;
            if (activeUploads.size() >= 32) {
                core::JsonValue err = core::JsonValue::MakeObject();
                err["error"] = "too_many_uploads";
                sendJson(core::FrameType::UploadAck, f.header.streamId, err, core::FLAG_ERROR);
                continue;
            }
            std::wstring tmpPath = finalPath + L".sc2tmp";
            bool created = false;
            bool impOk = runImpersonated([&]() {
                EnsureParentDirs(finalPath);
                HANDLE h = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (h != INVALID_HANDLE_VALUE) {
                    CloseHandle(h);
                    created = true;
                }
            });
            if (impOk && created) {
                activeUploads[f.header.streamId] = ActiveUpload{tmpPath, finalPath, shareId, relPath, false};
                core::JsonValue ack = core::JsonValue::MakeObject();
                ack["ok"] = true;
                sendJson(core::FrameType::UploadAck, f.header.streamId, ack);
            } else {
                core::JsonValue err = core::JsonValue::MakeObject();
                err["error"] = impOk ? "access_denied" : "impersonation_failed";
                sendJson(core::FrameType::UploadAck, f.header.streamId, err, core::FLAG_ERROR);
            }
            continue;
        }

        if (f.header.type == core::FrameType::UploadChunk) {
            auto it = activeUploads.find(f.header.streamId);
            if (it == activeUploads.end()) continue;
            std::vector<uint8_t> raw;
            if (!core::UnwrapFramePayload(f, raw) || raw.size() < core::kChunkMetaSize) {
                it->second.corrupt = true;
                continue;
            }
            core::ChunkDataMeta meta;
            if (!core::DecodeChunkMeta(raw.data(), raw.size(), meta)) {
                it->second.corrupt = true;
                continue;
            }
            size_t dataLen = raw.size() - core::kChunkMetaSize;
            uint8_t digest[32]{};
            if (!ComputeSha256Bytes(raw.data() + core::kChunkMetaSize, dataLen, digest) ||
                std::memcmp(digest, meta.sha256, 32) != 0) {
                it->second.corrupt = true;
                continue;
            }
            if (!runImpersonated([&]() {
                    HANDLE h = CreateFileW(it->second.tmpPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (h != INVALID_HANDLE_VALUE) {
                        LARGE_INTEGER li{};
                        li.QuadPart = static_cast<LONGLONG>(meta.offset);
                        SetFilePointerEx(h, li, nullptr, FILE_BEGIN);
                        DWORD wr = 0;
                        WriteFile(h, raw.data() + core::kChunkMetaSize,
                                  static_cast<DWORD>(dataLen), &wr, nullptr);
                        CloseHandle(h);
                    }
                })) {
                it->second.corrupt = true;
            }
            continue;
        }

        if (f.header.type == core::FrameType::UploadCommit) {
            auto it = activeUploads.find(f.header.streamId);
            core::JsonValue ack = core::JsonValue::MakeObject();
            if (it != activeUploads.end()) {
                if (it->second.corrupt) {
                    runImpersonated([&]() { DeleteFileW(it->second.tmpPath.c_str()); });
                    ack["ok"] = false;
                    ack["error"] = "checksum_mismatch";
                    activeUploads.erase(it);
                    sendJson(core::FrameType::UploadAck, f.header.streamId, ack, core::FLAG_ERROR);
                } else {
                    bool ok = false;
                    runImpersonated([&]() {
                        ok = MoveFileExW(it->second.tmpPath.c_str(), it->second.finalPath.c_str(),
                                         MOVEFILE_REPLACE_EXISTING) != FALSE;
                    });
                    if (ok) indexer_.NotifyFileChanged(it->second.shareId, it->second.relPath);
                    ack["ok"] = ok;
                    activeUploads.erase(it);
                    sendJson(core::FrameType::UploadAck, f.header.streamId, ack, ok ? 0 : core::FLAG_ERROR);
                }
            } else {
                ack["ok"] = false;
                ack["error"] = "no_active_upload";
                sendJson(core::FrameType::UploadAck, f.header.streamId, ack, core::FLAG_ERROR);
            }
            continue;
        }

        if (f.header.type == core::FrameType::Mkdir) {
            core::JsonValue req;
            if (!core::DecodeJsonFrame(f, req)) continue;
            ServerShareConfig sc;
            std::wstring root;
            bool ok = false;
            std::string shareId = req.GetString("share_id");
            std::string relPath = req.GetString("rel_path");
            if (findShare(shareId, sc, root) && !sc.readOnly) {
                std::wstring full = JoinSharePathSafe(root, relPath);
                if (!full.empty()) {
                    runImpersonated([&]() {
                        ok = CreateDirectoryW(full.c_str(), nullptr) != FALSE ||
                             GetLastError() == ERROR_ALREADY_EXISTS;
                    });
                    if (ok) indexer_.NotifyFileChanged(shareId, relPath);
                }
            }
            core::JsonValue ack = core::JsonValue::MakeObject();
            ack["ok"] = ok;
            sendJson(core::FrameType::OpAck, f.header.streamId, ack, ok ? 0 : core::FLAG_ERROR);
            continue;
        }

        if (f.header.type == core::FrameType::DeleteItem) {
            core::JsonValue req;
            if (!core::DecodeJsonFrame(f, req)) continue;
            ServerShareConfig sc;
            std::wstring root;
            bool ok = false;
            std::string shareId = req.GetString("share_id");
            std::string relPath = req.GetString("rel_path");
            if (findShare(shareId, sc, root) && !sc.readOnly) {
                std::wstring full = JoinSharePathSafe(root, relPath);
                if (!full.empty()) {
                    runImpersonated([&]() {
                        DWORD attr = GetFileAttributesW(full.c_str());
                        if (attr != INVALID_FILE_ATTRIBUTES) {
                            ok = (attr & FILE_ATTRIBUTE_DIRECTORY)
                                     ? (RemoveDirectoryW(full.c_str()) != FALSE)
                                     : (DeleteFileW(full.c_str()) != FALSE);
                        }
                    });
                    if (ok) indexer_.NotifyFileChanged(shareId, relPath);
                }
            }
            core::JsonValue ack = core::JsonValue::MakeObject();
            ack["ok"] = ok;
            sendJson(core::FrameType::OpAck, f.header.streamId, ack, ok ? 0 : core::FLAG_ERROR);
            continue;
        }
    }

    for (const auto &kv : activeUploads) {
        runImpersonated([&]() { DeleteFileW(kv.second.tmpPath.c_str()); });
    }
    cleanupSspi();
}

}  // namespace synccrest::server
