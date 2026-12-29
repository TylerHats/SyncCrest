#include "sync_client.h"

#include <algorithm>

#include "../core/json_lite.h"
#include "../core/lz4_codec.h"
#include "../core/protocol.h"

namespace synccrest::enhanced {

SyncClient::SyncClient() {
    InitializeCriticalSection(&txCs_);
    InitializeCriticalSection(&cs_);
}

SyncClient::~SyncClient() {
    Disconnect();
    DeleteCriticalSection(&cs_);
    DeleteCriticalSection(&txCs_);
}

void SyncClient::Disconnect() {
    connected_.store(false);
    EnterCriticalSection(&txCs_);
    EnterCriticalSection(&cs_);
    tls_.Close();
    connected_.store(false);
    LeaveCriticalSection(&cs_);
    LeaveCriticalSection(&txCs_);
}

ServerDiscoveryInfo SyncClient::ProbeServerInfo(const std::wstring &host, int port,
                                                DWORD timeoutMs) {
    ServerDiscoveryInfo info;
    TlsSocket sock;
    std::string peerFp;
    if (!sock.ConnectClient(host, port, "", timeoutMs, peerFp, info.error)) {
        return info;
    }
    core::JsonValue hello = core::JsonValue::MakeObject();
    hello["client"] = "SyncCrest";
    core::WireFrame hf = core::BuildJsonFrame(core::FrameType::Hello, 1, hello);
    if (!sock.SendFrame(hf)) {
        info.error = "Failed sending HELLO";
        return info;
    }
    core::WireFrame rf;
    if (!sock.RecvFrame(rf) || rf.header.type != core::FrameType::ServerInfo) {
        info.error = "Invalid SERVER_INFO response";
        return info;
    }
    core::JsonValue j;
    if (!core::DecodeJsonFrame(rf, j)) {
        info.error = "Failed decoding SERVER_INFO";
        return info;
    }
    info.ok = true;
    info.version = j.GetString("version");
    info.authMode = j.GetString("auth_mode", "both");
    info.tlsFingerprint = j.GetString("tls_fingerprint", peerFp);
    info.autoTune = j.GetBool("auto_tune", true);
    info.compression = j.GetBool("compression", true);
    info.maxStreams = static_cast<int>(j.GetInt("max_streams", 8));
    info.maxChunkKb = static_cast<int>(j.GetInt("max_chunk_kb", 1024));
    return info;
}

bool SyncClient::ConnectAndAuthenticate(const std::wstring &host, int port,
                                        const std::string &expectedFingerprint,
                                        const std::string &authToken,
                                        std::string &outError) {
    Disconnect();
    EnterCriticalSection(&txCs_);
    EnterCriticalSection(&cs_);
    std::string peerFp;
    if (!tls_.ConnectClient(host, port, expectedFingerprint, 5000, peerFp, outError)) {
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }

    uint32_t sid = nextStreamId_++;
    core::JsonValue hello = core::JsonValue::MakeObject();
    hello["client"] = "SyncCrest";
    if (!tls_.SendFrame(core::BuildJsonFrame(core::FrameType::Hello, sid, hello))) {
        outError = "HELLO failed";
        tls_.Close();
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }
    core::WireFrame infoFrame;
    if (!tls_.RecvFrame(infoFrame) || infoFrame.header.type != core::FrameType::ServerInfo) {
        outError = "Missing SERVER_INFO";
        tls_.Close();
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }
    core::JsonValue ij;
    if (core::DecodeJsonFrame(infoFrame, ij)) {
        serverInfo_.ok = true;
        serverInfo_.version = ij.GetString("version");
        serverInfo_.authMode = ij.GetString("auth_mode", "both");
        serverInfo_.tlsFingerprint = ij.GetString("tls_fingerprint", peerFp);
        serverInfo_.autoTune = ij.GetBool("auto_tune", true);
        serverInfo_.compression = ij.GetBool("compression", true);
        serverInfo_.maxStreams = static_cast<int>(ij.GetInt("max_streams", 8));
        serverInfo_.maxChunkKb = static_cast<int>(ij.GetInt("max_chunk_kb", 1024));
    }

    // Use SSPI Negotiate (Kerberos/NTLM) when required or when no token is configured.
    bool trySspi = (serverInfo_.authMode == "sspi") ||
                   (serverInfo_.authMode == "both" && authToken.empty());
    if (trySspi) {
        CredHandle sspiCred{};
        CtxtHandle sspiCtx{};
        SecInvalidateHandle(&sspiCred);
        SecInvalidateHandle(&sspiCtx);
        TimeStamp ts{};
        std::wstring spn = L"SyncCrest/" + host;
        SECURITY_STATUS st = AcquireCredentialsHandleW(
            nullptr, const_cast<LPWSTR>(L"Negotiate"), SECPKG_CRED_OUTBOUND,
            nullptr, nullptr, nullptr, nullptr, &sspiCred, &ts);
        if (st == SEC_E_OK) {
            sid = nextStreamId_++;
            bool hasCtx = false;
            bool sspiOk = false;
            std::vector<uint8_t> inToken;
            for (int round = 0; round < 8; ++round) {
                SecBuffer inBuf{static_cast<DWORD>(inToken.size()), SECBUFFER_TOKEN,
                                inToken.empty() ? nullptr : inToken.data()};
                SecBufferDesc inDesc{SECBUFFER_VERSION, 1, &inBuf};
                SecBuffer outBuf{0, SECBUFFER_TOKEN, nullptr};
                SecBufferDesc outDesc{SECBUFFER_VERSION, 1, &outBuf};
                ULONG attr = 0;
                st = InitializeSecurityContextW(
                    &sspiCred, hasCtx ? &sspiCtx : nullptr, const_cast<LPWSTR>(spn.c_str()),
                    ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONNECTION, 0,
                    SECURITY_NATIVE_DREP, hasCtx ? &inDesc : nullptr, 0,
                    &sspiCtx, &outDesc, &attr, &ts);
                if (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_OK) hasCtx = true;
                if (outBuf.cbBuffer > 0 && outBuf.pvBuffer) {
                    core::WireFrame stepF = core::BuildFrame(
                        core::FrameType::AuthSspiStep, sid,
                        static_cast<const uint8_t *>(outBuf.pvBuffer), outBuf.cbBuffer);
                    FreeContextBuffer(outBuf.pvBuffer);
                    if (!tls_.SendFrame(stepF)) break;
                }
                core::WireFrame resp;
                if (!tls_.RecvFrame(resp)) break;
                if (resp.header.type == core::FrameType::AuthOk) {
                    sspiOk = true;
                    break;
                }
                if (resp.header.type == core::FrameType::AuthSspiStep) {
                    inToken = std::move(resp.payload);
                    continue;
                }
                break;
            }
            if (hasCtx) DeleteSecurityContext(&sspiCtx);
            FreeCredentialsHandle(&sspiCred);
            if (sspiOk) {
                connected_.store(true);
                LeaveCriticalSection(&cs_);
                LeaveCriticalSection(&txCs_);
                return true;
            }
        }
        if (serverInfo_.authMode == "sspi") {
            outError = "SSPI authentication failed";
            tls_.Close();
            LeaveCriticalSection(&cs_);
            LeaveCriticalSection(&txCs_);
            return false;
        }
    }

    // Token authentication.
    core::JsonValue tokReq = core::JsonValue::MakeObject();
    tokReq["token"] = authToken;
    sid = nextStreamId_++;
    if (!tls_.SendFrame(core::BuildJsonFrame(core::FrameType::AuthToken, sid, tokReq))) {
        outError = "Auth send failed";
        tls_.Close();
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }
    core::WireFrame authResp;
    if (!tls_.RecvFrame(authResp) || authResp.header.type != core::FrameType::AuthOk) {
        outError = "Authentication rejected";
        tls_.Close();
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }
    connected_.store(true);
    LeaveCriticalSection(&cs_);
    LeaveCriticalSection(&txCs_);
    return true;
}

bool SyncClient::ListShares(std::vector<ServerShareSummary> &outShares) {
    outShares.clear();
    EnterCriticalSection(&txCs_);
    EnterCriticalSection(&cs_);
    if (!connected_.load()) {
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }
    uint32_t sid = nextStreamId_++;
    bool ok = tls_.SendFrame(core::BuildFrame(core::FrameType::ListShares, sid, nullptr, 0));
    core::WireFrame resp;
    if (ok) ok = tls_.RecvFrame(resp) && resp.header.type == core::FrameType::SharesList;
    LeaveCriticalSection(&cs_);
    LeaveCriticalSection(&txCs_);
    if (!ok) return false;

    core::JsonValue j;
    if (!core::DecodeJsonFrame(resp, j)) return false;
    if (const auto *arr = j.Get("shares"); arr && arr->IsArray()) {
        for (const auto &it : arr->arrayVal) {
            if (!it.IsObject()) continue;
            ServerShareSummary s;
            s.id = it.GetString("id");
            s.name = it.GetString("name");
            s.indexingEnabled = it.GetBool("indexing_enabled", true);
            s.readOnly = it.GetBool("read_only", false);
            if (!s.id.empty()) outShares.push_back(std::move(s));
        }
    }
    return true;
}

bool SyncClient::GetTreeDelta(const std::string &shareId, uint64_t sinceSeq,
                              std::vector<RemoteDeltaEntry> &outEntries, uint64_t &outCursor) {
    outEntries.clear();
    outCursor = sinceSeq;
    EnterCriticalSection(&txCs_);
    EnterCriticalSection(&cs_);
    if (!connected_.load()) {
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }
    core::JsonValue req = core::JsonValue::MakeObject();
    req["share_id"] = shareId;
    req["since_seq"] = sinceSeq;
    uint32_t sid = nextStreamId_++;
    bool ok = tls_.SendFrame(core::BuildJsonFrame(core::FrameType::GetTreeDelta, sid, req));
    core::WireFrame resp;
    if (ok) ok = tls_.RecvFrame(resp) && resp.header.type == core::FrameType::TreeDelta;
    LeaveCriticalSection(&cs_);
    LeaveCriticalSection(&txCs_);
    if (!ok) return false;

    core::JsonValue j;
    if (!core::DecodeJsonFrame(resp, j)) return false;
    outCursor = static_cast<uint64_t>(j.GetInt("cursor", static_cast<int64_t>(sinceSeq)));
    if (const auto *arr = j.Get("entries"); arr && arr->IsArray()) {
        for (const auto &it : arr->arrayVal) {
            if (!it.IsObject()) continue;
            RemoteDeltaEntry e;
            e.relPath = it.GetString("rel_path");
            e.isDir = it.GetBool("is_dir", false);
            e.size = static_cast<uint64_t>(it.GetInt("size", 0));
            e.mtimeUnixMs = it.GetInt("mtime_unix_ms", 0);
            e.deleted = it.GetBool("deleted", false);
            e.rev = static_cast<uint64_t>(it.GetInt("rev", 0));
            if (!e.relPath.empty()) outEntries.push_back(std::move(e));
        }
    }
    return true;
}

bool SyncClient::FetchChunkBytes(const std::string &shareId, const std::string &relPath,
                                 uint64_t offset, uint32_t length,
                                 std::vector<uint8_t> &outBytes) {
    outBytes.clear();
    EnterCriticalSection(&txCs_);
    EnterCriticalSection(&cs_);
    if (!connected_.load()) {
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }
    core::JsonValue req = core::JsonValue::MakeObject();
    req["share_id"] = shareId;
    req["rel_path"] = relPath;
    req["offset"] = offset;
    req["length"] = static_cast<int64_t>(length);
    uint32_t sid = nextStreamId_++;
    bool sent = tls_.SendFrame(core::BuildJsonFrame(core::FrameType::DownloadChunk, sid, req));
    core::WireFrame resp;
    bool got = sent && tls_.RecvFrame(resp) && resp.header.type == core::FrameType::ChunkData;
    LeaveCriticalSection(&cs_);
    LeaveCriticalSection(&txCs_);

    if (!got) return false;
    std::vector<uint8_t> raw;
    if (!core::UnwrapFramePayload(resp, raw) || raw.size() < core::kChunkMetaSize) return false;
    core::ChunkDataMeta meta;
    if (!core::DecodeChunkMeta(raw.data(), raw.size(), meta)) return false;

    size_t dataBytes = raw.size() - core::kChunkMetaSize;
    if (meta.offset != offset || meta.rawLen != dataBytes) return false;
    uint8_t digest[32]{};
    if (!ComputeSha256Bytes(raw.data() + core::kChunkMetaSize, dataBytes, digest) ||
        std::memcmp(digest, meta.sha256, 32) != 0) {
        return false;
    }
    if (dataBytes > 0) {
        outBytes.assign(raw.data() + core::kChunkMetaSize, raw.data() + raw.size());
    }
    return true;
}

bool SyncClient::DownloadFile(const std::string &shareId, const std::string &relPath,
                              const std::wstring &destPath, uint64_t expectedSize,
                              const core::TunnelProfile &profile, BytesProgressCb onProgress,
                              int64_t mtimeUnixMs) {
    std::wstring tmpPath = destPath + L".synccrest.tmp";
    HANDLE h = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    uint64_t offset = 0;
    uint32_t chunkLen = (std::max<uint32_t>)(65536u, profile.chunkSizeBytes);
    bool ok = true;

    while (offset < expectedSize || (expectedSize == 0 && offset == 0)) {
        uint32_t reqLen = expectedSize == 0
                              ? 0u
                              : static_cast<uint32_t>((std::min<uint64_t>)(chunkLen, expectedSize - offset));
        std::vector<uint8_t> chunkData;
        if (!FetchChunkBytes(shareId, relPath, offset, reqLen, chunkData)) {
            ok = false;
            break;
        }
        size_t dataBytes = chunkData.size();
        if (dataBytes > 0) {
            DWORD wr = 0;
            if (!WriteFile(h, chunkData.data(), static_cast<DWORD>(dataBytes), &wr, nullptr) ||
                wr != static_cast<DWORD>(dataBytes)) {
                ok = false;
                break;
            }
            offset += dataBytes;
            if (onProgress) onProgress(dataBytes, relPath);
        }
        if (expectedSize == 0 || dataBytes == 0) break;
    }

    if (ok && expectedSize > 0 && offset < expectedSize) {
        ok = false;
    }
    if (ok && mtimeUnixMs > 0) {
        constexpr uint64_t kEpochDiff = 116444736000000000ULL;
        ULARGE_INTEGER uli{};
        uli.QuadPart = static_cast<uint64_t>(mtimeUnixMs) * 10000ULL + kEpochDiff;
        FILETIME ft{uli.LowPart, uli.HighPart};
        SetFileTime(h, nullptr, nullptr, &ft);
    }

    CloseHandle(h);
    if (ok) {
        if (!MoveFileExW(tmpPath.c_str(), destPath.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            ok = false;
        }
    }
    if (!ok) {
        DeleteFileW(tmpPath.c_str());
    }
    return ok;
}

bool SyncClient::UploadFile(const std::string &shareId, const std::string &relPath,
                            const std::wstring &srcPath, const core::TunnelProfile &profile,
                            BytesProgressCb onProgress) {
    HANDLE h = CreateFileW(srcPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    EnterCriticalSection(&txCs_);
    EnterCriticalSection(&cs_);
    if (!connected_.load()) {
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        CloseHandle(h);
        return false;
    }
    uint32_t sid = nextStreamId_++;
    core::JsonValue beginReq = core::JsonValue::MakeObject();
    beginReq["share_id"] = shareId;
    beginReq["rel_path"] = relPath;
    bool ok = tls_.SendFrame(core::BuildJsonFrame(core::FrameType::UploadBegin, sid, beginReq));
    core::WireFrame ack;
    if (ok) ok = tls_.RecvFrame(ack) && ack.header.type == core::FrameType::UploadAck;
    LeaveCriticalSection(&cs_);
    if (!ok) {
        EnterCriticalSection(&cs_);
        connected_.store(false);
        tls_.Close();
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        CloseHandle(h);
        return false;
    }

    uint32_t chunkLen = (std::max<uint32_t>)(65536u, profile.chunkSizeBytes);
    std::vector<uint8_t> buf(core::kChunkMetaSize + chunkLen);
    uint64_t offset = 0;
    bool tryComp = profile.enableCompression && !core::ShouldSkipCompression(relPath);

    while (ok) {
        DWORD rd = 0;
        if (!ReadFile(h, buf.data() + core::kChunkMetaSize, chunkLen, &rd, nullptr)) {
            ok = false;
            break;
        }
        if (rd == 0) break;

        core::ChunkDataMeta meta;
        meta.offset = offset;
        meta.rawLen = rd;
        if (!ComputeSha256Bytes(buf.data() + core::kChunkMetaSize, rd, meta.sha256)) {
            ok = false;
            break;
        }
        core::EncodeChunkMeta(meta, buf.data());

        core::WireFrame chunkF = core::BuildFrame(
            core::FrameType::UploadChunk, sid, buf.data(), core::kChunkMetaSize + rd, 0, tryComp);
        EnterCriticalSection(&cs_);
        ok = connected_.load() && tls_.SendFrame(chunkF);
        LeaveCriticalSection(&cs_);
        if (ok) {
            offset += rd;
            if (onProgress) onProgress(rd, relPath);
        }
    }
    CloseHandle(h);

    if (ok) {
        EnterCriticalSection(&cs_);
        ok = connected_.load() && tls_.SendFrame(core::BuildFrame(core::FrameType::UploadCommit, sid, nullptr, 0));
        if (ok) ok = tls_.RecvFrame(ack) && ack.header.type == core::FrameType::UploadAck &&
                     (ack.header.flags & core::FLAG_ERROR) == 0;
        LeaveCriticalSection(&cs_);
    }
    if (!ok) {
        EnterCriticalSection(&cs_);
        connected_.store(false);
        tls_.Close();
        LeaveCriticalSection(&cs_);
    }
    LeaveCriticalSection(&txCs_);
    return ok;
}

bool SyncClient::Ping(double &outRttMs) {
    outRttMs = -1.0;
    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    EnterCriticalSection(&txCs_);
    EnterCriticalSection(&cs_);
    if (!connected_.load()) {
        LeaveCriticalSection(&cs_);
        LeaveCriticalSection(&txCs_);
        return false;
    }
    uint32_t sid = nextStreamId_++;
    bool ok = tls_.SendFrame(core::BuildFrame(core::FrameType::Ping, sid, nullptr, 0));
    core::WireFrame pong;
    if (ok) ok = tls_.RecvFrame(pong) && pong.header.type == core::FrameType::Pong;
    LeaveCriticalSection(&cs_);
    LeaveCriticalSection(&txCs_);

    if (!ok) return false;
    QueryPerformanceCounter(&t1);
    outRttMs = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 /
               static_cast<double>(freq.QuadPart);
    return true;
}

}  // namespace synccrest::enhanced
