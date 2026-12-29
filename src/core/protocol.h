#pragma once

// Platform-agnostic binary framed multiplexed SyncCrest Wire Protocol v1.
// Zero OS dependencies so Windows & future Linux clients/servers share it directly.

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "json_lite.h"
#include "lz4_codec.h"

namespace synccrest::core {

constexpr char kProtoMagic[4] = {'S', 'C', '2', '\0'};
constexpr uint8_t kProtoVersion = 1;
constexpr size_t kFrameHeaderSize = 16;
constexpr uint32_t kMaxFramePayload = 16u * 1024u * 1024u;  // 16 MB hard cap

// Frame header flags
constexpr uint8_t FLAG_LZ4 = 0x01;
constexpr uint8_t FLAG_END_STREAM = 0x02;
constexpr uint8_t FLAG_ERROR = 0x04;

enum class FrameType : uint16_t {
    Hello = 0x0001,
    ServerInfo = 0x0002,

    AuthSspiStep = 0x0010,
    AuthToken = 0x0011,
    AuthOk = 0x0012,
    AuthErr = 0x0013,

    ListShares = 0x0020,
    SharesList = 0x0021,

    GetTreeDelta = 0x0030,
    TreeDelta = 0x0031,

    DownloadChunk = 0x0040,
    ChunkData = 0x0041,

    UploadBegin = 0x0050,
    UploadChunk = 0x0051,
    UploadCommit = 0x0052,
    UploadAck = 0x0053,

    DeleteItem = 0x0060,
    RenameItem = 0x0061,
    Mkdir = 0x0062,
    OpAck = 0x0063,

    SubscribeChanges = 0x0070,
    ChangeEvent = 0x0071,

    Ping = 0x0080,
    Pong = 0x0081
};

struct FrameHeader {
    uint8_t version = kProtoVersion;
    uint8_t flags = 0;
    FrameType type = FrameType::Ping;
    uint32_t streamId = 0;
    uint32_t payloadLen = 0;
};

struct WireFrame {
    FrameHeader header;
    std::vector<uint8_t> payload;
};

inline void WriteLe16(uint8_t *dst, uint16_t v) {
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void WriteLe32(uint8_t *dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void WriteLe64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
    }
}

inline uint16_t ReadLe16(const uint8_t *src) {
    return static_cast<uint16_t>(src[0]) | (static_cast<uint16_t>(src[1]) << 8);
}

inline uint32_t ReadLe32(const uint8_t *src) {
    return static_cast<uint32_t>(src[0]) | (static_cast<uint32_t>(src[1]) << 8) |
           (static_cast<uint32_t>(src[2]) << 16) | (static_cast<uint32_t>(src[3]) << 24);
}

inline uint64_t ReadLe64(const uint8_t *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(src[i]) << (i * 8);
    }
    return v;
}

inline void EncodeFrameHeader(const FrameHeader &h, uint8_t out[kFrameHeaderSize]) {
    std::memcpy(out, kProtoMagic, 4);
    out[4] = h.version;
    out[5] = h.flags;
    WriteLe16(out + 6, static_cast<uint16_t>(h.type));
    WriteLe32(out + 8, h.streamId);
    WriteLe32(out + 12, h.payloadLen);
}

inline bool DecodeFrameHeader(const uint8_t in[kFrameHeaderSize], FrameHeader &out) {
    if (std::memcmp(in, kProtoMagic, 4) != 0) {
        return false;
    }
    uint8_t ver = in[4];
    if (ver != kProtoVersion) {
        return false;
    }
    uint32_t len = ReadLe32(in + 12);
    if (len > kMaxFramePayload) {
        return false;
    }
    out.version = ver;
    out.flags = in[5];
    out.type = static_cast<FrameType>(ReadLe16(in + 6));
    out.streamId = ReadLe32(in + 8);
    out.payloadLen = len;
    return true;
}

// Wraps raw payload with optional LZ4 compression (prepends 4-byte raw length if FLAG_LZ4 set).
inline WireFrame BuildFrame(FrameType type, uint32_t streamId,
                            const uint8_t *rawData, size_t rawLen,
                            uint8_t baseFlags = 0, bool tryCompress = false) {
    WireFrame f;
    f.header.version = kProtoVersion;
    f.header.type = type;
    f.header.streamId = streamId;
    f.header.flags = baseFlags;

    if (rawLen > kMaxFramePayload) {
        f.header.flags |= FLAG_ERROR;
        f.header.payloadLen = 0;
        return f;
    }

    if (tryCompress && rawData && rawLen >= 64) {
        std::vector<uint8_t> comp;
        if (Lz4CompressBlock(rawData, rawLen, comp) && ShouldSendCompressed(rawLen, comp.size() + 4)) {
            f.header.flags |= FLAG_LZ4;
            f.payload.resize(4 + comp.size());
            WriteLe32(f.payload.data(), static_cast<uint32_t>(rawLen));
            std::memcpy(f.payload.data() + 4, comp.data(), comp.size());
            f.header.payloadLen = static_cast<uint32_t>(f.payload.size());
            return f;
        }
    }

    if (rawData && rawLen > 0) {
        f.payload.assign(rawData, rawData + rawLen);
    }
    f.header.payloadLen = static_cast<uint32_t>(f.payload.size());
    return f;
}

inline WireFrame BuildJsonFrame(FrameType type, uint32_t streamId,
                                const JsonValue &json,
                                uint8_t baseFlags = 0, bool tryCompress = false) {
    std::string text = SerializeJson(json, false);
    return BuildFrame(type, streamId,
                      reinterpret_cast<const uint8_t *>(text.data()), text.size(),
                      baseFlags, tryCompress);
}

inline bool UnwrapFramePayload(const WireFrame &f, std::vector<uint8_t> &outRaw) {
    if ((f.header.flags & FLAG_LZ4) == 0) {
        outRaw = f.payload;
        return true;
    }
    if (f.payload.size() < 4) {
        return false;
    }
    uint32_t expectedRaw = ReadLe32(f.payload.data());
    if (expectedRaw > kMaxFramePayload) {
        return false;
    }
    return Lz4DecompressBlock(f.payload.data() + 4, f.payload.size() - 4, expectedRaw, outRaw);
}

inline bool DecodeJsonFrame(const WireFrame &f, JsonValue &out, std::string *err = nullptr) {
    std::vector<uint8_t> raw;
    if (!UnwrapFramePayload(f, raw)) {
        if (err) *err = "Failed to decompress frame payload";
        return false;
    }
    std::string text(reinterpret_cast<const char *>(raw.data()), raw.size());
    return ParseJson(text, out, err);
}

// Binary payload header for CHUNK_DATA frames:
//   offset:u64, rawLen:u32, chunkFlags:u32, sha256[32]  => 48 bytes
constexpr size_t kChunkMetaSize = 48;

struct ChunkDataMeta {
    uint64_t offset = 0;
    uint32_t rawLen = 0;
    uint32_t chunkFlags = 0;
    uint8_t sha256[32]{};
};

inline void EncodeChunkMeta(const ChunkDataMeta &m, uint8_t out[kChunkMetaSize]) {
    WriteLe64(out, m.offset);
    WriteLe32(out + 8, m.rawLen);
    WriteLe32(out + 12, m.chunkFlags);
    std::memcpy(out + 16, m.sha256, 32);
}

inline bool DecodeChunkMeta(const uint8_t *in, size_t len, ChunkDataMeta &out) {
    if (!in || len < kChunkMetaSize) return false;
    out.offset = ReadLe64(in);
    out.rawLen = ReadLe32(in + 8);
    out.chunkFlags = ReadLe32(in + 12);
    std::memcpy(out.sha256, in + 16, 32);
    return true;
}

inline std::vector<uint8_t> SerializeWireFrame(const WireFrame &f) {
    uint8_t hdr[kFrameHeaderSize]{};
    EncodeFrameHeader(f.header, hdr);
    std::vector<uint8_t> out;
    out.reserve(kFrameHeaderSize + f.payload.size());
    out.insert(out.end(), hdr, hdr + kFrameHeaderSize);
    out.insert(out.end(), f.payload.begin(), f.payload.end());
    return out;
}

// Security check for client-supplied relative paths (cross-platform).
// Rejects empty paths, leading slashes, drive letters, "..", ".", control chars,
// illegal NTFS chars, trailing dots/spaces, and Windows reserved device names.
inline bool IsSafeRelativePath(const std::string &relPath) {
    if (relPath.empty()) return false;
    if (relPath[0] == '/' || relPath[0] == '\\') return false;
    for (char c : relPath) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || c == ':' || c == '<' || c == '>' || c == '"' ||
            c == '|' || c == '?' || c == '*') {
            return false;
        }
    }
    auto isReservedDevice = [](const std::string &seg) -> bool {
        size_t dot = seg.find('.');
        std::string base = (dot == std::string::npos) ? seg : seg.substr(0, dot);
        for (char &ch : base) {
            if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 'a' + 'A');
        }
        if (base == "CON" || base == "PRN" || base == "AUX" || base == "NUL") return true;
        if (base.size() == 4 &&
            (base.compare(0, 3, "COM") == 0 || base.compare(0, 3, "LPT") == 0) &&
            base[3] >= '1' && base[3] <= '9') {
            return true;
        }
        return false;
    };
    size_t i = 0;
    while (i < relPath.size()) {
        size_t sep = relPath.find_first_of("/\\", i);
        size_t end = (sep == std::string::npos) ? relPath.size() : sep;
        std::string seg = relPath.substr(i, end - i);
        if (seg == ".." || seg == "." || seg.empty()) {
            return false;
        }
        if (seg.back() == '.' || seg.back() == ' ') {
            return false;
        }
        if (isReservedDevice(seg)) {
            return false;
        }
        if (sep == std::string::npos) break;
        i = sep + 1;
    }
    return true;
}

}  // namespace synccrest::core
