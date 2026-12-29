#pragma once

// Pure C++17 LZ4 block compressor & decompressor (platform-agnostic, zero OS deps).
// Compatible with standard LZ4 block format (no frame header).

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace synccrest::core {

namespace detail_lz4 {

constexpr uint32_t kHashLog = 14;
constexpr uint32_t kHashSize = 1u << kHashLog;
constexpr uint32_t kMinMatch = 4;
constexpr uint32_t kMaxDistance = 65535;
constexpr uint32_t kLastLiterals = 5;
constexpr uint32_t kMflimit = 12;

inline uint32_t ReadU32(const uint8_t *p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t Hash4(uint32_t v) {
    return (v * 2654435761u) >> (32u - kHashLog);
}

inline void WriteLength(std::vector<uint8_t> &out, size_t len) {
    while (len >= 255) {
        out.push_back(255);
        len -= 255;
    }
    out.push_back(static_cast<uint8_t>(len));
}

}  // namespace detail_lz4

// Compresses src into out using standard LZ4 block format.
// Always succeeds for any valid input size.
inline bool Lz4CompressBlock(const uint8_t *src, size_t srcSize, std::vector<uint8_t> &out) {
    out.clear();
    if (srcSize == 0) {
        return true;
    }
    if (!src) {
        return false;
    }
    out.reserve(srcSize + srcSize / 255 + 16);

    if (srcSize < detail_lz4::kMflimit) {
        uint8_t token = static_cast<uint8_t>(srcSize < 15 ? (srcSize << 4) : (15u << 4));
        out.push_back(token);
        if (srcSize >= 15) {
            detail_lz4::WriteLength(out, srcSize - 15);
        }
        out.insert(out.end(), src, src + srcSize);
        return true;
    }

    std::vector<uint32_t> table(detail_lz4::kHashSize, 0u);
    std::vector<uint8_t> tableValid(detail_lz4::kHashSize, 0u);

    const uint8_t *ip = src;
    const uint8_t *anchor = src;
    const uint8_t *iend = src + srcSize;
    const uint8_t *mflimit = iend - detail_lz4::kMflimit;
    const uint8_t *matchlimit = iend - detail_lz4::kLastLiterals;

    while (ip <= mflimit) {
        uint32_t h = detail_lz4::Hash4(detail_lz4::ReadU32(ip));
        uint32_t refOff = table[h];
        bool valid = (tableValid[h] != 0);
        uint32_t curOff = static_cast<uint32_t>(ip - src);
        table[h] = curOff;
        tableValid[h] = 1;

        if (!valid || curOff - refOff > detail_lz4::kMaxDistance || curOff == refOff) {
            ++ip;
            continue;
        }
        const uint8_t *ref = src + refOff;
        if (detail_lz4::ReadU32(ref) != detail_lz4::ReadU32(ip)) {
            ++ip;
            continue;
        }

        // Found a match of at least 4 bytes.
        size_t litLen = static_cast<size_t>(ip - anchor);
        size_t tokenPos = out.size();
        out.push_back(0);
        uint8_t litToken = static_cast<uint8_t>(litLen < 15 ? litLen : 15);
        out[tokenPos] = static_cast<uint8_t>(litToken << 4);
        if (litLen >= 15) {
            detail_lz4::WriteLength(out, litLen - 15);
        }
        if (litLen > 0) {
            out.insert(out.end(), anchor, ip);
        }

        uint16_t offset = static_cast<uint16_t>(ip - ref);
        out.push_back(static_cast<uint8_t>(offset & 0xFFu));
        out.push_back(static_cast<uint8_t>((offset >> 8) & 0xFFu));

        ip += detail_lz4::kMinMatch;
        ref += detail_lz4::kMinMatch;
        while (ip < matchlimit && *ip == *ref) {
            ++ip;
            ++ref;
        }

        size_t matchLen = static_cast<size_t>((ip - (anchor + litLen)) - detail_lz4::kMinMatch);
        uint8_t matchToken = static_cast<uint8_t>(matchLen < 15 ? matchLen : 15);
        out[tokenPos] |= matchToken;
        if (matchLen >= 15) {
            detail_lz4::WriteLength(out, matchLen - 15);
        }

        anchor = ip;
    }

    // Emit trailing literals.
    size_t lastLit = static_cast<size_t>(iend - anchor);
    uint8_t token = static_cast<uint8_t>(lastLit < 15 ? (lastLit << 4) : (15u << 4));
    out.push_back(token);
    if (lastLit >= 15) {
        detail_lz4::WriteLength(out, lastLit - 15);
    }
    if (lastLit > 0) {
        out.insert(out.end(), anchor, iend);
    }
    return true;
}

// Decompresses an LZ4 block into out, enforcing expectedRawSize as a hard cap.
inline bool Lz4DecompressBlock(const uint8_t *src, size_t srcSize,
                               size_t expectedRawSize, std::vector<uint8_t> &out) {
    out.clear();
    if (expectedRawSize == 0) {
        return srcSize == 0;
    }
    if (!src || srcSize == 0) {
        return false;
    }
    out.reserve(expectedRawSize);

    const uint8_t *ip = src;
    const uint8_t *iend = src + srcSize;

    while (ip < iend) {
        uint8_t token = *ip++;
        size_t litLen = token >> 4;
        if (litLen == 15) {
            uint8_t s = 0;
            do {
                if (ip >= iend) return false;
                s = *ip++;
                litLen += s;
                if (litLen > expectedRawSize - out.size()) return false;
            } while (s == 255);
        }
        if (static_cast<size_t>(iend - ip) < litLen) return false;
        if (litLen > expectedRawSize - out.size()) return false;
        out.insert(out.end(), ip, ip + litLen);
        ip += litLen;

        if (ip >= iend) {
            break;  // Last sequence contains literals only.
        }

        if (static_cast<size_t>(iend - ip) < 2) return false;
        size_t offset = static_cast<size_t>(ip[0]) | (static_cast<size_t>(ip[1]) << 8);
        ip += 2;
        if (offset == 0 || offset > out.size()) return false;

        size_t matchLen = (token & 0x0Fu) + detail_lz4::kMinMatch;
        if ((token & 0x0Fu) == 15) {
            uint8_t s = 0;
            do {
                if (ip >= iend) return false;
                s = *ip++;
                matchLen += s;
                if (matchLen > expectedRawSize - out.size()) return false;
            } while (s == 255);
        }
        if (matchLen > expectedRawSize - out.size()) return false;

        size_t refIdx = out.size() - offset;
        for (size_t i = 0; i < matchLen; ++i) {
            out.push_back(out[refIdx + i]);
        }
    }

    return out.size() == expectedRawSize;
}

// Minimum-savings guard: only use compressed bytes if strictly smaller than 92% of raw.
inline bool ShouldSendCompressed(size_t rawSize, size_t compressedSize) {
    if (rawSize < 64) return false;
    return compressedSize < (rawSize * 92u) / 100u;
}

// Skip wasting CPU on already-compressed media/archive/Office formats.
inline bool ShouldSkipCompression(std::string_view filename) {
    size_t dot = filename.find_last_of('.');
    if (dot == std::string_view::npos || dot + 1 >= filename.size()) {
        return false;
    }
    std::string ext;
    ext.reserve(filename.size() - dot);
    for (size_t i = dot; i < filename.size(); ++i) {
        ext.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(filename[i]))));
    }
    static constexpr const char *kSkipExts[] = {
        ".zip", ".7z", ".rar", ".gz", ".bz2", ".zst", ".xz",
        ".mp4", ".mkv", ".mov", ".avi", ".webm", ".wmv",
        ".mp3", ".flac", ".aac", ".ogg", ".opus", ".m4a",
        ".jpg", ".jpeg", ".png", ".webp", ".heic", ".gif",
        ".pdf", ".docx", ".xlsx", ".pptx", ".iso", ".cab"
    };
    for (const char *skip : kSkipExts) {
        if (ext == skip) return true;
    }
    return false;
}

}  // namespace synccrest::core
