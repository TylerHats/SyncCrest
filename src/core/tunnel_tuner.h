#pragma once

// Pure C++17 adaptive tunnel/link tuner (platform-agnostic, zero OS deps).

#include <algorithm>
#include <cstdint>
#include <string>

namespace synccrest::core {

enum class TunnelTuningMode : int {
    Auto = 0,
    Manual = 1
};

struct TunnelMetrics {
    double rttMs = -1.0;                  // < 0 means unknown
    double throughputBytesPerSec = 0.0;   // recent EWMA throughput
    bool isVpn = false;
    bool isRelayed = false;
    bool isMetered = false;
    double packetLossHint = 0.0;          // 0.0..1.0
};

struct TunnelManualOverrides {
    TunnelTuningMode mode = TunnelTuningMode::Auto;
    uint32_t chunkSizeKb = 1024;          // 64..8192 KB
    uint32_t maxConcurrentStreams = 6;    // 1..16
    bool enableCompression = true;
};

struct TunnelProfile {
    uint32_t chunkSizeBytes = 1024u * 1024u;
    uint32_t maxConcurrentStreams = 6;
    bool enableCompression = true;
    uint32_t smallFileBatchCount = 12;
    std::string profileLabel = "VPN Direct (Fast)";
};

inline uint32_t ClampChunkSizeKb(uint32_t kb) {
    return (std::max<uint32_t>)(64u, (std::min<uint32_t>)(8192u, kb));
}

inline uint32_t ClampStreams(uint32_t streams) {
    return (std::max<uint32_t>)(1u, (std::min<uint32_t>)(16u, streams));
}

inline TunnelProfile ComputeTunnelProfile(const TunnelMetrics &m,
                                          const TunnelManualOverrides &ov = {}) {
    TunnelProfile p;
    if (ov.mode == TunnelTuningMode::Manual) {
        p.chunkSizeBytes = ClampChunkSizeKb(ov.chunkSizeKb) * 1024u;
        p.maxConcurrentStreams = ClampStreams(ov.maxConcurrentStreams);
        p.enableCompression = ov.enableCompression;
        p.smallFileBatchCount = (std::max<uint32_t>)(4u, p.maxConcurrentStreams * 2u);
        p.profileLabel = "Manual Override";
        return p;
    }

    // Relayed or metered link: keep chunks small, fewer concurrent streams, compress aggressively.
    if (m.isRelayed || m.isMetered) {
        p.chunkSizeBytes = 256u * 1024u;
        p.maxConcurrentStreams = 3u;
        p.enableCompression = true;
        p.smallFileBatchCount = 8u;
        p.profileLabel = m.isRelayed ? "VPN Relayed / Metered" : "Metered Link";
        return p;
    }

    // High-latency VPN or WAN (> 45 ms RTT): smaller chunks with higher pipelining to fill BDP.
    if (m.rttMs > 45.0 || m.packetLossHint > 0.02) {
        p.chunkSizeBytes = 512u * 1024u;
        p.maxConcurrentStreams = 8u;
        p.enableCompression = true;
        p.smallFileBatchCount = 16u;
        p.profileLabel = "VPN High-Latency";
        return p;
    }

    // Fast LAN / Direct (< 12 ms RTT and not VPN).
    if (!m.isVpn && m.rttMs >= 0.0 && m.rttMs < 12.0) {
        p.chunkSizeBytes = 4u * 1024u * 1024u;
        p.maxConcurrentStreams = 8u;
        constexpr double k80MbpsBytes = 80.0 * 1024.0 * 1024.0;
        p.enableCompression = (m.throughputBytesPerSec <= k80MbpsBytes);
        p.smallFileBatchCount = 16u;
        p.profileLabel = "LAN / Direct";
        return p;
    }

    // Default: Fast direct VPN or unknown link.
    p.chunkSizeBytes = 1024u * 1024u;
    p.maxConcurrentStreams = 6u;
    p.enableCompression = true;
    p.smallFileBatchCount = 12u;
    p.profileLabel = "VPN Direct (Fast)";
    return p;
}

}  // namespace synccrest::core
