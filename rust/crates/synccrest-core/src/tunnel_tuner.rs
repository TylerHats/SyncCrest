use crate::codec::CompressionCodec;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TunnelTuningMode {
    #[default]
    Auto = 0,
    Manual = 1,
}

impl TunnelTuningMode {
    pub fn from_i32(v: i32) -> Self {
        if v == 1 {
            Self::Manual
        } else {
            Self::Auto
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TunnelMetrics {
    pub rtt_ms: f64,
    pub throughput_bytes_per_sec: f64,
    pub is_vpn: bool,
    pub is_relayed: bool,
    pub is_metered: bool,
    pub packet_loss_hint: f64,
}

#[derive(Debug, Clone)]
pub struct TunnelManualOverrides {
    pub mode: TunnelTuningMode,
    pub chunk_size_kb: u32,
    pub max_concurrent_streams: u32,
    pub enable_compression: bool,
}

impl Default for TunnelManualOverrides {
    fn default() -> Self {
        Self {
            mode: TunnelTuningMode::Auto,
            chunk_size_kb: 1024,
            max_concurrent_streams: 6,
            enable_compression: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelProfile {
    pub chunk_size_bytes: u32,
    pub max_concurrent_streams: u32,
    pub enable_compression: bool,
    pub preferred_codec: u8,
    pub small_file_batch_count: u32,
    pub profile_label: String,
}

impl TunnelProfile {
    pub fn codec(&self) -> CompressionCodec {
        if !self.enable_compression {
            return CompressionCodec::None;
        }
        CompressionCodec::from_u8(self.preferred_codec).unwrap_or(CompressionCodec::Lz4)
    }
}

pub fn clamp_chunk_size_kb(kb: u32) -> u32 {
    kb.clamp(64, 8192)
}

pub fn clamp_streams(streams: u32) -> u32 {
    streams.clamp(1, 16)
}

pub fn compute_tunnel_profile(m: &TunnelMetrics, ov: &TunnelManualOverrides) -> TunnelProfile {
    if ov.mode == TunnelTuningMode::Manual {
        let streams = clamp_streams(ov.max_concurrent_streams);
        let codec = if ov.enable_compression {
            if m.is_relayed || m.is_metered || m.rtt_ms > 45.0 {
                CompressionCodec::Zstd
            } else {
                CompressionCodec::Lz4
            }
        } else {
            CompressionCodec::None
        };
        return TunnelProfile {
            chunk_size_bytes: clamp_chunk_size_kb(ov.chunk_size_kb) * 1024,
            max_concurrent_streams: streams,
            enable_compression: ov.enable_compression,
            preferred_codec: codec as u8,
            small_file_batch_count: (streams * 2).max(4),
            profile_label: "Manual Override".to_string(),
        };
    }

    if m.is_relayed || m.is_metered {
        return TunnelProfile {
            chunk_size_bytes: 256 * 1024,
            max_concurrent_streams: 3,
            enable_compression: true,
            preferred_codec: CompressionCodec::Zstd as u8,
            small_file_batch_count: 8,
            profile_label: if m.is_relayed {
                "VPN Relayed / Metered".to_string()
            } else {
                "Metered Link".to_string()
            },
        };
    }

    if m.rtt_ms > 45.0 || m.packet_loss_hint > 0.02 {
        return TunnelProfile {
            chunk_size_bytes: 512 * 1024,
            max_concurrent_streams: 8,
            enable_compression: true,
            preferred_codec: CompressionCodec::Zstd as u8,
            small_file_batch_count: 16,
            profile_label: "VPN High-Latency".to_string(),
        };
    }

    const EIGHTY_MBPS_BYTES: f64 = 80.0 * 1024.0 * 1024.0;
    if !m.is_vpn && m.rtt_ms >= 0.0 && m.rtt_ms < 12.0 {
        let comp = m.throughput_bytes_per_sec <= EIGHTY_MBPS_BYTES;
        return TunnelProfile {
            chunk_size_bytes: 4 * 1024 * 1024,
            max_concurrent_streams: 8,
            enable_compression: comp,
            preferred_codec: if comp {
                CompressionCodec::Lz4 as u8
            } else {
                CompressionCodec::None as u8
            },
            small_file_batch_count: 16,
            profile_label: "LAN / Direct".to_string(),
        };
    }

    TunnelProfile {
        chunk_size_bytes: 1024 * 1024,
        max_concurrent_streams: 6,
        enable_compression: true,
        preferred_codec: CompressionCodec::Lz4 as u8,
        small_file_batch_count: 12,
        profile_label: "VPN Direct (Fast)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_zstd_on_relay_and_lz4_on_lan() {
        let relay = compute_tunnel_profile(
            &TunnelMetrics {
                is_vpn: true,
                is_relayed: true,
                rtt_ms: 80.0,
                ..Default::default()
            },
            &TunnelManualOverrides::default(),
        );
        assert_eq!(relay.codec(), CompressionCodec::Zstd);
        assert_eq!(relay.chunk_size_bytes, 256 * 1024);

        let lan = compute_tunnel_profile(
            &TunnelMetrics {
                is_vpn: false,
                rtt_ms: 1.5,
                throughput_bytes_per_sec: 10.0 * 1024.0 * 1024.0,
                ..Default::default()
            },
            &TunnelManualOverrides::default(),
        );
        assert_eq!(lan.codec(), CompressionCodec::Lz4);
        assert_eq!(lan.chunk_size_bytes, 4 * 1024 * 1024);
    }
}
