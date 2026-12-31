use crate::codec::CompressionCodec;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN_SC3: &[u8] = b"synccrest/3";
pub const PROTOCOL_VERSION: u16 = 3;
pub const FRAME_HEADER_LEN: usize = 8;
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Hello = 1,
    HelloAck = 2,
    AuthToken = 3,
    AuthSspi = 4,
    AuthOk = 5,
    AuthErr = 6,
    ListShares = 7,
    SharesList = 8,
    GetTreeDelta = 9,
    TreeDelta = 10,
    DownloadReq = 11,
    UploadReq = 12,
    DataChunk = 13,
    TransferDone = 14,
    Ping = 15,
    Pong = 16,
    EventNotify = 17,
    Error = 255,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Hello,
            2 => Self::HelloAck,
            3 => Self::AuthToken,
            4 => Self::AuthSspi,
            5 => Self::AuthOk,
            6 => Self::AuthErr,
            7 => Self::ListShares,
            8 => Self::SharesList,
            9 => Self::GetTreeDelta,
            10 => Self::TreeDelta,
            11 => Self::DownloadReq,
            12 => Self::UploadReq,
            13 => Self::DataChunk,
            14 => Self::TransferDone,
            15 => Self::Ping,
            16 => Self::Pong,
            17 => Self::EventNotify,
            255 => Self::Error,
            _ => return None,
        })
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid message type: {0}")]
    InvalidMsgType(u8),
    #[error("frame payload too large: {0} bytes (max {MAX_FRAME_LEN})")]
    FrameTooLarge(usize),
    #[error("invalid frame payload: {0}")]
    BadPayload(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg_type: MsgType,
    flags: u8,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge(payload.len()));
    }
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0] = msg_type as u8;
    header[1] = flags;
    header[2] = 0;
    header[3] = 0;
    header[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

pub async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg_type: MsgType,
    value: &T,
) -> Result<(), ProtocolError> {
    let payload = serde_json::to_vec(value)?;
    write_frame(writer, msg_type, 0, &payload).await
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(MsgType, u8, Vec<u8>), ProtocolError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let msg_type =
        MsgType::from_u8(header[0]).ok_or(ProtocolError::InvalidMsgType(header[0]))?;
    let flags = header[1];
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((msg_type, flags, payload))
}

/// Binary layout for `DataChunk`:
/// [u64 offset BE][u32 raw_len BE][u8 codec][32 bytes blake3][payload bytes...]
pub fn encode_data_chunk(
    offset: u64,
    raw_len: u32,
    codec: CompressionCodec,
    blake3: &[u8; 32],
    data: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + 4 + 1 + 32 + data.len());
    buf.extend_from_slice(&offset.to_be_bytes());
    buf.extend_from_slice(&raw_len.to_be_bytes());
    buf.push(codec as u8);
    buf.extend_from_slice(blake3);
    buf.extend_from_slice(data);
    buf
}

#[derive(Debug)]
pub struct DecodedDataChunk<'a> {
    pub offset: u64,
    pub raw_len: u32,
    pub codec: CompressionCodec,
    pub blake3: [u8; 32],
    pub data: &'a [u8],
}

pub fn decode_data_chunk(payload: &[u8]) -> Result<DecodedDataChunk<'_>, ProtocolError> {
    const HDR: usize = 8 + 4 + 1 + 32;
    if payload.len() < HDR {
        return Err(ProtocolError::BadPayload("DataChunk too short".into()));
    }
    let offset = u64::from_be_bytes(payload[0..8].try_into().unwrap());
    let raw_len = u32::from_be_bytes(payload[8..12].try_into().unwrap());
    let codec = CompressionCodec::from_u8(payload[12])
        .ok_or_else(|| ProtocolError::BadPayload(format!("unknown codec {}", payload[12])))?;
    let mut blake3 = [0u8; 32];
    blake3.copy_from_slice(&payload[13..45]);
    Ok(DecodedDataChunk {
        offset,
        raw_len,
        codec,
        blake3,
        data: &payload[HDR..],
    })
}

/// Validates a relative path sent over the wire to block traversal, drive paths,
/// alternate data streams, and Windows reserved device names.
pub fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 4096 {
        return false;
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return false;
    }
    if path.bytes().any(|b| b == 0 || b < 0x20) {
        return false;
    }
    if path.contains(':') {
        return false;
    }

    for seg in path.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return false;
        }
        let base = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if matches!(
            base.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloMsg {
    pub protocol_version: u16,
    pub client_version: String,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloAckMsg {
    pub protocol_version: u16,
    pub server_version: String,
    pub tls_fingerprint: String,
    pub auth_mode: String,
    pub max_chunk_size_kb: u32,
    pub max_streams: u32,
    pub compression_enabled: bool,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthTokenMsg {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSspiMsg {
    /// Hex-encoded Negotiate token bytes
    pub token_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthOkMsg {
    pub username: String,
    /// Optional final SSPI token hex for mutual auth
    #[serde(default)]
    pub server_token_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthErrMsg {
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareSummary {
    pub id: String,
    pub name: String,
    pub indexing_enabled: bool,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharesListMsg {
    pub shares: Vec<ShareSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetTreeDeltaMsg {
    pub share_id: String,
    pub since_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIndexEntry {
    pub rel_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime_unix_ms: i64,
    pub attrs: u32,
    pub deleted: bool,
    pub rev: u64,
    #[serde(default)]
    pub blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeDeltaMsg {
    pub share_id: String,
    pub current_seq: u64,
    pub full_snapshot: bool,
    pub entries: Vec<FileIndexEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadReqMsg {
    pub share_id: String,
    pub rel_path: String,
    pub offset: u64,
    /// 0 means read until EOF
    pub length: u64,
    /// 0 = None, 1 = LZ4, 2 = Zstd
    pub preferred_codec: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadReqMsg {
    pub share_id: String,
    pub rel_path: String,
    pub total_size: u64,
    pub mtime_unix_ms: i64,
    /// 0 = overwrite without conflict check
    pub expected_base_mtime_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferDoneMsg {
    pub total_bytes: u64,
    #[serde(default)]
    pub file_blake3_hex: String,
    #[serde(default)]
    pub mtime_unix_ms: i64,
    #[serde(default)]
    pub conflict: bool,
    #[serde(default)]
    pub remote_mtime_unix_ms: i64,
    #[serde(default)]
    pub new_rev: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingPongMsg {
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventNotifyMsg {
    pub share_id: String,
    pub current_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorMsg {
    pub code: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation_blocks_attacks() {
        assert!(is_safe_relative_path("Documents/report.pdf"));
        assert!(is_safe_relative_path("a/b/c.txt"));
        assert!(!is_safe_relative_path(""));
        assert!(!is_safe_relative_path("/etc/passwd"));
        assert!(!is_safe_relative_path(r"\windows\system32"));
        assert!(!is_safe_relative_path("../secret"));
        assert!(!is_safe_relative_path("a/../../b"));
        assert!(!is_safe_relative_path("C:/Windows"));
        assert!(!is_safe_relative_path("file.txt:stream"));
        assert!(!is_safe_relative_path("folder/CON.txt"));
        assert!(!is_safe_relative_path("folder/NUL"));
        assert!(!is_safe_relative_path("bad."));
        assert!(!is_safe_relative_path("bad "));
        assert!(!is_safe_relative_path("a\0b"));
    }

    #[test]
    fn data_chunk_roundtrip() {
        let hash = [0xAB; 32];
        let payload = b"hello chunk";
        let enc = encode_data_chunk(4096, 11, CompressionCodec::Zstd, &hash, payload);
        let dec = decode_data_chunk(&enc).unwrap();
        assert_eq!(dec.offset, 4096);
        assert_eq!(dec.raw_len, 11);
        assert_eq!(dec.codec, CompressionCodec::Zstd);
        assert_eq!(dec.blake3, hash);
        assert_eq!(dec.data, payload);
    }

    #[tokio::test]
    async fn frame_roundtrip_over_duplex() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let msg = PingPongMsg { nonce: 42 };
        write_json_frame(&mut a, MsgType::Ping, &msg).await.unwrap();
        let (ty, flags, bytes) = read_frame(&mut b).await.unwrap();
        assert_eq!(ty, MsgType::Ping);
        assert_eq!(flags, 0);
        let decoded: PingPongMsg = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.nonce, 42);
    }
}
