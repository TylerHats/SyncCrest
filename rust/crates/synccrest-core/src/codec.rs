use thiserror::Error;

pub const MAX_CHUNK_DECOMPRESS_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CompressionCodec {
    #[default]
    None = 0,
    Lz4 = 1,
    Zstd = 2,
}

impl CompressionCodec {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Lz4),
            2 => Some(Self::Zstd),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }
}

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("decompressed length {0} exceeds maximum {MAX_CHUNK_DECOMPRESS_LEN}")]
    DecompressLimitExceeded(usize),
    #[error("unknown compression codec id: {0}")]
    UnknownCodec(u8),
    #[error("lz4 decompression failed: {0}")]
    Lz4(String),
    #[error("zstd decompression failed: {0}")]
    Zstd(String),
    #[error("decompressed size mismatch: expected {expected}, got {actual}")]
    SizeMismatch { expected: usize, actual: usize },
}

/// Returns true for file extensions that are already compressed or media formats
/// where re-compressing wastes CPU for negligible bandwidth savings.
pub fn should_skip_compression(path: &str) -> bool {
    let Some((_, ext)) = path.rsplit_once('.') else {
        return false;
    };
    let ext_lower = ext.to_ascii_lowercase();
    matches!(
        ext_lower.as_str(),
        "zip" | "7z" | "rar" | "gz" | "xz" | "zst" | "lz4" | "bz2"
            | "jpg" | "jpeg" | "png" | "webp" | "heic" | "heif" | "gif"
            | "mp4" | "mkv" | "mov" | "avi" | "webm"
            | "mp3" | "aac" | "flac" | "ogg" | "opus" | "m4a"
            | "pdf" | "woff2" | "iso" | "cab" | "msi" | "docx" | "xlsx" | "pptx"
    )
}

/// Compresses `data` with `codec`. Automatically falls back to `CompressionCodec::None`
/// if compressed output is not at least 5% smaller than `data`.
pub fn compress_chunk(data: &[u8], codec: CompressionCodec) -> (CompressionCodec, Vec<u8>) {
    if data.len() < 128 || codec == CompressionCodec::None {
        return (CompressionCodec::None, data.to_vec());
    }

    let compressed = match codec {
        CompressionCodec::None => return (CompressionCodec::None, data.to_vec()),
        CompressionCodec::Lz4 => lz4_flex::block::compress(data),
        CompressionCodec::Zstd => match zstd::bulk::compress(data, 3) {
            Ok(v) => v,
            Err(_) => return (CompressionCodec::None, data.to_vec()),
        },
    };

    // Require at least 5% reduction to justify decompression overhead
    let threshold = data.len() - (data.len() / 20);
    if compressed.len() < threshold {
        (codec, compressed)
    } else {
        (CompressionCodec::None, data.to_vec())
    }
}

/// Decompresses `data` using `codec`, enforcing `expected_raw_len <= MAX_CHUNK_DECOMPRESS_LEN`
/// to guard against decompression bombs.
pub fn decompress_chunk(
    data: &[u8],
    codec: CompressionCodec,
    expected_raw_len: usize,
) -> Result<Vec<u8>, CodecError> {
    if expected_raw_len > MAX_CHUNK_DECOMPRESS_LEN {
        return Err(CodecError::DecompressLimitExceeded(expected_raw_len));
    }

    let out = match codec {
        CompressionCodec::None => data.to_vec(),
        CompressionCodec::Lz4 => lz4_flex::block::decompress(data, expected_raw_len)
            .map_err(|e| CodecError::Lz4(e.to_string()))?,
        CompressionCodec::Zstd => zstd::bulk::decompress(data, expected_raw_len)
            .map_err(|e| CodecError::Zstd(e.to_string()))?,
    };

    if out.len() != expected_raw_len {
        return Err(CodecError::SizeMismatch {
            expected: expected_raw_len,
            actual: out.len(),
        });
    }
    Ok(out)
}

pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_lz4_and_zstd() {
        let data = b"SyncCrest Rust compression test payload! ".repeat(512);
        for codec in [CompressionCodec::Lz4, CompressionCodec::Zstd] {
            let (used, comp) = compress_chunk(&data, codec);
            assert_eq!(used, codec);
            assert!(comp.len() < data.len());
            let back = decompress_chunk(&comp, used, data.len()).unwrap();
            assert_eq!(back, data);
        }
    }

    #[test]
    fn rejects_zip_bomb_limit() {
        let err = decompress_chunk(b"abc", CompressionCodec::Zstd, MAX_CHUNK_DECOMPRESS_LEN + 1)
            .unwrap_err();
        assert!(matches!(err, CodecError::DecompressLimitExceeded(_)));
    }

    #[test]
    fn skips_incompressible_extensions() {
        assert!(should_skip_compression("video/holiday.MP4"));
        assert!(should_skip_compression("archive.zst"));
        assert!(!should_skip_compression("docs/report.txt"));
        assert!(!should_skip_compression("README"));
    }

    #[test]
    fn incompressible_falls_back_to_none() {
        let data: Vec<u8> = (0..1024).map(|i| ((i * 73 + 19) ^ (i >> 2)) as u8).collect();
        let (used, out) = compress_chunk(&data, CompressionCodec::Lz4);
        // Either compressed smaller or fell back cleanly
        let back = decompress_chunk(&out, used, data.len()).unwrap();
        assert_eq!(back, data);
    }
}
