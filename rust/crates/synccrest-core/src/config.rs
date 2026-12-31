use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerShareConfig {
    pub id: String,
    pub name: String,
    pub local_path: String,
    #[serde(default = "default_true")]
    pub indexing_enabled: bool,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerTokenEntry {
    pub id: String,
    pub label: String,
    pub username: String,
    pub salt_hex: String,
    pub hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub tls_cert_thumbprint: String,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String,
    #[serde(default = "default_true")]
    pub auto_tune_defaults: bool,
    #[serde(default = "default_true")]
    pub compression_enabled: bool,
    #[serde(default = "default_max_streams")]
    pub max_streams_per_client: u32,
    #[serde(default = "default_max_chunk_kb")]
    pub max_chunk_size_kb: u32,
    #[serde(default = "default_true")]
    pub turnbuckle_enabled: bool,
    #[serde(default)]
    pub shares: Vec<ServerShareConfig>,
    #[serde(default)]
    pub tokens: Vec<ServerTokenEntry>,
}

fn default_true() -> bool {
    true
}

fn default_port() -> u16 {
    9443
}

fn default_auth_mode() -> String {
    "both".to_string()
}

fn default_max_streams() -> u32 {
    8
}

fn default_max_chunk_kb() -> u32 {
    1024
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_port: default_port(),
            tls_cert_thumbprint: String::new(),
            auth_mode: default_auth_mode(),
            auto_tune_defaults: true,
            compression_enabled: true,
            max_streams_per_client: default_max_streams(),
            max_chunk_size_kb: default_max_chunk_kb(),
            turnbuckle_enabled: true,
            shares: Vec::new(),
            tokens: Vec::new(),
        }
    }
}

pub fn hash_token_with_salt(salt_hex: &str, plain_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt_hex.as_bytes());
    hasher.update(b":");
    hasher.update(plain_token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn verify_server_token(cfg: &ServerConfig, plain_token: &str) -> Option<String> {
    if plain_token.is_empty() {
        return None;
    }
    for tk in &cfg.tokens {
        if tk.salt_hex.is_empty() || tk.hash_hex.is_empty() {
            continue;
        }
        let computed = hash_token_with_salt(&tk.salt_hex, plain_token);
        let expected_lower = tk.hash_hex.to_ascii_lowercase();
        if computed.len() == expected_lower.len()
            && bool::from(computed.as_bytes().ct_eq(expected_lower.as_bytes()))
        {
            return Some(tk.username.clone());
        }
    }
    None
}

pub fn is_safe_username_segment(username: &str) -> bool {
    if username.is_empty() || username == "." || username == ".." {
        return false;
    }
    !username.chars().any(|c| {
        matches!(
            c,
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'
        ) || c.is_control()
    })
}

pub fn expand_share_path_for_user(template_path: &str, username: &str) -> Option<String> {
    const TOKEN: &str = "{username}";
    if !template_path.contains(TOKEN) {
        return Some(template_path.to_string());
    }
    if !is_safe_username_segment(username) {
        return None;
    }
    Some(template_path.replace(TOKEN, username))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_verify_matches_cpp_format() {
        let salt = "0102030405060708";
        let plain = "sc2_deadbeef";
        let hash = hash_token_with_salt(salt, plain);
        let cfg = ServerConfig {
            tokens: vec![ServerTokenEntry {
                id: "1".into(),
                label: "test".into(),
                username: "alice".into(),
                salt_hex: salt.into(),
                hash_hex: hash,
            }],
            ..Default::default()
        };
        assert_eq!(verify_server_token(&cfg, plain).as_deref(), Some("alice"));
        assert_eq!(verify_server_token(&cfg, "wrong"), None);
        assert_eq!(verify_server_token(&cfg, ""), None);
    }

    #[test]
    fn expand_share_blocks_traversal() {
        assert_eq!(
            expand_share_path_for_user(r"D:\Homes\{username}\Docs", "alice").as_deref(),
            Some(r"D:\Homes\alice\Docs")
        );
        assert_eq!(expand_share_path_for_user(r"D:\Homes\{username}", "../evil"), None);
        assert_eq!(expand_share_path_for_user(r"D:\Homes\{username}", ".."), None);
        assert_eq!(expand_share_path_for_user(r"D:\Homes\{username}", "a/b"), None);
        assert_eq!(
            expand_share_path_for_user(r"D:\Shared", "anything").as_deref(),
            Some(r"D:\Shared")
        );
    }
}
