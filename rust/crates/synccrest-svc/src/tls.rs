use crate::platform::{get_server_data_dir, write_private_file};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use synccrest_core::protocol::ALPN_SC3;

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    // Intentionally uses `ring` for clean Linux->Windows cargo-xwin cross-compilation
    // without requiring NASM/CMake for aws-lc-rs.
    rustls::crypto::ring::default_provider()
}

pub fn ensure_crypto_provider() {
    let _ = ring_provider().install_default();
}

pub fn cert_fingerprint_sha256(cert: &CertificateDer<'_>) -> String {
    let mut h = Sha256::new();
    h.update(cert.as_ref());
    hex::encode_upper(h.finalize())
}

pub fn normalize_fingerprint(fp: &str) -> String {
    fp.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub struct ServerTlsMaterial {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub private_key: PrivateKeyDer<'static>,
    pub fingerprint: String,
    pub server_config: Arc<rustls::ServerConfig>,
}

pub fn load_or_generate_server_tls(data_dir: Option<&Path>) -> Result<ServerTlsMaterial, String> {
    ensure_crypto_provider();
    let dir = data_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(get_server_data_dir);
    let cert_path = dir.join("server_tls.der");
    let key_path = dir.join("server_tls.key.der");

    let (cert_der, key_der) = if cert_path.is_file() && key_path.is_file() {
        let c = std::fs::read(&cert_path).map_err(|e| format!("read cert: {e}"))?;
        let k = std::fs::read(&key_path).map_err(|e| format!("read key: {e}"))?;
        (c, k)
    } else {
        let mut sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        if let Ok(hn) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME"))
            && !hn.trim().is_empty()
        {
            sans.push(hn.trim().to_string());
        }
        let certified = rcgen::generate_simple_self_signed(sans)
            .map_err(|e| format!("generate self-signed cert: {e}"))?;
        let c = certified.cert.der().to_vec();
        let k = certified.key_pair.serialize_der();
        write_private_file(&cert_path, &c).map_err(|e| format!("write cert: {e}"))?;
        write_private_file(&key_path, &k).map_err(|e| format!("write key: {e}"))?;
        (c, k)
    };

    let cert = CertificateDer::from(cert_der);
    let fingerprint = cert_fingerprint_sha256(&cert);
    let cert_chain = vec![cert];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(cert_chain.clone(), private_key.clone_key())
        .map_err(|e| format!("rustls ServerConfig: {e}"))?;
    cfg.alpn_protocols = vec![ALPN_SC3.to_vec()];

    Ok(ServerTlsMaterial {
        cert_chain,
        private_key,
        fingerprint,
        server_config: Arc::new(cfg),
    })
}

pub fn build_quinn_server_config(
    tls: &ServerTlsMaterial,
) -> Result<quinn::ServerConfig, String> {
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls.server_config.clone())
        .map_err(|e| format!("QuicServerConfig: {e}"))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(64u32.into());
    transport.max_concurrent_uni_streams(8u32.into());
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    transport.max_idle_timeout(Some(
        std::time::Duration::from_secs(45)
            .try_into()
            .expect("valid idle timeout"),
    ));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected_fp: Option<String>,
    observed_fp: Arc<Mutex<Option<String>>>,
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = cert_fingerprint_sha256(end_entity);
        if let Ok(mut guard) = self.observed_fp.lock() {
            *guard = Some(actual.clone());
        }
        if let Some(expected) = &self.expected_fp {
            let exp_norm = normalize_fingerprint(expected);
            if exp_norm.is_empty()
                || actual.len() != exp_norm.len()
                || !bool::from(actual.as_bytes().ct_eq(exp_norm.as_bytes()))
            {
                return Err(rustls::Error::General(format!(
                    "TLS certificate fingerprint mismatch (got {actual})"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

pub type ObservedFingerprint = Arc<Mutex<Option<String>>>;

pub fn build_client_tls_config(
    expected_fingerprint: Option<&str>,
    probe_allow_any: bool,
) -> Result<(Arc<rustls::ClientConfig>, ObservedFingerprint), String> {
    ensure_crypto_provider();
    let observed = Arc::new(Mutex::new(None));
    let clean_fp = expected_fingerprint
        .map(normalize_fingerprint)
        .filter(|s| !s.is_empty());

    let provider = Arc::new(ring_provider());
    let mut cfg = if clean_fp.is_some() || probe_allow_any {
        let verifier = Arc::new(PinnedFingerprintVerifier {
            expected_fp: clean_fp,
            observed_fp: observed.clone(),
            supported: provider.signature_verification_algorithms,
        });
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls protocol versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let verifier = rustls_platform_verifier::Verifier::new_with_extra_roots(
            std::iter::empty(),
        )
        .map_err(|e| format!("platform verifier: {e}"))?;
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls protocol versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    };

    cfg.alpn_protocols = vec![ALPN_SC3.to_vec()];
    Ok((Arc::new(cfg), observed))
}

pub fn build_quinn_client_config(
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<quinn::ClientConfig, String> {
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| format!("QuicClientConfig: {e}"))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    transport.max_idle_timeout(Some(
        std::time::Duration::from_secs(45)
            .try_into()
            .expect("valid idle timeout"),
    ));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}
