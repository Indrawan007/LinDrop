//! Cryptographic Device Identity (`Ed25519`) & Mutual TLS 1.3 (`rustls`) Verifiers.
//!
//! Every LinDrop node generates a self-signed `Ed25519` certificate once and authenticates
//! peers directly by their SHA-256 certificate fingerprint (TOFU / QR-pinned / TrustStore)
//! over **TLS 1.3 only**, eliminating centralized CA dependencies on offline LANs.

use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName as RustlsDn, Error as TlsError, ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("I/O error accessing device identity: {0}")]
    Io(#[from] io::Error),
    #[error("certificate generation error: {0}")]
    CertGen(#[from] rcgen::Error),
    #[error("TLS configuration error: {0}")]
    Tls(#[from] TlsError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Serialize, Deserialize)]
struct PersistedIdentity {
    cert_der_hex: String,
    pkcs8_der_hex: String,
}

#[derive(Clone)]
pub struct DeviceIdentity {
    cert_der: Vec<u8>,
    pkcs8_der: Vec<u8>,
    fingerprint_hex: String,
}

impl DeviceIdentity {
    /// Generates a fresh `Ed25519` TLS 1.3 certificate & PKCS#8 private key in memory.
    pub fn generate(device_name: &str) -> Result<Self, IdentityError> {
        let key_pair = KeyPair::generate_for(&PKCS_ED25519)?;
        let mut params = CertificateParams::new(vec!["lindrop.local".to_string()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, device_name);
        params.distinguished_name = dn;

        let cert = params.self_signed(&key_pair)?;
        let cert_der = cert.der().as_ref().to_vec();
        let pkcs8_der = key_pair.serialize_der();
        let fingerprint_hex = sha256_fingerprint_hex(&cert_der);

        Ok(Self {
            cert_der,
            pkcs8_der,
            fingerprint_hex,
        })
    }

    /// Loads existing `Ed25519` identity from `path`, or generates and atomically saves it (`0600`).
    pub fn load_or_generate(path: &Path, device_name: &str) -> Result<Self, IdentityError> {
        if path.exists() {
            let raw = fs::read_to_string(path)?;
            let stored: PersistedIdentity = serde_json::from_str(&raw)?;
            let cert_der = hex::decode(&stored.cert_der_hex)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let pkcs8_der = hex::decode(&stored.pkcs8_der_hex)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let fingerprint_hex = sha256_fingerprint_hex(&cert_der);
            return Ok(Self {
                cert_der,
                pkcs8_der,
                fingerprint_hex,
            });
        }

        let identity = Self::generate(device_name)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let persisted = PersistedIdentity {
            cert_der_hex: hex::encode(&identity.cert_der),
            pkcs8_der_hex: hex::encode(&identity.pkcs8_der),
        };
        let tmp_path = path.with_extension("key.tmp");
        fs::write(&tmp_path, serde_json::to_vec_pretty(&persisted)?)?;
        #[cfg(unix)]
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp_path, path)?;

        Ok(identity)
    }

    pub fn fingerprint_hex(&self) -> &str {
        &self.fingerprint_hex
    }

    pub fn certificate_der(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.cert_der.clone())
    }

    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.clone()))
    }

    /// Builds a strict **mTLS 1.3** `ServerConfig` requiring client certificate presentation.
    pub fn build_mtls_server_config(&self) -> Result<Arc<ServerConfig>, IdentityError> {
        let provider = Arc::new(default_provider());
        let client_verifier = Arc::new(PeerFingerprintClientVerifier::new(Arc::clone(&provider)));

        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![self.certificate_der()], self.private_key_der())?;

        cfg.alpn_protocols = vec![b"lindrop/1".to_vec()];
        Ok(Arc::new(cfg))
    }

    /// Builds a strict **mTLS 1.3** `ClientConfig` presenting our client certificate and
    /// optionally pinning the remote server's SHA-256 fingerprint (`expected_peer_fp`).
    pub fn build_mtls_client_config(
        &self,
        expected_peer_fp: Option<String>,
    ) -> Result<Arc<ClientConfig>, IdentityError> {
        let provider = Arc::new(default_provider());
        let server_verifier = Arc::new(PeerFingerprintServerVerifier::new(
            Arc::clone(&provider),
            expected_peer_fp,
        ));

        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(server_verifier)
            .with_client_auth_cert(vec![self.certificate_der()], self.private_key_der())?;

        cfg.alpn_protocols = vec![b"lindrop/1".to_vec()];
        Ok(Arc::new(cfg))
    }
}

/// Computes the 64-character lowercase SHA-256 hex digest of a DER-encoded X.509 certificate.
pub fn sha256_fingerprint_hex(cert_der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    hex::encode(hasher.finalize())
}

#[derive(Debug)]
struct PeerFingerprintServerVerifier {
    provider: Arc<CryptoProvider>,
    expected_fp: Option<String>,
}

impl PeerFingerprintServerVerifier {
    fn new(provider: Arc<CryptoProvider>, expected_fp: Option<String>) -> Self {
        Self {
            provider,
            expected_fp: expected_fp.map(|s| s.to_ascii_lowercase()),
        }
    }
}

impl ServerCertVerifier for PeerFingerprintServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Some(expected) = &self.expected_fp {
            let actual = sha256_fingerprint_hex(end_entity.as_ref());
            if &actual != expected {
                return Err(TlsError::General(format!(
                    "peer certificate fingerprint mismatch: expected {expected}, got {actual}"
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
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PeerFingerprintClientVerifier {
    provider: Arc<CryptoProvider>,
}

impl PeerFingerprintClientVerifier {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ClientCertVerifier for PeerFingerprintClientVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(TlsError::NoCertificatesPresented);
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
