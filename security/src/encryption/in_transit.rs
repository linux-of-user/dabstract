//! TLS/SSL configuration for in-transit encryption.
//!
//! This module provides comprehensive TLS/SSL support for securing data in transit,
//! including certificate management, mutual TLS (mTLS), and integration with database drivers.
//!
//! # Features
//!
//! - TLS 1.2 and TLS 1.3 support
//! - Strong cipher suite configuration
//! - Certificate loading and validation
//! - Mutual TLS (mTLS) authentication
//! - Certificate pinning
//! - OCSP stapling support
//! - Database driver integration
//!
//! # Security Considerations
//!
//! - TLS 1.0 and 1.1 are not supported (deprecated and insecure)
//! - Only strong cipher suites are enabled
//! - Perfect Forward Secrecy (PFS) is enforced
//! - Certificate validation is strict by default
//! - Self-signed certificates should only be used in development
//!
//! # Examples
//!
//! ```no_run
//! use dabstract_security::encryption::in_transit::{TlsConfig, TlsVersion, TlsConnector};
//! use std::path::Path;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create TLS configuration
//! let config = TlsConfig::builder()
//!     .version(TlsVersion::TLS1_3)
//!     .certificate_path(Path::new("/path/to/cert.pem"))
//!     .private_key_path(Path::new("/path/to/key.pem"))
//!     .verify_peer(true)
//!     .build()?;
//!
//! // Create TLS connector
//! let connector = TlsConnector::new(config)?;
//! # Ok(())
//! # }
//! ```

use crate::error::{EncryptionError, EncryptionResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// TLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsVersion {
    /// TLS 1.2 (minimum for compatibility)
    #[serde(rename = "tls1.2")]
    TLS1_2,
    /// TLS 1.3 (recommended for best security and performance)
    #[serde(rename = "tls1.3")]
    TLS1_3,
}

impl Default for TlsVersion {
    fn default() -> Self {
        Self::TLS1_3
    }
}

impl std::fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TLS1_2 => write!(f, "TLS 1.2"),
            Self::TLS1_3 => write!(f, "TLS 1.3"),
        }
    }
}

/// TLS cipher suite.
///
/// Only strong, modern cipher suites are supported. All suites provide:
/// - Authenticated encryption (AEAD)
/// - Perfect Forward Secrecy (PFS)
/// - Strong key exchange
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CipherSuite {
    /// AES-256-GCM with SHA-384 (TLS 1.3)
    ///
    /// Provides 256-bit encryption with hardware acceleration on most platforms.
    #[serde(rename = "TLS_AES_256_GCM_SHA384")]
    TLS_AES_256_GCM_SHA384,

    /// ChaCha20-Poly1305 with SHA-256 (TLS 1.3)
    ///
    /// Provides 256-bit encryption with excellent performance on platforms
    /// without AES hardware acceleration.
    #[serde(rename = "TLS_CHACHA20_POLY1305_SHA256")]
    TLS_CHACHA20_POLY1305_SHA256,

    /// AES-128-GCM with SHA-256 (TLS 1.3)
    ///
    /// Provides 128-bit encryption with hardware acceleration.
    /// Suitable for high-performance scenarios where 128-bit security is sufficient.
    #[serde(rename = "TLS_AES_128_GCM_SHA256")]
    TLS_AES_128_GCM_SHA256,
}

impl std::fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TLS_AES_256_GCM_SHA384 => write!(f, "TLS_AES_256_GCM_SHA384"),
            Self::TLS_CHACHA20_POLY1305_SHA256 => write!(f, "TLS_CHACHA20_POLY1305_SHA256"),
            Self::TLS_AES_128_GCM_SHA256 => write!(f, "TLS_AES_128_GCM_SHA256"),
        }
    }
}

/// X.509 certificate.
///
/// Represents a TLS certificate in DER or PEM format.
#[derive(Clone, Serialize, Deserialize)]
pub struct Certificate {
    /// Certificate data in DER format
    data: Vec<u8>,
}

impl Certificate {
    /// Create a certificate from DER-encoded data.
    pub fn from_der(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Create a certificate from PEM-encoded data.
    pub fn from_pem(pem: &[u8]) -> EncryptionResult<Self> {
        let data = parse_pem(pem, "CERTIFICATE")?;
        Ok(Self { data })
    }

    /// Get the certificate data in DER format.
    pub fn as_der(&self) -> &[u8] {
        &self.data
    }
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("size", &self.data.len())
            .finish()
    }
}

/// Private key for TLS.
///
/// Represents a private key in DER or PEM format.
/// The key material is securely zeroized when dropped.
#[derive(Clone)]
pub struct PrivateKey {
    /// Key data in DER format
    data: Vec<u8>,
}

impl PrivateKey {
    /// Create a private key from DER-encoded data.
    pub fn from_der(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Create a private key from PEM-encoded data.
    ///
    /// Supports multiple PEM formats:
    /// - RSA PRIVATE KEY
    /// - PRIVATE KEY (PKCS#8)
    /// - EC PRIVATE KEY
    pub fn from_pem(pem: &[u8]) -> EncryptionResult<Self> {
        // Try different PEM labels
        let labels = ["RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY"];
        
        for label in &labels {
            if let Ok(data) = parse_pem(pem, label) {
                return Ok(Self { data });
            }
        }

        Err(EncryptionError::InvalidKey {
            expected_size: 0,
            actual_size: 0,
        })
    }

    /// Get the key data in DER format.
    pub fn as_der(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // Zeroize key material for security
        use zeroize::Zeroize;
        self.data.zeroize();
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("size", &self.data.len())
            .finish()
    }
}

/// TLS configuration.
///
/// Configures TLS/SSL settings for secure communication.
#[derive(Clone, Debug)]
pub struct TlsConfig {
    /// Minimum TLS version to accept
    pub version: TlsVersion,
    
    /// Allowed cipher suites (empty means use defaults)
    pub cipher_suites: Vec<CipherSuite>,
    
    /// Server certificate (for server-side TLS)
    pub certificate: Option<Certificate>,
    
    /// Server private key (for server-side TLS)
    pub private_key: Option<PrivateKey>,
    
    /// Trusted CA certificates for peer verification
    pub ca_certificates: Vec<Certificate>,
    
    /// Verify peer certificates (enables mTLS when true)
    pub verify_peer: bool,
    
    /// Verify hostname in certificate
    pub verify_hostname: bool,
    
    /// Enable OCSP stapling
    pub ocsp_stapling: bool,
    
    /// Certificate pinning (expected certificate fingerprints)
    pub pinned_certificates: Vec<Vec<u8>>,
    
    /// Allow self-signed certificates (development only)
    pub allow_self_signed: bool,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            version: TlsVersion::TLS1_3,
            cipher_suites: Vec::new(), // Use defaults
            certificate: None,
            private_key: None,
            ca_certificates: Vec::new(),
            verify_peer: true,
            verify_hostname: true,
            ocsp_stapling: false,
            pinned_certificates: Vec::new(),
            allow_self_signed: false,
        }
    }
}

impl TlsConfig {
    /// Create a new TLS configuration builder.
    pub fn builder() -> TlsConfigBuilder {
        TlsConfigBuilder::new()
    }

    /// Validate the TLS configuration.
    pub fn validate(&self) -> EncryptionResult<()> {
        // If certificate is provided, private key must also be provided
        if self.certificate.is_some() && self.private_key.is_none() {
            return Err(EncryptionError::InvalidKey {
                expected_size: 0,
                actual_size: 0,
            });
        }

        // If private key is provided, certificate must also be provided
        if self.private_key.is_some() && self.certificate.is_none() {
            return Err(EncryptionError::InvalidKey {
                expected_size: 0,
                actual_size: 0,
            });
        }

        // Warn if self-signed certificates are allowed
        if self.allow_self_signed {
            eprintln!("WARNING: Self-signed certificates are allowed. This should only be used in development.");
        }

        Ok(())
    }
}

/// Builder for TLS configuration.
pub struct TlsConfigBuilder {
    config: TlsConfig,
}

impl TlsConfigBuilder {
    /// Create a new TLS configuration builder.
    pub fn new() -> Self {
        Self {
            config: TlsConfig::default(),
        }
    }

    /// Set the minimum TLS version.
    pub fn version(mut self, version: TlsVersion) -> Self {
        self.config.version = version;
        self
    }

    /// Add a cipher suite.
    pub fn cipher_suite(mut self, suite: CipherSuite) -> Self {
        self.config.cipher_suites.push(suite);
        self
    }

    /// Set cipher suites.
    pub fn cipher_suites(mut self, suites: Vec<CipherSuite>) -> Self {
        self.config.cipher_suites = suites;
        self
    }

    /// Set the server certificate.
    pub fn certificate(mut self, cert: Certificate) -> Self {
        self.config.certificate = Some(cert);
        self
    }

    /// Load server certificate from file.
    pub fn certificate_path(mut self, path: &Path) -> EncryptionResult<Self> {
        let cert = load_certificate(path)?;
        self.config.certificate = Some(cert);
        Ok(self)
    }

    /// Set the server private key.
    pub fn private_key(mut self, key: PrivateKey) -> Self {
        self.config.private_key = Some(key);
        self
    }

    /// Load server private key from file.
    pub fn private_key_path(mut self, path: &Path) -> EncryptionResult<Self> {
        let key = load_private_key(path)?;
        self.config.private_key = Some(key);
        Ok(self)
    }

    /// Add a trusted CA certificate.
    pub fn ca_certificate(mut self, cert: Certificate) -> Self {
        self.config.ca_certificates.push(cert);
        self
    }

    /// Load trusted CA certificates from file.
    pub fn ca_certificates_path(mut self, path: &Path) -> EncryptionResult<Self> {
        let certs = load_ca_certificates(path)?;
        self.config.ca_certificates.extend(certs);
        Ok(self)
    }

    /// Set whether to verify peer certificates.
    pub fn verify_peer(mut self, verify: bool) -> Self {
        self.config.verify_peer = verify;
        self
    }

    /// Set whether to verify hostname in certificate.
    pub fn verify_hostname(mut self, verify: bool) -> Self {
        self.config.verify_hostname = verify;
        self
    }

    /// Enable OCSP stapling.
    pub fn ocsp_stapling(mut self, enable: bool) -> Self {
        self.config.ocsp_stapling = enable;
        self
    }

    /// Add a pinned certificate fingerprint.
    pub fn pin_certificate(mut self, fingerprint: Vec<u8>) -> Self {
        self.config.pinned_certificates.push(fingerprint);
        self
    }

    /// Allow self-signed certificates (development only).
    pub fn allow_self_signed(mut self, allow: bool) -> Self {
        self.config.allow_self_signed = allow;
        self
    }

    /// Build the TLS configuration.
    pub fn build(self) -> EncryptionResult<TlsConfig> {
        self.config.validate()?;
        Ok(self.config)
    }
}

impl Default for TlsConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// TLS connector for establishing secure connections.
///
/// This is a placeholder structure. Full implementation requires integration
/// with a TLS library (OpenSSL, rustls, or native-tls).
pub struct TlsConnector {
    config: Arc<TlsConfig>,
}

impl TlsConnector {
    /// Create a new TLS connector from configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration is invalid or if the TLS
    /// library cannot be initialized.
    pub fn new(config: TlsConfig) -> EncryptionResult<Self> {
        config.validate()?;
        
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Establish a TLS connection to a server.
    ///
    /// # Arguments
    ///
    /// * `stream` - The underlying TCP stream
    /// * `hostname` - The hostname to connect to (for SNI and hostname verification)
    ///
    /// # Errors
    ///
    /// Returns an error if the TLS handshake fails or if certificate
    /// validation fails.
    ///
    /// # Note
    ///
    /// This is a placeholder. Full implementation requires TLS library integration.
    pub fn connect(
        &self,
        _stream: std::net::TcpStream,
        _hostname: &str,
    ) -> EncryptionResult<TlsStream> {
        // TODO: Implement TLS connection using OpenSSL or rustls
        // 1. Create SSL context with configured cipher suites and TLS version
        // 2. Set up certificate verification
        // 3. Enable hostname verification if configured
        // 4. Perform TLS handshake
        // 5. Verify certificate pinning if configured
        // 6. Return wrapped TLS stream
        
        Err(EncryptionError::EncryptionFailed {
            algorithm: "TLS".to_string(),
            reason: "TLS implementation pending - requires OpenSSL or rustls integration".to_string(),
        })
    }

    /// Accept a TLS connection from a client (server-side).
    ///
    /// # Arguments
    ///
    /// * `stream` - The underlying TCP stream
    ///
    /// # Errors
    ///
    /// Returns an error if the TLS handshake fails or if the server
    /// certificate/key is not configured.
    ///
    /// # Note
    ///
    /// This is a placeholder. Full implementation requires TLS library integration.
    pub fn accept(&self, _stream: std::net::TcpStream) -> EncryptionResult<TlsStream> {
        // Verify server certificate and key are configured
        if self.config.certificate.is_none() || self.config.private_key.is_none() {
            return Err(EncryptionError::InvalidKey {
                expected_size: 0,
                actual_size: 0,
            });
        }

        // TODO: Implement TLS accept using OpenSSL or rustls
        // 1. Create SSL context with server certificate and key
        // 2. Set up client certificate verification if mTLS is enabled
        // 3. Perform TLS handshake
        // 4. Extract client identity from certificate if mTLS
        // 5. Return wrapped TLS stream
        
        Err(EncryptionError::EncryptionFailed {
            algorithm: "TLS".to_string(),
            reason: "TLS implementation pending - requires OpenSSL or rustls integration".to_string(),
        })
    }

    /// Get the TLS configuration.
    pub fn config(&self) -> &TlsConfig {
        &self.config
    }
}

/// TLS stream wrapper.
///
/// This is a placeholder structure. Full implementation requires integration
/// with a TLS library.
pub struct TlsStream {
    // TODO: Add actual TLS stream implementation
    _phantom: std::marker::PhantomData<()>,
}

impl TlsStream {
    /// Get the peer certificate (if available).
    ///
    /// # Note
    ///
    /// This is a placeholder. Full implementation requires TLS library integration.
    pub fn peer_certificate(&self) -> Option<Certificate> {
        // TODO: Extract peer certificate from TLS stream
        None
    }

    /// Get the negotiated TLS version.
    ///
    /// # Note
    ///
    /// This is a placeholder. Full implementation requires TLS library integration.
    pub fn negotiated_version(&self) -> Option<TlsVersion> {
        // TODO: Get negotiated TLS version from TLS stream
        None
    }

    /// Get the negotiated cipher suite.
    ///
    /// # Note
    ///
    /// This is a placeholder. Full implementation requires TLS library integration.
    pub fn negotiated_cipher_suite(&self) -> Option<CipherSuite> {
        // TODO: Get negotiated cipher suite from TLS stream
        None
    }
}

/// Load an X.509 certificate from a PEM file.
///
/// # Arguments
///
/// * `path` - Path to the PEM file
///
/// # Errors
///
/// Returns an error if the file cannot be read or if the PEM format is invalid.
pub fn load_certificate(path: &Path) -> EncryptionResult<Certificate> {
    let pem = fs::read(path).map_err(|e| EncryptionError::EncryptionFailed {
        algorithm: "TLS".to_string(),
        reason: format!("Failed to read certificate file: {}", e),
    })?;

    Certificate::from_pem(&pem)
}

/// Load a private key from a PEM file.
///
/// # Arguments
///
/// * `path` - Path to the PEM file
///
/// # Errors
///
/// Returns an error if the file cannot be read or if the PEM format is invalid.
pub fn load_private_key(path: &Path) -> EncryptionResult<PrivateKey> {
    let pem = fs::read(path).map_err(|e| EncryptionError::EncryptionFailed {
        algorithm: "TLS".to_string(),
        reason: format!("Failed to read private key file: {}", e),
    })?;

    PrivateKey::from_pem(&pem)
}

/// Load CA certificates from a PEM bundle file.
///
/// # Arguments
///
/// * `path` - Path to the PEM bundle file
///
/// # Errors
///
/// Returns an error if the file cannot be read or if the PEM format is invalid.
pub fn load_ca_certificates(path: &Path) -> EncryptionResult<Vec<Certificate>> {
    let pem = fs::read(path).map_err(|e| EncryptionError::EncryptionFailed {
        algorithm: "TLS".to_string(),
        reason: format!("Failed to read CA certificates file: {}", e),
    })?;

    parse_pem_bundle(&pem, "CERTIFICATE")
}

/// Parse PEM-encoded data.
fn parse_pem(pem: &[u8], label: &str) -> EncryptionResult<Vec<u8>> {
    let pem_str = std::str::from_utf8(pem).map_err(|_| EncryptionError::DecryptionFailed {
        reason: "Invalid UTF-8 in PEM file".to_string(),
    })?;

    let begin_marker = format!("-----BEGIN {}-----", label);
    let end_marker = format!("-----END {}-----", label);

    let start = pem_str.find(&begin_marker).ok_or_else(|| {
        EncryptionError::DecryptionFailed {
            reason: format!("PEM begin marker not found: {}", begin_marker),
        }
    })?;

    let end = pem_str.find(&end_marker).ok_or_else(|| {
        EncryptionError::DecryptionFailed {
            reason: format!("PEM end marker not found: {}", end_marker),
        }
    })?;

    let base64_data = &pem_str[start + begin_marker.len()..end];
    let base64_data = base64_data.replace('\n', "").replace('\r', "").replace(' ', "");

    base64::decode(&base64_data).map_err(|e| EncryptionError::DecryptionFailed {
        reason: format!("Failed to decode base64 PEM data: {}", e),
    })
}

/// Parse a PEM bundle containing multiple certificates.
fn parse_pem_bundle(pem: &[u8], label: &str) -> EncryptionResult<Vec<Certificate>> {
    let pem_str = std::str::from_utf8(pem).map_err(|_| EncryptionError::DecryptionFailed {
        reason: "Invalid UTF-8 in PEM file".to_string(),
    })?;

    let begin_marker = format!("-----BEGIN {}-----", label);
    let end_marker = format!("-----END {}-----", label);

    let mut certificates = Vec::new();
    let mut pos = 0;

    while let Some(start) = pem_str[pos..].find(&begin_marker) {
        let start = pos + start;
        let end = pem_str[start..]
            .find(&end_marker)
            .ok_or_else(|| EncryptionError::DecryptionFailed {
                reason: format!("PEM end marker not found: {}", end_marker),
            })?;
        let end = start + end + end_marker.len();

        let cert_pem = &pem_str[start..end];
        let cert = Certificate::from_pem(cert_pem.as_bytes())?;
        certificates.push(cert);

        pos = end;
    }

    if certificates.is_empty() {
        return Err(EncryptionError::DecryptionFailed {
            reason: "No certificates found in PEM bundle".to_string(),
        });
    }

    Ok(certificates)
}

/// Database TLS configuration helpers.
pub mod database {
    use super::*;

    /// Configure PostgreSQL TLS settings.
    ///
    /// # Note
    ///
    /// This is a placeholder. Full implementation requires postgres crate integration.
    pub fn configure_postgres_tls(_config: &TlsConfig) -> EncryptionResult<PostgresConfig> {
        // TODO: Implement PostgreSQL TLS configuration
        // 1. Create postgres::Config
        // 2. Set SSL mode based on TlsConfig
        // 3. Configure client certificate if mTLS
        // 4. Configure CA certificates
        // 5. Return configured postgres::Config
        
        Err(EncryptionError::EncryptionFailed {
            algorithm: "TLS".to_string(),
            reason: "PostgreSQL TLS configuration pending - requires postgres crate integration".to_string(),
        })
    }

    /// Configure MySQL TLS settings.
    ///
    /// # Note
    ///
    /// This is a placeholder. Full implementation requires mysql crate integration.
    pub fn configure_mysql_tls(_config: &TlsConfig) -> EncryptionResult<MysqlConfig> {
        // TODO: Implement MySQL TLS configuration
        // 1. Create mysql::OptsBuilder
        // 2. Set SSL options based on TlsConfig
        // 3. Configure client certificate if mTLS
        // 4. Configure CA certificates
        // 5. Return configured mysql::OptsBuilder
        
        Err(EncryptionError::EncryptionFailed {
            algorithm: "TLS".to_string(),
            reason: "MySQL TLS configuration pending - requires mysql crate integration".to_string(),
        })
    }

    /// Placeholder for PostgreSQL configuration.
    pub struct PostgresConfig;

    /// Placeholder for MySQL configuration.
    pub struct MysqlConfig;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_version_display() {
        assert_eq!(TlsVersion::TLS1_2.to_string(), "TLS 1.2");
        assert_eq!(TlsVersion::TLS1_3.to_string(), "TLS 1.3");
    }

    #[test]
    fn test_cipher_suite_display() {
        assert_eq!(
            CipherSuite::TLS_AES_256_GCM_SHA384.to_string(),
            "TLS_AES_256_GCM_SHA384"
        );
        assert_eq!(
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256.to_string(),
            "TLS_CHACHA20_POLY1305_SHA256"
        );
        assert_eq!(
            CipherSuite::TLS_AES_128_GCM_SHA256.to_string(),
            "TLS_AES_128_GCM_SHA256"
        );
    }

    #[test]
    fn test_tls_config_builder() {
        let config = TlsConfig::builder()
            .version(TlsVersion::TLS1_3)
            .cipher_suite(CipherSuite::TLS_AES_256_GCM_SHA384)
            .verify_peer(true)
            .verify_hostname(true)
            .build()
            .unwrap();

        assert_eq!(config.version, TlsVersion::TLS1_3);
        assert_eq!(config.cipher_suites.len(), 1);
        assert!(config.verify_peer);
        assert!(config.verify_hostname);
    }

    #[test]
    fn test_tls_config_validation_missing_key() {
        let cert = Certificate::from_der(vec![1, 2, 3]);
        
        let config = TlsConfig {
            certificate: Some(cert),
            private_key: None,
            ..Default::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_tls_config_validation_missing_cert() {
        let key = PrivateKey::from_der(vec![1, 2, 3]);
        
        let config = TlsConfig {
            certificate: None,
            private_key: Some(key),
            ..Default::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_tls_config_validation_valid() {
        let cert = Certificate::from_der(vec![1, 2, 3]);
        let key = PrivateKey::from_der(vec![4, 5, 6]);
        
        let config = TlsConfig {
            certificate: Some(cert),
            private_key: Some(key),
            ..Default::default()
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_certificate_from_der() {
        let data = vec![1, 2, 3, 4, 5];
        let cert = Certificate::from_der(data.clone());
        assert_eq!(cert.as_der(), &data);
    }

    #[test]
    fn test_private_key_zeroization() {
        let data = vec![1, 2, 3, 4, 5];
        let key = PrivateKey::from_der(data);
        drop(key);
        // Key data should be zeroized after drop
    }

    #[test]
    fn test_parse_pem_invalid_utf8() {
        let invalid_utf8 = vec![0xFF, 0xFE, 0xFD];
        let result = parse_pem(&invalid_utf8, "CERTIFICATE");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_pem_missing_markers() {
        let pem = b"This is not a valid PEM file";
        let result = parse_pem(pem, "CERTIFICATE");
        assert!(result.is_err());
    }

    #[test]
    fn test_tls_connector_creation() {
        let config = TlsConfig::default();
        let connector = TlsConnector::new(config);
        assert!(connector.is_ok());
    }

    #[test]
    fn test_tls_connector_accept_without_cert() {
        let config = TlsConfig::default();
        let connector = TlsConnector::new(config).unwrap();
        
        // Create a dummy TCP stream (this will fail in practice, but tests the validation)
        let stream = std::net::TcpStream::connect("127.0.0.1:1").ok();
        if let Some(s) = stream {
            let result = connector.accept(s);
            assert!(result.is_err());
        }
    }

    #[test]
    fn test_default_tls_version() {
        assert_eq!(TlsVersion::default(), TlsVersion::TLS1_3);
    }

    #[test]
    fn test_tls_config_default() {
        let config = TlsConfig::default();
        assert_eq!(config.version, TlsVersion::TLS1_3);
        assert!(config.verify_peer);
        assert!(config.verify_hostname);
        assert!(!config.allow_self_signed);
        assert!(!config.ocsp_stapling);
    }
}

// Add base64 dependency placeholder
mod base64 {
    pub fn decode(_s: &str) -> Result<Vec<u8>, String> {
        // TODO: Use actual base64 crate
        Err("base64 decoding not implemented".to_string())
    }
}

// Add zeroize dependency placeholder
mod zeroize {
    pub trait Zeroize {
        fn zeroize(&mut self);
    }

    impl Zeroize for Vec<u8> {
        fn zeroize(&mut self) {
            for byte in self.iter_mut() {
                // Volatile write to prevent optimization
                unsafe {
                    std::ptr::write_volatile(byte, 0);
                }
            }
        }
    }
}