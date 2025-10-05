//! Security configuration module
//!
//! This module provides comprehensive configuration structures for all security features
//! including encryption, RBAC, authentication, audit logging, and compliance.
//!
//! # Examples
//!
//! ## Using the builder pattern
//!
//! ```rust
//! use dabstract_security::config::{SecurityConfigBuilder, EncryptionAlgorithm};
//!
//! # fn example() -> dabstract_security::Result<()> {
//! let config = SecurityConfigBuilder::new()
//!     .encryption_enabled(true)
//!     .encryption_algorithm(EncryptionAlgorithm::AES256GCM)
//!     .jwt_secret("your-secret-key-at-least-32-bytes-long")
//!     .audit_enabled(true)
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Using presets
//!
//! ```rust
//! use dabstract_security::SecurityConfig;
//!
//! # fn example() -> dabstract_security::Result<()> {
//! let config = SecurityConfig::production()
//!     .jwt_secret("your-secret-key")
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Loading from environment
//!
//! ```rust,no_run
//! use dabstract_security::SecurityConfig;
//!
//! # fn example() -> dabstract_security::Result<()> {
//! let config = SecurityConfig::from_env()?;
//! # Ok(())
//! # }
//! ```

use crate::{Result, SecurityError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ============================================================================
// Main Security Configuration
// ============================================================================

/// Comprehensive security configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Encryption settings
    pub encryption: EncryptionConfig,
    
    /// Access control settings
    pub rbac: RbacConfig,
    
    /// Authentication settings
    pub authentication: AuthenticationConfig,
    
    /// Audit logging settings
    pub audit: AuditConfig,
    
    /// Compliance feature flags
    pub compliance: ComplianceConfig,
}

// ============================================================================
// Encryption Configuration
// ============================================================================

/// Encryption configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionConfig {
    /// Master encryption toggle
    pub enabled: bool,
    
    /// At-rest encryption settings
    pub at_rest: AtRestEncryptionConfig,
    
    /// In-transit encryption settings (TLS/SSL)
    pub in_transit: InTransitEncryptionConfig,
    
    /// Key management settings
    pub key_management: KeyManagementConfig,
    
    /// Default encryption algorithm
    pub algorithm: EncryptionAlgorithm,
    
    /// Automatic key rotation interval in days
    pub key_rotation_days: u32,
}

/// At-rest encryption configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtRestEncryptionConfig {
    /// Encryption algorithm
    pub algorithm: EncryptionAlgorithm,
    
    /// Key derivation function
    pub key_derivation: KeyDerivationFunction,
    
    /// Key size in bits (128, 192, 256)
    pub key_size_bits: u32,
    
    /// Enable column-level encryption
    pub per_column_encryption: bool,
}

/// In-transit encryption configuration (TLS/SSL)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InTransitEncryptionConfig {
    /// Minimum TLS version
    pub tls_version: TlsVersion,
    
    /// Allowed cipher suites
    pub cipher_suites: Vec<CipherSuite>,
    
    /// Enable mutual TLS authentication
    pub mtls_enabled: bool,
    
    /// TLS certificate path
    pub certificate_path: Option<PathBuf>,
    
    /// Private key path
    pub private_key_path: Option<PathBuf>,
    
    /// CA certificate path for verification
    pub ca_cert_path: Option<PathBuf>,
}

/// Key management configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyManagementConfig {
    /// KMS provider
    pub provider: KmsProvider,
    
    /// KMS key identifier
    pub key_id: Option<String>,
    
    /// Cloud region for KMS
    pub region: Option<String>,
    
    /// Custom KMS endpoint
    pub endpoint: Option<String>,
    
    /// Enable automatic key rotation
    pub rotation_enabled: bool,
}

/// Encryption algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    /// AES-256 in Galois/Counter Mode
    AES256GCM,
    
    /// AES-128 in GCM (for compatibility)
    AES128GCM,
    
    /// ChaCha20 stream cipher with Poly1305 MAC
    ChaCha20Poly1305,
}

/// Key derivation function
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyDerivationFunction {
    /// PBKDF2 (Password-Based Key Derivation Function 2)
    PBKDF2,
    
    /// Argon2id (recommended)
    Argon2,
    
    /// Scrypt
    Scrypt,
}

/// TLS version
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsVersion {
    /// TLS 1.2 (minimum for compatibility)
    TLS1_2,
    
    /// TLS 1.3 (recommended)
    TLS1_3,
}

/// TLS cipher suite
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CipherSuite {
    /// AES-256-GCM with SHA-384
    TLS_AES_256_GCM_SHA384,
    
    /// ChaCha20-Poly1305 with SHA-256
    TLS_CHACHA20_POLY1305_SHA256,
    
    /// AES-128-GCM with SHA-256
    TLS_AES_128_GCM_SHA256,
}

/// KMS provider
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KmsProvider {
    /// Local key management (no external KMS)
    Local,
    
    /// AWS KMS
    AwsKms,
    
    /// Azure Key Vault
    AzureKeyVault,
    
    /// HashiCorp Vault
    HashicorpVault,
}

// ============================================================================
// RBAC Configuration
// ============================================================================

/// Role-based access control configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RbacConfig {
    /// Master RBAC toggle
    pub enabled: bool,
    
    /// Policy engine choice
    pub policy_engine: PolicyEngine,
    
    /// Policy storage backend
    pub policy_storage: PolicyStorage,
    
    /// Path to policy files
    pub policy_path: Option<PathBuf>,
    
    /// Enable permission caching
    pub cache_enabled: bool,
    
    /// Cache TTL in seconds
    pub cache_ttl_seconds: u32,
    
    /// Enable attribute-based access control
    pub enable_abac: bool,
    
    /// Enable runtime permission evaluation
    pub enable_dynamic_permissions: bool,
}

/// Policy engine
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyEngine {
    /// Native policy engine
    Native,
    
    /// Casbin policy engine
    Casbin,
    
    /// Oso policy engine
    Oso,
}

/// Policy storage backend
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyStorage {
    /// In-memory storage
    Memory,
    
    /// File-based storage
    File,
    
    /// Database storage
    Database,
}

// ============================================================================
// Authentication Configuration
// ============================================================================

/// Authentication configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticationConfig {
    /// JWT settings
    pub jwt: JwtConfig,
    
    /// OAuth2 settings
    pub oauth2: Option<OAuth2Config>,
    
    /// SAML settings
    pub saml: Option<SamlConfig>,
    
    /// Multi-factor authentication settings
    pub mfa: MfaConfig,
    
    /// Session management settings
    pub session: SessionConfig,
}

/// JWT configuration
#[derive(Clone, Serialize, Deserialize)]
pub struct JwtConfig {
    /// JWT signing secret (zeroized on drop)
    #[serde(skip)]
    secret: SecretString,
    
    /// Signing algorithm
    pub algorithm: JwtAlgorithm,
    
    /// Access token lifetime in minutes
    pub access_token_ttl_minutes: u32,
    
    /// Refresh token lifetime in days
    pub refresh_token_ttl_days: u32,
    
    /// Token issuer
    pub issuer: String,
    
    /// Valid audiences
    pub audience: Vec<String>,
}

impl JwtConfig {
    /// Get the JWT secret
    #[must_use]
    pub fn secret(&self) -> &str {
        &self.secret.0
    }
    
    /// Set the JWT secret
    pub fn set_secret(&mut self, secret: String) {
        self.secret = SecretString(secret);
    }
}

impl std::fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtConfig")
            .field("secret", &"***REDACTED***")
            .field("algorithm", &self.algorithm)
            .field("access_token_ttl_minutes", &self.access_token_ttl_minutes)
            .field("refresh_token_ttl_days", &self.refresh_token_ttl_days)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .finish()
    }
}

/// Secret string that is zeroized on drop
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SecretString(String);

/// JWT signing algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    /// HMAC with SHA-256 (symmetric)
    HS256,
    
    /// HMAC with SHA-384 (symmetric)
    HS384,
    
    /// HMAC with SHA-512 (symmetric)
    HS512,
    
    /// RSA with SHA-256 (asymmetric)
    RS256,
    
    /// RSA with SHA-384 (asymmetric)
    RS384,
    
    /// RSA with SHA-512 (asymmetric)
    RS512,
    
    /// ECDSA with SHA-256 (asymmetric)
    ES256,
    
    /// ECDSA with SHA-384 (asymmetric)
    ES384,
}

/// OAuth2 configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuth2Config {
    /// OAuth2 client ID
    pub client_id: String,
    
    /// OAuth2 client secret
    pub client_secret: String,
    
    /// Authorization endpoint URL
    pub auth_url: String,
    
    /// Token endpoint URL
    pub token_url: String,
    
    /// Redirect URI
    pub redirect_url: String,
    
    /// Default scopes
    pub scopes: Vec<String>,
}

/// SAML configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlConfig {
    /// Service Provider entity ID
    pub entity_id: String,
    
    /// Assertion Consumer Service URL
    pub acs_url: String,
    
    /// Single Logout URL
    pub slo_url: Option<String>,
    
    /// Identity Provider metadata URL
    pub idp_metadata_url: String,
    
    /// Identity Provider entity ID
    pub idp_entity_id: String,
}

/// Multi-factor authentication configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaConfig {
    /// MFA toggle
    pub enabled: bool,
    
    /// Enforce MFA for all users
    pub required: bool,
    
    /// Enable time-based OTP
    pub totp_enabled: bool,
    
    /// Enable SMS verification
    pub sms_enabled: bool,
    
    /// Enable hardware token support (YubiKey)
    pub hardware_token_enabled: bool,
}

/// Session management configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    /// Session time-to-live
    pub ttl_seconds: u64,
    
    /// Idle timeout
    pub idle_timeout_seconds: u64,
    
    /// Absolute timeout
    pub absolute_timeout_seconds: u64,
    
    /// Enable sliding expiration
    pub sliding_expiration: bool,
    
    /// Allow only one session per user
    pub single_session_per_user: bool,
}

// ============================================================================
// Audit Configuration
// ============================================================================

/// Audit logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    /// Master audit toggle
    pub enabled: bool,
    
    /// Logging level
    pub log_level: AuditLevel,
    
    /// Storage backend
    pub storage: AuditStorage,
    
    /// File storage path
    pub storage_path: Option<PathBuf>,
    
    /// Log retention period in days
    pub retention_days: u32,
    
    /// Enable cryptographic signatures for tamper-proofing
    pub tamper_proof: bool,
    
    /// Key for signing audit logs
    pub signing_key: Option<String>,
    
    /// Enable asynchronous log writing
    pub async_logging: bool,
}

/// Audit logging level
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditLevel {
    /// Log all events
    All,
    
    /// Log only security-relevant events
    SecurityOnly,
    
    /// Log only compliance-required events
    ComplianceOnly,
}

/// Audit storage backend
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditStorage {
    /// File-based storage
    File,
    
    /// Database storage
    Database,
    
    /// Remote audit service
    Remote,
}

// ============================================================================
// Compliance Configuration
// ============================================================================

/// Compliance configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceConfig {
    /// Enable GDPR compliance features
    pub gdpr_enabled: bool,
    
    /// Enable HIPAA compliance features
    pub hipaa_enabled: bool,
    
    /// Enable PCI-DSS compliance features
    pub pci_dss_enabled: bool,
    
    /// Enable SOX compliance features
    pub sox_enabled: bool,
}

// ============================================================================
// Security Config Builder
// ============================================================================

/// Builder for constructing `SecurityConfig` instances
#[derive(Debug, Clone, Default)]
pub struct SecurityConfigBuilder {
    // Encryption
    encryption_enabled: Option<bool>,
    encryption_algorithm: Option<EncryptionAlgorithm>,
    key_rotation_days: Option<u32>,
    at_rest_algorithm: Option<EncryptionAlgorithm>,
    key_derivation: Option<KeyDerivationFunction>,
    key_size_bits: Option<u32>,
    per_column_encryption: Option<bool>,
    tls_version: Option<TlsVersion>,
    cipher_suites: Option<Vec<CipherSuite>>,
    mtls_enabled: Option<bool>,
    certificate_path: Option<PathBuf>,
    private_key_path: Option<PathBuf>,
    ca_cert_path: Option<PathBuf>,
    kms_provider: Option<KmsProvider>,
    kms_key_id: Option<String>,
    kms_region: Option<String>,
    kms_endpoint: Option<String>,
    kms_rotation_enabled: Option<bool>,
    
    // RBAC
    rbac_enabled: Option<bool>,
    policy_engine: Option<PolicyEngine>,
    policy_storage: Option<PolicyStorage>,
    policy_path: Option<PathBuf>,
    cache_enabled: Option<bool>,
    cache_ttl_seconds: Option<u32>,
    enable_abac: Option<bool>,
    enable_dynamic_permissions: Option<bool>,
    
    // Authentication
    jwt_secret: Option<String>,
    jwt_algorithm: Option<JwtAlgorithm>,
    access_token_ttl_minutes: Option<u32>,
    refresh_token_ttl_days: Option<u32>,
    jwt_issuer: Option<String>,
    jwt_audience: Option<Vec<String>>,
    oauth2_config: Option<OAuth2Config>,
    saml_config: Option<SamlConfig>,
    mfa_enabled: Option<bool>,
    mfa_required: Option<bool>,
    totp_enabled: Option<bool>,
    sms_enabled: Option<bool>,
    hardware_token_enabled: Option<bool>,
    session_ttl_seconds: Option<u64>,
    idle_timeout_seconds: Option<u64>,
    absolute_timeout_seconds: Option<u64>,
    sliding_expiration: Option<bool>,
    single_session_per_user: Option<bool>,
    
    // Audit
    audit_enabled: Option<bool>,
    audit_log_level: Option<AuditLevel>,
    audit_storage: Option<AuditStorage>,
    audit_storage_path: Option<PathBuf>,
    audit_retention_days: Option<u32>,
    audit_tamper_proof: Option<bool>,
    audit_signing_key: Option<String>,
    audit_async_logging: Option<bool>,
    
    // Compliance
    gdpr_enabled: Option<bool>,
    hipaa_enabled: Option<bool>,
    pci_dss_enabled: Option<bool>,
    sox_enabled: Option<bool>,
}

impl SecurityConfigBuilder {
    /// Create a new configuration builder with defaults
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    
    // Encryption methods
    
    /// Enable or disable encryption
    #[must_use]
    pub fn encryption_enabled(mut self, enabled: bool) -> Self {
        self.encryption_enabled = Some(enabled);
        self
    }
    
    /// Set the default encryption algorithm
    #[must_use]
    pub fn encryption_algorithm(mut self, algorithm: EncryptionAlgorithm) -> Self {
        self.encryption_algorithm = Some(algorithm);
        self
    }
    
    /// Set the key rotation interval in days
    #[must_use]
    pub fn key_rotation_days(mut self, days: u32) -> Self {
        self.key_rotation_days = Some(days);
        self
    }
    
    /// Set the at-rest encryption algorithm
    #[must_use]
    pub fn at_rest_algorithm(mut self, algorithm: EncryptionAlgorithm) -> Self {
        self.at_rest_algorithm = Some(algorithm);
        self
    }
    
    /// Set the key derivation function
    #[must_use]
    pub fn key_derivation(mut self, kdf: KeyDerivationFunction) -> Self {
        self.key_derivation = Some(kdf);
        self
    }
    
    /// Set the key size in bits
    #[must_use]
    pub fn key_size_bits(mut self, bits: u32) -> Self {
        self.key_size_bits = Some(bits);
        self
    }
    
    /// Enable or disable per-column encryption
    #[must_use]
    pub fn per_column_encryption(mut self, enabled: bool) -> Self {
        self.per_column_encryption = Some(enabled);
        self
    }
    
    /// Set the minimum TLS version
    #[must_use]
    pub fn tls_version(mut self, version: TlsVersion) -> Self {
        self.tls_version = Some(version);
        self
    }
    
    /// Set the allowed cipher suites
    #[must_use]
    pub fn cipher_suites(mut self, suites: Vec<CipherSuite>) -> Self {
        self.cipher_suites = Some(suites);
        self
    }
    
    /// Enable or disable mutual TLS
    #[must_use]
    pub fn mtls_enabled(mut self, enabled: bool) -> Self {
        self.mtls_enabled = Some(enabled);
        self
    }
    
    /// Set the TLS certificate path
    #[must_use]
    pub fn certificate_path(mut self, path: PathBuf) -> Self {
        self.certificate_path = Some(path);
        self
    }
    
    /// Set the private key path
    #[must_use]
    pub fn private_key_path(mut self, path: PathBuf) -> Self {
        self.private_key_path = Some(path);
        self
    }
    
    /// Set the CA certificate path
    #[must_use]
    pub fn ca_cert_path(mut self, path: PathBuf) -> Self {
        self.ca_cert_path = Some(path);
        self
    }
    
    /// Set the KMS provider
    #[must_use]
    pub fn kms_provider(mut self, provider: KmsProvider) -> Self {
        self.kms_provider = Some(provider);
        self
    }
    
    /// Set the KMS key ID
    #[must_use]
    pub fn kms_key_id(mut self, key_id: String) -> Self {
        self.kms_key_id = Some(key_id);
        self
    }
    
    /// Set the KMS region
    #[must_use]
    pub fn kms_region(mut self, region: String) -> Self {
        self.kms_region = Some(region);
        self
    }
    
    /// Set the KMS endpoint
    #[must_use]
    pub fn kms_endpoint(mut self, endpoint: String) -> Self {
        self.kms_endpoint = Some(endpoint);
        self
    }
    
    /// Enable or disable KMS key rotation
    #[must_use]
    pub fn kms_rotation_enabled(mut self, enabled: bool) -> Self {
        self.kms_rotation_enabled = Some(enabled);
        self
    }
    
    // RBAC methods
    
    /// Enable or disable RBAC
    #[must_use]
    pub fn rbac_enabled(mut self, enabled: bool) -> Self {
        self.rbac_enabled = Some(enabled);
        self
    }
    
    /// Set the policy engine
    #[must_use]
    pub fn policy_engine(mut self, engine: PolicyEngine) -> Self {
        self.policy_engine = Some(engine);
        self
    }
    
    /// Set the policy storage backend
    #[must_use]
    pub fn policy_storage(mut self, storage: PolicyStorage) -> Self {
        self.policy_storage = Some(storage);
        self
    }
    
    /// Set the policy file path
    #[must_use]
    pub fn policy_path(mut self, path: PathBuf) -> Self {
        self.policy_path = Some(path);
        self
    }
    
    /// Enable or disable permission caching
    #[must_use]
    pub fn cache_enabled(mut self, enabled: bool) -> Self {
        self.cache_enabled = Some(enabled);
        self
    }
    
    /// Set the cache TTL in seconds
    #[must_use]
    pub fn cache_ttl_seconds(mut self, seconds: u32) -> Self {
        self.cache_ttl_seconds = Some(seconds);
        self
    }
    
    /// Enable or disable ABAC
    #[must_use]
    pub fn enable_abac(mut self, enabled: bool) -> Self {
        self.enable_abac = Some(enabled);
        self
    }
    
    /// Enable or disable dynamic permissions
    #[must_use]
    pub fn enable_dynamic_permissions(mut self, enabled: bool) -> Self {
        self.enable_dynamic_permissions = Some(enabled);
        self
    }
    
    // Authentication methods
    
    /// Set the JWT secret
    #[must_use]
    pub fn jwt_secret(mut self, secret: impl Into<String>) -> Self {
        self.jwt_secret = Some(secret.into());
        self
    }
    
    /// Set the JWT algorithm
    #[must_use]
    pub fn jwt_algorithm(mut self, algorithm: JwtAlgorithm) -> Self {
        self.jwt_algorithm = Some(algorithm);
        self
    }
    
    /// Set the access token TTL in minutes
    #[must_use]
    pub fn access_token_ttl_minutes(mut self, minutes: u32) -> Self {
        self.access_token_ttl_minutes = Some(minutes);
        self
    }
    
    /// Set the refresh token TTL in days
    #[must_use]
    pub fn refresh_token_ttl_days(mut self, days: u32) -> Self {
        self.refresh_token_ttl_days = Some(days);
        self
    }
    
    /// Set the JWT issuer
    #[must_use]
    pub fn jwt_issuer(mut self, issuer: String) -> Self {
        self.jwt_issuer = Some(issuer);
        self
    }
    
    /// Set the JWT audience
    #[must_use]
    pub fn jwt_audience(mut self, audience: Vec<String>) -> Self {
        self.jwt_audience = Some(audience);
        self
    }
    
    /// Set the OAuth2 configuration
    #[must_use]
    pub fn oauth2_config(mut self, config: OAuth2Config) -> Self {
        self.oauth2_config = Some(config);
        self
    }
    
    /// Set the SAML configuration
    #[must_use]
    pub fn saml_config(mut self, config: SamlConfig) -> Self {
        self.saml_config = Some(config);
        self
    }
    
    /// Enable or disable MFA
    #[must_use]
    pub fn mfa_enabled(mut self, enabled: bool) -> Self {
        self.mfa_enabled = Some(enabled);
        self
    }
    
    /// Set whether MFA is required
    #[must_use]
    pub fn mfa_required(mut self, required: bool) -> Self {
        self.mfa_required = Some(required);
        self
    }
    
    /// Enable or disable TOTP
    #[must_use]
    pub fn totp_enabled(mut self, enabled: bool) -> Self {
        self.totp_enabled = Some(enabled);
        self
    }
    
    /// Enable or disable SMS MFA
    #[must_use]
    pub fn sms_enabled(mut self, enabled: bool) -> Self {
        self.sms_enabled = Some(enabled);
        self
    }
    
    /// Enable or disable hardware token MFA
    #[must_use]
    pub fn hardware_token_enabled(mut self, enabled: bool) -> Self {
        self.hardware_token_enabled = Some(enabled);
        self
    }
    
    /// Set the session TTL in seconds
    #[must_use]
    pub fn session_ttl_seconds(mut self, seconds: u64) -> Self {
        self.session_ttl_seconds = Some(seconds);
        self
    }
    
    /// Set the idle timeout in seconds
    #[must_use]
    pub fn idle_timeout_seconds(mut self, seconds: u64) -> Self {
        self.idle_timeout_seconds = Some(seconds);
        self
    }
    
    /// Set the absolute timeout in seconds
    #[must_use]
    pub fn absolute_timeout_seconds(mut self, seconds: u64) -> Self {
        self.absolute_timeout_seconds = Some(seconds);
        self
    }
    
    /// Enable or disable sliding expiration
    #[must_use]
    pub fn sliding_expiration(mut self, enabled: bool) -> Self {
        self.sliding_expiration = Some(enabled);
        self
    }
    
    /// Set whether to allow only one session per user
    #[must_use]
    pub fn single_session_per_user(mut self, enabled: bool) -> Self {
        self.single_session_per_user = Some(enabled);
        self
    }
    
    // Audit methods
    
    /// Enable or disable audit logging
    #[must_use]
    pub fn audit_enabled(mut self, enabled: bool) -> Self {
        self.audit_enabled = Some(enabled);
        self
    }
    
    /// Set the audit log level
    #[must_use]
    pub fn audit_log_level(mut self, level: AuditLevel) -> Self {
        self.audit_log_level = Some(level);
        self
    }
    
    /// Set the audit storage backend
    #[must_use]
    pub fn audit_storage(mut self, storage: AuditStorage) -> Self {
        self.audit_storage = Some(storage);
        self
    }
    
    /// Set the audit storage path
    #[must_use]
    pub fn audit_storage_path(mut self, path: PathBuf) -> Self {
        self.audit_storage_path = Some(path);
        self
    }
    
    /// Set the audit retention period in days
    #[must_use]
    pub fn audit_retention_days(mut self, days: u32) -> Self {
        self.audit_retention_days = Some(days);
        self
    }
    
    /// Enable or disable tamper-proof audit logs
    #[must_use]
    pub fn audit_tamper_proof(mut self, enabled: bool) -> Self {
        self.audit_tamper_proof = Some(enabled);
        self
    }
    
    /// Set the audit signing key
    #[must_use]
    pub fn audit_signing_key(mut self, key: String) -> Self {
        self.audit_signing_key = Some(key);
        self
    }
    
    /// Enable or disable async audit logging
    #[must_use]
    pub fn audit_async_logging(mut self, enabled: bool) -> Self {
        self.audit_async_logging = Some(enabled);
        self
    }
    
    // Compliance methods
    
    /// Enable or disable GDPR compliance
    #[must_use]
    pub fn gdpr_enabled(mut self, enabled: bool) -> Self {
        self.gdpr_enabled = Some(enabled);
        self
    }
    
    /// Enable or disable HIPAA compliance
    #[must_use]
    pub fn hipaa_enabled(mut self, enabled: bool) -> Self {
        self.hipaa_enabled = Some(enabled);
        self
    }
    
    /// Enable or disable PCI-DSS compliance
    #[must_use]
    pub fn pci_dss_enabled(mut self, enabled: bool) -> Self {
        self.pci_dss_enabled = Some(enabled);
        self
    }
    
    /// Enable or disable SOX compliance
    #[must_use]
    pub fn sox_enabled(mut self, enabled: bool) -> Self {
        self.sox_enabled = Some(enabled);
        self
    }
    
    /// Build the security configuration with validation
    pub fn build(self) -> Result<SecurityConfig> {
        // Validate JWT secret
        let jwt_secret = self.jwt_secret.ok_or_else(|| {
            SecurityError::Configuration("jwt_secret is required".to_string())
        })?;
        
        if jwt_secret.len() < 32 {
            return Err(SecurityError::Configuration(
                format!("jwt_secret must be at least 32 bytes, got {}", jwt_secret.len())
            ));
        }
        
        // Validate key size
        let key_size_bits = self.key_size_bits.unwrap_or(256);
        if ![128, 192, 256].contains(&key_size_bits) {
            return Err(SecurityError::Configuration(
                format!("key_size_bits must be 128, 192, or 256, got {}", key_size_bits)
            ));
        }
        
        // Validate algorithm compatibility
        let algorithm = self.encryption_algorithm.unwrap_or(EncryptionAlgorithm::AES256GCM);
        match algorithm {
            EncryptionAlgorithm::AES256GCM | EncryptionAlgorithm::ChaCha20Poly1305 => {
                if key_size_bits != 256 {
                    return Err(SecurityError::Configuration(
                        format!("{:?} requires 256-bit keys, got {}", algorithm, key_size_bits)
                    ));
                }
            }
            EncryptionAlgorithm::AES128GCM => {
                if key_size_bits != 128 {
                    return Err(SecurityError::Configuration(
                        format!("{:?} requires 128-bit keys, got {}", algorithm, key_size_bits)
                    ));
                }
            }
        }
        
        // Validate file paths exist if provided
        if let Some(ref path) = self.certificate_path {
            if !path.exists() {
                return Err(SecurityError::Configuration(
                    format!("Certificate path does not exist: {}", path.display())
                ));
            }
        }
        
        if let Some(ref path) = self.private_key_path {
            if !path.exists() {
                return Err(SecurityError::Configuration(
                    format!("Private key path does not exist: {}", path.display())
                ));
            }
        }
        
        if let Some(ref path) = self.ca_cert_path {
            if !path.exists() {
                return Err(SecurityError::Configuration(
                    format!("CA certificate path does not exist: {}", path.display())
                ));
            }
        }
        
        if let Some(ref path) = self.policy_path {
            if !path.exists() {
                return Err(SecurityError::Configuration(
                    format!("Policy path does not exist: {}", path.display())
                ));
            }
        }
        
        // Validate KMS configuration
        let kms_provider = self.kms_provider.unwrap_or(KmsProvider::Local);
        if kms_provider != KmsProvider::Local {
            if self.kms_key_id.is_none() {
                return Err(SecurityError::Configuration(
                    "kms_key_id is required for external KMS providers".to_string()
                ));
            }
        }
        
        // Validate retention periods for compliance
        let retention_days = self.audit_retention_days.unwrap_or(365);
        if self.hipaa_enabled.unwrap_or(false) && retention_days < 2190 {
            return Err(SecurityError::Configuration(
                "HIPAA requires audit log retention of at least 6 years (2190 days)".to_string()
            ));
        }
        
        if self.sox_enabled.unwrap_or(false) && retention_days < 2555 {
            return Err(SecurityError::Configuration(
                "SOX requires audit log retention of at least 7 years (2555 days)".to_string()
            ));
        }
        
        // Warn about insecure configurations
        if !self.encryption_enabled.unwrap_or(true) {
            eprintln!("WARNING: Encryption is disabled. This is not recommended for production.");
        }
        
        if self.tls_version.unwrap_or(TlsVersion::TLS1_3) == TlsVersion::TLS1_2 {
            eprintln!("WARNING: TLS 1.2 is enabled. Consider upgrading to TLS 1.3 for better security.");
        }
        
        // Build configuration
        Ok(SecurityConfig {
            encryption: EncryptionConfig {
                enabled: self.encryption_enabled.unwrap_or(true),
                at_rest: AtRestEncryptionConfig {
                    algorithm: self.at_rest_algorithm.unwrap_or(algorithm),
                    key_derivation: self.key_derivation.unwrap_or(KeyDerivationFunction::Argon2),
                    key_size_bits,
                    per_column_encryption: self.per_column_encryption.unwrap_or(false),
                },
                in_transit: InTransitEncryptionConfig {
                    tls_version: self.tls_version.unwrap_or(TlsVersion::TLS1_3),
                    cipher_suites: self.cipher_suites.unwrap_or_else(|| vec![
                        CipherSuite::TLS_AES_256_GCM_SHA384,
                        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
                    ]),
                    mtls_enabled: self.mtls_enabled.unwrap_or(false),
                    certificate_path: self.certificate_path,
                    private_key_path: self.private_key_path,
                    ca_cert_path: self.ca_cert_path,
                },
                key_management: KeyManagementConfig {
                    provider: kms_provider,
                    key_id: self.kms_key_id,
                    region: self.kms_region,
                    endpoint: self.kms_endpoint,
                    rotation_enabled: self.kms_rotation_enabled.unwrap_or(true),
                },
                algorithm,
                key_rotation_days: self.key_rotation_days.unwrap_or(90),
            },
            rbac: RbacConfig {
                enabled: self.rbac_enabled.unwrap_or(true),
                policy_engine: self.policy_engine.unwrap_or(PolicyEngine::Native),
                policy_storage: self.policy_storage.unwrap_or(PolicyStorage::Memory),
                policy_path: self.policy_path,
                cache_enabled: self.cache_enabled.unwrap_or(true),
                cache_ttl_seconds: self.cache_ttl_seconds.unwrap_or(300),
                enable_abac: self.enable_abac.unwrap_or(false),
                enable_dynamic_permissions: self.enable_dynamic_permissions.unwrap_or(true),
            },
            authentication: AuthenticationConfig {
                jwt: JwtConfig {
                    secret: SecretString(jwt_secret),
                    algorithm: self.jwt_algorithm.unwrap_or(JwtAlgorithm::HS256),
                    access_token_ttl_minutes: self.access_token_ttl_minutes.unwrap_or(15),
                    refresh_token_ttl_days: self.refresh_token_ttl_days.unwrap_or(7),
                    issuer: self.jwt_issuer.unwrap_or_else(|| "dabstract".to_string()),
                    audience: self.jwt_audience.unwrap_or_else(|| vec!["dabstract".to_string()]),
                },
                oauth2: self.oauth2_config,
                saml: self.saml_config,
                mfa: MfaConfig {
                    enabled: self.mfa_enabled.unwrap_or(false),
                    required: self.mfa_required.unwrap_or(false),
                    totp_enabled: self.totp_enabled.unwrap_or(true),
                    sms_enabled: self.sms_enabled.unwrap_or(false),
                    hardware_token_enabled: self.hardware_token_enabled.unwrap_or(false),
                },
                session: SessionConfig {
                    ttl_seconds: self.session_ttl_seconds.unwrap_or(86400), // 24 hours
                    idle_timeout_seconds: self.idle_timeout_seconds.unwrap_or(1800), // 30 minutes
                    absolute_timeout_seconds: self.absolute_timeout_seconds.unwrap_or(604800), // 7 days
                    sliding_expiration: self.sliding_expiration.unwrap_or(true),
                    single_session_per_user: self.single_session_per_user.unwrap_or(false),
                },
            },
            audit: AuditConfig {
                enabled: self.audit_enabled.unwrap_or(true),
                log_level: self.audit_log_level.unwrap_or(AuditLevel::All),
                storage: self.audit_storage.unwrap_or(AuditStorage::File),
                storage_path: self.audit_storage_path,
                retention_days,
                tamper_proof: self.audit_tamper_proof.unwrap_or(true),
                signing_key: self.audit_signing_key,
                async_logging: self.audit_async_logging.unwrap_or(true),
            },
            compliance: ComplianceConfig {
                gdpr_enabled: self.gdpr_enabled.unwrap_or(false),
                hipaa_enabled: self.hipaa_enabled.unwrap_or(false),
                pci_dss_enabled: self.pci_dss_enabled.unwrap_or(false),
                sox_enabled: self.sox_enabled.unwrap_or(false),
            },
        })
    }
}

// ============================================================================
// Preset Configurations
// ============================================================================

impl SecurityConfig {
    /// Create a development configuration with relaxed settings
    #[must_use]
    pub fn development() -> SecurityConfigBuilder {
        SecurityConfigBuilder::new()
            .encryption_enabled(false)
            .rbac_enabled(false)
            .audit_enabled(false)
            .mfa_enabled(false)
            .access_token_ttl_minutes(60)
            .cache_ttl_seconds(600)
    }
    
    /// Create a production configuration with strict settings
    #[must_use]
    pub fn production() -> SecurityConfigBuilder {
        SecurityConfigBuilder::new()
            .encryption_enabled(true)
            .encryption_algorithm(EncryptionAlgorithm::AES256GCM)
            .tls_version(TlsVersion::TLS1_3)
            .rbac_enabled(true)
            .cache_enabled(true)
            .audit_enabled(true)
            .audit_tamper_proof(true)
            .audit_async_logging(true)
            .access_token_ttl_minutes(15)
            .refresh_token_ttl_days(7)
            .key_rotation_days(90)
    }
    
    /// Create a high-security configuration with maximum security settings
    #[must_use]
    pub fn high_security() -> SecurityConfigBuilder {
        SecurityConfigBuilder::new()
            .encryption_enabled(true)
            .encryption_algorithm(EncryptionAlgorithm::AES256GCM)
            .key_size_bits(256)
            .key_rotation_days(30)
            .tls_version(TlsVersion::TLS1_3)
            .mtls_enabled(true)
            .rbac_enabled(true)
            .enable_abac(true)
            .cache_enabled(true)
            .cache_ttl_seconds(60)
            .audit_enabled(true)
            .audit_tamper_proof(true)
            .audit_async_logging(true)
            .mfa_enabled(true)
            .mfa_required(true)
            .access_token_ttl_minutes(5)
            .refresh_token_ttl_days(1)
    }
    
    /// Create a GDPR-compliant configuration
    #[must_use]
    pub fn compliance_gdpr() -> SecurityConfigBuilder {
        SecurityConfigBuilder::new()
            .encryption_enabled(true)
            .encryption_algorithm(EncryptionAlgorithm::AES256GCM)
            .per_column_encryption(true)
            .rbac_enabled(true)
            .audit_enabled(true)
            .audit_tamper_proof(true)
            .audit_retention_days(2555) // 7 years
            .gdpr_enabled(true)
    }
    
    /// Create a HIPAA-compliant configuration
    #[must_use]
    pub fn compliance_hipaa() -> SecurityConfigBuilder {
        SecurityConfigBuilder::new()
            .encryption_enabled(true)
            .encryption_algorithm(EncryptionAlgorithm::AES256GCM)
            .tls_version(TlsVersion::TLS1_3)
            .rbac_enabled(true)
            .audit_enabled(true)
            .audit_tamper_proof(true)
            .audit_retention_days(2190) // 6 years
            .mfa_enabled(true)
            .hipaa_enabled(true)
    }
    
    /// Create a PCI-DSS-compliant configuration
    #[must_use]
    pub fn compliance_pci_dss() -> SecurityConfigBuilder {
        SecurityConfigBuilder::new()
            .encryption_enabled(true)
            .encryption_algorithm(EncryptionAlgorithm::AES256GCM)
            .tls_version(TlsVersion::TLS1_3)
            .rbac_enabled(true)
            .audit_enabled(true)
            .audit_tamper_proof(true)
            .audit_retention_days(365) // 1 year minimum
            .mfa_enabled(true)
            .key_rotation_days(90)
            .pci_dss_enabled(true)
    }
    
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self> {
        let mut builder = SecurityConfigBuilder::new();
        
        // Encryption
        if let Ok(val) = std::env::var("SECURITY_ENCRYPTION_ENABLED") {
            builder = builder.encryption_enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_ENCRYPTION_ALGORITHM") {
            builder = builder.encryption_algorithm(parse_encryption_algorithm(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_KEY_ROTATION_DAYS") {
            builder = builder.key_rotation_days(parse_u32(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_KMS_PROVIDER") {
            builder = builder.kms_provider(parse_kms_provider(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_KMS_KEY_ID") {
            builder = builder.kms_key_id(val);
        }
        
        if let Ok(val) = std::env::var("SECURITY_KMS_REGION") {
            builder = builder.kms_region(val);
        }
        
        // RBAC
        if let Ok(val) = std::env::var("SECURITY_RBAC_ENABLED") {
            builder = builder.rbac_enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_POLICY_ENGINE") {
            builder = builder.policy_engine(parse_policy_engine(&val)?);
        }
        
        // Authentication
        let jwt_secret = std::env::var("SECURITY_JWT_SECRET")
            .map_err(|_| SecurityError::Configuration(
                "SECURITY_JWT_SECRET environment variable not set".to_string()
            ))?;
        builder = builder.jwt_secret(jwt_secret);
        
        if let Ok(val) = std::env::var("SECURITY_JWT_ALGORITHM") {
            builder = builder.jwt_algorithm(parse_jwt_algorithm(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_ACCESS_TOKEN_TTL_MINUTES") {
            builder = builder.access_token_ttl_minutes(parse_u32(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_MFA_ENABLED") {
            builder = builder.mfa_enabled(parse_bool(&val)?);
        }
        
        // Audit
        if let Ok(val) = std::env::var("SECURITY_AUDIT_ENABLED") {
            builder = builder.audit_enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_AUDIT_STORAGE_PATH") {
            builder = builder.audit_storage_path(PathBuf::from(val));
        }
        
        if let Ok(val) = std::env::var("SECURITY_AUDIT_RETENTION_DAYS") {
            builder = builder.audit_retention_days(parse_u32(&val)?);
        }
        
        // Compliance
        if let Ok(val) = std::env::var("SECURITY_GDPR_ENABLED") {
            builder = builder.gdpr_enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_HIPAA_ENABLED") {
            builder = builder.hipaa_enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("SECURITY_PCI_DSS_ENABLED") {
            builder = builder.pci_dss_enabled(parse_bool(&val)?);
        }
        
        builder.build()
    }
    
    /// Load configuration from a file
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| SecurityError::Configuration(
                format!("Failed to read config file: {}", e)
            ))?;
        
        let extension = path.extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        
        match extension {
            "toml" => {
                toml::from_str(&content)
                    .map_err(|e| SecurityError::Configuration(
                        format!("Failed to parse TOML config: {}", e)
                    ))
            }
            "yaml" | "yml" => {
                serde_yaml::from_str(&content)
                    .map_err(|e| SecurityError::Configuration(
                        format!("Failed to parse YAML config: {}", e)
                    ))
            }
            "json" => {
                serde_json::from_str(&content)
                    .map_err(|e| SecurityError::Configuration(
                        format!("Failed to parse JSON config: {}", e)
                    ))
            }
            _ => Err(SecurityError::Configuration(
                format!("Unsupported config file format: {}", extension)
            ))
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

fn parse_bool(s: &str) -> Result<bool> {
    match s.to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(SecurityError::Configuration(
            format!("Invalid boolean value: {}", s)
        )),
    }
}

fn parse_u32(s: &str) -> Result<u32> {
    s.parse::<u32>()
        .map_err(|_| SecurityError::Configuration(
            format!("Invalid u32 value: {}", s)
        ))
}

fn parse_encryption_algorithm(s: &str) -> Result<EncryptionAlgorithm> {
    match s.to_lowercase().as_str() {
        "aes256gcm" | "aes-256-gcm" => Ok(EncryptionAlgorithm::AES256GCM),
        "aes128gcm" | "aes-128-gcm" => Ok(EncryptionAlgorithm::AES128GCM),
        "chacha20poly1305" | "chacha20-poly1305" => Ok(EncryptionAlgorithm::ChaCha20Poly1305),
        _ => Err(SecurityError::Configuration(
            format!("Unknown encryption algorithm: {}", s)
        )),
    }
}

fn parse_kms_provider(s: &str) -> Result<KmsProvider> {
    match s.to_lowercase().as_str() {
        "local" => Ok(KmsProvider::Local),
        "aws" | "awskms" | "aws-kms" => Ok(KmsProvider::AwsKms),
        "azure" | "azurekeyvault" | "azure-key-vault" => Ok(KmsProvider::AzureKeyVault),
        "vault" | "hashicorp" | "hashicorp-vault" => Ok(KmsProvider::HashicorpVault),
        _ => Err(SecurityError::Configuration(
            format!("Unknown KMS provider: {}", s)
        )),
    }
}

fn parse_policy_engine(s: &str) -> Result<PolicyEngine> {
    match s.to_lowercase().as_str() {
        "native" => Ok(PolicyEngine::Native),
        "casbin" => Ok(PolicyEngine::Casbin),
        "oso" => Ok(PolicyEngine::Oso),
        _ => Err(SecurityError::Configuration(
            format!("Unknown policy engine: {}", s)
        )),
    }
}

fn parse_jwt_algorithm(s: &str) -> Result<JwtAlgorithm> {
    match s.to_uppercase().as_str() {
        "HS256" => Ok(JwtAlgorithm::HS256),
        "HS384" => Ok(JwtAlgorithm::HS384),
        "HS512" => Ok(JwtAlgorithm::HS512),
        "RS256" => Ok(JwtAlgorithm::RS256),
        "RS384" => Ok(JwtAlgorithm::RS384),
        "RS512" => Ok(JwtAlgorithm::RS512),
        "ES256" => Ok(JwtAlgorithm::ES256),
        "ES384" => Ok(JwtAlgorithm::ES384),
        _ => Err(SecurityError::Configuration(
            format!("Unknown JWT algorithm: {}", s)
        )),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_builder_basic() {
        let config = SecurityConfigBuilder::new()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .encryption_enabled(true)
            .rbac_enabled(true)
            .audit_enabled(true)
            .build()
            .unwrap();
        
        assert!(config.encryption.enabled);
        assert!(config.rbac.enabled);
        assert!(config.audit.enabled);
    }
    
    #[test]
    fn test_builder_jwt_secret_too_short() {
        let result = SecurityConfigBuilder::new()
            .jwt_secret("short")
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_invalid_key_size() {
        let result = SecurityConfigBuilder::new()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .key_size_bits(512)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_algorithm_key_size_mismatch() {
        let result = SecurityConfigBuilder::new()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .encryption_algorithm(EncryptionAlgorithm::AES256GCM)
            .key_size_bits(128)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_development_preset() {
        let config = SecurityConfig::development()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .build()
            .unwrap();
        
        assert!(!config.encryption.enabled);
        assert!(!config.rbac.enabled);
        assert!(!config.audit.enabled);
    }
    
    #[test]
    fn test_production_preset() {
        let config = SecurityConfig::production()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .build()
            .unwrap();
        
        assert!(config.encryption.enabled);
        assert!(config.rbac.enabled);
        assert!(config.audit.enabled);
        assert_eq!(config.encryption.algorithm, EncryptionAlgorithm::AES256GCM);
    }
    
    #[test]
    fn test_high_security_preset() {
        let config = SecurityConfig::high_security()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .build()
            .unwrap();
        
        assert!(config.encryption.enabled);
        assert!(config.rbac.enabled);
        assert!(config.rbac.enable_abac);
        assert!(config.audit.enabled);
        assert!(config.authentication.mfa.enabled);
        assert!(config.authentication.mfa.required);
    }
    
    #[test]
    fn test_gdpr_compliance_preset() {
        let config = SecurityConfig::compliance_gdpr()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .build()
            .unwrap();
        
        assert!(config.compliance.gdpr_enabled);
        assert!(config.encryption.enabled);
        assert!(config.audit.enabled);
        assert_eq!(config.audit.retention_days, 2555);
    }
    
    #[test]
    fn test_hipaa_compliance_preset() {
        let config = SecurityConfig::compliance_hipaa()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .build()
            .unwrap();
        
        assert!(config.compliance.hipaa_enabled);
        assert!(config.encryption.enabled);
        assert!(config.audit.enabled);
        assert_eq!(config.audit.retention_days, 2190);
    }
    
    #[test]
    fn test_hipaa_retention_validation() {
        let result = SecurityConfig::compliance_hipaa()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .audit_retention_days(365)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_sox_retention_validation() {
        let result = SecurityConfigBuilder::new()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .sox_enabled(true)
            .audit_retention_days(365)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_kms_validation() {
        let result = SecurityConfigBuilder::new()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .kms_provider(KmsProvider::AwsKms)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_jwt_config_debug() {
        let config = SecurityConfig::production()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .build()
            .unwrap();
        
        let debug_str = format!("{:?}", config.authentication.jwt);
        assert!(debug_str.contains("***REDACTED***"));
        assert!(!debug_str.contains("this-is-a-very-long-secret-key"));
    }
    
    #[test]
    fn test_parse_bool() {
        assert_eq!(parse_bool("true").unwrap(), true);
        assert_eq!(parse_bool("1").unwrap(), true);
        assert_eq!(parse_bool("yes").unwrap(), true);
        assert_eq!(parse_bool("false").unwrap(), false);
        assert_eq!(parse_bool("0").unwrap(), false);
        assert!(parse_bool("invalid").is_err());
    }
    
    #[test]
    fn test_parse_encryption_algorithm() {
        assert_eq!(
            parse_encryption_algorithm("aes256gcm").unwrap(),
            EncryptionAlgorithm::AES256GCM
        );
        assert_eq!(
            parse_encryption_algorithm("chacha20poly1305").unwrap(),
            EncryptionAlgorithm::ChaCha20Poly1305
        );
        assert!(parse_encryption_algorithm("invalid").is_err());
    }
    
    #[test]
    fn test_parse_kms_provider() {
        assert_eq!(parse_kms_provider("local").unwrap(), KmsProvider::Local);
        assert_eq!(parse_kms_provider("aws").unwrap(), KmsProvider::AwsKms);
        assert_eq!(parse_kms_provider("azure").unwrap(), KmsProvider::AzureKeyVault);
        assert!(parse_kms_provider("invalid").is_err());
    }
    
    #[test]
    fn test_serialization() {
        let config = SecurityConfig::production()
            .jwt_secret("this-is-a-very-long-secret-key-for-testing-purposes")
            .build()
            .unwrap();
        
        let json = serde_json::to_string(&config).unwrap();
        let deserialized: SecurityConfig = serde_json::from_str(&json).unwrap();
        
        assert_eq!(config.encryption.enabled, deserialized.encryption.enabled);
        assert_eq!(config.rbac.enabled, deserialized.rbac.enabled);
    }
}