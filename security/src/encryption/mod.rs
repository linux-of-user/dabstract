//! # Encryption Module
//!
//! This module provides comprehensive encryption capabilities for data at rest and in transit,
//! including key management, multiple encryption algorithms, and experimental cryptographic features.
//!
//! ## Supported Algorithms
//!
//! ### AES-256-GCM (Recommended)
//! - **Use Case**: General-purpose encryption with hardware acceleration
//! - **Key Size**: 256 bits (32 bytes)
//! - **Nonce Size**: 96 bits (12 bytes)
//! - **Features**: Authenticated encryption (AEAD), hardware AES-NI support
//! - **Performance**: Excellent on modern CPUs with AES-NI
//!
//! ### ChaCha20-Poly1305
//! - **Use Case**: Encryption on systems without AES-NI, mobile devices
//! - **Key Size**: 256 bits (32 bytes)
//! - **Nonce Size**: 96 bits (12 bytes)
//! - **Features**: Authenticated encryption (AEAD), constant-time implementation
//! - **Performance**: Better than AES on systems without hardware acceleration
//!
//! ### AES-128-GCM
//! - **Use Case**: Compatibility with systems requiring 128-bit keys
//! - **Key Size**: 128 bits (16 bytes)
//! - **Nonce Size**: 96 bits (12 bytes)
//! - **Features**: Authenticated encryption (AEAD), hardware AES-NI support
//! - **Performance**: Faster than AES-256 but with reduced security margin
//!
//! ## Security Considerations
//!
//! ### Key Management
//! - **Generation**: Use cryptographically secure random number generators
//! - **Storage**: Encrypt keys at rest, use secure key storage (KMS, HSM)
//! - **Rotation**: Implement regular key rotation policies
//! - **Zeroization**: Key material is automatically zeroized on drop
//!
//! ### Nonce Management
//! - **Uniqueness**: Never reuse a nonce with the same key
//! - **Generation**: Use cryptographically secure random nonces
//! - **Storage**: Nonces are prepended to ciphertext for storage
//! - **Counter Mode**: For high-throughput scenarios, consider counter-based nonces
//!
//! ### Additional Authenticated Data (AAD)
//! - **Purpose**: Authenticate additional context without encrypting it
//! - **Use Cases**: Database row IDs, table names, user IDs
//! - **Security**: AAD is authenticated but not encrypted
//! - **Verification**: Tampering with AAD causes decryption to fail
//!
//! ## Performance Characteristics
//!
//! ### AES-256-GCM with AES-NI
//! - **Throughput**: ~3-5 GB/s on modern CPUs
//! - **Latency**: ~100-200 ns for small messages
//! - **Recommendation**: Best choice for servers with AES-NI
//!
//! ### ChaCha20-Poly1305
//! - **Throughput**: ~1-2 GB/s on modern CPUs
//! - **Latency**: ~150-300 ns for small messages
//! - **Recommendation**: Best choice for mobile devices and systems without AES-NI
//!
//! ## Examples
//!
//! ### Basic Encryption
//!
//! ```rust,no_run
//! use dabstract_security::encryption::{
//!     generate_key, EncryptionAlgorithm, EncryptionContext, Encryptor,
//! };
//! use dabstract_security::config::EncryptionConfig;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Generate a new encryption key
//! let key = generate_key(EncryptionAlgorithm::AES256GCM)?;
//!
//! // Create encryption context
//! let context = EncryptionContext {
//!     key_id: key.id.clone(),
//!     additional_data: Some(b"user_id:12345".to_vec()),
//!     nonce: None, // Will be generated automatically
//! };
//!
//! // Create encryptor from configuration
//! let config = EncryptionConfig::default();
//! let encryptor = dabstract_security::encryption::create_encryptor(&config)?;
//!
//! // Encrypt data
//! let plaintext = b"Sensitive data";
//! let ciphertext = encryptor.encrypt(plaintext, &context).await?;
//!
//! // Decrypt data
//! let decrypted = encryptor.decrypt(&ciphertext, &context).await?;
//! assert_eq!(plaintext, decrypted.as_slice());
//! # Ok(())
//! # }
//! ```
//!
//! ### Key Derivation from Password
//!
//! ```rust,no_run
//! use dabstract_security::encryption::{derive_key, EncryptionAlgorithm};
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Derive key from password using Argon2
//! let password = "user_password";
//! let salt = b"random_salt_16bytes"; // Should be 16+ bytes of random data
//! let key = derive_key(password, salt, EncryptionAlgorithm::AES256GCM)?;
//!
//! // Use the derived key for encryption
//! println!("Derived key ID: {}", key.id);
//! # Ok(())
//! # }
//! ```
//!
//! ### Key Rotation
//!
//! ```rust,no_run
//! use dabstract_security::encryption::Encryptor;
//!
//! # async fn example(mut encryptor: Box<dyn Encryptor>) -> Result<(), Box<dyn std::error::Error>> {
//! // Rotate encryption key
//! encryptor.rotate_key().await?;
//!
//! // Old ciphertexts can still be decrypted with old key
//! // New encryptions will use the new key
//! # Ok(())
//! # }
//! ```

use crate::error::{EncryptionResult, SecurityError};
use crate::config::EncryptionConfig;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

// Submodule declarations
pub mod at_rest;
pub mod in_transit;
pub mod key_management;

#[cfg(feature = "kms")]
pub mod kms;

#[cfg(feature = "homomorphic-encryption")]
pub mod homomorphic;

#[cfg(feature = "quantum-resistant")]
pub mod post_quantum;

// Re-exports
pub use at_rest::{AesGcmEncryptor, ChaCha20Encryptor};
pub use key_management::KeyManager;

/// Main encryption trait providing async encryption and decryption operations.
///
/// This trait defines the interface for all encryption implementations in the security module.
/// Implementations must provide authenticated encryption (AEAD) to ensure both confidentiality
/// and integrity of encrypted data.
///
/// # Security Requirements
///
/// - **Nonce Uniqueness**: Implementations must never reuse a nonce with the same key
/// - **Authentication**: All implementations must verify authentication tags
/// - **Constant-Time**: Sensitive operations should use constant-time comparisons
/// - **Key Zeroization**: Key material must be zeroized when no longer needed
#[async_trait]
pub trait Encryptor: Send + Sync {
    /// Encrypts plaintext data with the provided context.
    ///
    /// # Arguments
    ///
    /// * `plaintext` - The data to encrypt
    /// * `context` - Encryption context containing key ID, AAD, and optional nonce
    ///
    /// # Returns
    ///
    /// Returns the ciphertext with the nonce prepended: `[nonce || ciphertext || tag]`
    ///
    /// # Errors
    ///
    /// Returns `EncryptionError::EncryptionFailed` if encryption fails.
    ///
    /// # Security
    ///
    /// - A unique nonce is generated for each encryption if not provided
    /// - Additional authenticated data (AAD) is authenticated but not encrypted
    /// - The authentication tag is verified during decryption
    async fn encrypt(
        &self,
        plaintext: &[u8],
        context: &EncryptionContext,
    ) -> EncryptionResult<Vec<u8>>;

    /// Decrypts ciphertext data with the provided context.
    ///
    /// # Arguments
    ///
    /// * `ciphertext` - The encrypted data (including nonce and tag)
    /// * `context` - Encryption context containing key ID and AAD
    ///
    /// # Returns
    ///
    /// Returns the decrypted plaintext.
    ///
    /// # Errors
    ///
    /// Returns `EncryptionError::DecryptionFailed` if:
    /// - The authentication tag verification fails
    /// - The ciphertext is corrupted
    /// - The wrong key is used
    /// - The AAD doesn't match
    ///
    /// # Security
    ///
    /// - Authentication tag is verified before returning plaintext
    /// - Timing attacks are mitigated through constant-time operations
    /// - Generic error messages prevent information leakage
    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &EncryptionContext,
    ) -> EncryptionResult<Vec<u8>>;

    /// Rotates the encryption key.
    ///
    /// After rotation, new encryptions will use the new key, but old ciphertexts
    /// can still be decrypted with the old key.
    ///
    /// # Errors
    ///
    /// Returns `EncryptionError::KeyRotationFailed` if rotation fails.
    async fn rotate_key(&mut self) -> EncryptionResult<()>;

    /// Returns the encryption algorithm used by this encryptor.
    fn algorithm(&self) -> EncryptionAlgorithm;
}

/// Context for encryption operations.
///
/// Provides additional information needed for encryption and decryption,
/// including key identification, additional authenticated data, and optional nonce.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionContext {
    /// Identifier for the encryption key to use.
    pub key_id: String,

    /// Additional authenticated data (AAD) for AEAD ciphers.
    ///
    /// AAD is authenticated but not encrypted. It's useful for binding
    /// ciphertext to specific contexts (e.g., database row IDs, user IDs).
    pub additional_data: Option<Vec<u8>>,

    /// Explicit nonce/IV for encryption.
    ///
    /// If `None`, a cryptographically secure random nonce will be generated.
    /// **Warning**: Never reuse a nonce with the same key!
    pub nonce: Option<Vec<u8>>,
}

impl EncryptionContext {
    /// Creates a new encryption context with the specified key ID.
    ///
    /// # Arguments
    ///
    /// * `key_id` - The identifier of the encryption key to use
    ///
    /// # Examples
    ///
    /// ```rust
    /// use dabstract_security::encryption::EncryptionContext;
    ///
    /// let context = EncryptionContext::new("key-2024-01");
    /// ```
    pub fn new(key_id: impl Into<String>) -> Self {
        Self {
            key_id: key_id.into(),
            additional_data: None,
            nonce: None,
        }
    }

    /// Adds additional authenticated data to the context.
    ///
    /// # Arguments
    ///
    /// * `data` - The additional data to authenticate
    ///
    /// # Examples
    ///
    /// ```rust
    /// use dabstract_security::encryption::EncryptionContext;
    ///
    /// let context = EncryptionContext::new("key-2024-01")
    ///     .with_additional_data(b"user_id:12345".to_vec());
    /// ```
    pub fn with_additional_data(mut self, data: Vec<u8>) -> Self {
        self.additional_data = Some(data);
        self
    }

    /// Sets an explicit nonce for encryption.
    ///
    /// **Warning**: Only use this if you have a secure nonce generation strategy.
    /// Never reuse a nonce with the same key!
    ///
    /// # Arguments
    ///
    /// * `nonce` - The nonce to use
    pub fn with_nonce(mut self, nonce: Vec<u8>) -> Self {
        self.nonce = Some(nonce);
        self
    }
}

/// Supported encryption algorithms.
///
/// Each algorithm has different performance characteristics and security properties.
/// See module-level documentation for detailed comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    /// AES-256 in Galois/Counter Mode (recommended for most use cases).
    ///
    /// - Key size: 256 bits (32 bytes)
    /// - Nonce size: 96 bits (12 bytes)
    /// - Excellent performance with AES-NI hardware acceleration
    AES256GCM,

    /// ChaCha20 stream cipher with Poly1305 MAC.
    ///
    /// - Key size: 256 bits (32 bytes)
    /// - Nonce size: 96 bits (12 bytes)
    /// - Better performance on systems without AES-NI
    ChaCha20Poly1305,

    /// AES-128 in Galois/Counter Mode (for compatibility).
    ///
    /// - Key size: 128 bits (16 bytes)
    /// - Nonce size: 96 bits (12 bytes)
    /// - Faster than AES-256 but with reduced security margin
    AES128GCM,
}

impl EncryptionAlgorithm {
    /// Returns the key size in bytes for this algorithm.
    pub fn key_size(&self) -> usize {
        match self {
            EncryptionAlgorithm::AES256GCM => 32,
            EncryptionAlgorithm::ChaCha20Poly1305 => 32,
            EncryptionAlgorithm::AES128GCM => 16,
        }
    }

    /// Returns the nonce size in bytes for this algorithm.
    pub fn nonce_size(&self) -> usize {
        match self {
            EncryptionAlgorithm::AES256GCM => 12,
            EncryptionAlgorithm::ChaCha20Poly1305 => 12,
            EncryptionAlgorithm::AES128GCM => 12,
        }
    }

    /// Returns the authentication tag size in bytes for this algorithm.
    pub fn tag_size(&self) -> usize {
        match self {
            EncryptionAlgorithm::AES256GCM => 16,
            EncryptionAlgorithm::ChaCha20Poly1305 => 16,
            EncryptionAlgorithm::AES128GCM => 16,
        }
    }
}

impl fmt::Display for EncryptionAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncryptionAlgorithm::AES256GCM => write!(f, "AES-256-GCM"),
            EncryptionAlgorithm::ChaCha20Poly1305 => write!(f, "ChaCha20-Poly1305"),
            EncryptionAlgorithm::AES128GCM => write!(f, "AES-128-GCM"),
        }
    }
}

/// Encryption key with automatic zeroization.
///
/// This structure represents an encryption key with metadata for key management.
/// The key material is automatically zeroized when the structure is dropped to
/// prevent sensitive data from remaining in memory.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EncryptionKey {
    /// Unique identifier for this key.
    pub id: String,

    /// The encryption algorithm this key is intended for.
    pub algorithm: EncryptionAlgorithm,

    /// The actual key bytes (automatically zeroized on drop).
    #[serde(with = "serde_bytes")]
    pub key_material: Vec<u8>,

    /// Timestamp when this key was created.
    pub created_at: DateTime<Utc>,

    /// Optional expiration timestamp for this key.
    pub expires_at: Option<DateTime<Utc>>,

    /// Key version number for rotation tracking.
    pub version: u32,
}

impl EncryptionKey {
    /// Creates a new encryption key.
    ///
    /// # Arguments
    ///
    /// * `id` - Unique identifier for the key
    /// * `algorithm` - The encryption algorithm
    /// * `key_material` - The key bytes
    ///
    /// # Examples
    ///
    /// ```rust
    /// use dabstract_security::encryption::{EncryptionKey, EncryptionAlgorithm};
    /// use chrono::Utc;
    ///
    /// let key = EncryptionKey::new(
    ///     "key-2024-01",
    ///     EncryptionAlgorithm::AES256GCM,
    ///     vec![0u8; 32], // In practice, use cryptographically secure random bytes
    /// );
    /// ```
    pub fn new(
        id: impl Into<String>,
        algorithm: EncryptionAlgorithm,
        key_material: Vec<u8>,
    ) -> Self {
        Self {
            id: id.into(),
            algorithm,
            key_material,
            created_at: Utc::now(),
            expires_at: None,
            version: 1,
        }
    }

    /// Sets the expiration time for this key.
    pub fn with_expiration(mut self, expires_at: DateTime<Utc>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Sets the version number for this key.
    pub fn with_version(mut self, version: u32) -> Self {
        self.version = version;
        self
    }

    /// Checks if this key has expired.
    pub fn is_expired(&self) -> bool {
        if let Some(expires_at) = self.expires_at {
            Utc::now() > expires_at
        } else {
            false
        }
    }

    /// Validates that the key material size matches the algorithm requirements.
    pub fn validate(&self) -> EncryptionResult<()> {
        let expected_size = self.algorithm.key_size();
        let actual_size = self.key_material.len();

        if actual_size != expected_size {
            return Err(crate::error::EncryptionError::InvalidKey {
                expected_size,
                actual_size,
            }
            .into());
        }

        Ok(())
    }
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionKey")
            .field("id", &self.id)
            .field("algorithm", &self.algorithm)
            .field("key_material", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("version", &self.version)
            .finish()
    }
}

/// Generates a cryptographically secure random encryption key.
///
/// # Arguments
///
/// * `algorithm` - The encryption algorithm to generate a key for
///
/// # Returns
///
/// Returns a new `EncryptionKey` with random key material.
///
/// # Errors
///
/// Returns `EncryptionError::KeyGenerationFailed` if random number generation fails.
///
/// # Examples
///
/// ```rust
/// use dabstract_security::encryption::{generate_key, EncryptionAlgorithm};
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let key = generate_key(EncryptionAlgorithm::AES256GCM)?;
/// println!("Generated key ID: {}", key.id);
/// # Ok(())
/// # }
/// ```
pub fn generate_key(algorithm: EncryptionAlgorithm) -> EncryptionResult<EncryptionKey> {
    use ring::rand::{SecureRandom, SystemRandom};

    let rng = SystemRandom::new();
    let key_size = algorithm.key_size();
    let mut key_material = vec![0u8; key_size];

    rng.fill(&mut key_material).map_err(|_| {
        crate::error::EncryptionError::KeyGenerationFailed {
            algorithm: algorithm.to_string(),
            reason: "Failed to generate random key material".to_string(),
        }
    })?;

    let key_id = uuid::Uuid::new_v4().to_string();
    Ok(EncryptionKey::new(key_id, algorithm, key_material))
}

/// Derives an encryption key from a password using Argon2id.
///
/// This function uses Argon2id, a memory-hard key derivation function that is
/// resistant to GPU and ASIC attacks. The parameters are chosen to provide
/// strong security while maintaining reasonable performance.
///
/// # Arguments
///
/// * `password` - The password to derive the key from
/// * `salt` - A random salt (should be at least 16 bytes)
/// * `algorithm` - The encryption algorithm to derive a key for
///
/// # Returns
///
/// Returns a new `EncryptionKey` derived from the password.
///
/// # Errors
///
/// Returns `EncryptionError::KeyGenerationFailed` if key derivation fails.
///
/// # Security
///
/// - Uses Argon2id with memory cost of 64 MB
/// - Uses 3 iterations (time cost)
/// - Uses 4 parallel threads
/// - Salt should be at least 16 bytes of random data
/// - Salt should be unique per password
///
/// # Examples
///
/// ```rust
/// use dabstract_security::encryption::{derive_key, EncryptionAlgorithm};
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let password = "user_password";
/// let salt = b"random_salt_16bytes"; // In practice, generate random salt
/// let key = derive_key(password, salt, EncryptionAlgorithm::AES256GCM)?;
/// # Ok(())
/// # }
/// ```
pub fn derive_key(
    password: &str,
    salt: &[u8],
    algorithm: EncryptionAlgorithm,
) -> EncryptionResult<EncryptionKey> {
    use argon2::{Argon2, ParamsBuilder, Version};

    if salt.len() < 16 {
        return Err(crate::error::EncryptionError::KeyGenerationFailed {
            algorithm: algorithm.to_string(),
            reason: "Salt must be at least 16 bytes".to_string(),
        }
        .into());
    }

    let key_size = algorithm.key_size();
    let mut key_material = vec![0u8; key_size];

    // Configure Argon2id parameters
    let params = ParamsBuilder::new()
        .m_cost(65536) // 64 MB memory cost
        .t_cost(3) // 3 iterations
        .p_cost(4) // 4 parallel threads
        .build()
        .map_err(|e| crate::error::EncryptionError::KeyGenerationFailed {
            algorithm: algorithm.to_string(),
            reason: format!("Failed to build Argon2 parameters: {}", e),
        })?;

    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params);

    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key_material)
        .map_err(|e| crate::error::EncryptionError::KeyGenerationFailed {
            algorithm: algorithm.to_string(),
            reason: format!("Argon2 key derivation failed: {}", e),
        })?;

    let key_id = format!("derived-{}", uuid::Uuid::new_v4());
    Ok(EncryptionKey::new(key_id, algorithm, key_material))
}

/// Generates a cryptographically secure random nonce for the specified algorithm.
///
/// # Arguments
///
/// * `algorithm` - The encryption algorithm to generate a nonce for
///
/// # Returns
///
/// Returns a vector containing random nonce bytes of the appropriate size.
///
/// # Panics
///
/// Panics if the system random number generator fails (extremely rare).
///
/// # Examples
///
/// ```rust
/// use dabstract_security::encryption::{generate_nonce, EncryptionAlgorithm};
///
/// let nonce = generate_nonce(EncryptionAlgorithm::AES256GCM);
/// assert_eq!(nonce.len(), 12); // AES-GCM uses 96-bit (12-byte) nonces
/// ```
pub fn generate_nonce(algorithm: EncryptionAlgorithm) -> Vec<u8> {
    use ring::rand::{SecureRandom, SystemRandom};

    let rng = SystemRandom::new();
    let nonce_size = algorithm.nonce_size();
    let mut nonce = vec![0u8; nonce_size];

    rng.fill(&mut nonce)
        .expect("System random number generator failed");

    nonce
}

/// Creates an encryptor based on the provided configuration.
///
/// This factory function returns the appropriate encryptor implementation
/// based on the algorithm specified in the configuration.
///
/// # Arguments
///
/// * `config` - The encryption configuration
///
/// # Returns
///
/// Returns a boxed `Encryptor` trait object.
///
/// # Errors
///
/// Returns `EncryptionError::UnsupportedAlgorithm` if the algorithm is not supported.
/// Returns `EncryptionError::KeyGenerationFailed` if key generation fails.
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::encryption::create_encryptor;
/// use dabstract_security::config::EncryptionConfig;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = EncryptionConfig::default();
/// let encryptor = create_encryptor(&config)?;
/// # Ok(())
/// # }
/// ```
pub fn create_encryptor(config: &EncryptionConfig) -> EncryptionResult<Box<dyn Encryptor>> {
    use std::sync::Arc;

    // Generate or load encryption key
    let key = generate_key(config.algorithm)?;

    // Create key manager
    let key_manager = Arc::new(KeyManager::new(&config.key_management)?);

    // Store the key in the key manager
    tokio::runtime::Handle::current().block_on(async {
        key_manager.store_key(&key).await
    })?;

    // Create appropriate encryptor based on algorithm
    match config.algorithm {
        EncryptionAlgorithm::AES256GCM | EncryptionAlgorithm::AES128GCM => {
            Ok(Box::new(AesGcmEncryptor::new(key, key_manager)?))
        }
        EncryptionAlgorithm::ChaCha20Poly1305 => {
            Ok(Box::new(ChaCha20Encryptor::new(key, key_manager)?))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encryption_algorithm_sizes() {
        assert_eq!(EncryptionAlgorithm::AES256GCM.key_size(), 32);
        assert_eq!(EncryptionAlgorithm::AES256GCM.nonce_size(), 12);
        assert_eq!(EncryptionAlgorithm::AES256GCM.tag_size(), 16);

        assert_eq!(EncryptionAlgorithm::ChaCha20Poly1305.key_size(), 32);
        assert_eq!(EncryptionAlgorithm::ChaCha20Poly1305.nonce_size(), 12);
        assert_eq!(EncryptionAlgorithm::ChaCha20Poly1305.tag_size(), 16);

        assert_eq!(EncryptionAlgorithm::AES128GCM.key_size(), 16);
        assert_eq!(EncryptionAlgorithm::AES128GCM.nonce_size(), 12);
        assert_eq!(EncryptionAlgorithm::AES128GCM.tag_size(), 16);
    }

    #[test]
    fn test_generate_key() {
        let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
        assert_eq!(key.key_material.len(), 32);
        assert_eq!(key.algorithm, EncryptionAlgorithm::AES256GCM);
        assert_eq!(key.version, 1);
        assert!(!key.is_expired());
    }

    #[test]
    fn test_derive_key() {
        let password = "test_password";
        let salt = b"random_salt_16bytes_long";
        let key = derive_key(password, salt, EncryptionAlgorithm::AES256GCM).unwrap();
        assert_eq!(key.key_material.len(), 32);
        assert_eq!(key.algorithm, EncryptionAlgorithm::AES256GCM);
    }

    #[test]
    fn test_derive_key_deterministic() {
        let password = "test_password";
        let salt = b"random_salt_16bytes_long";
        let key1 = derive_key(password, salt, EncryptionAlgorithm::AES256GCM).unwrap();
        let key2 = derive_key(password, salt, EncryptionAlgorithm::AES256GCM).unwrap();
        assert_eq!(key1.key_material, key2.key_material);
    }

    #[test]
    fn test_derive_key_short_salt() {
        let password = "test_password";
        let salt = b"short"; // Too short
        let result = derive_key(password, salt, EncryptionAlgorithm::AES256GCM);
        assert!(result.is_err());
    }

    #[test]
    fn test_generate_nonce() {
        let nonce = generate_nonce(EncryptionAlgorithm::AES256GCM);
        assert_eq!(nonce.len(), 12);

        // Verify nonces are different
        let nonce2 = generate_nonce(EncryptionAlgorithm::AES256GCM);
        assert_ne!(nonce, nonce2);
    }

    #[test]
    fn test_encryption_context() {
        let context = EncryptionContext::new("key-123")
            .with_additional_data(b"user_id:456".to_vec())
            .with_nonce(vec![0u8; 12]);

        assert_eq!(context.key_id, "key-123");
        assert_eq!(context.additional_data, Some(b"user_id:456".to_vec()));
        assert_eq!(context.nonce, Some(vec![0u8; 12]));
    }

    #[test]
    fn test_encryption_key_validation() {
        let key = EncryptionKey::new(
            "key-123",
            EncryptionAlgorithm::AES256GCM,
            vec![0u8; 32],
        );
        assert!(key.validate().is_ok());

        let invalid_key = EncryptionKey::new(
            "key-456",
            EncryptionAlgorithm::AES256GCM,
            vec![0u8; 16], // Wrong size
        );
        assert!(invalid_key.validate().is_err());
    }

    #[test]
    fn test_encryption_key_expiration() {
        use chrono::Duration;

        let mut key = EncryptionKey::new(
            "key-123",
            EncryptionAlgorithm::AES256GCM,
            vec![0u8; 32],
        );
        assert!(!key.is_expired());

        key.expires_at = Some(Utc::now() - Duration::hours(1));
        assert!(key.is_expired());

        key.expires_at = Some(Utc::now() + Duration::hours(1));
        assert!(!key.is_expired());
    }

    #[test]
    fn test_encryption_key_debug_redacts_material() {
        let key = EncryptionKey::new(
            "key-123",
            EncryptionAlgorithm::AES256GCM,
            vec![0u8; 32],
        );
        let debug_output = format!("{:?}", key);
        assert!(debug_output.contains("[REDACTED]"));
        assert!(!debug_output.contains("key_material"));
    }

    #[test]
    fn test_encryption_algorithm_display() {
        assert_eq!(
            EncryptionAlgorithm::AES256GCM.to_string(),
            "AES-256-GCM"
        );
        assert_eq!(
            EncryptionAlgorithm::ChaCha20Poly1305.to_string(),
            "ChaCha20-Poly1305"
        );
        assert_eq!(
            EncryptionAlgorithm::AES128GCM.to_string(),
            "AES-128-GCM"
        );
    }
}