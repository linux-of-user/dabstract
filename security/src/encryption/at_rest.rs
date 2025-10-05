//! At-rest encryption implementations using AES-256-GCM and ChaCha20-Poly1305.
//!
//! This module provides authenticated encryption (AEAD) for data at rest using
//! industry-standard algorithms. Both implementations provide confidentiality
//! and integrity protection through authenticated encryption.
//!
//! # Algorithms
//!
//! ## AES-256-GCM
//! - **Best for**: Servers with AES-NI hardware acceleration
//! - **Key size**: 256 bits (32 bytes)
//! - **Nonce size**: 96 bits (12 bytes)
//! - **Tag size**: 128 bits (16 bytes)
//! - **Performance**: Excellent with hardware acceleration (~3-5 GB/s)
//!
//! ## ChaCha20-Poly1305
//! - **Best for**: Systems without AES-NI, mobile devices
//! - **Key size**: 256 bits (32 bytes)
//! - **Nonce size**: 96 bits (12 bytes)
//! - **Tag size**: 128 bits (16 bytes)
//! - **Performance**: Better than AES on systems without hardware acceleration (~1-2 GB/s)
//!
//! # Security Considerations
//!
//! - **Nonce Uniqueness**: Never reuse a nonce with the same key
//! - **Key Rotation**: Implement regular key rotation policies
//! - **AAD**: Use additional authenticated data to bind ciphertext to context
//! - **Constant-Time**: All operations use constant-time comparisons
//!
//! # Examples
//!
//! ## Basic Encryption with AES-256-GCM
//!
//! ```rust,no_run
//! use dabstract_security::encryption::{
//!     AesGcmEncryptor, EncryptionContext, EncryptionKey, EncryptionAlgorithm, Encryptor,
//! };
//! use dabstract_security::encryption::key_management::KeyManager;
//! use dabstract_security::config::KeyManagementConfig;
//! use std::sync::Arc;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create key manager
//! let config = KeyManagementConfig::default();
//! let key_manager = Arc::new(KeyManager::new(&config).await?);
//!
//! // Generate encryption key
//! let key = key_manager.generate_key(EncryptionAlgorithm::AES256GCM).await?;
//!
//! // Create encryptor
//! let encryptor = AesGcmEncryptor::new(key.clone(), key_manager)?;
//!
//! // Encrypt data
//! let plaintext = b"Sensitive data";
//! let context = EncryptionContext::new(key.id.clone())
//!     .with_additional_data(b"user_id:12345".to_vec());
//!
//! let ciphertext = encryptor.encrypt(plaintext, &context).await?;
//!
//! // Decrypt data
//! let decrypted = encryptor.decrypt(&ciphertext, &context).await?;
//! assert_eq!(plaintext, decrypted.as_slice());
//! # Ok(())
//! # }
//! ```
//!
//! ## Envelope Encryption
//!
//! ```rust,no_run
//! use dabstract_security::encryption::{
//!     envelope_encrypt, envelope_decrypt, EncryptionAlgorithm, Encryptor,
//! };
//!
//! # async fn example(encryptor: &dyn Encryptor) -> Result<(), Box<dyn std::error::Error>> {
//! // Encrypt large data using envelope encryption
//! let large_data = vec![0u8; 1024 * 1024]; // 1 MB
//! let encrypted = envelope_encrypt(encryptor, &large_data, "master_key_id").await?;
//!
//! // Decrypt
//! let decrypted = envelope_decrypt(encryptor, &encrypted).await?;
//! assert_eq!(large_data, decrypted);
//! # Ok(())
//! # }
//! ```

use crate::encryption::{
    generate_key, generate_nonce, EncryptionAlgorithm, EncryptionContext, EncryptionKey,
    Encryptor,
};
use crate::encryption::key_management::KeyManager;
use crate::error::{EncryptionError, EncryptionResult};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use async_trait::async_trait;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChachaNonce};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use subtle::ConstantTimeEq;

// ============================================================================
// AES-256-GCM Encryptor
// ============================================================================

/// AES-256-GCM encryptor for at-rest encryption.
///
/// This encryptor uses AES-256 in Galois/Counter Mode (GCM), which provides
/// authenticated encryption with associated data (AEAD). It's the recommended
/// choice for systems with AES-NI hardware acceleration.
///
/// # Security Properties
///
/// - **Confidentiality**: AES-256 provides strong confidentiality
/// - **Integrity**: GCM mode provides authentication via Poly1305-like MAC
/// - **Nonce Management**: Random 96-bit nonces are generated for each encryption
/// - **Key Zeroization**: Key material is automatically zeroized on drop
///
/// # Performance
///
/// - With AES-NI: ~3-5 GB/s throughput
/// - Without AES-NI: ~100-500 MB/s throughput
pub struct AesGcmEncryptor {
    /// Encryption key (zeroized on drop)
    key: EncryptionKey,
    /// Reference to key manager for rotation
    key_manager: Arc<KeyManager>,
}

impl AesGcmEncryptor {
    /// Creates a new AES-256-GCM encryptor.
    ///
    /// # Arguments
    ///
    /// * `key` - The encryption key (must be 32 bytes for AES-256)
    /// * `key_manager` - Reference to key manager for key rotation
    ///
    /// # Errors
    ///
    /// Returns `EncryptionError::InvalidKey` if the key size is incorrect.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use dabstract_security::encryption::{AesGcmEncryptor, EncryptionKey, EncryptionAlgorithm};
    /// use dabstract_security::encryption::key_management::KeyManager;
    /// use dabstract_security::config::KeyManagementConfig;
    /// use std::sync::Arc;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = KeyManagementConfig::default();
    /// let key_manager = Arc::new(KeyManager::new(&config).await?);
    /// let key = key_manager.generate_key(EncryptionAlgorithm::AES256GCM).await?;
    /// let encryptor = AesGcmEncryptor::new(key, key_manager)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(key: EncryptionKey, key_manager: Arc<KeyManager>) -> EncryptionResult<Self> {
        // Validate key
        key.validate()?;

        // Ensure algorithm is AES-GCM
        if !matches!(
            key.algorithm,
            EncryptionAlgorithm::AES256GCM | EncryptionAlgorithm::AES128GCM
        ) {
            return Err(EncryptionError::UnsupportedAlgorithm(format!(
                "Expected AES-GCM, got {:?}",
                key.algorithm
            )));
        }

        Ok(Self { key, key_manager })
    }

    /// Encrypts data using AES-256-GCM.
    ///
    /// The ciphertext format is: `[nonce (12 bytes) || ciphertext || tag (16 bytes)]`
    fn encrypt_internal(&self, plaintext: &[u8], aad: &[u8], nonce: &[u8]) -> EncryptionResult<Vec<u8>> {
        // Create cipher instance
        let cipher = Aes256Gcm::new_from_slice(&self.key.key_material).map_err(|e| {
            EncryptionError::EncryptionFailed {
                algorithm: self.key.algorithm.to_string(),
                reason: format!("Failed to create cipher: {}", e),
            }
        })?;

        // Create nonce
        let nonce_array = AesNonce::from_slice(nonce);

        // Create payload with AAD
        let payload = Payload {
            msg: plaintext,
            aad,
        };

        // Encrypt
        let ciphertext = cipher.encrypt(nonce_array, payload).map_err(|e| {
            EncryptionError::EncryptionFailed {
                algorithm: self.key.algorithm.to_string(),
                reason: format!("Encryption failed: {}", e),
            }
        })?;

        // Prepend nonce to ciphertext: [nonce || ciphertext || tag]
        let mut result = Vec::with_capacity(nonce.len() + ciphertext.len());
        result.extend_from_slice(nonce);
        result.extend_from_slice(&ciphertext);

        Ok(result)
    }

    /// Decrypts data using AES-256-GCM.
    ///
    /// Expects ciphertext format: `[nonce (12 bytes) || ciphertext || tag (16 bytes)]`
    fn decrypt_internal(&self, ciphertext: &[u8], aad: &[u8]) -> EncryptionResult<Vec<u8>> {
        // Validate ciphertext length
        let nonce_size = self.key.algorithm.nonce_size();
        let tag_size = self.key.algorithm.tag_size();
        let min_size = nonce_size + tag_size;

        if ciphertext.len() < min_size {
            return Err(EncryptionError::DecryptionFailed {
                reason: "Ciphertext too short".to_string(),
            });
        }

        // Extract nonce and ciphertext
        let (nonce, ciphertext_with_tag) = ciphertext.split_at(nonce_size);

        // Create cipher instance
        let cipher = Aes256Gcm::new_from_slice(&self.key.key_material).map_err(|e| {
            EncryptionError::DecryptionFailed {
                reason: "Failed to create cipher".to_string(),
            }
        })?;

        // Create nonce
        let nonce_array = AesNonce::from_slice(nonce);

        // Create payload with AAD
        let payload = Payload {
            msg: ciphertext_with_tag,
            aad,
        };

        // Decrypt and verify authentication tag
        let plaintext = cipher.decrypt(nonce_array, payload).map_err(|_| {
            // Use generic error message to avoid leaking information
            EncryptionError::DecryptionFailed {
                reason: "Authentication tag verification failed".to_string(),
            }
        })?;

        Ok(plaintext)
    }
}

#[async_trait]
impl Encryptor for AesGcmEncryptor {
    async fn encrypt(
        &self,
        plaintext: &[u8],
        context: &EncryptionContext,
    ) -> EncryptionResult<Vec<u8>> {
        // Generate or use provided nonce
        let nonce = if let Some(ref nonce) = context.nonce {
            if nonce.len() != self.key.algorithm.nonce_size() {
                return Err(EncryptionError::InvalidNonce);
            }
            nonce.clone()
        } else {
            generate_nonce(self.key.algorithm)
        };

        // Get AAD
        let aad = context.additional_data.as_deref().unwrap_or(&[]);

        // Encrypt
        self.encrypt_internal(plaintext, aad, &nonce)
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &EncryptionContext,
    ) -> EncryptionResult<Vec<u8>> {
        // Get AAD
        let aad = context.additional_data.as_deref().unwrap_or(&[]);

        // Decrypt
        self.decrypt_internal(ciphertext, aad)
    }

    async fn rotate_key(&mut self) -> EncryptionResult<()> {
        // Generate new key with same algorithm
        let new_key = self.key_manager.generate_key(self.key.algorithm).await?;

        // Replace current key
        self.key = new_key;

        Ok(())
    }

    fn algorithm(&self) -> EncryptionAlgorithm {
        self.key.algorithm
    }
}

// ============================================================================
// ChaCha20-Poly1305 Encryptor
// ============================================================================

/// ChaCha20-Poly1305 encryptor for at-rest encryption.
///
/// This encryptor uses ChaCha20 stream cipher with Poly1305 MAC for authenticated
/// encryption. It's the recommended choice for systems without AES-NI hardware
/// acceleration, such as mobile devices and embedded systems.
///
/// # Security Properties
///
/// - **Confidentiality**: ChaCha20 provides strong confidentiality
/// - **Integrity**: Poly1305 provides authentication
/// - **Nonce Management**: Random 96-bit nonces are generated for each encryption
/// - **Constant-Time**: ChaCha20 is designed for constant-time execution
///
/// # Performance
///
/// - Software implementation: ~1-2 GB/s throughput
/// - Better than AES on systems without hardware acceleration
pub struct ChaCha20Encryptor {
    /// Encryption key (zeroized on drop)
    key: EncryptionKey,
    /// Reference to key manager for rotation
    key_manager: Arc<KeyManager>,
}

impl ChaCha20Encryptor {
    /// Creates a new ChaCha20-Poly1305 encryptor.
    ///
    /// # Arguments
    ///
    /// * `key` - The encryption key (must be 32 bytes)
    /// * `key_manager` - Reference to key manager for key rotation
    ///
    /// # Errors
    ///
    /// Returns `EncryptionError::InvalidKey` if the key size is incorrect.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use dabstract_security::encryption::{ChaCha20Encryptor, EncryptionKey, EncryptionAlgorithm};
    /// use dabstract_security::encryption::key_management::KeyManager;
    /// use dabstract_security::config::KeyManagementConfig;
    /// use std::sync::Arc;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = KeyManagementConfig::default();
    /// let key_manager = Arc::new(KeyManager::new(&config).await?);
    /// let key = key_manager.generate_key(EncryptionAlgorithm::ChaCha20Poly1305).await?;
    /// let encryptor = ChaCha20Encryptor::new(key, key_manager)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(key: EncryptionKey, key_manager: Arc<KeyManager>) -> EncryptionResult<Self> {
        // Validate key
        key.validate()?;

        // Ensure algorithm is ChaCha20-Poly1305
        if key.algorithm != EncryptionAlgorithm::ChaCha20Poly1305 {
            return Err(EncryptionError::UnsupportedAlgorithm(format!(
                "Expected ChaCha20-Poly1305, got {:?}",
                key.algorithm
            )));
        }

        Ok(Self { key, key_manager })
    }

    /// Encrypts data using ChaCha20-Poly1305.
    ///
    /// The ciphertext format is: `[nonce (12 bytes) || ciphertext || tag (16 bytes)]`
    fn encrypt_internal(&self, plaintext: &[u8], aad: &[u8], nonce: &[u8]) -> EncryptionResult<Vec<u8>> {
        // Create cipher instance
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key.key_material).map_err(|e| {
            EncryptionError::EncryptionFailed {
                algorithm: self.key.algorithm.to_string(),
                reason: format!("Failed to create cipher: {}", e),
            }
        })?;

        // Create nonce
        let nonce_array = ChachaNonce::from_slice(nonce);

        // Create payload with AAD
        let payload = Payload {
            msg: plaintext,
            aad,
        };

        // Encrypt
        let ciphertext = cipher.encrypt(nonce_array, payload).map_err(|e| {
            EncryptionError::EncryptionFailed {
                algorithm: self.key.algorithm.to_string(),
                reason: format!("Encryption failed: {}", e),
            }
        })?;

        // Prepend nonce to ciphertext: [nonce || ciphertext || tag]
        let mut result = Vec::with_capacity(nonce.len() + ciphertext.len());
        result.extend_from_slice(nonce);
        result.extend_from_slice(&ciphertext);

        Ok(result)
    }

    /// Decrypts data using ChaCha20-Poly1305.
    ///
    /// Expects ciphertext format: `[nonce (12 bytes) || ciphertext || tag (16 bytes)]`
    fn decrypt_internal(&self, ciphertext: &[u8], aad: &[u8]) -> EncryptionResult<Vec<u8>> {
        // Validate ciphertext length
        let nonce_size = self.key.algorithm.nonce_size();
        let tag_size = self.key.algorithm.tag_size();
        let min_size = nonce_size + tag_size;

        if ciphertext.len() < min_size {
            return Err(EncryptionError::DecryptionFailed {
                reason: "Ciphertext too short".to_string(),
            });
        }

        // Extract nonce and ciphertext
        let (nonce, ciphertext_with_tag) = ciphertext.split_at(nonce_size);

        // Create cipher instance
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key.key_material).map_err(|e| {
            EncryptionError::DecryptionFailed {
                reason: "Failed to create cipher".to_string(),
            }
        })?;

        // Create nonce
        let nonce_array = ChachaNonce::from_slice(nonce);

        // Create payload with AAD
        let payload = Payload {
            msg: ciphertext_with_tag,
            aad,
        };

        // Decrypt and verify authentication tag
        let plaintext = cipher.decrypt(nonce_array, payload).map_err(|_| {
            // Use generic error message to avoid leaking information
            EncryptionError::DecryptionFailed {
                reason: "Authentication tag verification failed".to_string(),
            }
        })?;

        Ok(plaintext)
    }
}

#[async_trait]
impl Encryptor for ChaCha20Encryptor {
    async fn encrypt(
        &self,
        plaintext: &[u8],
        context: &EncryptionContext,
    ) -> EncryptionResult<Vec<u8>> {
        // Generate or use provided nonce
        let nonce = if let Some(ref nonce) = context.nonce {
            if nonce.len() != self.key.algorithm.nonce_size() {
                return Err(EncryptionError::InvalidNonce);
            }
            nonce.clone()
        } else {
            generate_nonce(self.key.algorithm)
        };

        // Get AAD
        let aad = context.additional_data.as_deref().unwrap_or(&[]);

        // Encrypt
        self.encrypt_internal(plaintext, aad, &nonce)
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &EncryptionContext,
    ) -> EncryptionResult<Vec<u8>> {
        // Get AAD
        let aad = context.additional_data.as_deref().unwrap_or(&[]);

        // Decrypt
        self.decrypt_internal(ciphertext, aad)
    }

    async fn rotate_key(&mut self) -> EncryptionResult<()> {
        // Generate new key with same algorithm
        let new_key = self.key_manager.generate_key(self.key.algorithm).await?;

        // Replace current key
        self.key = new_key;

        Ok(())
    }

    fn algorithm(&self) -> EncryptionAlgorithm {
        self.key.algorithm
    }
}

// ============================================================================
// Column-Level Encryption
// ============================================================================

/// Represents a database value for column-level encryption.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Value {
    /// Null value
    Null,
    /// Boolean value
    Bool(bool),
    /// Integer value
    Int(i64),
    /// Floating point value
    Float(f64),
    /// String value
    String(String),
    /// Binary data
    Bytes(Vec<u8>),
}

/// Encrypts a database column value.
///
/// This function serializes the value to a compact binary format (CBOR) and
/// then encrypts it using the provided encryptor.
///
/// # Arguments
///
/// * `value` - The database value to encrypt
/// * `encryptor` - The encryptor to use
/// * `context` - Encryption context (key ID, AAD)
///
/// # Returns
///
/// Returns the encrypted value as a byte vector.
///
/// # Errors
///
/// Returns `EncryptionError::EncryptionFailed` if encryption fails.
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::encryption::{encrypt_column, Value, EncryptionContext};
///
/// # async fn example(encryptor: &dyn dabstract_security::encryption::Encryptor) -> Result<(), Box<dyn std::error::Error>> {
/// let value = Value::String("sensitive data".to_string());
/// let context = EncryptionContext::new("key-123");
/// let encrypted = encrypt_column(&value, encryptor, &context).await?;
/// # Ok(())
/// # }
/// ```
pub async fn encrypt_column(
    value: &Value,
    encryptor: &dyn Encryptor,
    context: &EncryptionContext,
) -> EncryptionResult<Vec<u8>> {
    // Serialize value to CBOR
    let serialized = serde_cbor::to_vec(value).map_err(|e| EncryptionError::EncryptionFailed {
        algorithm: encryptor.algorithm().to_string(),
        reason: format!("Failed to serialize value: {}", e),
    })?;

    // Encrypt serialized value
    encryptor.encrypt(&serialized, context).await
}

/// Decrypts a database column value.
///
/// This function decrypts the encrypted data and deserializes it back to a
/// database value.
///
/// # Arguments
///
/// * `encrypted` - The encrypted data
/// * `encryptor` - The encryptor to use
/// * `context` - Encryption context (key ID, AAD)
///
/// # Returns
///
/// Returns the decrypted database value.
///
/// # Errors
///
/// Returns `EncryptionError::DecryptionFailed` if decryption or deserialization fails.
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::encryption::{decrypt_column, EncryptionContext};
///
/// # async fn example(encryptor: &dyn dabstract_security::encryption::Encryptor, encrypted: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
/// let context = EncryptionContext::new("key-123");
/// let value = decrypt_column(encrypted, encryptor, &context).await?;
/// # Ok(())
/// # }
/// ```
pub async fn decrypt_column(
    encrypted: &[u8],
    encryptor: &dyn Encryptor,
    context: &EncryptionContext,
) -> EncryptionResult<Value> {
    // Decrypt data
    let decrypted = encryptor.decrypt(encrypted, context).await?;

    // Deserialize value from CBOR
    let value = serde_cbor::from_slice(&decrypted).map_err(|e| {
        EncryptionError::DecryptionFailed {
            reason: format!("Failed to deserialize value: {}", e),
        }
    })?;

    Ok(value)
}

// ============================================================================
// Envelope Encryption
// ============================================================================

/// Envelope-encrypted data structure.
///
/// This structure contains both the encrypted data encryption key (DEK) and
/// the data encrypted with that DEK. This pattern allows for efficient key
/// rotation and better performance for large data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeEncryptedData {
    /// Encrypted data encryption key (DEK)
    pub encrypted_dek: Vec<u8>,
    /// Data encrypted with the DEK
    pub ciphertext: Vec<u8>,
    /// Algorithm used for DEK encryption
    pub algorithm: EncryptionAlgorithm,
    /// Key ID of the master key (KEK)
    pub master_key_id: String,
}

/// Encrypts data using envelope encryption.
///
/// Envelope encryption uses a two-tier key hierarchy:
/// 1. Generate a random data encryption key (DEK)
/// 2. Encrypt the data with the DEK
/// 3. Encrypt the DEK with the master key (KEK)
/// 4. Store both the encrypted DEK and encrypted data
///
/// Benefits:
/// - Faster key rotation (only re-encrypt DEKs, not data)
/// - Better performance for large data
/// - Reduced KMS API calls
///
/// # Arguments
///
/// * `encryptor` - The encryptor to use (for encrypting DEK)
/// * `plaintext` - The data to encrypt
/// * `master_key_id` - The master key ID to use
///
/// # Returns
///
/// Returns the envelope-encrypted data structure.
///
/// # Errors
///
/// Returns `EncryptionError::EncryptionFailed` if encryption fails.
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::encryption::envelope_encrypt;
///
/// # async fn example(encryptor: &dyn dabstract_security::encryption::Encryptor) -> Result<(), Box<dyn std::error::Error>> {
/// let large_data = vec![0u8; 1024 * 1024]; // 1 MB
/// let encrypted = envelope_encrypt(encryptor, &large_data, "master_key_id").await?;
/// # Ok(())
/// # }
/// ```
pub async fn envelope_encrypt(
    encryptor: &dyn Encryptor,
    plaintext: &[u8],
    master_key_id: &str,
) -> EncryptionResult<EnvelopeEncryptedData> {
    let algorithm = encryptor.algorithm();

    // Generate random DEK
    let dek = generate_key(algorithm)?;

    // Create temporary encryptor with DEK
    let key_manager = Arc::new(
        KeyManager::new(&crate::config::KeyManagementConfig::default()).await?,
    );
    key_manager.store_key(&dek).await?;

    let dek_encryptor: Box<dyn Encryptor> = match algorithm {
        EncryptionAlgorithm::AES256GCM | EncryptionAlgorithm::AES128GCM => {
            Box::new(AesGcmEncryptor::new(dek.clone(), key_manager.clone())?)
        }
        EncryptionAlgorithm::ChaCha20Poly1305 => {
            Box::new(ChaCha20Encryptor::new(dek.clone(), key_manager.clone())?)
        }
    };

    // Encrypt data with DEK
    let context = EncryptionContext::new(dek.id.clone());
    let ciphertext = dek_encryptor.encrypt(plaintext, &context).await?;

    // Encrypt DEK with master key
    let dek_bytes = serde_cbor::to_vec(&dek).map_err(|e| EncryptionError::EncryptionFailed {
        algorithm: algorithm.to_string(),
        reason: format!("Failed to serialize DEK: {}", e),
    })?;

    let master_context = EncryptionContext::new(master_key_id);
    let encrypted_dek = encryptor.encrypt(&dek_bytes, &master_context).await?;

    Ok(EnvelopeEncryptedData {
        encrypted_dek,
        ciphertext,
        algorithm,
        master_key_id: master_key_id.to_string(),
    })
}

/// Decrypts envelope-encrypted data.
///
/// # Arguments
///
/// * `encryptor` - The encryptor to use (for decrypting DEK)
/// * `encrypted` - The envelope-encrypted data
///
/// # Returns
///
/// Returns the decrypted plaintext.
///
/// # Errors
///
/// Returns `EncryptionError::DecryptionFailed` if decryption fails.
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::encryption::{envelope_encrypt, envelope_decrypt};
///
/// # async fn example(encryptor: &dyn dabstract_security::encryption::Encryptor) -> Result<(), Box<dyn std::error::Error>> {
/// let data = vec![0u8; 1024 * 1024];
/// let encrypted = envelope_encrypt(encryptor, &data, "master_key_id").await?;
/// let decrypted = envelope_decrypt(encryptor, &encrypted).await?;
/// assert_eq!(data, decrypted);
/// # Ok(())
/// # }
/// ```
pub async fn envelope_decrypt(
    encryptor: &dyn Encryptor,
    encrypted: &EnvelopeEncryptedData,
) -> EncryptionResult<Vec<u8>> {
    // Decrypt DEK with master key
    let master_context = EncryptionContext::new(encrypted.master_key_id.clone());
    let dek_bytes = encryptor
        .decrypt(&encrypted.encrypted_dek, &master_context)
        .await?;

    // Deserialize DEK
    let dek: EncryptionKey = serde_cbor::from_slice(&dek_bytes).map_err(|e| {
        EncryptionError::DecryptionFailed {
            reason: format!("Failed to deserialize DEK: {}", e),
        }
    })?;

    // Create temporary encryptor with DEK
    let key_manager = Arc::new(
        KeyManager::new(&crate::config::KeyManagementConfig::default()).await?,
    );
    key_manager.store_key(&dek).await?;

    let dek_encryptor: Box<dyn Encryptor> = match encrypted.algorithm {
        EncryptionAlgorithm::AES256GCM | EncryptionAlgorithm::AES128GCM => {
            Box::new(AesGcmEncryptor::new(dek.clone(), key_manager.clone())?)
        }
        EncryptionAlgorithm::ChaCha20Poly1305 => {
            Box::new(ChaCha20Encryptor::new(dek.clone(), key_manager.clone())?)
        }
    };

    // Decrypt data with DEK
    let context = EncryptionContext::new(dek.id.clone());
    dek_encryptor.decrypt(&encrypted.ciphertext, &context).await
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyManagementConfig;

    async fn create_test_key_manager() -> Arc<KeyManager> {
        Arc::new(KeyManager::new(&KeyManagementConfig::default()).await.unwrap())
    }

    #[tokio::test]
    async fn test_aes_gcm_encrypt_decrypt() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = b"Hello, World!";
        let context = EncryptionContext::new(key.id.clone());

        let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
        let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();

        assert_eq!(plaintext, decrypted.as_slice());
    }

    #[tokio::test]
    async fn test_aes_gcm_with_aad() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = b"Sensitive data";
        let context = EncryptionContext::new(key.id.clone())
            .with_additional_data(b"user_id:12345".to_vec());

        let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
        let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();

        assert_eq!(plaintext, decrypted.as_slice());
    }

    #[tokio::test]
    async fn test_aes_gcm_wrong_aad_fails() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = b"Sensitive data";
        let context = EncryptionContext::new(key.id.clone())
            .with_additional_data(b"user_id:12345".to_vec());

        let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();

        // Try to decrypt with wrong AAD
        let wrong_context = EncryptionContext::new(key.id.clone())
            .with_additional_data(b"user_id:99999".to_vec());

        let result = encryptor.decrypt(&ciphertext, &wrong_context).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_aes_gcm_corrupted_ciphertext_fails() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = b"Sensitive data";
        let context = EncryptionContext::new(key.id.clone());

        let mut ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();

        // Corrupt the ciphertext
        if ciphertext.len() > 20 {
            ciphertext[20] ^= 0xFF;
        }

        let result = encryptor.decrypt(&ciphertext, &context).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_chacha20_encrypt_decrypt() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::ChaCha20Poly1305)
            .await
            .unwrap();
        let encryptor = ChaCha20Encryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = b"Hello, World!";
        let context = EncryptionContext::new(key.id.clone());

        let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
        let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();

        assert_eq!(plaintext, decrypted.as_slice());
    }

    #[tokio::test]
    async fn test_chacha20_with_aad() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::ChaCha20Poly1305)
            .await
            .unwrap();
        let encryptor = ChaCha20Encryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = b"Sensitive data";
        let context = EncryptionContext::new(key.id.clone())
            .with_additional_data(b"user_id:12345".to_vec());

        let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
        let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();

        assert_eq!(plaintext, decrypted.as_slice());
    }

    #[tokio::test]
    async fn test_key_rotation() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let mut encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let old_key_id = encryptor.key.id.clone();

        // Rotate key
        encryptor.rotate_key().await.unwrap();

        let new_key_id = encryptor.key.id.clone();
        assert_ne!(old_key_id, new_key_id);
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_column() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let value = Value::String("sensitive data".to_string());
        let context = EncryptionContext::new(key.id.clone());

        let encrypted = encrypt_column(&value, &encryptor, &context).await.unwrap();
        let decrypted = decrypt_column(&encrypted, &encryptor, &context)
            .await
            .unwrap();

        match decrypted {
            Value::String(s) => assert_eq!(s, "sensitive data"),
            _ => panic!("Expected String value"),
        }
    }

    #[tokio::test]
    async fn test_envelope_encryption() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = vec![0u8; 1024]; // 1 KB
        let encrypted = envelope_encrypt(&encryptor, &plaintext, &key.id)
            .await
            .unwrap();
        let decrypted = envelope_decrypt(&encryptor, &encrypted).await.unwrap();

        assert_eq!(plaintext, decrypted);
    }

    #[tokio::test]
    async fn test_various_data_sizes() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        for size in [0, 1, 16, 100, 1024, 10240] {
            let plaintext = vec![0xAB; size];
            let context = EncryptionContext::new(key.id.clone());

            let ciphertext = encryptor.encrypt(&plaintext, &context).await.unwrap();
            let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();

            assert_eq!(plaintext, decrypted, "Failed for size {}", size);
        }
    }

    #[tokio::test]
    async fn test_nonce_uniqueness() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = b"Same plaintext";
        let context = EncryptionContext::new(key.id.clone());

        // Encrypt same plaintext twice
        let ciphertext1 = encryptor.encrypt(plaintext, &context).await.unwrap();
        let ciphertext2 = encryptor.encrypt(plaintext, &context).await.unwrap();

        // Ciphertexts should be different (due to different nonces)
        assert_ne!(ciphertext1, ciphertext2);

        // But both should decrypt to same plaintext
        let decrypted1 = encryptor.decrypt(&ciphertext1, &context).await.unwrap();
        let decrypted2 = encryptor.decrypt(&ciphertext2, &context).await.unwrap();
        assert_eq!(decrypted1, decrypted2);
        assert_eq!(plaintext, decrypted1.as_slice());
    }

    #[tokio::test]
    async fn test_short_ciphertext_fails() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let context = EncryptionContext::new(key.id.clone());
        let short_ciphertext = vec![0u8; 10]; // Too short

        let result = encryptor.decrypt(&short_ciphertext, &context).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_invalid_nonce_size() {
        let key_manager = create_test_key_manager().await;
        let key = key_manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();
        let encryptor = AesGcmEncryptor::new(key.clone(), key_manager).unwrap();

        let plaintext = b"Test data";
        let context = EncryptionContext::new(key.id.clone())
            .with_nonce(vec![0u8; 8]); // Wrong size (should be 12)

        let result = encryptor.encrypt(plaintext, &context).await;
        assert!(result.is_err());
    }
}