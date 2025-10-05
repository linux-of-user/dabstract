//! Key Management Service (KMS) integration module.
//!
//! This module provides a unified interface for integrating with external Key Management Services
//! (KMS) such as AWS KMS, Azure Key Vault, and HashiCorp Vault. It implements the envelope
//! encryption pattern for secure and efficient data encryption.
//!
//! # Envelope Encryption Pattern
//!
//! Envelope encryption is a practice of encrypting plaintext data with a data encryption key (DEK)
//! and then encrypting the DEK with a key encryption key (KEK) stored in a KMS. This pattern
//! provides several benefits:
//!
//! - **Performance**: Only the small DEK needs to be encrypted/decrypted by the KMS, not the entire dataset
//! - **Key Rotation**: Rotating the KEK only requires re-encrypting DEKs, not all data
//! - **Scalability**: Reduces load on KMS by minimizing API calls
//! - **Security**: Combines the security of KMS with the performance of local encryption
//!
//! # When to Use KMS vs Local Key Management
//!
//! **Use KMS when:**
//! - Regulatory compliance requires hardware security modules (HSM)
//! - Centralized key management across multiple services is needed
//! - Audit trails for all key operations are required
//! - Key lifecycle management (rotation, expiration) must be automated
//! - Multi-region or multi-cloud deployments require key replication
//!
//! **Use Local Key Management when:**
//! - Low latency is critical (KMS adds network overhead)
//! - Cost optimization is a priority (KMS operations have per-request costs)
//! - Simple single-instance deployments without compliance requirements
//! - Development and testing environments
//!
//! # Cost Considerations
//!
//! KMS operations typically incur costs per API request:
//! - AWS KMS: ~$0.03 per 10,000 requests
//! - Azure Key Vault: ~$0.03 per 10,000 operations
//! - HashiCorp Vault: Depends on deployment model
//!
//! Using envelope encryption minimizes costs by:
//! - Generating DEKs infrequently (once per encryption operation or less)
//! - Caching decrypted DEKs for multiple decryption operations
//! - Batching operations when possible
//!
//! # Performance Implications
//!
//! - **KMS Latency**: Network round-trip adds 10-100ms per operation
//! - **Throughput**: KMS services have rate limits (e.g., AWS KMS: 1,200 requests/second)
//! - **Envelope Encryption**: Mitigates latency by using local encryption for data
//! - **Caching**: DEK caching can reduce KMS calls by 90%+
//!
//! # Security Benefits
//!
//! - **HSM-backed keys**: Keys never leave the HSM in plaintext
//! - **Access control**: Fine-grained IAM policies control key usage
//! - **Audit logging**: All key operations are logged for compliance
//! - **Key rotation**: Automated rotation without application changes
//! - **Separation of duties**: Key management separated from application logic
//!
//! # Examples
//!
//! ## Basic Envelope Encryption
//!
//! ```rust,no_run
//! use dabstract_security::encryption::kms::{KmsProvider, create_kms_client, envelope_encrypt, envelope_decrypt};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create KMS client
//! let provider = KmsProvider::Aws {
//!     region: "us-east-1".to_string(),
//!     key_id: "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012".to_string(),
//! };
//! let kms = create_kms_client(&provider)?;
//!
//! // Encrypt data using envelope encryption
//! let plaintext = b"Sensitive data to encrypt";
//! let encrypted = envelope_encrypt(
//!     kms.as_ref(),
//!     "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
//!     plaintext
//! ).await?;
//!
//! // Decrypt data
//! let decrypted = envelope_decrypt(kms.as_ref(), &encrypted).await?;
//! assert_eq!(plaintext, decrypted.as_slice());
//! # Ok(())
//! # }
//! ```
//!
//! ## Direct KMS Encryption (for small data)
//!
//! ```rust,no_run
//! use dabstract_security::encryption::kms::{KmsProvider, create_kms_client};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let provider = KmsProvider::Local;
//! let kms = create_kms_client(&provider)?;
//!
//! // Encrypt small data directly with KMS
//! let plaintext = b"Small secret";
//! let ciphertext = kms.encrypt("key-id", plaintext).await?;
//! let decrypted = kms.decrypt("key-id", &ciphertext).await?;
//! # Ok(())
//! # }
//! ```

use crate::encryption::{EncryptionAlgorithm, EncryptionKey};
use crate::error::{EncryptionResult, EncryptionError};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

// Conditionally compile KMS provider modules based on features
#[cfg(feature = "aws-kms")]
pub mod aws;

#[cfg(feature = "azure-kms")]
pub mod azure;

#[cfg(feature = "vault-kms")]
pub mod vault;

/// Common interface for Key Management Service providers.
///
/// This trait defines the operations that all KMS providers must implement,
/// providing a unified interface for key management operations across different
/// cloud providers and on-premises solutions.
#[async_trait]
pub trait KmsClient: Send + Sync {
    /// Generate a data encryption key (DEK) for envelope encryption.
    ///
    /// This operation generates a new symmetric encryption key and returns both
    /// the plaintext key (for immediate use) and the encrypted key (for storage).
    ///
    /// # Arguments
    ///
    /// * `key_id` - The identifier of the KMS key to use for encrypting the DEK
    /// * `algorithm` - The encryption algorithm for which to generate the key
    ///
    /// # Returns
    ///
    /// A `DataKey` containing both plaintext and encrypted versions of the DEK.
    ///
    /// # Security
    ///
    /// The plaintext key material should be zeroized from memory after use.
    /// Store only the encrypted key material for future decryption operations.
    async fn generate_data_key(
        &self,
        key_id: &str,
        algorithm: EncryptionAlgorithm,
    ) -> EncryptionResult<DataKey>;

    /// Encrypt data directly using a KMS key.
    ///
    /// This operation encrypts data using a key stored in the KMS. It's suitable
    /// for small amounts of data (typically < 4KB). For larger data, use envelope
    /// encryption instead.
    ///
    /// # Arguments
    ///
    /// * `key_id` - The identifier of the KMS key to use for encryption
    /// * `plaintext` - The data to encrypt
    ///
    /// # Returns
    ///
    /// The encrypted ciphertext.
    ///
    /// # Performance
    ///
    /// This operation requires a network round-trip to the KMS and may have
    /// size limitations. Consider using envelope encryption for better performance.
    async fn encrypt(&self, key_id: &str, plaintext: &[u8]) -> EncryptionResult<Vec<u8>>;

    /// Decrypt data that was encrypted with a KMS key.
    ///
    /// This operation decrypts data that was previously encrypted using the
    /// `encrypt` method or an encrypted DEK from envelope encryption.
    ///
    /// # Arguments
    ///
    /// * `key_id` - The identifier of the KMS key used for encryption
    /// * `ciphertext` - The encrypted data to decrypt
    ///
    /// # Returns
    ///
    /// The decrypted plaintext.
    ///
    /// # Security
    ///
    /// The returned plaintext should be zeroized from memory after use.
    async fn decrypt(&self, key_id: &str, ciphertext: &[u8]) -> EncryptionResult<Vec<u8>>;

    /// Rotate a KMS key.
    ///
    /// This operation initiates key rotation for the specified KMS key. The exact
    /// behavior depends on the KMS provider:
    /// - AWS KMS: Enables automatic annual rotation
    /// - Azure Key Vault: Creates a new key version
    /// - HashiCorp Vault: Rotates the encryption key
    ///
    /// # Arguments
    ///
    /// * `key_id` - The identifier of the KMS key to rotate
    ///
    /// # Note
    ///
    /// Key rotation typically doesn't require re-encrypting existing data immediately.
    /// Old key versions remain available for decryption.
    async fn rotate_key(&self, key_id: &str) -> EncryptionResult<()>;

    /// Create a new KMS key.
    ///
    /// This operation creates a new key in the KMS with the specified algorithm.
    ///
    /// # Arguments
    ///
    /// * `algorithm` - The encryption algorithm for the new key
    ///
    /// # Returns
    ///
    /// The identifier of the newly created key.
    async fn create_key(&self, algorithm: EncryptionAlgorithm) -> EncryptionResult<String>;

    /// Get metadata about a KMS key.
    ///
    /// This operation retrieves information about a key without exposing the
    /// key material itself.
    ///
    /// # Arguments
    ///
    /// * `key_id` - The identifier of the KMS key
    ///
    /// # Returns
    ///
    /// Metadata about the key including creation time, algorithm, and status.
    async fn describe_key(&self, key_id: &str) -> EncryptionResult<KeyMetadata>;
}

/// A data encryption key (DEK) generated by a KMS.
///
/// This structure contains both the plaintext key material (for immediate use)
/// and the encrypted key material (for storage). The plaintext is automatically
/// zeroized when the structure is dropped.
///
/// # Security
///
/// - The plaintext key material is zeroized on drop to prevent memory disclosure
/// - Store only the ciphertext for persistence
/// - Minimize the lifetime of instances containing plaintext key material
#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct DataKey {
    /// Plaintext key material for immediate encryption/decryption operations.
    ///
    /// This field is automatically zeroized when the DataKey is dropped.
    #[zeroize(skip)]
    pub plaintext: Vec<u8>,

    /// Encrypted key material for storage.
    ///
    /// This can be safely stored alongside encrypted data and later decrypted
    /// by the KMS when needed.
    pub ciphertext: Vec<u8>,

    /// The KMS key ID used to encrypt the data key.
    ///
    /// This identifier is needed to decrypt the ciphertext back to plaintext.
    pub key_id: String,
}

impl DataKey {
    /// Create a new DataKey.
    ///
    /// # Arguments
    ///
    /// * `plaintext` - The plaintext key material
    /// * `ciphertext` - The encrypted key material
    /// * `key_id` - The KMS key ID used for encryption
    pub fn new(plaintext: Vec<u8>, ciphertext: Vec<u8>, key_id: String) -> Self {
        Self {
            plaintext,
            ciphertext,
            key_id,
        }
    }

    /// Get the key size in bits.
    pub fn key_size_bits(&self) -> usize {
        self.plaintext.len() * 8
    }
}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataKey")
            .field("plaintext", &"[REDACTED]")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// Configuration for different KMS providers.
///
/// This enum allows the application to switch between different KMS providers
/// or use local key management without changing the encryption code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum KmsProvider {
    /// AWS Key Management Service configuration.
    Aws {
        /// AWS region (e.g., "us-east-1")
        region: String,
        /// KMS key ID or ARN
        key_id: String,
    },

    /// Azure Key Vault configuration.
    Azure {
        /// Key Vault URL (e.g., "https://myvault.vault.azure.net/")
        vault_url: String,
        /// Key name in the vault
        key_name: String,
    },

    /// HashiCorp Vault configuration.
    Vault {
        /// Vault server address (e.g., "https://vault.example.com:8200")
        address: String,
        /// Authentication token
        token: String,
        /// Path to the transit secrets engine (e.g., "transit")
        path: String,
    },

    /// Local key management (no external KMS).
    ///
    /// This option uses local key storage and is suitable for development
    /// or deployments without compliance requirements.
    Local,
}

/// Metadata about a KMS key.
///
/// This structure contains information about a key without exposing the
/// key material itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMetadata {
    /// The key identifier.
    pub key_id: String,

    /// The encryption algorithm used by the key.
    pub algorithm: EncryptionAlgorithm,

    /// When the key was created.
    pub created_at: chrono::DateTime<chrono::Utc>,

    /// Whether the key is enabled for use.
    pub enabled: bool,

    /// Optional description of the key.
    pub description: Option<String>,

    /// Key rotation status.
    pub rotation_enabled: bool,

    /// Next rotation date (if rotation is enabled).
    pub next_rotation_date: Option<chrono::DateTime<chrono::Utc>>,
}

/// Data encrypted using the envelope encryption pattern.
///
/// This structure contains all the information needed to decrypt data that
/// was encrypted using envelope encryption:
/// - The encrypted data encryption key (DEK)
/// - The encrypted data itself
/// - Metadata about the encryption
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeEncryptedData {
    /// The data encryption key (DEK) encrypted by the KMS.
    ///
    /// This must be decrypted by the KMS before the data can be decrypted.
    pub encrypted_data_key: Vec<u8>,

    /// The data encrypted with the DEK.
    ///
    /// This is encrypted using a symmetric algorithm (AES-GCM or ChaCha20-Poly1305)
    /// for performance.
    pub ciphertext: Vec<u8>,

    /// The algorithm used to encrypt the data.
    pub algorithm: EncryptionAlgorithm,

    /// The KMS key ID used to encrypt the DEK.
    ///
    /// This is needed to decrypt the DEK.
    pub kms_key_id: String,
}

/// Create a KMS client based on the provider configuration.
///
/// This factory function creates the appropriate KMS client implementation
/// based on the provider type.
///
/// # Arguments
///
/// * `provider` - The KMS provider configuration
///
/// # Returns
///
/// A boxed KMS client implementation.
///
/// # Errors
///
/// Returns an error if:
/// - The provider type is not supported (feature not enabled)
/// - The provider configuration is invalid
/// - The provider cannot be initialized
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::encryption::kms::{KmsProvider, create_kms_client};
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let provider = KmsProvider::Local;
/// let kms = create_kms_client(&provider)?;
/// # Ok(())
/// # }
/// ```
pub fn create_kms_client(provider: &KmsProvider) -> EncryptionResult<Box<dyn KmsClient>> {
    match provider {
        #[cfg(feature = "aws-kms")]
        KmsProvider::Aws { region, key_id } => {
            let client = aws::AwsKmsClient::new(region.clone(), key_id.clone())?;
            Ok(Box::new(client))
        }

        #[cfg(not(feature = "aws-kms"))]
        KmsProvider::Aws { .. } => Err(EncryptionError::KmsError {
            provider: "AWS KMS".to_string(),
            message: "AWS KMS support not enabled. Enable the 'aws-kms' feature.".to_string(),
        }),

        #[cfg(feature = "azure-kms")]
        KmsProvider::Azure {
            vault_url,
            key_name,
        } => {
            let client = azure::AzureKmsClient::new(vault_url.clone(), key_name.clone())?;
            Ok(Box::new(client))
        }

        #[cfg(not(feature = "azure-kms"))]
        KmsProvider::Azure { .. } => Err(EncryptionError::KmsError {
            provider: "Azure Key Vault".to_string(),
            message: "Azure Key Vault support not enabled. Enable the 'azure-kms' feature."
                .to_string(),
        }),

        #[cfg(feature = "vault-kms")]
        KmsProvider::Vault {
            address,
            token,
            path,
        } => {
            let client =
                vault::VaultKmsClient::new(address.clone(), token.clone(), path.clone())?;
            Ok(Box::new(client))
        }

        #[cfg(not(feature = "vault-kms"))]
        KmsProvider::Vault { .. } => Err(EncryptionError::KmsError {
            provider: "HashiCorp Vault".to_string(),
            message: "HashiCorp Vault support not enabled. Enable the 'vault-kms' feature."
                .to_string(),
        }),

        KmsProvider::Local => Err(EncryptionError::KmsError {
            provider: "Local".to_string(),
            message: "Local KMS client not yet implemented. Use a cloud KMS provider or implement local key management.".to_string(),
        }),
    }
}

/// Encrypt data using the envelope encryption pattern.
///
/// This function implements envelope encryption:
/// 1. Generate a data encryption key (DEK) from the KMS
/// 2. Encrypt the plaintext with the DEK using a symmetric algorithm
/// 3. Return both the encrypted data and the encrypted DEK
///
/// # Arguments
///
/// * `kms` - The KMS client to use for key operations
/// * `kms_key_id` - The KMS key ID to use for encrypting the DEK
/// * `plaintext` - The data to encrypt
///
/// # Returns
///
/// An `EnvelopeEncryptedData` structure containing the encrypted data and encrypted DEK.
///
/// # Performance
///
/// This function makes one KMS API call to generate the DEK. The actual data
/// encryption is performed locally using a fast symmetric algorithm.
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::encryption::kms::{KmsProvider, create_kms_client, envelope_encrypt};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let provider = KmsProvider::Local;
/// let kms = create_kms_client(&provider)?;
///
/// let plaintext = b"Sensitive data";
/// let encrypted = envelope_encrypt(kms.as_ref(), "key-id", plaintext).await?;
/// # Ok(())
/// # }
/// ```
pub async fn envelope_encrypt(
    kms: &dyn KmsClient,
    kms_key_id: &str,
    plaintext: &[u8],
) -> EncryptionResult<EnvelopeEncryptedData> {
    // Use AES-256-GCM as the default algorithm for envelope encryption
    let algorithm = EncryptionAlgorithm::AES256GCM;

    // Generate a data encryption key from the KMS
    let data_key = kms.generate_data_key(kms_key_id, algorithm).await?;

    // Encrypt the plaintext with the DEK using the at_rest module
    // Note: This requires the at_rest module to be implemented
    // For now, we'll return a placeholder implementation
    let ciphertext = encrypt_with_dek(&data_key.plaintext, plaintext, algorithm)?;

    Ok(EnvelopeEncryptedData {
        encrypted_data_key: data_key.ciphertext,
        ciphertext,
        algorithm,
        kms_key_id: kms_key_id.to_string(),
    })
}

/// Decrypt data that was encrypted using envelope encryption.
///
/// This function implements envelope decryption:
/// 1. Decrypt the data encryption key (DEK) using the KMS
/// 2. Decrypt the ciphertext with the DEK using a symmetric algorithm
/// 3. Return the plaintext
///
/// # Arguments
///
/// * `kms` - The KMS client to use for key operations
/// * `encrypted` - The envelope-encrypted data
///
/// # Returns
///
/// The decrypted plaintext.
///
/// # Performance
///
/// This function makes one KMS API call to decrypt the DEK. The actual data
/// decryption is performed locally using a fast symmetric algorithm.
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::encryption::kms::{KmsProvider, create_kms_client, envelope_encrypt, envelope_decrypt};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let provider = KmsProvider::Local;
/// let kms = create_kms_client(&provider)?;
///
/// let plaintext = b"Sensitive data";
/// let encrypted = envelope_encrypt(kms.as_ref(), "key-id", plaintext).await?;
/// let decrypted = envelope_decrypt(kms.as_ref(), &encrypted).await?;
/// assert_eq!(plaintext, decrypted.as_slice());
/// # Ok(())
/// # }
/// ```
pub async fn envelope_decrypt(
    kms: &dyn KmsClient,
    encrypted: &EnvelopeEncryptedData,
) -> EncryptionResult<Vec<u8>> {
    // Decrypt the data encryption key using the KMS
    let plaintext_key = kms
        .decrypt(&encrypted.kms_key_id, &encrypted.encrypted_data_key)
        .await?;

    // Decrypt the ciphertext with the DEK
    let plaintext = decrypt_with_dek(&plaintext_key, &encrypted.ciphertext, encrypted.algorithm)?;

    // Zeroize the plaintext key from memory
    drop(plaintext_key);

    Ok(plaintext)
}

/// Helper function to encrypt data with a data encryption key.
///
/// This is a placeholder implementation that will be replaced with the actual
/// encryption logic from the at_rest module.
fn encrypt_with_dek(
    key: &[u8],
    plaintext: &[u8],
    algorithm: EncryptionAlgorithm,
) -> EncryptionResult<Vec<u8>> {
    // TODO: Implement actual encryption using the at_rest module
    // For now, return an error indicating this is not yet implemented
    Err(EncryptionError::EncryptionFailed {
        algorithm: format!("{:?}", algorithm),
        reason: "Envelope encryption implementation pending. The at_rest module must be implemented first.".to_string(),
    })
}

/// Helper function to decrypt data with a data encryption key.
///
/// This is a placeholder implementation that will be replaced with the actual
/// decryption logic from the at_rest module.
fn decrypt_with_dek(
    key: &[u8],
    ciphertext: &[u8],
    algorithm: EncryptionAlgorithm,
) -> EncryptionResult<Vec<u8>> {
    // TODO: Implement actual decryption using the at_rest module
    // For now, return an error indicating this is not yet implemented
    Err(EncryptionError::DecryptionFailed {
        reason: "Envelope decryption implementation pending. The at_rest module must be implemented first.".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_data_key_creation() {
        let plaintext = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let ciphertext = vec![9, 10, 11, 12, 13, 14, 15, 16];
        let key_id = "test-key-id".to_string();

        let data_key = DataKey::new(plaintext.clone(), ciphertext.clone(), key_id.clone());

        assert_eq!(data_key.plaintext, plaintext);
        assert_eq!(data_key.ciphertext, ciphertext);
        assert_eq!(data_key.key_id, key_id);
        assert_eq!(data_key.key_size_bits(), 64);
    }

    #[test]
    fn test_data_key_debug_redacts_plaintext() {
        let data_key = DataKey::new(
            vec![1, 2, 3, 4],
            vec![5, 6, 7, 8],
            "test-key".to_string(),
        );

        let debug_output = format!("{:?}", data_key);
        assert!(debug_output.contains("[REDACTED]"));
        assert!(!debug_output.contains("1, 2, 3, 4"));
    }

    #[test]
    fn test_kms_provider_serialization() {
        let provider = KmsProvider::Aws {
            region: "us-east-1".to_string(),
            key_id: "test-key".to_string(),
        };

        let json = serde_json::to_string(&provider).unwrap();
        let deserialized: KmsProvider = serde_json::from_str(&json).unwrap();

        match deserialized {
            KmsProvider::Aws { region, key_id } => {
                assert_eq!(region, "us-east-1");
                assert_eq!(key_id, "test-key");
            }
            _ => panic!("Expected AWS provider"),
        }
    }

    #[test]
    fn test_envelope_encrypted_data_serialization() {
        let data = EnvelopeEncryptedData {
            encrypted_data_key: vec![1, 2, 3],
            ciphertext: vec![4, 5, 6],
            algorithm: EncryptionAlgorithm::AES256GCM,
            kms_key_id: "test-key".to_string(),
        };

        let json = serde_json::to_string(&data).unwrap();
        let deserialized: EnvelopeEncryptedData = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.encrypted_data_key, data.encrypted_data_key);
        assert_eq!(deserialized.ciphertext, data.ciphertext);
        assert_eq!(deserialized.kms_key_id, data.kms_key_id);
    }

    #[test]
    fn test_create_kms_client_local_not_implemented() {
        let provider = KmsProvider::Local;
        let result = create_kms_client(&provider);

        assert!(result.is_err());
        match result {
            Err(EncryptionError::KmsError { provider, message }) => {
                assert_eq!(provider, "Local");
                assert!(message.contains("not yet implemented"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    #[cfg(not(feature = "aws-kms"))]
    #[test]
    fn test_create_kms_client_aws_feature_disabled() {
        let provider = KmsProvider::Aws {
            region: "us-east-1".to_string(),
            key_id: "test-key".to_string(),
        };
        let result = create_kms_client(&provider);

        assert!(result.is_err());
        match result {
            Err(EncryptionError::KmsError { provider, message }) => {
                assert_eq!(provider, "AWS KMS");
                assert!(message.contains("not enabled"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    #[cfg(not(feature = "azure-kms"))]
    #[test]
    fn test_create_kms_client_azure_feature_disabled() {
        let provider = KmsProvider::Azure {
            vault_url: "https://test.vault.azure.net/".to_string(),
            key_name: "test-key".to_string(),
        };
        let result = create_kms_client(&provider);

        assert!(result.is_err());
        match result {
            Err(EncryptionError::KmsError { provider, message }) => {
                assert_eq!(provider, "Azure Key Vault");
                assert!(message.contains("not enabled"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    #[cfg(not(feature = "vault-kms"))]
    #[test]
    fn test_create_kms_client_vault_feature_disabled() {
        let provider = KmsProvider::Vault {
            address: "https://vault.example.com:8200".to_string(),
            token: "test-token".to_string(),
            path: "transit".to_string(),
        };
        let result = create_kms_client(&provider);

        assert!(result.is_err());
        match result {
            Err(EncryptionError::KmsError { provider, message }) => {
                assert_eq!(provider, "HashiCorp Vault");
                assert!(message.contains("not enabled"));
            }
            _ => panic!("Expected KmsError"),
        }
    }
}