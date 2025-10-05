//! Azure Key Vault KMS integration (scaffold/placeholder)
//!
//! This module provides integration with Azure Key Vault for key management operations.
//! Currently, this is a scaffold implementation that returns errors indicating the Azure SDK
//! integration is pending. Full implementation will be added once the Azure SDK dependencies
//! are integrated.
//!
//! # Azure Key Vault Features
//!
//! Azure Key Vault provides:
//! - Centralized key management
//! - HSM-backed keys for enhanced security
//! - Key versioning and rotation
//! - Managed identities for authentication
//! - Cryptographic operations (encrypt, decrypt, wrap, unwrap)
//! - Audit logging through Azure Monitor
//! - Compliance certifications (FIPS 140-2, PCI-DSS, etc.)
//!
//! # Expected API Operations
//!
//! When fully implemented, this module will use the following Azure Key Vault operations:
//!
//! - **CreateKey**: Create a new key in the vault
//! - **GetKey**: Retrieve key metadata and public key
//! - **Encrypt**: Encrypt data using a vault key
//! - **Decrypt**: Decrypt data using a vault key
//! - **WrapKey**: Wrap (encrypt) a symmetric key
//! - **UnwrapKey**: Unwrap (decrypt) a symmetric key
//! - **Sign**: Create a digital signature
//! - **Verify**: Verify a digital signature
//! - **RotateKey**: Rotate a key to a new version
//!
//! # Authentication
//!
//! Azure Key Vault supports multiple authentication methods:
//! - Managed Identity (recommended for Azure resources)
//! - Service Principal (client ID and secret)
//! - Azure CLI credentials (for development)
//! - Certificate-based authentication
//!
//! # Example Usage (Future)
//!
//! ```rust,ignore
//! use dabstract_security::encryption::kms::{AzureKmsClient, KmsClient};
//! use dabstract_security::encryption::EncryptionAlgorithm;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Create Azure KMS client
//!     let client = AzureKmsClient::new(
//!         "https://my-vault.vault.azure.net".to_string(),
//!         "my-key".to_string(),
//!     ).await?;
//!
//!     // Generate a data encryption key
//!     let data_key = client.generate_data_key(
//!         "my-key",
//!         EncryptionAlgorithm::AES256GCM,
//!     ).await?;
//!
//!     // Use the plaintext key for encryption
//!     // Store the encrypted key with the data
//!
//!     Ok(())
//! }
//! ```

use crate::encryption::{EncryptionAlgorithm, EncryptionKey};
use crate::error::{EncryptionError, EncryptionResult};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::HashMap;

use super::{DataKey, KeyMetadata, KmsClient};

/// Azure Key Vault KMS client (scaffold implementation)
///
/// This structure will integrate with Azure Key Vault for key management operations.
/// Currently returns errors indicating the implementation is pending.
///
/// # Fields
///
/// - `vault_url`: The URL of the Azure Key Vault (e.g., "https://my-vault.vault.azure.net")
/// - `key_name`: The name of the key in the vault
/// - `client`: Azure Key Vault client (placeholder for future implementation)
///
/// # Future Implementation
///
/// Will use the `azure_security_keyvault` crate to interact with Azure Key Vault:
/// - `azure_identity` for authentication (managed identity, service principal)
/// - `azure_security_keyvault_keys` for key operations
/// - Support for both standard and HSM-backed keys
#[derive(Debug, Clone)]
pub struct AzureKmsClient {
    /// Azure Key Vault URL
    ///
    /// Format: `https://{vault-name}.vault.azure.net`
    pub vault_url: String,

    /// Key name in the vault
    ///
    /// This is the name of the key used for cryptographic operations.
    /// Azure Key Vault supports key versioning, so multiple versions of
    /// the same key name can exist.
    pub key_name: String,

    /// Azure Key Vault client (placeholder)
    ///
    /// In the full implementation, this will be:
    /// `azure_security_keyvault::KeyClient`
    ///
    /// The client handles authentication and communication with Azure Key Vault.
    #[allow(dead_code)]
    client: Option<()>, // Placeholder for azure_security_keyvault::KeyClient

    /// Additional configuration options
    config: AzureKmsConfig,
}

/// Configuration for Azure Key Vault KMS client
#[derive(Debug, Clone)]
pub struct AzureKmsConfig {
    /// Key type (RSA, EC, or oct for symmetric)
    pub key_type: AzureKeyType,

    /// Key size in bits (for RSA keys)
    pub key_size: Option<u32>,

    /// Curve name (for EC keys)
    pub curve_name: Option<String>,

    /// Whether to use HSM-backed keys
    pub hsm_protected: bool,

    /// Key operations allowed
    pub key_operations: Vec<AzureKeyOperation>,

    /// Authentication method
    pub auth_method: AzureAuthMethod,

    /// Tenant ID for Azure AD authentication
    pub tenant_id: Option<String>,

    /// Client ID for service principal authentication
    pub client_id: Option<String>,

    /// Client secret for service principal authentication
    pub client_secret: Option<String>,

    /// Request timeout in seconds
    pub timeout_seconds: u64,
}

/// Azure Key Vault key types
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AzureKeyType {
    /// RSA key (asymmetric)
    RSA,
    /// Elliptic Curve key (asymmetric)
    EC,
    /// Octet sequence (symmetric)
    Oct,
}

/// Azure Key Vault key operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AzureKeyOperation {
    /// Encrypt operation
    Encrypt,
    /// Decrypt operation
    Decrypt,
    /// Sign operation
    Sign,
    /// Verify operation
    Verify,
    /// Wrap key operation
    WrapKey,
    /// Unwrap key operation
    UnwrapKey,
}

/// Azure authentication methods
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AzureAuthMethod {
    /// Managed Identity (recommended for Azure resources)
    ManagedIdentity,
    /// Service Principal (client ID and secret)
    ServicePrincipal,
    /// Azure CLI credentials (for development)
    AzureCli,
    /// Certificate-based authentication
    Certificate,
}

impl Default for AzureKmsConfig {
    fn default() -> Self {
        Self {
            key_type: AzureKeyType::RSA,
            key_size: Some(2048),
            curve_name: None,
            hsm_protected: false,
            key_operations: vec![
                AzureKeyOperation::Encrypt,
                AzureKeyOperation::Decrypt,
                AzureKeyOperation::WrapKey,
                AzureKeyOperation::UnwrapKey,
            ],
            auth_method: AzureAuthMethod::ManagedIdentity,
            tenant_id: None,
            client_id: None,
            client_secret: None,
            timeout_seconds: 30,
        }
    }
}

impl AzureKmsClient {
    /// Create a new Azure KMS client (scaffold)
    ///
    /// # Arguments
    ///
    /// * `vault_url` - Azure Key Vault URL (e.g., "https://my-vault.vault.azure.net")
    /// * `key_name` - Name of the key in the vault
    ///
    /// # Returns
    ///
    /// Currently returns an error indicating Azure SDK integration is pending.
    ///
    /// # Future Implementation
    ///
    /// Will create an authenticated client using:
    /// ```rust,ignore
    /// use azure_identity::DefaultAzureCredential;
    /// use azure_security_keyvault_keys::KeyClient;
    ///
    /// let credential = DefaultAzureCredential::default();
    /// let client = KeyClient::new(&vault_url, credential)?;
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `EncryptionError::KmsError` indicating implementation is pending.
    pub async fn new(vault_url: String, key_name: String) -> EncryptionResult<Self> {
        Self::with_config(vault_url, key_name, AzureKmsConfig::default()).await
    }

    /// Create a new Azure KMS client with custom configuration (scaffold)
    ///
    /// # Arguments
    ///
    /// * `vault_url` - Azure Key Vault URL
    /// * `key_name` - Name of the key in the vault
    /// * `config` - Azure KMS configuration
    ///
    /// # Returns
    ///
    /// Currently returns an error indicating Azure SDK integration is pending.
    ///
    /// # Errors
    ///
    /// Returns `EncryptionError::KmsError` indicating implementation is pending.
    pub async fn with_config(
        vault_url: String,
        key_name: String,
        config: AzureKmsConfig,
    ) -> EncryptionResult<Self> {
        // TODO: Implement Azure SDK integration
        // This will involve:
        // 1. Creating Azure credentials based on auth_method
        // 2. Initializing KeyClient with vault_url and credentials
        // 3. Validating connectivity to the vault
        // 4. Verifying the key exists or creating it

        Err(EncryptionError::KmsError {
            provider: "Azure".to_string(),
            message: "Azure Key Vault integration is not yet implemented. \
                     Full implementation requires azure_security_keyvault crate integration."
                .to_string(),
        })
    }

    /// Create a new Azure KMS client with managed identity authentication (scaffold)
    ///
    /// This is the recommended authentication method for Azure resources.
    ///
    /// # Arguments
    ///
    /// * `vault_url` - Azure Key Vault URL
    /// * `key_name` - Name of the key in the vault
    ///
    /// # Future Implementation
    ///
    /// Will use Azure Managed Identity for authentication:
    /// ```rust,ignore
    /// use azure_identity::ManagedIdentityCredential;
    /// let credential = ManagedIdentityCredential::default();
    /// ```
    pub async fn with_managed_identity(
        vault_url: String,
        key_name: String,
    ) -> EncryptionResult<Self> {
        let mut config = AzureKmsConfig::default();
        config.auth_method = AzureAuthMethod::ManagedIdentity;
        Self::with_config(vault_url, key_name, config).await
    }

    /// Create a new Azure KMS client with service principal authentication (scaffold)
    ///
    /// # Arguments
    ///
    /// * `vault_url` - Azure Key Vault URL
    /// * `key_name` - Name of the key in the vault
    /// * `tenant_id` - Azure AD tenant ID
    /// * `client_id` - Service principal client ID
    /// * `client_secret` - Service principal client secret
    ///
    /// # Future Implementation
    ///
    /// Will use service principal credentials:
    /// ```rust,ignore
    /// use azure_identity::ClientSecretCredential;
    /// let credential = ClientSecretCredential::new(tenant_id, client_id, client_secret);
    /// ```
    pub async fn with_service_principal(
        vault_url: String,
        key_name: String,
        tenant_id: String,
        client_id: String,
        client_secret: String,
    ) -> EncryptionResult<Self> {
        let mut config = AzureKmsConfig::default();
        config.auth_method = AzureAuthMethod::ServicePrincipal;
        config.tenant_id = Some(tenant_id);
        config.client_id = Some(client_id);
        config.client_secret = Some(client_secret);
        Self::with_config(vault_url, key_name, config).await
    }

    /// Get the vault URL
    pub fn vault_url(&self) -> &str {
        &self.vault_url
    }

    /// Get the key name
    pub fn key_name(&self) -> &str {
        &self.key_name
    }

    /// Get the configuration
    pub fn config(&self) -> &AzureKmsConfig {
        &self.config
    }
}

#[async_trait]
impl KmsClient for AzureKmsClient {
    /// Generate a data encryption key (scaffold)
    ///
    /// # Expected Implementation
    ///
    /// Will perform the following operations:
    /// 1. Generate a random data encryption key (DEK) locally
    /// 2. Call Azure Key Vault's WrapKey operation to encrypt the DEK
    /// 3. Return both plaintext and encrypted DEK
    ///
    /// Azure Key Vault API call:
    /// ```rust,ignore
    /// let wrap_result = client.wrap_key(
    ///     &key_name,
    ///     KeyWrapAlgorithm::RsaOaep256,
    ///     &plaintext_key
    /// ).await?;
    /// ```
    ///
    /// # Arguments
    ///
    /// * `key_id` - Key identifier (key name or version)
    /// * `algorithm` - Encryption algorithm for the data key
    ///
    /// # Errors
    ///
    /// Currently returns `EncryptionError::KmsError` indicating implementation is pending.
    async fn generate_data_key(
        &self,
        key_id: &str,
        algorithm: EncryptionAlgorithm,
    ) -> EncryptionResult<DataKey> {
        // TODO: Implement data key generation
        // Steps:
        // 1. Generate random key material based on algorithm
        // 2. Use Azure Key Vault WrapKey operation to encrypt the key
        // 3. Return DataKey with plaintext and encrypted key material

        Err(EncryptionError::KmsError {
            provider: "Azure".to_string(),
            message: format!(
                "Azure Key Vault generate_data_key not yet implemented. \
                 Would generate data key for key_id: {}, algorithm: {:?}",
                key_id, algorithm
            ),
        })
    }

    /// Encrypt data using Azure Key Vault (scaffold)
    ///
    /// # Expected Implementation
    ///
    /// Will call Azure Key Vault's Encrypt operation:
    /// ```rust,ignore
    /// let encrypt_result = client.encrypt(
    ///     &key_name,
    ///     EncryptionAlgorithm::RsaOaep256,
    ///     plaintext
    /// ).await?;
    /// ```
    ///
    /// Supported algorithms:
    /// - RSA-OAEP
    /// - RSA-OAEP-256
    /// - RSA1_5 (legacy, not recommended)
    ///
    /// # Arguments
    ///
    /// * `key_id` - Key identifier
    /// * `plaintext` - Data to encrypt
    ///
    /// # Errors
    ///
    /// Currently returns `EncryptionError::KmsError` indicating implementation is pending.
    async fn encrypt(&self, key_id: &str, plaintext: &[u8]) -> EncryptionResult<Vec<u8>> {
        // TODO: Implement encryption
        // Use Azure Key Vault Encrypt operation

        Err(EncryptionError::KmsError {
            provider: "Azure".to_string(),
            message: format!(
                "Azure Key Vault encrypt not yet implemented. \
                 Would encrypt {} bytes with key_id: {}",
                plaintext.len(),
                key_id
            ),
        })
    }

    /// Decrypt data using Azure Key Vault (scaffold)
    ///
    /// # Expected Implementation
    ///
    /// Will call Azure Key Vault's Decrypt operation:
    /// ```rust,ignore
    /// let decrypt_result = client.decrypt(
    ///     &key_name,
    ///     EncryptionAlgorithm::RsaOaep256,
    ///     ciphertext
    /// ).await?;
    /// ```
    ///
    /// # Arguments
    ///
    /// * `key_id` - Key identifier
    /// * `ciphertext` - Data to decrypt
    ///
    /// # Errors
    ///
    /// Currently returns `EncryptionError::KmsError` indicating implementation is pending.
    async fn decrypt(&self, key_id: &str, ciphertext: &[u8]) -> EncryptionResult<Vec<u8>> {
        // TODO: Implement decryption
        // Use Azure Key Vault Decrypt operation

        Err(EncryptionError::KmsError {
            provider: "Azure".to_string(),
            message: format!(
                "Azure Key Vault decrypt not yet implemented. \
                 Would decrypt {} bytes with key_id: {}",
                ciphertext.len(),
                key_id
            ),
        })
    }

    /// Rotate a key in Azure Key Vault (scaffold)
    ///
    /// # Expected Implementation
    ///
    /// Azure Key Vault supports key versioning. Rotation creates a new version:
    /// ```rust,ignore
    /// let new_key = client.create_key(
    ///     &key_name,
    ///     KeyType::Rsa,
    ///     Some(CreateKeyOptions::new().key_size(2048))
    /// ).await?;
    /// ```
    ///
    /// The new version becomes the default for operations, but old versions
    /// remain available for decrypting existing data.
    ///
    /// # Arguments
    ///
    /// * `key_id` - Key identifier
    ///
    /// # Errors
    ///
    /// Currently returns `EncryptionError::KmsError` indicating implementation is pending.
    async fn rotate_key(&self, key_id: &str) -> EncryptionResult<()> {
        // TODO: Implement key rotation
        // Create a new version of the key in Azure Key Vault

        Err(EncryptionError::KmsError {
            provider: "Azure".to_string(),
            message: format!(
                "Azure Key Vault rotate_key not yet implemented. \
                 Would rotate key: {}",
                key_id
            ),
        })
    }

    /// Create a new key in Azure Key Vault (scaffold)
    ///
    /// # Expected Implementation
    ///
    /// Will create a new key in the vault:
    /// ```rust,ignore
    /// let create_options = CreateKeyOptions::new()
    ///     .key_size(2048)
    ///     .key_operations(vec![KeyOperation::Encrypt, KeyOperation::Decrypt])
    ///     .enabled(true);
    ///
    /// let key = client.create_key(
    ///     &key_name,
    ///     KeyType::Rsa,
    ///     Some(create_options)
    /// ).await?;
    /// ```
    ///
    /// # Arguments
    ///
    /// * `algorithm` - Encryption algorithm (determines key type and size)
    ///
    /// # Errors
    ///
    /// Currently returns `EncryptionError::KmsError` indicating implementation is pending.
    async fn create_key(&self, algorithm: EncryptionAlgorithm) -> EncryptionResult<String> {
        // TODO: Implement key creation
        // Create a new key in Azure Key Vault based on algorithm

        Err(EncryptionError::KmsError {
            provider: "Azure".to_string(),
            message: format!(
                "Azure Key Vault create_key not yet implemented. \
                 Would create key with algorithm: {:?}",
                algorithm
            ),
        })
    }

    /// Get key metadata from Azure Key Vault (scaffold)
    ///
    /// # Expected Implementation
    ///
    /// Will retrieve key metadata:
    /// ```rust,ignore
    /// let key = client.get_key(&key_name, None).await?;
    /// let metadata = KeyMetadata {
    ///     key_id: key.id().to_string(),
    ///     algorithm: map_azure_key_type(key.key_type()),
    ///     created_at: key.properties().created_on(),
    ///     enabled: key.properties().enabled(),
    ///     // ... other fields
    /// };
    /// ```
    ///
    /// # Arguments
    ///
    /// * `key_id` - Key identifier
    ///
    /// # Errors
    ///
    /// Currently returns `EncryptionError::KmsError` indicating implementation is pending.
    async fn describe_key(&self, key_id: &str) -> EncryptionResult<KeyMetadata> {
        // TODO: Implement key metadata retrieval
        // Get key properties from Azure Key Vault

        Err(EncryptionError::KmsError {
            provider: "Azure".to_string(),
            message: format!(
                "Azure Key Vault describe_key not yet implemented. \
                 Would describe key: {}",
                key_id
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test Azure KMS client creation returns pending error
    #[tokio::test]
    async fn test_azure_kms_client_creation() {
        let result = AzureKmsClient::new(
            "https://test-vault.vault.azure.net".to_string(),
            "test-key".to_string(),
        )
        .await;

        assert!(result.is_err());
        match result.unwrap_err() {
            EncryptionError::KmsError { provider, message } => {
                assert_eq!(provider, "Azure");
                assert!(message.contains("not yet implemented"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    /// Test Azure KMS client with managed identity
    #[tokio::test]
    async fn test_azure_kms_with_managed_identity() {
        let result = AzureKmsClient::with_managed_identity(
            "https://test-vault.vault.azure.net".to_string(),
            "test-key".to_string(),
        )
        .await;

        assert!(result.is_err());
        match result.unwrap_err() {
            EncryptionError::KmsError { provider, .. } => {
                assert_eq!(provider, "Azure");
            }
            _ => panic!("Expected KmsError"),
        }
    }

    /// Test Azure KMS client with service principal
    #[tokio::test]
    async fn test_azure_kms_with_service_principal() {
        let result = AzureKmsClient::with_service_principal(
            "https://test-vault.vault.azure.net".to_string(),
            "test-key".to_string(),
            "tenant-id".to_string(),
            "client-id".to_string(),
            "client-secret".to_string(),
        )
        .await;

        assert!(result.is_err());
    }

    /// Test generate_data_key returns pending error
    #[tokio::test]
    async fn test_generate_data_key_not_implemented() {
        // Create a mock client (will fail, but we can test the structure)
        let client = AzureKmsClient {
            vault_url: "https://test-vault.vault.azure.net".to_string(),
            key_name: "test-key".to_string(),
            client: None,
            config: AzureKmsConfig::default(),
        };

        let result = client
            .generate_data_key("test-key", EncryptionAlgorithm::AES256GCM)
            .await;

        assert!(result.is_err());
        match result.unwrap_err() {
            EncryptionError::KmsError { provider, message } => {
                assert_eq!(provider, "Azure");
                assert!(message.contains("generate_data_key"));
                assert!(message.contains("not yet implemented"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    /// Test encrypt returns pending error
    #[tokio::test]
    async fn test_encrypt_not_implemented() {
        let client = AzureKmsClient {
            vault_url: "https://test-vault.vault.azure.net".to_string(),
            key_name: "test-key".to_string(),
            client: None,
            config: AzureKmsConfig::default(),
        };

        let plaintext = b"test data";
        let result = client.encrypt("test-key", plaintext).await;

        assert!(result.is_err());
        match result.unwrap_err() {
            EncryptionError::KmsError { provider, message } => {
                assert_eq!(provider, "Azure");
                assert!(message.contains("encrypt"));
                assert!(message.contains("not yet implemented"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    /// Test decrypt returns pending error
    #[tokio::test]
    async fn test_decrypt_not_implemented() {
        let client = AzureKmsClient {
            vault_url: "https://test-vault.vault.azure.net".to_string(),
            key_name: "test-key".to_string(),
            client: None,
            config: AzureKmsConfig::default(),
        };

        let ciphertext = b"encrypted data";
        let result = client.decrypt("test-key", ciphertext).await;

        assert!(result.is_err());
        match result.unwrap_err() {
            EncryptionError::KmsError { provider, message } => {
                assert_eq!(provider, "Azure");
                assert!(message.contains("decrypt"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    /// Test rotate_key returns pending error
    #[tokio::test]
    async fn test_rotate_key_not_implemented() {
        let client = AzureKmsClient {
            vault_url: "https://test-vault.vault.azure.net".to_string(),
            key_name: "test-key".to_string(),
            client: None,
            config: AzureKmsConfig::default(),
        };

        let result = client.rotate_key("test-key").await;

        assert!(result.is_err());
        match result.unwrap_err() {
            EncryptionError::KmsError { provider, message } => {
                assert_eq!(provider, "Azure");
                assert!(message.contains("rotate_key"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    /// Test create_key returns pending error
    #[tokio::test]
    async fn test_create_key_not_implemented() {
        let client = AzureKmsClient {
            vault_url: "https://test-vault.vault.azure.net".to_string(),
            key_name: "test-key".to_string(),
            client: None,
            config: AzureKmsConfig::default(),
        };

        let result = client.create_key(EncryptionAlgorithm::AES256GCM).await;

        assert!(result.is_err());
        match result.unwrap_err() {
            EncryptionError::KmsError { provider, message } => {
                assert_eq!(provider, "Azure");
                assert!(message.contains("create_key"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    /// Test describe_key returns pending error
    #[tokio::test]
    async fn test_describe_key_not_implemented() {
        let client = AzureKmsClient {
            vault_url: "https://test-vault.vault.azure.net".to_string(),
            key_name: "test-key".to_string(),
            client: None,
            config: AzureKmsConfig::default(),
        };

        let result = client.describe_key("test-key").await;

        assert!(result.is_err());
        match result.unwrap_err() {
            EncryptionError::KmsError { provider, message } => {
                assert_eq!(provider, "Azure");
                assert!(message.contains("describe_key"));
            }
            _ => panic!("Expected KmsError"),
        }
    }

    /// Test configuration defaults
    #[test]
    fn test_azure_kms_config_defaults() {
        let config = AzureKmsConfig::default();

        assert_eq!(config.key_type, AzureKeyType::RSA);
        assert_eq!(config.key_size, Some(2048));
        assert!(!config.hsm_protected);
        assert_eq!(config.auth_method, AzureAuthMethod::ManagedIdentity);
        assert_eq!(config.timeout_seconds, 30);
        assert!(config.key_operations.contains(&AzureKeyOperation::Encrypt));
        assert!(config.key_operations.contains(&AzureKeyOperation::Decrypt));
    }

    /// Test client accessors
    #[test]
    fn test_client_accessors() {
        let client = AzureKmsClient {
            vault_url: "https://test-vault.vault.azure.net".to_string(),
            key_name: "test-key".to_string(),
            client: None,
            config: AzureKmsConfig::default(),
        };

        assert_eq!(client.vault_url(), "https://test-vault.vault.azure.net");
        assert_eq!(client.key_name(), "test-key");
        assert_eq!(client.config().key_type, AzureKeyType::RSA);
    }

    /// Test key type enum
    #[test]
    fn test_azure_key_type() {
        assert_eq!(AzureKeyType::RSA, AzureKeyType::RSA);
        assert_ne!(AzureKeyType::RSA, AzureKeyType::EC);
        assert_ne!(AzureKeyType::EC, AzureKeyType::Oct);
    }

    /// Test key operation enum
    #[test]
    fn test_azure_key_operation() {
        assert_eq!(AzureKeyOperation::Encrypt, AzureKeyOperation::Encrypt);
        assert_ne!(AzureKeyOperation::Encrypt, AzureKeyOperation::Decrypt);
    }

    /// Test auth method enum
    #[test]
    fn test_azure_auth_method() {
        assert_eq!(
            AzureAuthMethod::ManagedIdentity,
            AzureAuthMethod::ManagedIdentity
        );
        assert_ne!(
            AzureAuthMethod::ManagedIdentity,
            AzureAuthMethod::ServicePrincipal
        );
    }
}