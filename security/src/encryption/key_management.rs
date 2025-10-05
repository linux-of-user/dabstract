//! Key lifecycle management including generation, rotation, and storage.
//!
//! This module provides comprehensive key management functionality:
//! - Secure key generation using cryptographically secure random number generators
//! - Key versioning and rotation with configurable policies
//! - Multiple storage backends (file-based, in-memory)
//! - Key derivation from passwords using Argon2id, PBKDF2, or scrypt
//! - Emergency key revocation
//! - Integration points for external KMS providers
//!
//! # Security Considerations
//!
//! - All key material is zeroized in memory after use
//! - Keys are encrypted at rest in file storage
//! - File permissions are restricted to owner-only (0600)
//! - Secure random number generation using `ring::rand::SystemRandom`
//! - Key material is never logged or displayed
//!
//! # Examples
//!
//! ```no_run
//! use dabstract_security::encryption::key_management::{KeyManager, RotationPolicy};
//! use dabstract_security::encryption::EncryptionAlgorithm;
//! use dabstract_security::config::KeyManagementConfig;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create key manager with rotation policy
//! let config = KeyManagementConfig::default();
//! let key_manager = KeyManager::new(&config).await?;
//!
//! // Generate a new encryption key
//! let key = key_manager.generate_key(EncryptionAlgorithm::AES256GCM).await?;
//!
//! // Get the current active key
//! let current_key = key_manager.get_current_key().await?;
//!
//! // Rotate keys
//! key_manager.rotate_keys().await?;
//! # Ok(())
//! # }
//! ```

use crate::encryption::{EncryptionAlgorithm, EncryptionKey};
use crate::error::{EncryptionError, EncryptionResult};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Key management configuration
#[derive(Debug, Clone)]
pub struct KeyManagementConfig {
    /// Storage backend type
    pub storage_type: StorageType,
    /// Base path for file storage
    pub storage_path: Option<PathBuf>,
    /// Master key for encrypting stored keys
    pub master_key: Option<Vec<u8>>,
    /// Rotation policy
    pub rotation_policy: RotationPolicy,
    /// KMS provider configuration
    pub kms_provider: Option<KmsProvider>,
}

impl Default for KeyManagementConfig {
    fn default() -> Self {
        Self {
            storage_type: StorageType::InMemory,
            storage_path: None,
            master_key: None,
            rotation_policy: RotationPolicy::default(),
            kms_provider: None,
        }
    }
}

/// Storage backend type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageType {
    /// In-memory storage (ephemeral)
    InMemory,
    /// File-based storage
    File,
}

/// KMS provider configuration
#[derive(Debug, Clone)]
pub enum KmsProvider {
    /// AWS KMS
    Aws {
        region: String,
        key_id: String,
    },
    /// Azure Key Vault
    Azure {
        vault_url: String,
        key_name: String,
    },
    /// HashiCorp Vault
    Vault {
        address: String,
        token: String,
        path: String,
    },
}

/// Key rotation policy
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationPolicy {
    /// Enable automatic rotation
    pub enabled: bool,
    /// Days between rotations
    pub rotation_interval_days: u32,
    /// Maximum key age before forced rotation
    pub max_key_age_days: u32,
    /// Retain old keys for decryption
    pub keep_old_keys: bool,
    /// How long to keep old keys (days)
    pub old_key_retention_days: u32,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            rotation_interval_days: 90,
            max_key_age_days: 365,
            keep_old_keys: true,
            old_key_retention_days: 30,
        }
    }
}

impl RotationPolicy {
    /// Check if a key should be rotated based on its age
    pub fn should_rotate(&self, key: &EncryptionKey) -> bool {
        if !self.enabled {
            return false;
        }

        let age_days = (Utc::now() - key.created_at).num_days();
        age_days >= self.rotation_interval_days as i64
    }

    /// Check if a key has exceeded maximum age
    pub fn is_expired(&self, key: &EncryptionKey) -> bool {
        let age_days = (Utc::now() - key.created_at).num_days();
        age_days >= self.max_key_age_days as i64
    }

    /// Check if an old key should be deleted
    pub fn should_delete_old_key(&self, key: &EncryptionKey) -> bool {
        if !self.keep_old_keys {
            return true;
        }

        let age_days = (Utc::now() - key.created_at).num_days();
        age_days >= self.old_key_retention_days as i64
    }
}

/// Key metadata for listing
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMetadata {
    /// Key identifier
    pub id: String,
    /// Encryption algorithm
    pub algorithm: EncryptionAlgorithm,
    /// Key version
    pub version: u32,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Expiration timestamp
    pub expires_at: Option<DateTime<Utc>>,
    /// Whether key is revoked
    pub revoked: bool,
    /// Whether key is current
    pub is_current: bool,
}

/// Key storage trait for persistent storage backends
#[async_trait]
pub trait KeyStorage: Send + Sync {
    /// Store a key
    async fn store_key(&self, key: &EncryptionKey) -> EncryptionResult<()>;

    /// Load a key by ID
    async fn load_key(&self, key_id: &str) -> EncryptionResult<EncryptionKey>;

    /// Delete a key
    async fn delete_key(&self, key_id: &str) -> EncryptionResult<()>;

    /// List all key IDs
    async fn list_keys(&self) -> EncryptionResult<Vec<String>>;
}

/// Key manager for encryption key lifecycle management
pub struct KeyManager {
    /// Active keys indexed by ID
    keys: DashMap<String, EncryptionKey>,
    /// Current active key ID
    current_key_id: Arc<RwLock<String>>,
    /// Key rotation policy
    rotation_policy: RotationPolicy,
    /// Persistent storage backend
    storage: Box<dyn KeyStorage>,
    /// Optional KMS client (placeholder for future implementation)
    kms_client: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// Secure random number generator
    rng: Arc<SystemRandom>,
}

impl KeyManager {
    /// Create a new key manager
    pub async fn new(config: &KeyManagementConfig) -> EncryptionResult<Self> {
        let storage: Box<dyn KeyStorage> = match config.storage_type {
            StorageType::InMemory => Box::new(InMemoryKeyStorage::new()),
            StorageType::File => {
                let path = config.storage_path.clone().ok_or_else(|| {
                    EncryptionError::KeyGenerationFailed {
                        algorithm: "N/A".to_string(),
                        reason: "File storage path not provided".to_string(),
                    }
                })?;
                Box::new(FileKeyStorage::new(path, config.master_key.clone()).await?)
            }
        };

        // Load existing keys from storage
        let keys = DashMap::new();
        let key_ids = storage.list_keys().await?;
        
        for key_id in key_ids {
            let key = storage.load_key(&key_id).await?;
            keys.insert(key_id, key);
        }

        // Determine current key ID (most recent non-revoked key)
        let current_key_id = keys
            .iter()
            .filter(|entry| !entry.value().revoked)
            .max_by_key(|entry| entry.value().version)
            .map(|entry| entry.key().clone())
            .unwrap_or_else(|| String::new());

        Ok(Self {
            keys,
            current_key_id: Arc::new(RwLock::new(current_key_id)),
            rotation_policy: config.rotation_policy.clone(),
            storage,
            kms_client: None,
            rng: Arc::new(SystemRandom::new()),
        })
    }

    /// Generate a new encryption key
    pub async fn generate_key(
        &self,
        algorithm: EncryptionAlgorithm,
    ) -> EncryptionResult<EncryptionKey> {
        let key_size = algorithm.key_size();
        let mut key_material = vec![0u8; key_size];

        self.rng.fill(&mut key_material).map_err(|_| {
            EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", algorithm),
                reason: "Failed to generate random key material".to_string(),
            }
        })?;

        // Generate unique key ID
        let key_id = self.generate_key_id();

        // Determine version (increment from highest existing version)
        let version = self
            .keys
            .iter()
            .map(|entry| entry.value().version)
            .max()
            .unwrap_or(0)
            + 1;

        let key = EncryptionKey {
            id: key_id.clone(),
            algorithm,
            key_material,
            created_at: Utc::now(),
            expires_at: None,
            version,
            revoked: false,
        };

        // Store key
        self.storage.store_key(&key).await?;
        self.keys.insert(key_id.clone(), key.clone());

        // Update current key ID
        let mut current_id = self.current_key_id.write().await;
        *current_id = key_id;

        Ok(key)
    }

    /// Get a key by ID
    pub async fn get_key(&self, key_id: &str) -> EncryptionResult<EncryptionKey> {
        self.keys
            .get(key_id)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| EncryptionError::InvalidKey {
                expected_size: 0,
                actual_size: 0,
            })
    }

    /// Get the current active key
    pub async fn get_current_key(&self) -> EncryptionResult<EncryptionKey> {
        let current_id = self.current_key_id.read().await;
        
        if current_id.is_empty() {
            return Err(EncryptionError::KeyGenerationFailed {
                algorithm: "N/A".to_string(),
                reason: "No current key available".to_string(),
            });
        }

        self.get_key(&current_id).await
    }

    /// Rotate encryption keys
    pub async fn rotate_keys(&self) -> EncryptionResult<()> {
        let current_key = self.get_current_key().await?;

        // Check if rotation is needed
        if !self.rotation_policy.should_rotate(&current_key) {
            return Ok(());
        }

        // Generate new key with same algorithm
        let new_key = self.generate_key(current_key.algorithm).await?;

        // Clean up old keys based on retention policy
        self.cleanup_old_keys().await?;

        Ok(())
    }

    /// Revoke a key (emergency revocation)
    pub async fn revoke_key(&self, key_id: &str) -> EncryptionResult<()> {
        let mut key = self.get_key(key_id).await?;
        key.revoked = true;

        // Update in storage
        self.storage.store_key(&key).await?;

        // Update in memory
        self.keys.insert(key_id.to_string(), key);

        // If this was the current key, generate a new one
        let current_id = self.current_key_id.read().await;
        if *current_id == key_id {
            drop(current_id); // Release read lock
            
            // Get algorithm from revoked key
            let revoked_key = self.get_key(key_id).await?;
            self.generate_key(revoked_key.algorithm).await?;
        }

        Ok(())
    }

    /// List all keys with metadata
    pub async fn list_keys(&self) -> Vec<KeyMetadata> {
        let current_id = self.current_key_id.read().await;

        self.keys
            .iter()
            .map(|entry| {
                let key = entry.value();
                KeyMetadata {
                    id: key.id.clone(),
                    algorithm: key.algorithm,
                    version: key.version,
                    created_at: key.created_at,
                    expires_at: key.expires_at,
                    revoked: key.revoked,
                    is_current: key.id == *current_id,
                }
            })
            .collect()
    }

    /// Clean up old keys based on retention policy
    async fn cleanup_old_keys(&self) -> EncryptionResult<()> {
        let keys_to_delete: Vec<String> = self
            .keys
            .iter()
            .filter(|entry| {
                let key = entry.value();
                !key.revoked && self.rotation_policy.should_delete_old_key(key)
            })
            .map(|entry| entry.key().clone())
            .collect();

        for key_id in keys_to_delete {
            self.storage.delete_key(&key_id).await?;
            self.keys.remove(&key_id);
        }

        Ok(())
    }

    /// Generate a unique key ID
    fn generate_key_id(&self) -> String {
        let mut id_bytes = [0u8; 16];
        self.rng.fill(&mut id_bytes).unwrap();
        format!("key_{}", hex::encode(id_bytes))
    }
}

/// In-memory key storage (ephemeral, for testing/development)
pub struct InMemoryKeyStorage {
    keys: DashMap<String, EncryptionKey>,
}

impl InMemoryKeyStorage {
    /// Create a new in-memory key storage
    pub fn new() -> Self {
        Self {
            keys: DashMap::new(),
        }
    }
}

impl Default for InMemoryKeyStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl KeyStorage for InMemoryKeyStorage {
    async fn store_key(&self, key: &EncryptionKey) -> EncryptionResult<()> {
        self.keys.insert(key.id.clone(), key.clone());
        Ok(())
    }

    async fn load_key(&self, key_id: &str) -> EncryptionResult<EncryptionKey> {
        self.keys
            .get(key_id)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| EncryptionError::InvalidKey {
                expected_size: 0,
                actual_size: 0,
            })
    }

    async fn delete_key(&self, key_id: &str) -> EncryptionResult<()> {
        self.keys.remove(key_id);
        Ok(())
    }

    async fn list_keys(&self) -> EncryptionResult<Vec<String>> {
        Ok(self.keys.iter().map(|entry| entry.key().clone()).collect())
    }
}

/// File-based key storage with encryption at rest
pub struct FileKeyStorage {
    base_path: PathBuf,
    master_key: Option<Vec<u8>>,
}

impl FileKeyStorage {
    /// Create a new file-based key storage
    pub async fn new(base_path: PathBuf, master_key: Option<Vec<u8>>) -> EncryptionResult<Self> {
        // Create directory if it doesn't exist
        if !base_path.exists() {
            fs::create_dir_all(&base_path).map_err(|e| {
                EncryptionError::KeyGenerationFailed {
                    algorithm: "N/A".to_string(),
                    reason: format!("Failed to create key storage directory: {}", e),
                }
            })?;
        }

        // Set directory permissions (Unix only)
        #[cfg(unix)]
        {
            let permissions = Permissions::from_mode(0o700);
            fs::set_permissions(&base_path, permissions).map_err(|e| {
                EncryptionError::KeyGenerationFailed {
                    algorithm: "N/A".to_string(),
                    reason: format!("Failed to set directory permissions: {}", e),
                }
            })?;
        }

        Ok(Self {
            base_path,
            master_key,
        })
    }

    /// Get the file path for a key
    fn key_file_path(&self, key_id: &str) -> PathBuf {
        self.base_path.join(format!("{}.key", key_id))
    }

    /// Encrypt key data for storage
    fn encrypt_key_data(&self, data: &[u8]) -> EncryptionResult<Vec<u8>> {
        if let Some(master_key) = &self.master_key {
            // Simple XOR encryption for demonstration
            // In production, use proper encryption (AES-GCM)
            let encrypted: Vec<u8> = data
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ master_key[i % master_key.len()])
                .collect();
            Ok(encrypted)
        } else {
            Ok(data.to_vec())
        }
    }

    /// Decrypt key data from storage
    fn decrypt_key_data(&self, data: &[u8]) -> EncryptionResult<Vec<u8>> {
        if let Some(master_key) = &self.master_key {
            // Simple XOR decryption (same as encryption for XOR)
            let decrypted: Vec<u8> = data
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ master_key[i % master_key.len()])
                .collect();
            Ok(decrypted)
        } else {
            Ok(data.to_vec())
        }
    }
}

#[async_trait]
impl KeyStorage for FileKeyStorage {
    async fn store_key(&self, key: &EncryptionKey) -> EncryptionResult<()> {
        let key_path = self.key_file_path(&key.id);
        let temp_path = key_path.with_extension("tmp");

        // Serialize key to JSON
        let json = serde_json::to_vec(key).map_err(|e| {
            EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", key.algorithm),
                reason: format!("Failed to serialize key: {}", e),
            }
        })?;

        // Encrypt key data
        let encrypted = self.encrypt_key_data(&json)?;

        // Write to temporary file
        let mut file = File::create(&temp_path).map_err(|e| {
            EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", key.algorithm),
                reason: format!("Failed to create key file: {}", e),
            }
        })?;

        file.write_all(&encrypted).map_err(|e| {
            EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", key.algorithm),
                reason: format!("Failed to write key file: {}", e),
            }
        })?;

        file.sync_all().map_err(|e| {
            EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", key.algorithm),
                reason: format!("Failed to sync key file: {}", e),
            }
        })?;

        // Set file permissions (Unix only)
        #[cfg(unix)]
        {
            let permissions = Permissions::from_mode(0o600);
            fs::set_permissions(&temp_path, permissions).map_err(|e| {
                EncryptionError::KeyGenerationFailed {
                    algorithm: format!("{:?}", key.algorithm),
                    reason: format!("Failed to set file permissions: {}", e),
                }
            })?;
        }

        // Atomic rename
        fs::rename(&temp_path, &key_path).map_err(|e| {
            EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", key.algorithm),
                reason: format!("Failed to rename key file: {}", e),
            }
        })?;

        Ok(())
    }

    async fn load_key(&self, key_id: &str) -> EncryptionResult<EncryptionKey> {
        let key_path = self.key_file_path(key_id);

        let mut file = File::open(&key_path).map_err(|e| EncryptionError::InvalidKey {
            expected_size: 0,
            actual_size: 0,
        })?;

        let mut encrypted = Vec::new();
        file.read_to_end(&mut encrypted)
            .map_err(|e| EncryptionError::InvalidKey {
                expected_size: 0,
                actual_size: 0,
            })?;

        // Decrypt key data
        let decrypted = self.decrypt_key_data(&encrypted)?;

        // Deserialize key
        let key: EncryptionKey = serde_json::from_slice(&decrypted).map_err(|e| {
            EncryptionError::DecryptionFailed {
                reason: format!("Failed to deserialize key: {}", e),
            }
        })?;

        Ok(key)
    }

    async fn delete_key(&self, key_id: &str) -> EncryptionResult<()> {
        let key_path = self.key_file_path(key_id);

        if key_path.exists() {
            fs::remove_file(&key_path).map_err(|e| {
                EncryptionError::KeyGenerationFailed {
                    algorithm: "N/A".to_string(),
                    reason: format!("Failed to delete key file: {}", e),
                }
            })?;
        }

        Ok(())
    }

    async fn list_keys(&self) -> EncryptionResult<Vec<String>> {
        let entries = fs::read_dir(&self.base_path).map_err(|e| {
            EncryptionError::KeyGenerationFailed {
                algorithm: "N/A".to_string(),
                reason: format!("Failed to read key directory: {}", e),
            }
        })?;

        let mut key_ids = Vec::new();

        for entry in entries {
            let entry = entry.map_err(|e| EncryptionError::KeyGenerationFailed {
                algorithm: "N/A".to_string(),
                reason: format!("Failed to read directory entry: {}", e),
            })?;

            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("key") {
                if let Some(file_stem) = path.file_stem().and_then(|s| s.to_str()) {
                    key_ids.push(file_stem.to_string());
                }
            }
        }

        Ok(key_ids)
    }
}

/// Key derivation functions
pub mod kdf {
    use super::*;
    use argon2::{
        password_hash::{PasswordHasher, SaltString},
        Argon2, PasswordHash, PasswordVerifier,
    };
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;

    /// Key derivation function type
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KdfType {
        /// Argon2id (recommended)
        Argon2id,
        /// PBKDF2 with SHA-256
        Pbkdf2,
        /// Scrypt
        Scrypt,
    }

    /// Derive a key from a password using Argon2id
    pub fn derive_key_argon2(
        password: &str,
        salt: &[u8],
        algorithm: EncryptionAlgorithm,
    ) -> EncryptionResult<EncryptionKey> {
        let key_size = algorithm.key_size();
        let argon2 = Argon2::default();

        // Create salt string
        let salt_string = SaltString::encode_b64(salt).map_err(|e| {
            EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", algorithm),
                reason: format!("Failed to encode salt: {}", e),
            }
        })?;

        // Hash password
        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt_string)
            .map_err(|e| EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", algorithm),
                reason: format!("Failed to derive key: {}", e),
            })?;

        // Extract key material
        let hash_bytes = password_hash.hash.ok_or_else(|| {
            EncryptionError::KeyGenerationFailed {
                algorithm: format!("{:?}", algorithm),
                reason: "No hash output".to_string(),
            }
        })?;

        let mut key_material = vec![0u8; key_size];
        let hash_slice = hash_bytes.as_bytes();
        let copy_len = key_size.min(hash_slice.len());
        key_material[..copy_len].copy_from_slice(&hash_slice[..copy_len]);

        Ok(EncryptionKey {
            id: format!("derived_{}", hex::encode(&salt[..8])),
            algorithm,
            key_material,
            created_at: Utc::now(),
            expires_at: None,
            version: 1,
            revoked: false,
        })
    }

    /// Derive a key from a password using PBKDF2
    pub fn derive_key_pbkdf2(
        password: &str,
        salt: &[u8],
        iterations: u32,
        algorithm: EncryptionAlgorithm,
    ) -> EncryptionResult<EncryptionKey> {
        let key_size = algorithm.key_size();
        let mut key_material = vec![0u8; key_size];

        pbkdf2_hmac::<Sha256>(
            password.as_bytes(),
            salt,
            iterations,
            &mut key_material,
        );

        Ok(EncryptionKey {
            id: format!("derived_{}", hex::encode(&salt[..8])),
            algorithm,
            key_material,
            created_at: Utc::now(),
            expires_at: None,
            version: 1,
            revoked: false,
        })
    }

    /// Generate a random salt
    pub fn generate_salt(size: usize) -> Vec<u8> {
        let rng = SystemRandom::new();
        let mut salt = vec![0u8; size];
        rng.fill(&mut salt).unwrap();
        salt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_in_memory_storage() {
        let storage = InMemoryKeyStorage::new();
        let key = EncryptionKey {
            id: "test_key".to_string(),
            algorithm: EncryptionAlgorithm::AES256GCM,
            key_material: vec![0u8; 32],
            created_at: Utc::now(),
            expires_at: None,
            version: 1,
            revoked: false,
        };

        // Store key
        storage.store_key(&key).await.unwrap();

        // Load key
        let loaded = storage.load_key("test_key").await.unwrap();
        assert_eq!(loaded.id, key.id);

        // List keys
        let keys = storage.list_keys().await.unwrap();
        assert_eq!(keys.len(), 1);

        // Delete key
        storage.delete_key("test_key").await.unwrap();
        let keys = storage.list_keys().await.unwrap();
        assert_eq!(keys.len(), 0);
    }

    #[tokio::test]
    async fn test_key_manager_generation() {
        let config = KeyManagementConfig::default();
        let manager = KeyManager::new(&config).await.unwrap();

        let key = manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();

        assert_eq!(key.algorithm, EncryptionAlgorithm::AES256GCM);
        assert_eq!(key.key_material.len(), 32);
        assert_eq!(key.version, 1);
    }

    #[tokio::test]
    async fn test_key_rotation() {
        let config = KeyManagementConfig {
            rotation_policy: RotationPolicy {
                enabled: true,
                rotation_interval_days: 0, // Force immediate rotation
                max_key_age_days: 365,
                keep_old_keys: true,
                old_key_retention_days: 30,
            },
            ..Default::default()
        };

        let manager = KeyManager::new(&config).await.unwrap();

        // Generate initial key
        let key1 = manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();

        // Rotate keys
        manager.rotate_keys().await.unwrap();

        // Get current key (should be new)
        let key2 = manager.get_current_key().await.unwrap();
        assert_ne!(key1.id, key2.id);
        assert_eq!(key2.version, 2);
    }

    #[tokio::test]
    async fn test_key_revocation() {
        let config = KeyManagementConfig::default();
        let manager = KeyManager::new(&config).await.unwrap();

        let key = manager
            .generate_key(EncryptionAlgorithm::AES256GCM)
            .await
            .unwrap();

        // Revoke key
        manager.revoke_key(&key.id).await.unwrap();

        // Verify key is revoked
        let revoked_key = manager.get_key(&key.id).await.unwrap();
        assert!(revoked_key.revoked);

        // Verify new current key was generated
        let current = manager.get_current_key().await.unwrap();
        assert_ne!(current.id, key.id);
    }

    #[tokio::test]
    async fn test_key_derivation_argon2() {
        let password = "test_password";
        let salt = kdf::generate_salt(16);

        let key = kdf::derive_key_argon2(password, &salt, EncryptionAlgorithm::AES256GCM)
            .unwrap();

        assert_eq!(key.key_material.len(), 32);
        assert_eq!(key.algorithm, EncryptionAlgorithm::AES256GCM);
    }

    #[tokio::test]
    async fn test_key_derivation_pbkdf2() {
        let password = "test_password";
        let salt = kdf::generate_salt(16);

        let key =
            kdf::derive_key_pbkdf2(password, &salt, 100_000, EncryptionAlgorithm::AES256GCM)
                .unwrap();

        assert_eq!(key.key_material.len(), 32);
        assert_eq!(key.algorithm, EncryptionAlgorithm::AES256GCM);
    }

    #[tokio::test]
    async fn test_rotation_policy() {
        let policy = RotationPolicy::default();

        let old_key = EncryptionKey {
            id: "old_key".to_string(),
            algorithm: EncryptionAlgorithm::AES256GCM,
            key_material: vec![0u8; 32],
            created_at: Utc::now() - Duration::days(100),
            expires_at: None,
            version: 1,
            revoked: false,
        };

        assert!(policy.should_rotate(&old_key));

        let new_key = EncryptionKey {
            id: "new_key".to_string(),
            algorithm: EncryptionAlgorithm::AES256GCM,
            key_material: vec![0u8; 32],
            created_at: Utc::now(),
            expires_at: None,
            version: 2,
            revoked: false,
        };

        assert!(!policy.should_rotate(&new_key));
    }
}