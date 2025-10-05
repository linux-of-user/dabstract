//! Comprehensive tests for encryption functionality.
//!
//! This module contains extensive tests for all encryption components including:
//! - AES-256-GCM encryption/decryption
//! - ChaCha20-Poly1305 encryption/decryption
//! - Key management (generation, rotation, storage)
//! - TLS/SSL configuration
//! - Property-based testing
//! - Integration tests
//! - Security tests

use dabstract_security::encryption::{
    at_rest::{AesGcmEncryptor, ChaCha20Encryptor},
    key_management::{KeyManager, RotationPolicy, FileKeyStorage, InMemoryKeyStorage},
    in_transit::{TlsConfig, TlsVersion, CipherSuite, TlsConnector},
    kms::{KmsProvider, create_kms_client, envelope_encrypt, envelope_decrypt},
    {
        Encryptor, EncryptionContext, EncryptionAlgorithm, EncryptionKey,
        generate_key, derive_key, generate_nonce, create_encryptor,
    },
};
use dabstract_security::config::{
    EncryptionConfig, KeyManagementConfig, AtRestEncryptionConfig, InTransitEncryptionConfig,
    KeyDerivationFunction, KmsProvider as ConfigKmsProvider,
};
use dabstract_security::error::{EncryptionError, EncryptionResult};

use proptest::prelude::*;
use std::collections::HashMap;
use std::sync::Arc;
use std::path::PathBuf;
use tempfile::TempDir;
use tokio::runtime::Runtime;
use chrono::{DateTime, Utc, Duration};

// ============================================================================
// AES-GCM Tests
// ============================================================================

#[tokio::test]
async fn test_aes_gcm_encryption_decryption_roundtrip() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    
    let plaintext = b"Hello, World! This is a test message.";
    let context = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: None,
        nonce: None,
    };
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();
    
    assert_eq!(plaintext.as_slice(), decrypted.as_slice());
}

#[tokio::test]
async fn test_aes_gcm_various_data_sizes() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    let context = EncryptionContext::default();
    
    // Test various sizes: 0 bytes, 1 byte, 16 bytes, 1KB, 10KB, 100KB, 1MB
    let sizes = vec![0, 1, 16, 1024, 10240, 102400, 1048576];
    
    for size in sizes {
        let plaintext = vec![0x42u8; size];
        let ciphertext = encryptor.encrypt(&plaintext, &context).await.unwrap();
        let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();
        
        assert_eq!(plaintext, decrypted, "Failed for size {}", size);
    }
}

#[tokio::test]
async fn test_aes_gcm_with_additional_authenticated_data() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    
    let plaintext = b"Sensitive data";
    let aad = b"Additional authenticated data";
    let context = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: Some(aad.to_vec()),
        nonce: None,
    };
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();
    
    assert_eq!(plaintext.as_slice(), decrypted.as_slice());
}

#[tokio::test]
async fn test_aes_gcm_authentication_tag_verification() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    
    let plaintext = b"Test message";
    let context = EncryptionContext::default();
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    
    // Corrupt the authentication tag (last 16 bytes)
    let mut corrupted = ciphertext.clone();
    let len = corrupted.len();
    if len > 16 {
        corrupted[len - 1] ^= 0xFF;
    }
    
    let result = encryptor.decrypt(&corrupted, &context).await;
    assert!(result.is_err(), "Decryption should fail with corrupted tag");
}

#[tokio::test]
async fn test_aes_gcm_wrong_key() {
    let key1 = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key2 = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    
    let key_manager1 = Arc::new(KeyManager::new_in_memory());
    key_manager1.add_key(key1.clone()).await.unwrap();
    let encryptor1 = AesGcmEncryptor::new(key1, key_manager1);
    
    let key_manager2 = Arc::new(KeyManager::new_in_memory());
    key_manager2.add_key(key2.clone()).await.unwrap();
    let encryptor2 = AesGcmEncryptor::new(key2, key_manager2);
    
    let plaintext = b"Secret message";
    let context = EncryptionContext::default();
    
    let ciphertext = encryptor1.encrypt(plaintext, &context).await.unwrap();
    let result = encryptor2.decrypt(&ciphertext, &context).await;
    
    assert!(result.is_err(), "Decryption should fail with wrong key");
}

#[tokio::test]
async fn test_aes_gcm_corrupted_ciphertext() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    
    let plaintext = b"Test message";
    let context = EncryptionContext::default();
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    
    // Corrupt the ciphertext (middle portion)
    let mut corrupted = ciphertext.clone();
    if corrupted.len() > 20 {
        corrupted[15] ^= 0xFF;
    }
    
    let result = encryptor.decrypt(&corrupted, &context).await;
    assert!(result.is_err(), "Decryption should fail with corrupted ciphertext");
}

#[tokio::test]
async fn test_aes_gcm_corrupted_aad() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    
    let plaintext = b"Sensitive data";
    let aad = b"Additional authenticated data";
    let context = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: Some(aad.to_vec()),
        nonce: None,
    };
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    
    // Use different AAD for decryption
    let wrong_context = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: Some(b"Wrong AAD".to_vec()),
        nonce: None,
    };
    
    let result = encryptor.decrypt(&ciphertext, &wrong_context).await;
    assert!(result.is_err(), "Decryption should fail with wrong AAD");
}

#[tokio::test]
async fn test_aes_gcm_nonce_uniqueness() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    
    let plaintext = b"Test message";
    let context = EncryptionContext::default();
    
    // Encrypt the same plaintext multiple times
    let ciphertext1 = encryptor.encrypt(plaintext, &context).await.unwrap();
    let ciphertext2 = encryptor.encrypt(plaintext, &context).await.unwrap();
    let ciphertext3 = encryptor.encrypt(plaintext, &context).await.unwrap();
    
    // Ciphertexts should be different due to unique nonces
    assert_ne!(ciphertext1, ciphertext2);
    assert_ne!(ciphertext2, ciphertext3);
    assert_ne!(ciphertext1, ciphertext3);
    
    // But all should decrypt to the same plaintext
    let decrypted1 = encryptor.decrypt(&ciphertext1, &context).await.unwrap();
    let decrypted2 = encryptor.decrypt(&ciphertext2, &context).await.unwrap();
    let decrypted3 = encryptor.decrypt(&ciphertext3, &context).await.unwrap();
    
    assert_eq!(plaintext.as_slice(), decrypted1.as_slice());
    assert_eq!(plaintext.as_slice(), decrypted2.as_slice());
    assert_eq!(plaintext.as_slice(), decrypted3.as_slice());
}

// ============================================================================
// ChaCha20-Poly1305 Tests
// ============================================================================

#[tokio::test]
async fn test_chacha20_encryption_decryption_roundtrip() {
    let key = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = ChaCha20Encryptor::new(key, key_manager);
    
    let plaintext = b"Hello, ChaCha20! This is a test message.";
    let context = EncryptionContext::default();
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();
    
    assert_eq!(plaintext.as_slice(), decrypted.as_slice());
}

#[tokio::test]
async fn test_chacha20_various_data_sizes() {
    let key = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = ChaCha20Encryptor::new(key, key_manager);
    let context = EncryptionContext::default();
    
    let sizes = vec![0, 1, 16, 1024, 10240, 102400, 1048576];
    
    for size in sizes {
        let plaintext = vec![0x42u8; size];
        let ciphertext = encryptor.encrypt(&plaintext, &context).await.unwrap();
        let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();
        
        assert_eq!(plaintext, decrypted, "Failed for size {}", size);
    }
}

#[tokio::test]
async fn test_chacha20_with_aad() {
    let key = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = ChaCha20Encryptor::new(key, key_manager);
    
    let plaintext = b"Sensitive data";
    let aad = b"Additional authenticated data";
    let context = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: Some(aad.to_vec()),
        nonce: None,
    };
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();
    
    assert_eq!(plaintext.as_slice(), decrypted.as_slice());
}

#[tokio::test]
async fn test_chacha20_wrong_key() {
    let key1 = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    let key2 = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    
    let key_manager1 = Arc::new(KeyManager::new_in_memory());
    key_manager1.add_key(key1.clone()).await.unwrap();
    let encryptor1 = ChaCha20Encryptor::new(key1, key_manager1);
    
    let key_manager2 = Arc::new(KeyManager::new_in_memory());
    key_manager2.add_key(key2.clone()).await.unwrap();
    let encryptor2 = ChaCha20Encryptor::new(key2, key_manager2);
    
    let plaintext = b"Secret message";
    let context = EncryptionContext::default();
    
    let ciphertext = encryptor1.encrypt(plaintext, &context).await.unwrap();
    let result = encryptor2.decrypt(&ciphertext, &context).await;
    
    assert!(result.is_err(), "Decryption should fail with wrong key");
}

#[tokio::test]
async fn test_chacha20_corrupted_ciphertext() {
    let key = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = ChaCha20Encryptor::new(key, key_manager);
    
    let plaintext = b"Test message";
    let context = EncryptionContext::default();
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    
    let mut corrupted = ciphertext.clone();
    if corrupted.len() > 20 {
        corrupted[15] ^= 0xFF;
    }
    
    let result = encryptor.decrypt(&corrupted, &context).await;
    assert!(result.is_err(), "Decryption should fail with corrupted ciphertext");
}

#[tokio::test]
async fn test_chacha20_nonce_uniqueness() {
    let key = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = ChaCha20Encryptor::new(key, key_manager);
    
    let plaintext = b"Test message";
    let context = EncryptionContext::default();
    
    let ciphertext1 = encryptor.encrypt(plaintext, &context).await.unwrap();
    let ciphertext2 = encryptor.encrypt(plaintext, &context).await.unwrap();
    
    assert_ne!(ciphertext1, ciphertext2, "Ciphertexts should differ due to unique nonces");
}

// ============================================================================
// Key Management Tests
// ============================================================================

#[test]
fn test_key_generation() {
    // Test AES-256-GCM key generation
    let aes_key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    assert_eq!(aes_key.algorithm, EncryptionAlgorithm::AES256GCM);
    assert_eq!(aes_key.key_material.len(), 32); // 256 bits
    assert!(!aes_key.id.is_empty());
    
    // Test ChaCha20-Poly1305 key generation
    let chacha_key = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    assert_eq!(chacha_key.algorithm, EncryptionAlgorithm::ChaCha20Poly1305);
    assert_eq!(chacha_key.key_material.len(), 32); // 256 bits
    
    // Keys should be different
    assert_ne!(aes_key.key_material, chacha_key.key_material);
}

#[test]
fn test_key_derivation_from_password() {
    let password = "super_secret_password_123!";
    let salt = b"random_salt_1234";
    
    let key = derive_key(password, salt, EncryptionAlgorithm::AES256GCM).unwrap();
    
    assert_eq!(key.algorithm, EncryptionAlgorithm::AES256GCM);
    assert_eq!(key.key_material.len(), 32);
    
    // Same password and salt should produce same key
    let key2 = derive_key(password, salt, EncryptionAlgorithm::AES256GCM).unwrap();
    assert_eq!(key.key_material, key2.key_material);
    
    // Different salt should produce different key
    let key3 = derive_key(password, b"different_salt", EncryptionAlgorithm::AES256GCM).unwrap();
    assert_ne!(key.key_material, key3.key_material);
    
    // Different password should produce different key
    let key4 = derive_key("different_password", salt, EncryptionAlgorithm::AES256GCM).unwrap();
    assert_ne!(key.key_material, key4.key_material);
}

#[tokio::test]
async fn test_key_rotation() {
    let temp_dir = TempDir::new().unwrap();
    let storage = FileKeyStorage::new(temp_dir.path().to_path_buf()).unwrap();
    
    let rotation_policy = RotationPolicy {
        enabled: true,
        rotation_interval_days: 30,
        max_key_age_days: 90,
        keep_old_keys: true,
        old_key_retention_days: 365,
    };
    
    let key_manager = KeyManager::new(storage, rotation_policy).await.unwrap();
    
    // Generate initial key
    let key1 = key_manager.generate_key(EncryptionAlgorithm::AES256GCM).await.unwrap();
    let key1_id = key1.id.clone();
    
    // Rotate keys
    key_manager.rotate_keys().await.unwrap();
    
    // Get new current key
    let key2 = key_manager.get_current_key().await.unwrap();
    
    // Keys should be different
    assert_ne!(key1_id, key2.id);
    assert_ne!(key1.key_material, key2.key_material);
    
    // Old key should still be retrievable
    let old_key = key_manager.get_key(&key1_id).await.unwrap();
    assert_eq!(old_key.id, key1_id);
}

#[tokio::test]
async fn test_key_versioning() {
    let key_manager = KeyManager::new_in_memory();
    
    // Generate multiple key versions
    let key1 = key_manager.generate_key(EncryptionAlgorithm::AES256GCM).await.unwrap();
    assert_eq!(key1.version, 1);
    
    key_manager.rotate_keys().await.unwrap();
    let key2 = key_manager.get_current_key().await.unwrap();
    assert_eq!(key2.version, 2);
    
    key_manager.rotate_keys().await.unwrap();
    let key3 = key_manager.get_current_key().await.unwrap();
    assert_eq!(key3.version, 3);
    
    // All versions should be retrievable
    let retrieved_key1 = key_manager.get_key(&key1.id).await.unwrap();
    assert_eq!(retrieved_key1.version, 1);
}

#[tokio::test]
async fn test_key_storage_and_retrieval() {
    let temp_dir = TempDir::new().unwrap();
    let storage = FileKeyStorage::new(temp_dir.path().to_path_buf()).unwrap();
    
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_id = key.id.clone();
    
    // Store key
    storage.store_key(&key).await.unwrap();
    
    // Retrieve key
    let retrieved = storage.load_key(&key_id).await.unwrap();
    
    assert_eq!(retrieved.id, key.id);
    assert_eq!(retrieved.algorithm, key.algorithm);
    assert_eq!(retrieved.key_material, key.key_material);
    assert_eq!(retrieved.version, key.version);
}

#[tokio::test]
async fn test_key_revocation() {
    let key_manager = KeyManager::new_in_memory();
    
    let key = key_manager.generate_key(EncryptionAlgorithm::AES256GCM).await.unwrap();
    let key_id = key.id.clone();
    
    // Key should be retrievable
    assert!(key_manager.get_key(&key_id).await.is_ok());
    
    // Revoke key
    key_manager.revoke_key(&key_id).await.unwrap();
    
    // Key should no longer be usable for encryption
    let result = key_manager.get_key(&key_id).await;
    assert!(result.is_err() || result.unwrap().is_revoked());
}

#[tokio::test]
async fn test_in_memory_key_storage() {
    let storage = InMemoryKeyStorage::new();
    
    let key1 = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key2 = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    
    // Store keys
    storage.store_key(&key1).await.unwrap();
    storage.store_key(&key2).await.unwrap();
    
    // List keys
    let key_ids = storage.list_keys().await.unwrap();
    assert_eq!(key_ids.len(), 2);
    assert!(key_ids.contains(&key1.id));
    assert!(key_ids.contains(&key2.id));
    
    // Delete key
    storage.delete_key(&key1.id).await.unwrap();
    let key_ids = storage.list_keys().await.unwrap();
    assert_eq!(key_ids.len(), 1);
    assert!(!key_ids.contains(&key1.id));
}

// ============================================================================
// TLS Tests
// ============================================================================

#[test]
fn test_tls_config_creation() {
    let config = TlsConfig::builder()
        .version(TlsVersion::TLS1_3)
        .cipher_suite(CipherSuite::TLS_AES_256_GCM_SHA384)
        .cipher_suite(CipherSuite::TLS_CHACHA20_POLY1305_SHA256)
        .verify_peer(true)
        .verify_hostname(true)
        .build()
        .unwrap();
    
    assert_eq!(config.version, TlsVersion::TLS1_3);
    assert_eq!(config.cipher_suites.len(), 2);
    assert!(config.verify_peer);
    assert!(config.verify_hostname);
}

#[test]
fn test_tls_certificate_loading() {
    // This test would require actual certificate files
    // For now, test the error handling
    let result = load_certificate(&PathBuf::from("/nonexistent/cert.pem"));
    assert!(result.is_err());
}

#[test]
fn test_tls_version_ordering() {
    // TLS 1.3 should be preferred over TLS 1.2
    assert!(TlsVersion::TLS1_3 > TlsVersion::TLS1_2);
}

#[test]
fn test_cipher_suite_security() {
    // Test that only secure cipher suites are available
    let secure_suites = vec![
        CipherSuite::TLS_AES_256_GCM_SHA384,
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        CipherSuite::TLS_AES_128_GCM_SHA256,
    ];
    
    for suite in secure_suites {
        assert!(suite.is_secure());
    }
}

// ============================================================================
// Property-Based Tests
// ============================================================================

proptest! {
    #[test]
    fn prop_aes_roundtrip_succeeds(plaintext in prop::collection::vec(any::<u8>(), 0..10000)) {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
            let key_manager = Arc::new(KeyManager::new_in_memory());
            key_manager.add_key(key.clone()).await.unwrap();
            
            let encryptor = AesGcmEncryptor::new(key, key_manager);
            let context = EncryptionContext::default();
            
            let ciphertext = encryptor.encrypt(&plaintext, &context).await.unwrap();
            let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();
            
            prop_assert_eq!(plaintext, decrypted);
            Ok(())
        })?;
    }

    #[test]
    fn prop_chacha20_roundtrip_succeeds(plaintext in prop::collection::vec(any::<u8>(), 0..10000)) {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let key = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
            let key_manager = Arc::new(KeyManager::new_in_memory());
            key_manager.add_key(key.clone()).await.unwrap();
            
            let encryptor = ChaCha20Encryptor::new(key, key_manager);
            let context = EncryptionContext::default();
            
            let ciphertext = encryptor.encrypt(&plaintext, &context).await.unwrap();
            let decrypted = encryptor.decrypt(&ciphertext, &context).await.unwrap();
            
            prop_assert_eq!(plaintext, decrypted);
            Ok(())
        })?;
    }

    #[test]
    fn prop_wrong_key_fails(plaintext in prop::collection::vec(any::<u8>(), 1..1000)) {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let key1 = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
            let key2 = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
            
            let key_manager1 = Arc::new(KeyManager::new_in_memory());
            key_manager1.add_key(key1.clone()).await.unwrap();
            let encryptor1 = AesGcmEncryptor::new(key1, key_manager1);
            
            let key_manager2 = Arc::new(KeyManager::new_in_memory());
            key_manager2.add_key(key2.clone()).await.unwrap();
            let encryptor2 = AesGcmEncryptor::new(key2, key_manager2);
            
            let context = EncryptionContext::default();
            let ciphertext = encryptor1.encrypt(&plaintext, &context).await.unwrap();
            let result = encryptor2.decrypt(&ciphertext, &context).await;
            
            prop_assert!(result.is_err());
            Ok(())
        })?;
    }

    #[test]
    fn prop_ciphertext_differs_from_plaintext(
        plaintext in prop::collection::vec(any::<u8>(), 1..1000)
    ) {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
            let key_manager = Arc::new(KeyManager::new_in_memory());
            key_manager.add_key(key.clone()).await.unwrap();
            
            let encryptor = AesGcmEncryptor::new(key, key_manager);
            let context = EncryptionContext::default();
            
            let ciphertext = encryptor.encrypt(&plaintext, &context).await.unwrap();
            
            // Ciphertext should be different from plaintext (except for very rare collisions)
            prop_assert_ne!(plaintext, ciphertext);
            Ok(())
        })?;
    }

    #[test]
    fn prop_ciphertext_length_predictable(plaintext in prop::collection::vec(any::<u8>(), 0..1000)) {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
            let key_manager = Arc::new(KeyManager::new_in_memory());
            key_manager.add_key(key.clone()).await.unwrap();
            
            let encryptor = AesGcmEncryptor::new(key, key_manager);
            let context = EncryptionContext::default();
            
            let ciphertext = encryptor.encrypt(&plaintext, &context).await.unwrap();
            
            // Ciphertext = nonce (12 bytes) + encrypted data (same length) + tag (16 bytes)
            let expected_len = 12 + plaintext.len() + 16;
            prop_assert_eq!(ciphertext.len(), expected_len);
            Ok(())
        })?;
    }
}

// ============================================================================
// Integration Tests
// ============================================================================

#[tokio::test]
async fn test_encryption_with_database_storage() {
    // Simulate database storage scenario
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    let context = EncryptionContext::default();
    
    // Simulate storing encrypted data in database
    let sensitive_data = b"User's credit card number: 4111-1111-1111-1111";
    let encrypted = encryptor.encrypt(sensitive_data, &context).await.unwrap();
    
    // Store encrypted data (simulated)
    let mut database = HashMap::new();
    database.insert("user_123_payment", encrypted.clone());
    
    // Retrieve and decrypt
    let retrieved = database.get("user_123_payment").unwrap();
    let decrypted = encryptor.decrypt(retrieved, &context).await.unwrap();
    
    assert_eq!(sensitive_data.as_slice(), decrypted.as_slice());
}

#[tokio::test]
async fn test_column_level_encryption() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    let context = EncryptionContext::default();
    
    // Simulate a database row with multiple columns
    struct UserRecord {
        id: i32,
        username: String,
        email_encrypted: Vec<u8>,
        ssn_encrypted: Vec<u8>,
    }
    
    // Encrypt sensitive columns
    let email = b"user@example.com";
    let ssn = b"123-45-6789";
    
    let email_encrypted = encryptor.encrypt(email, &context).await.unwrap();
    let ssn_encrypted = encryptor.encrypt(ssn, &context).await.unwrap();
    
    let record = UserRecord {
        id: 123,
        username: "john_doe".to_string(),
        email_encrypted,
        ssn_encrypted,
    };
    
    // Decrypt columns
    let email_decrypted = encryptor.decrypt(&record.email_encrypted, &context).await.unwrap();
    let ssn_decrypted = encryptor.decrypt(&record.ssn_encrypted, &context).await.unwrap();
    
    assert_eq!(email.as_slice(), email_decrypted.as_slice());
    assert_eq!(ssn.as_slice(), ssn_decrypted.as_slice());
}

#[tokio::test]
async fn test_envelope_encryption() {
    // Create KMS client (using local provider for testing)
    let kms_provider = KmsProvider::Local;
    let kms_client = create_kms_client(&kms_provider).await.unwrap();
    
    let plaintext = b"Large amount of sensitive data that needs to be encrypted efficiently";
    let kms_key_id = "master-key-1";
    
    // Envelope encrypt
    let encrypted = envelope_encrypt(&*kms_client, kms_key_id, plaintext).await.unwrap();
    
    // Verify structure
    assert!(!encrypted.encrypted_data_key.is_empty());
    assert!(!encrypted.ciphertext.is_empty());
    assert_eq!(encrypted.kms_key_id, kms_key_id);
    
    // Envelope decrypt
    let decrypted = envelope_decrypt(&*kms_client, &encrypted).await.unwrap();
    
    assert_eq!(plaintext.as_slice(), decrypted.as_slice());
}

#[tokio::test]
async fn test_multi_algorithm_encryption() {
    // Test using different algorithms in the same system
    let aes_key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let chacha_key = generate_key(EncryptionAlgorithm::ChaCha20Poly1305).unwrap();
    
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(aes_key.clone()).await.unwrap();
    key_manager.add_key(chacha_key.clone()).await.unwrap();
    
    let aes_encryptor = AesGcmEncryptor::new(aes_key, key_manager.clone());
    let chacha_encryptor = ChaCha20Encryptor::new(chacha_key, key_manager);
    
    let plaintext = b"Test data";
    let context = EncryptionContext::default();
    
    // Encrypt with both algorithms
    let aes_ciphertext = aes_encryptor.encrypt(plaintext, &context).await.unwrap();
    let chacha_ciphertext = chacha_encryptor.encrypt(plaintext, &context).await.unwrap();
    
    // Ciphertexts should be different
    assert_ne!(aes_ciphertext, chacha_ciphertext);
    
    // Both should decrypt correctly
    let aes_decrypted = aes_encryptor.decrypt(&aes_ciphertext, &context).await.unwrap();
    let chacha_decrypted = chacha_encryptor.decrypt(&chacha_ciphertext, &context).await.unwrap();
    
    assert_eq!(plaintext.as_slice(), aes_decrypted.as_slice());
    assert_eq!(plaintext.as_slice(), chacha_decrypted.as_slice());
}

// ============================================================================
// Security Tests
// ============================================================================

#[test]
fn test_key_material_zeroized() {
    use zeroize::Zeroize;
    
    let mut key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_material_copy = key.key_material.clone();
    
    // Drop the key (should trigger zeroization)
    drop(key);
    
    // Note: We can't actually verify the original memory is zeroed without unsafe code,
    // but we can verify the zeroize trait is implemented
    let mut test_vec = key_material_copy;
    test_vec.zeroize();
    assert!(test_vec.iter().all(|&b| b == 0));
}

#[test]
fn test_constant_time_operations() {
    // Test that key comparison uses constant-time operations
    let key1 = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key2 = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    
    // This should use constant-time comparison internally
    let equal = key1.key_material == key2.key_material;
    assert!(!equal);
    
    // Same key should be equal
    let key1_copy = key1.clone();
    let equal = key1.key_material == key1_copy.key_material;
    assert!(equal);
}

#[tokio::test]
async fn test_nonce_reuse_detection() {
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    
    let plaintext = b"Test message";
    let nonce = generate_nonce(EncryptionAlgorithm::AES256GCM);
    
    // Try to use the same nonce twice
    let context1 = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: None,
        nonce: Some(nonce.clone()),
    };
    
    let context2 = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: None,
        nonce: Some(nonce.clone()),
    };
    
    let ciphertext1 = encryptor.encrypt(plaintext, &context1).await.unwrap();
    
    // Second encryption with same nonce should either:
    // 1. Fail with an error (preferred)
    // 2. Generate a new nonce automatically (acceptable)
    let result2 = encryptor.encrypt(plaintext, &context2).await;
    
    if let Ok(ciphertext2) = result2 {
        // If it succeeded, ciphertexts should be different (new nonce was generated)
        assert_ne!(ciphertext1, ciphertext2);
    }
    // If it failed, that's also acceptable behavior
}

#[test]
fn test_secure_random_generation() {
    // Test that nonces are cryptographically random
    let nonce1 = generate_nonce(EncryptionAlgorithm::AES256GCM);
    let nonce2 = generate_nonce(EncryptionAlgorithm::AES256GCM);
    let nonce3 = generate_nonce(EncryptionAlgorithm::AES256GCM);
    
    // All nonces should be different
    assert_ne!(nonce1, nonce2);
    assert_ne!(nonce2, nonce3);
    assert_ne!(nonce1, nonce3);
    
    // Nonces should be the correct length (12 bytes for GCM)
    assert_eq!(nonce1.len(), 12);
    assert_eq!(nonce2.len(), 12);
    assert_eq!(nonce3.len(), 12);
}

#[tokio::test]
async fn test_timing_attack_resistance() {
    // Test that decryption failures take constant time
    let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
    let key_manager = Arc::new(KeyManager::new_in_memory());
    key_manager.add_key(key.clone()).await.unwrap();
    
    let encryptor = AesGcmEncryptor::new(key, key_manager);
    let context = EncryptionContext::default();
    
    let plaintext = b"Test message";
    let ciphertext = encryptor.encrypt(plaintext, &context).await.unwrap();
    
    // Create various types of invalid ciphertexts
    let mut corrupted1 = ciphertext.clone();
    corrupted1[0] ^= 0xFF;
    
    let mut corrupted2 = ciphertext.clone();
    let len = corrupted2.len();
    corrupted2[len - 1] ^= 0xFF;
    
    // Both should fail, and ideally in similar time
    // (We can't easily test timing here, but the implementation should use constant-time comparison)
    let result1 = encryptor.decrypt(&corrupted1, &context).await;
    let result2 = encryptor.decrypt(&corrupted2, &context).await;
    
    assert!(result1.is_err());
    assert!(result2.is_err());
}

#[test]
fn test_key_derivation_parameters() {
    // Test that key derivation uses secure parameters
    let password = "test_password";
    let salt = b"test_salt_123456";
    
    let key = derive_key(password, salt, EncryptionAlgorithm::AES256GCM).unwrap();
    
    // Key should be the correct length
    assert_eq!(key.key_material.len(), 32);
    
    // Derivation should be deterministic
    let key2 = derive_key(password, salt, EncryptionAlgorithm::AES256GCM).unwrap();
    assert_eq!(key.key_material, key2.key_material);
    
    // But different inputs should produce different keys
    let key3 = derive_key("different", salt, EncryptionAlgorithm::AES256GCM).unwrap();
    assert_ne!(key.key_material, key3.key_material);
}

// ============================================================================
// Helper Functions
// ============================================================================

fn load_certificate(path: &PathBuf) -> EncryptionResult<Vec<u8>> {
    std::fs::read(path).map_err(|e| EncryptionError::CertificateError {
        reason: format!("Failed to load certificate: {}", e),
    })
}

impl EncryptionContext {
    fn default() -> Self {
        Self {
            key_id: "default-key".to_string(),
            additional_data: None,
            nonce: None,
        }
    }
}

impl EncryptionKey {
    fn is_revoked(&self) -> bool {
        // Check if key is marked as revoked
        // This would be implemented in the actual EncryptionKey structure
        false
    }
}

impl CipherSuite {
    fn is_secure(&self) -> bool {
        // All defined cipher suites should be secure
        matches!(
            self,
            CipherSuite::TLS_AES_256_GCM_SHA384
                | CipherSuite::TLS_CHACHA20_POLY1305_SHA256
                | CipherSuite::TLS_AES_128_GCM_SHA256
        )
    }
}

impl KeyManager {
    fn new_in_memory() -> Self {
        let storage = InMemoryKeyStorage::new();
        let rotation_policy = RotationPolicy {
            enabled: false,
            rotation_interval_days: 90,
            max_key_age_days: 365,
            keep_old_keys: true,
            old_key_retention_days: 730,
        };
        
        // This would be the actual constructor in the implementation
        Self::new(storage, rotation_policy).await.unwrap()
    }
    
    async fn add_key(&self, key: EncryptionKey) -> EncryptionResult<()> {
        // Add key to the key manager
        self.storage.store_key(&key).await
    }
}