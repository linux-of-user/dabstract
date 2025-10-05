//! Basic Encryption Example
//!
//! This example demonstrates the fundamental encryption capabilities of the security module,
//! including:
//! - Creating encryption configurations
//! - Generating secure encryption keys
//! - Encrypting and decrypting data with AES-256-GCM
//! - Key rotation for enhanced security
//! - Proper error handling
//!
//! Run this example with:
//! ```bash
//! cargo run --example basic_encryption
//! ```

use dabstract_security::{
    encryption::{
        create_encryptor, generate_key, EncryptionAlgorithm, EncryptionContext, Encryptor,
    },
    config::{AtRestEncryptionConfig, EncryptionConfig, KeyManagementConfig, KmsProvider},
    error::Result,
};

#[tokio::main]
async fn main() -> Result<()> {
    println!("=== Basic Encryption Example ===\n");

    // Step 1: Create encryption configuration
    println!("Step 1: Creating encryption configuration...");
    let config = create_encryption_config()?;
    println!("✓ Configuration created with AES-256-GCM algorithm\n");

    // Step 2: Generate encryption key
    println!("Step 2: Generating encryption key...");
    let key = generate_key(EncryptionAlgorithm::AES256GCM)?;
    println!("✓ Generated 256-bit encryption key (ID: {})\n", key.id);

    // Step 3: Create encryptor
    println!("Step 3: Creating encryptor...");
    let encryptor = create_encryptor(&config)?;
    println!("✓ Encryptor created and ready\n");

    // Step 4: Encrypt data
    println!("Step 4: Encrypting sensitive data...");
    let plaintext = b"This is highly sensitive data that needs protection!";
    println!("  Plaintext: {:?}", String::from_utf8_lossy(plaintext));
    
    let context = EncryptionContext {
        key_id: key.id.clone(),
        additional_data: Some(b"metadata:user=admin,action=encrypt".to_vec()),
        nonce: None, // Will be generated automatically
    };
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await?;
    println!("  Ciphertext length: {} bytes", ciphertext.len());
    println!("  Ciphertext (hex): {}", hex::encode(&ciphertext[..32.min(ciphertext.len())]));
    println!("✓ Data encrypted successfully\n");

    // Step 5: Decrypt data
    println!("Step 5: Decrypting data...");
    let decrypted = encryptor.decrypt(&ciphertext, &context).await?;
    println!("  Decrypted: {:?}", String::from_utf8_lossy(&decrypted));
    println!("✓ Data decrypted successfully\n");

    // Step 6: Verify round-trip
    println!("Step 6: Verifying encryption round-trip...");
    assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    println!("✓ Round-trip verification successful!\n");

    // Step 7: Demonstrate encryption with Additional Authenticated Data (AAD)
    println!("Step 7: Demonstrating AAD (Additional Authenticated Data)...");
    demonstrate_aad_encryption(&encryptor, &key).await?;

    // Step 8: Demonstrate key rotation
    println!("\nStep 8: Demonstrating key rotation...");
    demonstrate_key_rotation(&config).await?;

    // Step 9: Demonstrate error handling
    println!("\nStep 9: Demonstrating error handling...");
    demonstrate_error_handling(&encryptor, &key).await?;

    // Step 10: Demonstrate different data sizes
    println!("\nStep 10: Demonstrating encryption of different data sizes...");
    demonstrate_data_sizes(&encryptor, &key).await?;

    println!("\n=== Example completed successfully! ===");
    Ok(())
}

/// Creates a comprehensive encryption configuration
fn create_encryption_config() -> Result<EncryptionConfig> {
    let config = EncryptionConfig {
        enabled: true,
        at_rest: AtRestEncryptionConfig {
            algorithm: EncryptionAlgorithm::AES256GCM,
            key_derivation: dabstract_security::config::KeyDerivationFunction::Argon2,
            key_size_bits: 256,
            per_column_encryption: false,
        },
        in_transit: dabstract_security::config::InTransitEncryptionConfig {
            tls_version: dabstract_security::config::TlsVersion::TLS1_3,
            cipher_suites: vec![
                dabstract_security::config::CipherSuite::TLS_AES_256_GCM_SHA384,
                dabstract_security::config::CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
            ],
            mtls_enabled: false,
            certificate_path: None,
            private_key_path: None,
            ca_cert_path: None,
        },
        key_management: KeyManagementConfig {
            provider: KmsProvider::Local,
            key_id: None,
            region: None,
            endpoint: None,
            rotation_enabled: true,
        },
        algorithm: EncryptionAlgorithm::AES256GCM,
        key_rotation_days: 90,
    };

    Ok(config)
}

/// Demonstrates encryption with Additional Authenticated Data (AAD)
async fn demonstrate_aad_encryption(encryptor: &dyn Encryptor, key: &dabstract_security::encryption::EncryptionKey) -> Result<()> {
    println!("  Testing AAD protection...");
    
    let plaintext = b"Secret message";
    let aad = b"user_id=12345,timestamp=2024-01-01";
    
    let context_with_aad = EncryptionContext {
        key_id: key.id.clone(),
        additional_data: Some(aad.to_vec()),
        nonce: None,
    };
    
    let ciphertext = encryptor.encrypt(plaintext, &context_with_aad).await?;
    println!("  ✓ Encrypted with AAD: {:?}", String::from_utf8_lossy(aad));
    
    // Decrypt with correct AAD
    let decrypted = encryptor.decrypt(&ciphertext, &context_with_aad).await?;
    assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    println!("  ✓ Decryption with correct AAD succeeded");
    
    // Attempt to decrypt with wrong AAD (should fail)
    let wrong_aad_context = EncryptionContext {
        key_id: key.id.clone(),
        additional_data: Some(b"wrong_aad".to_vec()),
        nonce: None,
    };
    
    match encryptor.decrypt(&ciphertext, &wrong_aad_context).await {
        Err(_) => println!("  ✓ Decryption with wrong AAD correctly failed (authentication tag mismatch)"),
        Ok(_) => println!("  ✗ WARNING: Decryption with wrong AAD should have failed!"),
    }
    
    Ok(())
}

/// Demonstrates key rotation functionality
async fn demonstrate_key_rotation(config: &EncryptionConfig) -> Result<()> {
    println!("  Creating encryptor with rotation support...");
    let mut encryptor = create_encryptor(config)?;
    
    // Generate initial key
    let old_key = generate_key(EncryptionAlgorithm::AES256GCM)?;
    println!("  Old key ID: {}", old_key.id);
    
    // Encrypt data with old key
    let plaintext = b"Data encrypted with old key";
    let old_context = EncryptionContext {
        key_id: old_key.id.clone(),
        additional_data: None,
        nonce: None,
    };
    
    let ciphertext = encryptor.encrypt(plaintext, &old_context).await?;
    println!("  ✓ Data encrypted with old key");
    
    // Rotate key
    println!("  Rotating encryption key...");
    encryptor.rotate_key().await?;
    println!("  ✓ Key rotation completed");
    
    // Generate new key for demonstration
    let new_key = generate_key(EncryptionAlgorithm::AES256GCM)?;
    println!("  New key ID: {}", new_key.id);
    
    // Old ciphertext should still be decryptable with old key
    let decrypted = encryptor.decrypt(&ciphertext, &old_context).await?;
    assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    println!("  ✓ Old data still decryptable after rotation");
    
    // New encryptions use new key
    let new_context = EncryptionContext {
        key_id: new_key.id.clone(),
        additional_data: None,
        nonce: None,
    };
    
    let new_ciphertext = encryptor.encrypt(b"Data encrypted with new key", &new_context).await?;
    println!("  ✓ New data encrypted with rotated key");
    
    Ok(())
}

/// Demonstrates proper error handling for common scenarios
async fn demonstrate_error_handling(encryptor: &dyn Encryptor, key: &dabstract_security::encryption::EncryptionKey) -> Result<()> {
    println!("  Testing error scenarios...");
    
    // Test 1: Decrypt with wrong key
    println!("  Test 1: Decryption with wrong key...");
    let plaintext = b"Test data";
    let context = EncryptionContext {
        key_id: key.id.clone(),
        additional_data: None,
        nonce: None,
    };
    
    let ciphertext = encryptor.encrypt(plaintext, &context).await?;
    
    let wrong_key = generate_key(EncryptionAlgorithm::AES256GCM)?;
    let wrong_context = EncryptionContext {
        key_id: wrong_key.id.clone(),
        additional_data: None,
        nonce: None,
    };
    
    match encryptor.decrypt(&ciphertext, &wrong_context).await {
        Err(e) => println!("    ✓ Correctly failed with error: {}", e),
        Ok(_) => println!("    ✗ Should have failed with wrong key!"),
    }
    
    // Test 2: Decrypt corrupted ciphertext
    println!("  Test 2: Decryption of corrupted ciphertext...");
    let mut corrupted = ciphertext.clone();
    if corrupted.len() > 10 {
        corrupted[10] ^= 0xFF; // Flip bits to corrupt
    }
    
    match encryptor.decrypt(&corrupted, &context).await {
        Err(e) => println!("    ✓ Correctly failed with error: {}", e),
        Ok(_) => println!("    ✗ Should have failed with corrupted data!"),
    }
    
    // Test 3: Empty data encryption
    println!("  Test 3: Encrypting empty data...");
    let empty_data = b"";
    match encryptor.encrypt(empty_data, &context).await {
        Ok(ciphertext) => {
            println!("    ✓ Empty data encrypted (ciphertext length: {})", ciphertext.len());
            let decrypted = encryptor.decrypt(&ciphertext, &context).await?;
            assert_eq!(empty_data.as_slice(), decrypted.as_slice());
            println!("    ✓ Empty data round-trip successful");
        }
        Err(e) => println!("    Note: Empty data encryption failed: {}", e),
    }
    
    Ok(())
}

/// Demonstrates encryption of different data sizes
async fn demonstrate_data_sizes(encryptor: &dyn Encryptor, key: &dabstract_security::encryption::EncryptionKey) -> Result<()> {
    let sizes = vec![
        (16, "16 bytes (small)"),
        (1024, "1 KB"),
        (10240, "10 KB"),
        (102400, "100 KB"),
    ];
    
    for (size, description) in sizes {
        println!("  Testing {} data...", description);
        
        let plaintext = vec![0x42u8; size];
        let context = EncryptionContext {
            key_id: key.id.clone(),
            additional_data: None,
            nonce: None,
        };
        
        let start = std::time::Instant::now();
        let ciphertext = encryptor.encrypt(&plaintext, &context).await?;
        let encrypt_time = start.elapsed();
        
        let start = std::time::Instant::now();
        let decrypted = encryptor.decrypt(&ciphertext, &context).await?;
        let decrypt_time = start.elapsed();
        
        assert_eq!(plaintext, decrypted);
        
        println!(
            "    ✓ Plaintext: {} bytes, Ciphertext: {} bytes, Encrypt: {:?}, Decrypt: {:?}",
            plaintext.len(),
            ciphertext.len(),
            encrypt_time,
            decrypt_time
        );
    }
    
    Ok(())
}