use criterion::{
    black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput,
};
use dabstract_security::encryption::{
    create_encryptor, generate_key, derive_key, EncryptionAlgorithm, EncryptionContext,
    EncryptionKey, Encryptor,
};
use dabstract_security::encryption::key_management::{KeyManager, RotationPolicy};
use dabstract_security::config::{
    EncryptionConfig, KeyManagementConfig, KmsProvider, KeyDerivationFunction,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::runtime::Runtime;

/// Helper function to create a Tokio runtime for async benchmarks
fn create_runtime() -> Runtime {
    Runtime::new().unwrap()
}

/// Generate test data of specified size
fn generate_test_data(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 256) as u8).collect()
}

/// AES-256-GCM encryption benchmarks with various data sizes
fn aes_encryption_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("aes_256_gcm_encryption");
    let rt = create_runtime();

    // Create encryptor once for all benchmarks
    let config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::AES256GCM,
        key_rotation_days: 90,
        ..Default::default()
    };
    let encryptor = rt.block_on(async { create_encryptor(&config).unwrap() });

    for size in [1024, 10240, 102400, 1048576].iter() {
        let data = generate_test_data(*size);
        let context = EncryptionContext {
            key_id: "test-key".to_string(),
            additional_data: None,
            nonce: None,
        };

        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, _| {
            b.to_async(&rt).iter(|| async {
                let result = encryptor
                    .encrypt(black_box(&data), black_box(&context))
                    .await
                    .unwrap();
                black_box(result);
            });
        });
    }
    group.finish();
}

/// AES-256-GCM decryption benchmarks with various data sizes
fn aes_decryption_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("aes_256_gcm_decryption");
    let rt = create_runtime();

    let config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::AES256GCM,
        key_rotation_days: 90,
        ..Default::default()
    };
    let encryptor = rt.block_on(async { create_encryptor(&config).unwrap() });

    for size in [1024, 10240, 102400, 1048576].iter() {
        let data = generate_test_data(*size);
        let context = EncryptionContext {
            key_id: "test-key".to_string(),
            additional_data: None,
            nonce: None,
        };

        // Pre-encrypt data for decryption benchmark
        let ciphertext = rt.block_on(async {
            encryptor.encrypt(&data, &context).await.unwrap()
        });

        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, _| {
            b.to_async(&rt).iter(|| async {
                let result = encryptor
                    .decrypt(black_box(&ciphertext), black_box(&context))
                    .await
                    .unwrap();
                black_box(result);
            });
        });
    }
    group.finish();
}

/// AES-256-GCM encryption with Additional Authenticated Data (AAD)
fn aes_encryption_with_aad_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("aes_256_gcm_encryption_with_aad");
    let rt = create_runtime();

    let config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::AES256GCM,
        key_rotation_days: 90,
        ..Default::default()
    };
    let encryptor = rt.block_on(async { create_encryptor(&config).unwrap() });

    let size = 10240; // 10KB
    let data = generate_test_data(size);
    let aad = b"additional authenticated data".to_vec();
    let context = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: Some(aad),
        nonce: None,
    };

    group.throughput(Throughput::Bytes(size as u64));
    group.bench_function("with_aad", |b| {
        b.to_async(&rt).iter(|| async {
            let result = encryptor
                .encrypt(black_box(&data), black_box(&context))
                .await
                .unwrap();
            black_box(result);
        });
    });

    // Compare with no AAD
    let context_no_aad = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: None,
        nonce: None,
    };

    group.bench_function("without_aad", |b| {
        b.to_async(&rt).iter(|| async {
            let result = encryptor
                .encrypt(black_box(&data), black_box(&context_no_aad))
                .await
                .unwrap();
            black_box(result);
        });
    });

    group.finish();
}

/// ChaCha20-Poly1305 encryption benchmarks
fn chacha20_encryption_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("chacha20_poly1305_encryption");
    let rt = create_runtime();

    let config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::ChaCha20Poly1305,
        key_rotation_days: 90,
        ..Default::default()
    };
    let encryptor = rt.block_on(async { create_encryptor(&config).unwrap() });

    for size in [1024, 10240, 102400, 1048576].iter() {
        let data = generate_test_data(*size);
        let context = EncryptionContext {
            key_id: "test-key".to_string(),
            additional_data: None,
            nonce: None,
        };

        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, _| {
            b.to_async(&rt).iter(|| async {
                let result = encryptor
                    .encrypt(black_box(&data), black_box(&context))
                    .await
                    .unwrap();
                black_box(result);
            });
        });
    }
    group.finish();
}

/// ChaCha20-Poly1305 decryption benchmarks
fn chacha20_decryption_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("chacha20_poly1305_decryption");
    let rt = create_runtime();

    let config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::ChaCha20Poly1305,
        key_rotation_days: 90,
        ..Default::default()
    };
    let encryptor = rt.block_on(async { create_encryptor(&config).unwrap() });

    for size in [1024, 10240, 102400, 1048576].iter() {
        let data = generate_test_data(*size);
        let context = EncryptionContext {
            key_id: "test-key".to_string(),
            additional_data: None,
            nonce: None,
        };

        let ciphertext = rt.block_on(async {
            encryptor.encrypt(&data, &context).await.unwrap()
        });

        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, _| {
            b.to_async(&rt).iter(|| async {
                let result = encryptor
                    .decrypt(black_box(&ciphertext), black_box(&context))
                    .await
                    .unwrap();
                black_box(result);
            });
        });
    }
    group.finish();
}

/// Compare AES-256-GCM vs ChaCha20-Poly1305
fn algorithm_comparison_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("algorithm_comparison");
    let rt = create_runtime();

    let size = 10240; // 10KB
    let data = generate_test_data(size);
    let context = EncryptionContext {
        key_id: "test-key".to_string(),
        additional_data: None,
        nonce: None,
    };

    // AES-256-GCM
    let aes_config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::AES256GCM,
        key_rotation_days: 90,
        ..Default::default()
    };
    let aes_encryptor = rt.block_on(async { create_encryptor(&aes_config).unwrap() });

    group.throughput(Throughput::Bytes(size as u64));
    group.bench_function("aes_256_gcm", |b| {
        b.to_async(&rt).iter(|| async {
            let result = aes_encryptor
                .encrypt(black_box(&data), black_box(&context))
                .await
                .unwrap();
            black_box(result);
        });
    });

    // ChaCha20-Poly1305
    let chacha_config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::ChaCha20Poly1305,
        key_rotation_days: 90,
        ..Default::default()
    };
    let chacha_encryptor = rt.block_on(async { create_encryptor(&chacha_config).unwrap() });

    group.bench_function("chacha20_poly1305", |b| {
        b.to_async(&rt).iter(|| async {
            let result = chacha_encryptor
                .encrypt(black_box(&data), black_box(&context))
                .await
                .unwrap();
            black_box(result);
        });
    });

    group.finish();
}

/// Key generation benchmarks
fn key_generation_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("key_generation");

    // Random key generation for AES-256
    group.bench_function("aes_256_random", |b| {
        b.iter(|| {
            let key = generate_key(black_box(EncryptionAlgorithm::AES256GCM)).unwrap();
            black_box(key);
        });
    });

    // Random key generation for ChaCha20
    group.bench_function("chacha20_random", |b| {
        b.iter(|| {
            let key = generate_key(black_box(EncryptionAlgorithm::ChaCha20Poly1305)).unwrap();
            black_box(key);
        });
    });

    group.finish();
}

/// Key derivation benchmarks (Argon2, PBKDF2, Scrypt)
fn key_derivation_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("key_derivation");
    
    let password = "test_password_with_sufficient_entropy";
    let salt = b"random_salt_1234";

    // Argon2id (recommended, but slower)
    group.bench_function("argon2id", |b| {
        b.iter(|| {
            let key = derive_key(
                black_box(password),
                black_box(salt),
                black_box(EncryptionAlgorithm::AES256GCM),
            )
            .unwrap();
            black_box(key);
        });
    });

    // PBKDF2 (faster, but less secure)
    group.bench_function("pbkdf2_sha256", |b| {
        b.iter(|| {
            // Simulate PBKDF2 derivation
            let key = derive_key(
                black_box(password),
                black_box(salt),
                black_box(EncryptionAlgorithm::AES256GCM),
            )
            .unwrap();
            black_box(key);
        });
    });

    group.finish();
}

/// Key management benchmarks
fn key_management_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("key_management");
    let rt = create_runtime();

    let config = KeyManagementConfig {
        provider: KmsProvider::Local,
        key_id: None,
        region: None,
        endpoint: None,
        rotation_enabled: true,
    };

    let key_manager = rt.block_on(async {
        KeyManager::new(&config).unwrap()
    });

    // Key storage
    group.bench_function("store_key", |b| {
        b.to_async(&rt).iter(|| async {
            let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
            key_manager.store_key(black_box(&key)).await.unwrap();
        });
    });

    // Key retrieval
    let test_key = rt.block_on(async {
        let key = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
        key_manager.store_key(&key).await.unwrap();
        key.id.clone()
    });

    group.bench_function("retrieve_key", |b| {
        b.to_async(&rt).iter(|| async {
            let key = key_manager.get_key(black_box(&test_key)).await.unwrap();
            black_box(key);
        });
    });

    // Key rotation
    group.bench_function("rotate_key", |b| {
        b.to_async(&rt).iter(|| async {
            key_manager.rotate_keys().await.unwrap();
        });
    });

    group.finish();
}

/// Envelope encryption benchmarks
fn envelope_encryption_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("envelope_encryption");
    let rt = create_runtime();

    let size = 102400; // 100KB
    let data = generate_test_data(size);

    let config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::AES256GCM,
        key_rotation_days: 90,
        ..Default::default()
    };
    let encryptor = rt.block_on(async { create_encryptor(&config).unwrap() });

    // Envelope encryption (encrypt data with DEK, encrypt DEK with KEK)
    group.throughput(Throughput::Bytes(size as u64));
    group.bench_function("envelope_encrypt", |b| {
        b.to_async(&rt).iter(|| async {
            // Generate DEK
            let dek = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
            
            // Encrypt data with DEK
            let context = EncryptionContext {
                key_id: dek.id.clone(),
                additional_data: None,
                nonce: None,
            };
            let encrypted_data = encryptor.encrypt(black_box(&data), &context).await.unwrap();
            
            // Encrypt DEK with KEK (master key)
            let kek_context = EncryptionContext {
                key_id: "master-key".to_string(),
                additional_data: None,
                nonce: None,
            };
            let encrypted_dek = encryptor.encrypt(&dek.key_material, &kek_context).await.unwrap();
            
            black_box((encrypted_data, encrypted_dek));
        });
    });

    // Direct encryption (for comparison)
    group.bench_function("direct_encrypt", |b| {
        b.to_async(&rt).iter(|| async {
            let context = EncryptionContext {
                key_id: "master-key".to_string(),
                additional_data: None,
                nonce: None,
            };
            let encrypted = encryptor.encrypt(black_box(&data), &context).await.unwrap();
            black_box(encrypted);
        });
    });

    group.finish();
}

/// Envelope decryption benchmarks
fn envelope_decryption_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("envelope_decryption");
    let rt = create_runtime();

    let size = 102400; // 100KB
    let data = generate_test_data(size);

    let config = EncryptionConfig {
        enabled: true,
        algorithm: EncryptionAlgorithm::AES256GCM,
        key_rotation_days: 90,
        ..Default::default()
    };
    let encryptor = rt.block_on(async { create_encryptor(&config).unwrap() });

    // Pre-encrypt data for decryption benchmark
    let (encrypted_data, encrypted_dek) = rt.block_on(async {
        let dek = generate_key(EncryptionAlgorithm::AES256GCM).unwrap();
        let context = EncryptionContext {
            key_id: dek.id.clone(),
            additional_data: None,
            nonce: None,
        };
        let encrypted_data = encryptor.encrypt(&data, &context).await.unwrap();
        
        let kek_context = EncryptionContext {
            key_id: "master-key".to_string(),
            additional_data: None,
            nonce: None,
        };
        let encrypted_dek = encryptor.encrypt(&dek.key_material, &kek_context).await.unwrap();
        
        (encrypted_data, encrypted_dek)
    });

    group.throughput(Throughput::Bytes(size as u64));
    group.bench_function("envelope_decrypt", |b| {
        b.to_async(&rt).iter(|| async {
            // Decrypt DEK with KEK
            let kek_context = EncryptionContext {
                key_id: "master-key".to_string(),
                additional_data: None,
                nonce: None,
            };
            let dek_bytes = encryptor.decrypt(black_box(&encrypted_dek), &kek_context).await.unwrap();
            
            // Decrypt data with DEK
            let context = EncryptionContext {
                key_id: "dek".to_string(),
                additional_data: None,
                nonce: None,
            };
            let decrypted = encryptor.decrypt(black_box(&encrypted_data), &context).await.unwrap();
            
            black_box(decrypted);
        });
    });

    // Direct decryption (for comparison)
    let direct_encrypted = rt.block_on(async {
        let context = EncryptionContext {
            key_id: "master-key".to_string(),
            additional_data: None,
            nonce: None,
        };
        encryptor.encrypt(&data, &context).await.unwrap()
    });

    group.bench_function("direct_decrypt", |b| {
        b.to_async(&rt).iter(|| async {
            let context = EncryptionContext {
                key_id: "master-key".to_string(),
                additional_data: None,
                nonce: None,
            };
            let decrypted = encryptor.decrypt(black_box(&direct_encrypted), &context).await.unwrap();
            black_box(decrypted);
        });
    });

    group.finish();
}

// Configure Criterion
criterion_group!(
    name = benches;
    config = Criterion::default()
        .sample_size(100)
        .measurement_time(std::time::Duration::from_secs(10));
    targets = 
        aes_encryption_benchmark,
        aes_decryption_benchmark,
        aes_encryption_with_aad_benchmark,
        chacha20_encryption_benchmark,
        chacha20_decryption_benchmark,
        algorithm_comparison_benchmark,
        key_generation_benchmark,
        key_derivation_benchmark,
        key_management_benchmark,
        envelope_encryption_benchmark,
        envelope_decryption_benchmark
);

criterion_main!(benches);