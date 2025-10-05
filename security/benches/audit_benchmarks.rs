use criterion::{
    black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput,
};
use dabstract_security::audit::{
    event::{AuditEvent, EventResult, EventType, Severity},
    logger::{AsyncAuditLogger, AuditLogger},
    query::{AuditQuery, OrderBy},
    signature::{Ed25519Signer, HmacSigner, SignatureAlgorithm},
    storage::{AuditStorage, FileAuditStorage, InMemoryAuditStorage},
};
use dabstract_security::config::AuditConfig;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::runtime::Runtime;

// Helper function to create a sample audit event
fn create_sample_event(size: usize) -> AuditEvent {
    let mut event = AuditEvent::new(EventType::DataAccess)
        .with_user("user123".to_string())
        .with_resource("database.table".to_string())
        .with_action("read".to_string())
        .with_result(EventResult::Success);

    // Add details to increase event size
    for i in 0..size {
        event = event.with_detail(
            format!("field_{}", i),
            serde_json::json!(format!("value_{}", i)),
        );
    }

    event
}

// Helper function to create multiple events
fn create_events(count: usize, detail_size: usize) -> Vec<AuditEvent> {
    (0..count)
        .map(|i| {
            let mut event = AuditEvent::new(EventType::DataAccess)
                .with_user(format!("user{}", i % 100))
                .with_resource(format!("resource{}", i % 50))
                .with_action("read".to_string())
                .with_result(EventResult::Success);

            for j in 0..detail_size {
                event = event.with_detail(
                    format!("field_{}", j),
                    serde_json::json!(format!("value_{}_{}", i, j)),
                );
            }

            event
        })
        .collect()
}

// Logging Benchmarks
fn logging_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("audit_logging");
    let rt = Runtime::new().unwrap();

    // Synchronous logging benchmark
    group.bench_function("sync_logging_single", |b| {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );

        b.iter(|| {
            let event = create_sample_event(5);
            rt.block_on(async { storage.store(&event).await.unwrap() });
        });
    });

    // Asynchronous logging benchmark
    group.bench_function("async_logging_single", |b| {
        let temp_dir = TempDir::new().unwrap();
        let config = AuditConfig {
            enabled: true,
            async_logging: true,
            buffer_size: 1000,
            flush_interval_ms: 1000,
            ..Default::default()
        };
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );
        let logger = AsyncAuditLogger::new(config, storage, None);
        logger.start();

        b.iter(|| {
            let event = create_sample_event(5);
            rt.block_on(async { logger.log(event).await.unwrap() });
        });

        logger.stop();
    });

    // Batch logging benchmark
    for batch_size in [10, 100, 1000].iter() {
        group.throughput(Throughput::Elements(*batch_size as u64));
        group.bench_with_input(
            BenchmarkId::new("batch_logging", batch_size),
            batch_size,
            |b, &size| {
                let temp_dir = TempDir::new().unwrap();
                let storage = Arc::new(
                    FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default())
                        .unwrap(),
                );

                b.iter(|| {
                    let events = create_events(size, 5);
                    rt.block_on(async { storage.store_batch(&events).await.unwrap() });
                });
            },
        );
    }

    // Compare sync vs async
    group.bench_function("sync_vs_async_comparison_sync", |b| {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );

        b.iter(|| {
            let events = create_events(100, 5);
            rt.block_on(async {
                for event in events {
                    storage.store(&event).await.unwrap();
                }
            });
        });
    });

    group.bench_function("sync_vs_async_comparison_async", |b| {
        let temp_dir = TempDir::new().unwrap();
        let config = AuditConfig {
            enabled: true,
            async_logging: true,
            buffer_size: 1000,
            flush_interval_ms: 1000,
            ..Default::default()
        };
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );
        let logger = AsyncAuditLogger::new(config, storage, None);
        logger.start();

        b.iter(|| {
            let events = create_events(100, 5);
            rt.block_on(async {
                for event in events {
                    logger.log(event).await.unwrap();
                }
            });
        });

        logger.stop();
    });

    group.finish();
}

// Storage Benchmarks
fn storage_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("audit_storage");
    let rt = Runtime::new().unwrap();

    // File storage write benchmark
    for event_size in [1, 10, 50, 100].iter() {
        group.throughput(Throughput::Elements(1));
        group.bench_with_input(
            BenchmarkId::new("file_storage_write", event_size),
            event_size,
            |b, &size| {
                let temp_dir = TempDir::new().unwrap();
                let storage =
                    FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default())
                        .unwrap();

                b.iter(|| {
                    let event = create_sample_event(size);
                    rt.block_on(async { storage.store(&event).await.unwrap() });
                });
            },
        );
    }

    // File storage read benchmark
    group.bench_function("file_storage_read", |b| {
        let temp_dir = TempDir::new().unwrap();
        let storage =
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap();

        // Pre-populate with events
        let events = create_events(100, 5);
        let event_ids: Vec<String> = events.iter().map(|e| e.id.clone()).collect();
        rt.block_on(async {
            storage.store_batch(&events).await.unwrap();
        });

        let mut idx = 0;
        b.iter(|| {
            let event_id = &event_ids[idx % event_ids.len()];
            idx += 1;
            rt.block_on(async { storage.retrieve(event_id).await.unwrap() });
        });
    });

    // File storage query benchmark
    group.bench_function("file_storage_query_simple", |b| {
        let temp_dir = TempDir::new().unwrap();
        let storage =
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap();

        // Pre-populate with events
        let events = create_events(1000, 5);
        rt.block_on(async {
            storage.store_batch(&events).await.unwrap();
        });

        b.iter(|| {
            let query = AuditQuery::builder()
                .limit(100)
                .order_by(OrderBy::TimestampDesc)
                .build();
            rt.block_on(async { storage.query(&query).await.unwrap() });
        });
    });

    // In-memory storage benchmark (for comparison)
    group.bench_function("memory_storage_write", |b| {
        let storage = InMemoryAuditStorage::new();

        b.iter(|| {
            let event = create_sample_event(5);
            rt.block_on(async { storage.store(&event).await.unwrap() });
        });
    });

    group.bench_function("memory_storage_read", |b| {
        let storage = InMemoryAuditStorage::new();

        // Pre-populate with events
        let events = create_events(100, 5);
        let event_ids: Vec<String> = events.iter().map(|e| e.id.clone()).collect();
        rt.block_on(async {
            storage.store_batch(&events).await.unwrap();
        });

        let mut idx = 0;
        b.iter(|| {
            let event_id = &event_ids[idx % event_ids.len()];
            idx += 1;
            rt.block_on(async { storage.retrieve(event_id).await.unwrap() });
        });
    });

    group.finish();
}

// Signature Benchmarks
fn signature_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("audit_signatures");

    // HMAC signing benchmark
    group.bench_function("hmac_sha256_sign", |b| {
        let key = vec![0u8; 32];
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);
        let event = create_sample_event(10);

        b.iter(|| {
            black_box(signer.sign(&event).unwrap());
        });
    });

    group.bench_function("hmac_sha512_sign", |b| {
        let key = vec![0u8; 64];
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA512);
        let event = create_sample_event(10);

        b.iter(|| {
            black_box(signer.sign(&event).unwrap());
        });
    });

    // HMAC verification benchmark
    group.bench_function("hmac_sha256_verify", |b| {
        let key = vec![0u8; 32];
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);
        let event = create_sample_event(10);
        let signature = signer.sign(&event).unwrap();

        b.iter(|| {
            black_box(signer.verify(&event, &signature).unwrap());
        });
    });

    // Ed25519 signing benchmark
    group.bench_function("ed25519_sign", |b| {
        let signer = Ed25519Signer::generate();
        let event = create_sample_event(10);

        b.iter(|| {
            black_box(signer.sign(&event).unwrap());
        });
    });

    // Ed25519 verification benchmark
    group.bench_function("ed25519_verify", |b| {
        let signer = Ed25519Signer::generate();
        let event = create_sample_event(10);
        let signature = signer.sign(&event).unwrap();

        b.iter(|| {
            black_box(signer.verify(&event, &signature).unwrap());
        });
    });

    // Compare HMAC vs Ed25519
    group.bench_function("comparison_hmac_sign", |b| {
        let key = vec![0u8; 32];
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);
        let event = create_sample_event(10);

        b.iter(|| {
            black_box(signer.sign(&event).unwrap());
        });
    });

    group.bench_function("comparison_ed25519_sign", |b| {
        let signer = Ed25519Signer::generate();
        let event = create_sample_event(10);

        b.iter(|| {
            black_box(signer.sign(&event).unwrap());
        });
    });

    // Signing with various event sizes
    for event_size in [1, 10, 50, 100].iter() {
        group.bench_with_input(
            BenchmarkId::new("hmac_sign_by_size", event_size),
            event_size,
            |b, &size| {
                let key = vec![0u8; 32];
                let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);
                let event = create_sample_event(size);

                b.iter(|| {
                    black_box(signer.sign(&event).unwrap());
                });
            },
        );
    }

    group.finish();
}

// Merkle Tree Benchmarks
fn merkle_tree_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_tree");

    // Merkle tree construction with various sizes
    for tree_size in [10, 100, 1000, 10000].iter() {
        group.throughput(Throughput::Elements(*tree_size as u64));
        group.bench_with_input(
            BenchmarkId::new("construction", tree_size),
            tree_size,
            |b, &size| {
                let events = create_events(size, 5);

                b.iter(|| {
                    black_box(MerkleTree::new(&events));
                });
            },
        );
    }

    // Merkle proof generation
    for tree_size in [100, 1000, 10000].iter() {
        group.bench_with_input(
            BenchmarkId::new("proof_generation", tree_size),
            tree_size,
            |b, &size| {
                let events = create_events(size, 5);
                let tree = MerkleTree::new(&events);

                b.iter(|| {
                    black_box(tree.proof(size / 2));
                });
            },
        );
    }

    // Merkle proof verification
    for tree_size in [100, 1000, 10000].iter() {
        group.bench_with_input(
            BenchmarkId::new("proof_verification", tree_size),
            tree_size,
            |b, &size| {
                let events = create_events(size, 5);
                let tree = MerkleTree::new(&events);
                let proof = tree.proof(size / 2);
                let leaf = events[size / 2].hash();
                let root = tree.root();

                b.iter(|| {
                    black_box(MerkleTree::verify_proof(&leaf, &proof, root));
                });
            },
        );
    }

    group.finish();
}

// Query Benchmarks
fn query_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("audit_queries");
    let rt = Runtime::new().unwrap();

    // Simple query (time range)
    group.bench_function("simple_query_time_range", |b| {
        let temp_dir = TempDir::new().unwrap();
        let storage =
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap();

        // Pre-populate with events
        let events = create_events(10000, 5);
        rt.block_on(async {
            storage.store_batch(&events).await.unwrap();
        });

        b.iter(|| {
            let query = AuditQuery::builder()
                .time_range(
                    chrono::Utc::now() - chrono::Duration::hours(1),
                    chrono::Utc::now(),
                )
                .limit(100)
                .build();
            rt.block_on(async { storage.query(&query).await.unwrap() });
        });
    });

    // Complex query (multiple filters)
    group.bench_function("complex_query_multiple_filters", |b| {
        let temp_dir = TempDir::new().unwrap();
        let storage =
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap();

        // Pre-populate with events
        let events = create_events(10000, 5);
        rt.block_on(async {
            storage.store_batch(&events).await.unwrap();
        });

        b.iter(|| {
            let query = AuditQuery::builder()
                .user_id("user50".to_string())
                .event_type(EventType::DataAccess)
                .severity(Severity::Info)
                .resource("resource25".to_string())
                .limit(100)
                .build();
            rt.block_on(async { storage.query(&query).await.unwrap() });
        });
    });

    // Aggregation query
    group.bench_function("aggregation_query_count_by_user", |b| {
        let temp_dir = TempDir::new().unwrap();
        let storage =
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap();

        // Pre-populate with events
        let events = create_events(10000, 5);
        rt.block_on(async {
            storage.store_batch(&events).await.unwrap();
        });

        b.iter(|| {
            let query = AuditQuery::builder().build();
            let results = rt.block_on(async { storage.query(&query).await.unwrap() });
            let mut counts: HashMap<String, u64> = HashMap::new();
            for event in results {
                if let Some(user_id) = event.user_id {
                    *counts.entry(user_id).or_insert(0) += 1;
                }
            }
            black_box(counts);
        });
    });

    // Query with various result set sizes
    for result_size in [10, 100, 1000, 10000].iter() {
        group.throughput(Throughput::Elements(*result_size as u64));
        group.bench_with_input(
            BenchmarkId::new("query_by_result_size", result_size),
            result_size,
            |b, &size| {
                let temp_dir = TempDir::new().unwrap();
                let storage =
                    FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default())
                        .unwrap();

                // Pre-populate with events
                let events = create_events(size, 5);
                rt.block_on(async {
                    storage.store_batch(&events).await.unwrap();
                });

                b.iter(|| {
                    let query = AuditQuery::builder().limit(size).build();
                    rt.block_on(async { storage.query(&query).await.unwrap() });
                });
            },
        );
    }

    group.finish();
}

// Throughput Benchmarks
fn throughput_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("audit_throughput");
    group.measurement_time(Duration::from_secs(10));
    let rt = Runtime::new().unwrap();

    // Maximum logging throughput (events/second)
    group.throughput(Throughput::Elements(1000));
    group.bench_function("max_throughput_no_signing", |b| {
        let temp_dir = TempDir::new().unwrap();
        let config = AuditConfig {
            enabled: true,
            async_logging: true,
            buffer_size: 10000,
            flush_interval_ms: 1000,
            ..Default::default()
        };
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );
        let logger = AsyncAuditLogger::new(config, storage, None);
        logger.start();

        b.iter(|| {
            let events = create_events(1000, 5);
            rt.block_on(async {
                for event in events {
                    logger.log(event).await.unwrap();
                }
            });
        });

        logger.stop();
    });

    // Throughput with HMAC signing
    group.throughput(Throughput::Elements(1000));
    group.bench_function("throughput_with_hmac_signing", |b| {
        let temp_dir = TempDir::new().unwrap();
        let config = AuditConfig {
            enabled: true,
            async_logging: true,
            buffer_size: 10000,
            flush_interval_ms: 1000,
            tamper_proof: true,
            ..Default::default()
        };
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );
        let key = vec![0u8; 32];
        let signer = Arc::new(HmacSigner::new(key, SignatureAlgorithm::HMACSHA256));
        let logger = AsyncAuditLogger::new(config, storage, Some(signer));
        logger.start();

        b.iter(|| {
            let events = create_events(1000, 5);
            rt.block_on(async {
                for event in events {
                    logger.log(event).await.unwrap();
                }
            });
        });

        logger.stop();
    });

    // Throughput with Ed25519 signing
    group.throughput(Throughput::Elements(1000));
    group.bench_function("throughput_with_ed25519_signing", |b| {
        let temp_dir = TempDir::new().unwrap();
        let config = AuditConfig {
            enabled: true,
            async_logging: true,
            buffer_size: 10000,
            flush_interval_ms: 1000,
            tamper_proof: true,
            ..Default::default()
        };
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );
        let signer = Arc::new(Ed25519Signer::generate());
        let logger = AsyncAuditLogger::new(config, storage, Some(signer));
        logger.start();

        b.iter(|| {
            let events = create_events(1000, 5);
            rt.block_on(async {
                for event in events {
                    logger.log(event).await.unwrap();
                }
            });
        });

        logger.stop();
    });

    // Throughput with different storage backends
    group.throughput(Throughput::Elements(1000));
    group.bench_function("throughput_file_storage", |b| {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );

        b.iter(|| {
            let events = create_events(1000, 5);
            rt.block_on(async {
                storage.store_batch(&events).await.unwrap();
            });
        });
    });

    group.throughput(Throughput::Elements(1000));
    group.bench_function("throughput_memory_storage", |b| {
        let storage = Arc::new(InMemoryAuditStorage::new());

        b.iter(|| {
            let events = create_events(1000, 5);
            rt.block_on(async {
                storage.store_batch(&events).await.unwrap();
            });
        });
    });

    group.finish();
}

// Latency Benchmarks
fn latency_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("audit_latency");
    group.measurement_time(Duration::from_secs(10));
    let rt = Runtime::new().unwrap();

    // P50, P95, P99 latency for logging
    group.bench_function("latency_single_event", |b| {
        let temp_dir = TempDir::new().unwrap();
        let config = AuditConfig {
            enabled: true,
            async_logging: true,
            buffer_size: 10000,
            flush_interval_ms: 1000,
            ..Default::default()
        };
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );
        let logger = AsyncAuditLogger::new(config, storage, None);
        logger.start();

        b.iter(|| {
            let event = create_sample_event(5);
            rt.block_on(async { logger.log(event).await.unwrap() });
        });

        logger.stop();
    });

    // Latency with various event sizes
    for event_size in [1, 10, 50, 100, 500].iter() {
        group.bench_with_input(
            BenchmarkId::new("latency_by_event_size", event_size),
            event_size,
            |b, &size| {
                let temp_dir = TempDir::new().unwrap();
                let config = AuditConfig {
                    enabled: true,
                    async_logging: true,
                    buffer_size: 10000,
                    flush_interval_ms: 1000,
                    ..Default::default()
                };
                let storage = Arc::new(
                    FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default())
                        .unwrap(),
                );
                let logger = AsyncAuditLogger::new(config, storage, None);
                logger.start();

                b.iter(|| {
                    let event = create_sample_event(size);
                    rt.block_on(async { logger.log(event).await.unwrap() });
                });

                logger.stop();
            },
        );
    }

    // Latency under load (concurrent logging)
    group.bench_function("latency_under_load", |b| {
        let temp_dir = TempDir::new().unwrap();
        let config = AuditConfig {
            enabled: true,
            async_logging: true,
            buffer_size: 10000,
            flush_interval_ms: 1000,
            ..Default::default()
        };
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), Default::default()).unwrap(),
        );
        let logger = Arc::new(AsyncAuditLogger::new(config, storage, None));
        logger.start();

        b.iter(|| {
            let logger_clone = logger.clone();
            rt.block_on(async {
                let mut handles = vec![];
                for _ in 0..10 {
                    let logger = logger_clone.clone();
                    let handle = tokio::spawn(async move {
                        for _ in 0..10 {
                            let event = create_sample_event(5);
                            logger.log(event).await.unwrap();
                        }
                    });
                    handles.push(handle);
                }
                for handle in handles {
                    handle.await.unwrap();
                }
            });
        });

        logger.stop();
    });

    group.finish();
}

// Placeholder for MerkleTree (would be implemented in the actual module)
struct MerkleTree {
    leaves: Vec<Vec<u8>>,
    root: Vec<u8>,
}

impl MerkleTree {
    fn new(events: &[AuditEvent]) -> Self {
        let leaves: Vec<Vec<u8>> = events.iter().map(|e| e.hash()).collect();
        let root = Self::compute_root(&leaves);
        Self { leaves, root }
    }

    fn compute_root(leaves: &[Vec<u8>]) -> Vec<u8> {
        if leaves.is_empty() {
            return vec![];
        }
        if leaves.len() == 1 {
            return leaves[0].clone();
        }
        // Simplified Merkle root computation
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for leaf in leaves {
            hasher.update(leaf);
        }
        hasher.finalize().to_vec()
    }

    fn root(&self) -> &[u8] {
        &self.root
    }

    fn proof(&self, index: usize) -> Vec<Vec<u8>> {
        // Simplified proof generation
        vec![self.leaves[index].clone()]
    }

    fn verify_proof(leaf: &[u8], proof: &[Vec<u8>], root: &[u8]) -> bool {
        // Simplified verification
        !proof.is_empty() && !root.is_empty()
    }
}

criterion_group!(
    benches,
    logging_benchmarks,
    storage_benchmarks,
    signature_benchmarks,
    merkle_tree_benchmarks,
    query_benchmarks,
    throughput_benchmarks,
    latency_benchmarks
);
criterion_main!(benches);