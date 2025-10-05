//! Comprehensive tests for audit logging functionality.
//!
//! This module contains extensive tests for all audit logging components including
//! event creation, async logging, storage backends, cryptographic signatures,
//! retention policies, querying, and integration scenarios.

use chrono::{DateTime, Duration, Utc};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;
use tempfile::TempDir;

// Note: These imports assume the audit module structure from the plan.
// Adjust paths as needed when the actual modules are implemented.
use security::audit::{
    event::{AuditEvent, EventType, Severity, EventResult},
    logger::{AuditLogger, AsyncAuditLogger},
    storage::{AuditStorage, FileAuditStorage, CompositeAuditStorage, RotationPolicy},
    signature::{AuditSigner, HmacSigner, Ed25519Signer, SignatureAlgorithm},
    retention::{RetentionPolicy, DeletionPolicy},
    query::{AuditQuery, OrderBy},
};
use security::error::{AuditResult, AuditError};
use security::config::AuditConfig;

// ============================================================================
// Event Tests
// ============================================================================

#[cfg(test)]
mod event_tests {
    use super::*;

    #[test]
    fn test_event_creation() {
        let event = AuditEvent::new(EventType::Authentication);
        
        assert!(!event.id.is_empty());
        assert_eq!(event.event_type, EventType::Authentication);
        assert!(event.timestamp <= Utc::now());
        assert_eq!(event.result, EventResult::Success); // Default
    }

    #[test]
    fn test_event_builder_pattern() {
        let event = AuditEvent::new(EventType::DataAccess)
            .with_user("user123".to_string())
            .with_resource("database:users".to_string())
            .with_action("read".to_string())
            .with_result(EventResult::Success)
            .with_detail("rows".to_string(), serde_json::json!(42));

        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.resource, Some("database:users".to_string()));
        assert_eq!(event.action, Some("read".to_string()));
        assert_eq!(event.result, EventResult::Success);
        assert_eq!(event.details.get("rows"), Some(&serde_json::json!(42)));
    }

    #[test]
    fn test_event_serialization() {
        let event = AuditEvent::new(EventType::Authentication)
            .with_user("user123".to_string())
            .with_result(EventResult::Success);

        // Test JSON serialization
        let json = serde_json::to_string(&event).expect("Failed to serialize");
        let deserialized: AuditEvent = serde_json::from_str(&json)
            .expect("Failed to deserialize");

        assert_eq!(event.id, deserialized.id);
        assert_eq!(event.event_type, deserialized.event_type);
        assert_eq!(event.user_id, deserialized.user_id);
    }

    #[test]
    fn test_event_hashing() {
        let event = AuditEvent::new(EventType::DataModification)
            .with_user("user123".to_string())
            .with_resource("users:456".to_string());

        let hash1 = event.hash();
        let hash2 = event.hash();

        // Same event should produce same hash
        assert_eq!(hash1, hash2);
        assert!(!hash1.is_empty());

        // Different event should produce different hash
        let event2 = AuditEvent::new(EventType::DataModification)
            .with_user("user456".to_string())
            .with_resource("users:456".to_string());

        let hash3 = event2.hash();
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_predefined_authentication_success() {
        let event = AuditEvent::authentication_success("user123");

        assert_eq!(event.event_type, EventType::Authentication);
        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.result, EventResult::Success);
        assert_eq!(event.severity, Severity::Info);
    }

    #[test]
    fn test_predefined_authentication_failure() {
        let event = AuditEvent::authentication_failure("user123", "Invalid password");

        assert_eq!(event.event_type, EventType::Authentication);
        assert_eq!(event.result, EventResult::Failure);
        assert_eq!(event.severity, Severity::Warning);
        assert!(event.error_message.is_some());
    }

    #[test]
    fn test_predefined_authorization_denied() {
        let event = AuditEvent::authorization_denied("user123", "database:users", "delete");

        assert_eq!(event.event_type, EventType::Authorization);
        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.resource, Some("database:users".to_string()));
        assert_eq!(event.action, Some("delete".to_string()));
        assert_eq!(event.result, EventResult::Denied);
        assert_eq!(event.severity, Severity::Warning);
    }

    #[test]
    fn test_predefined_data_access() {
        let event = AuditEvent::data_access("user123", "database:users", "SELECT");

        assert_eq!(event.event_type, EventType::DataAccess);
        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.resource, Some("database:users".to_string()));
        assert_eq!(event.action, Some("SELECT".to_string()));
    }

    #[test]
    fn test_predefined_data_modification() {
        let event = AuditEvent::data_modification("user123", "database:users", "UPDATE");

        assert_eq!(event.event_type, EventType::DataModification);
        assert_eq!(event.severity, Severity::Info);
    }

    #[test]
    fn test_predefined_configuration_change() {
        let event = AuditEvent::configuration_change(
            "admin123",
            "max_connections",
            "100",
            "200"
        );

        assert_eq!(event.event_type, EventType::ConfigurationChange);
        assert_eq!(event.user_id, Some("admin123".to_string()));
        assert_eq!(event.severity, Severity::Warning);
        assert!(event.details.contains_key("old_value"));
        assert!(event.details.contains_key("new_value"));
    }

    #[test]
    fn test_event_sanitization() {
        let mut event = AuditEvent::new(EventType::Authentication)
            .with_detail("password".to_string(), serde_json::json!("secret123"))
            .with_detail("token".to_string(), serde_json::json!("bearer_token"))
            .with_detail("username".to_string(), serde_json::json!("user123"));

        event.sanitize();

        // Sensitive fields should be removed or masked
        assert!(!event.details.contains_key("password") || 
                event.details.get("password") == Some(&serde_json::json!("[REDACTED]")));
        assert!(!event.details.contains_key("token") ||
                event.details.get("token") == Some(&serde_json::json!("[REDACTED]")));
        // Non-sensitive fields should remain
        assert_eq!(event.details.get("username"), Some(&serde_json::json!("user123")));
    }

    #[test]
    fn test_event_with_ip_and_user_agent() {
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        let event = AuditEvent::new(EventType::Authentication)
            .with_ip_address(ip)
            .with_user_agent("Mozilla/5.0".to_string());

        assert_eq!(event.ip_address, Some(ip));
        assert_eq!(event.user_agent, Some("Mozilla/5.0".to_string()));
    }
}

// ============================================================================
// Logger Tests
// ============================================================================

#[cfg(test)]
mod logger_tests {
    use super::*;
    use tokio::time::{sleep, Duration as TokioDuration};

    #[tokio::test]
    async fn test_async_logging() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig::default();
        let logger = AsyncAuditLogger::new(config, storage.clone(), None);
        logger.start().await;

        let event = AuditEvent::authentication_success("user123");
        logger.log(event.clone()).await.unwrap();

        // Give async task time to process
        sleep(TokioDuration::from_millis(100)).await;

        // Verify event was stored
        let retrieved = storage.retrieve(&event.id).await.unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, event.id);

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_event_chaining() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig::default();
        let logger = AsyncAuditLogger::new(config, storage.clone(), None);
        logger.start().await;

        // Log multiple events
        let event1 = AuditEvent::authentication_success("user123");
        let event2 = AuditEvent::data_access("user123", "database:users", "SELECT");
        let event3 = AuditEvent::data_modification("user123", "database:users", "UPDATE");

        logger.log(event1.clone()).await.unwrap();
        sleep(TokioDuration::from_millis(50)).await;
        logger.log(event2.clone()).await.unwrap();
        sleep(TokioDuration::from_millis(50)).await;
        logger.log(event3.clone()).await.unwrap();
        sleep(TokioDuration::from_millis(100)).await;

        // Verify chain integrity
        let retrieved2 = storage.retrieve(&event2.id).await.unwrap().unwrap();
        let retrieved3 = storage.retrieve(&event3.id).await.unwrap().unwrap();

        // Event 2 should have hash of event 1
        assert!(retrieved2.previous_event_hash.is_some());
        assert_eq!(retrieved2.previous_event_hash.unwrap(), event1.hash());

        // Event 3 should have hash of event 2
        assert!(retrieved3.previous_event_hash.is_some());
        assert_eq!(retrieved3.previous_event_hash.unwrap(), event2.hash());

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_filtering_by_level() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let mut config = AuditConfig::default();
        config.log_level = AuditLevel::SecurityOnly;

        let logger = AsyncAuditLogger::new(config, storage.clone(), None);
        logger.start().await;

        // Log security event (should be logged)
        let security_event = AuditEvent::new(EventType::SecurityEvent)
            .with_severity(Severity::Critical);
        logger.log(security_event.clone()).await.unwrap();

        // Log non-security event (should be filtered)
        let info_event = AuditEvent::new(EventType::SystemEvent)
            .with_severity(Severity::Info);
        logger.log(info_event.clone()).await.unwrap();

        sleep(TokioDuration::from_millis(100)).await;

        // Security event should be stored
        assert!(storage.retrieve(&security_event.id).await.unwrap().is_some());

        // Info event should be filtered out
        assert!(storage.retrieve(&info_event.id).await.unwrap().is_none());

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_rate_limiting() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let mut config = AuditConfig::default();
        config.rate_limit = Some(RateLimit {
            max_events_per_second: 10,
            max_events_per_user_per_second: 5,
        });

        let logger = AsyncAuditLogger::new(config, storage.clone(), None);
        logger.start().await;

        // Rapidly log events from same user
        for i in 0..20 {
            let event = AuditEvent::authentication_success("user123")
                .with_detail("attempt".to_string(), serde_json::json!(i));
            let _ = logger.log(event).await;
        }

        sleep(TokioDuration::from_millis(200)).await;

        // Count stored events
        let query = AuditQuery::builder()
            .user_id("user123".to_string())
            .build();
        let events = storage.query(&query).await.unwrap();

        // Should be rate limited (not all 20 events stored)
        assert!(events.len() < 20);
        assert!(events.len() <= 10); // Respects rate limit

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_error_handling_and_retries() {
        // Create storage that will fail initially
        let failing_storage = Arc::new(FailingStorage::new(3)); // Fail first 3 attempts

        let config = AuditConfig::default();
        let logger = AsyncAuditLogger::new(config, failing_storage.clone(), None);
        logger.start().await;

        let event = AuditEvent::authentication_success("user123");
        logger.log(event.clone()).await.unwrap();

        // Wait for retries
        sleep(TokioDuration::from_millis(500)).await;

        // Event should eventually be stored after retries
        assert_eq!(failing_storage.attempt_count(), 4); // Initial + 3 retries

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_metrics_tracking() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig::default();
        let logger = AsyncAuditLogger::new(config, storage, None);
        logger.start().await;

        // Log various events
        for i in 0..10 {
            let event = AuditEvent::authentication_success(&format!("user{}", i));
            logger.log(event).await.unwrap();
        }

        sleep(TokioDuration::from_millis(200)).await;

        let metrics = logger.metrics();
        assert_eq!(metrics.events_logged, 10);
        assert!(metrics.events_per_second > 0.0);
        assert_eq!(metrics.errors, 0);

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_batch_logging() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig {
            batch_size: 5,
            flush_interval_ms: 1000,
            ..Default::default()
        };

        let logger = AsyncAuditLogger::new(config, storage.clone(), None);
        logger.start().await;

        // Log events that should be batched
        let mut event_ids = Vec::new();
        for i in 0..5 {
            let event = AuditEvent::authentication_success(&format!("user{}", i));
            event_ids.push(event.id.clone());
            logger.log(event).await.unwrap();
        }

        sleep(TokioDuration::from_millis(200)).await;

        // All events should be stored
        for id in event_ids {
            assert!(storage.retrieve(&id).await.unwrap().is_some());
        }

        logger.stop().await;
    }
}

// ============================================================================
// Storage Tests
// ============================================================================

#[cfg(test)]
mod storage_tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn test_file_storage_write_and_read() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let event = AuditEvent::authentication_success("user123");
        storage.store(&event).await.unwrap();

        let retrieved = storage.retrieve(&event.id).await.unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, event.id);
    }

    #[tokio::test]
    async fn test_file_storage_rotation_daily() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Daily,
        ).unwrap();

        let event = AuditEvent::authentication_success("user123");
        storage.store(&event).await.unwrap();

        // Check that file was created with date in name
        let files: Vec<_> = fs::read_dir(temp_dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();

        assert!(!files.is_empty());
        let filename = files[0].file_name();
        let filename_str = filename.to_string_lossy();
        assert!(filename_str.contains(&Utc::now().format("%Y-%m-%d").to_string()));
    }

    #[tokio::test]
    async fn test_file_storage_rotation_size_based() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::SizeBased { max_size_mb: 1 },
        ).unwrap();

        // Log many events to trigger rotation
        for i in 0..1000 {
            let event = AuditEvent::authentication_success(&format!("user{}", i))
                .with_detail("data".to_string(), serde_json::json!("x".repeat(1000)));
            storage.store(&event).await.unwrap();
        }

        // Check that multiple files were created
        let files: Vec<_> = fs::read_dir(temp_dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();

        assert!(files.len() > 1, "Expected multiple log files due to rotation");
    }

    #[tokio::test]
    async fn test_file_permissions() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let event = AuditEvent::authentication_success("user123");
        storage.store(&event).await.unwrap();

        // Check file permissions (Unix only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let files: Vec<_> = fs::read_dir(temp_dir.path())
                .unwrap()
                .filter_map(|e| e.ok())
                .collect();

            assert!(!files.is_empty());
            let metadata = files[0].metadata().unwrap();
            let permissions = metadata.permissions();
            let mode = permissions.mode();

            // Should be 0600 (owner read/write only)
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[tokio::test]
    async fn test_batch_writes() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let events: Vec<_> = (0..10)
            .map(|i| AuditEvent::authentication_success(&format!("user{}", i)))
            .collect();

        storage.store_batch(&events).await.unwrap();

        // Verify all events were stored
        for event in &events {
            let retrieved = storage.retrieve(&event.id).await.unwrap();
            assert!(retrieved.is_some());
        }
    }

    #[tokio::test]
    async fn test_query_functionality() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        // Store events with different characteristics
        let event1 = AuditEvent::authentication_success("user123");
        let event2 = AuditEvent::authentication_failure("user456", "Invalid password");
        let event3 = AuditEvent::data_access("user123", "database:users", "SELECT");

        storage.store(&event1).await.unwrap();
        storage.store(&event2).await.unwrap();
        storage.store(&event3).await.unwrap();

        // Query by user
        let query = AuditQuery::builder()
            .user_id("user123".to_string())
            .build();
        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 2);

        // Query by event type
        let query = AuditQuery::builder()
            .event_type(EventType::Authentication)
            .build();
        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 2);

        // Query by result
        let query = AuditQuery::builder()
            .result(EventResult::Failure)
            .build();
        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 1);
    }

    #[tokio::test]
    async fn test_composite_storage() {
        let temp_dir1 = TempDir::new().unwrap();
        let temp_dir2 = TempDir::new().unwrap();

        let storage1 = Box::new(FileAuditStorage::new(
            temp_dir1.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap()) as Box<dyn AuditStorage>;

        let storage2 = Box::new(FileAuditStorage::new(
            temp_dir2.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap()) as Box<dyn AuditStorage>;

        let composite = CompositeAuditStorage::new(vec![storage1, storage2]);

        let event = AuditEvent::authentication_success("user123");
        composite.store(&event).await.unwrap();

        // Event should be in both storages
        let storage1_check = FileAuditStorage::new(
            temp_dir1.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();
        let storage2_check = FileAuditStorage::new(
            temp_dir2.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        assert!(storage1_check.retrieve(&event.id).await.unwrap().is_some());
        assert!(storage2_check.retrieve(&event.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_storage_error_handling() {
        // Try to create storage in non-existent directory without permission
        let result = FileAuditStorage::new(
            PathBuf::from("/nonexistent/path/audit"),
            RotationPolicy::Never,
        );

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_delete_before() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        // Store events with different timestamps
        let old_event = AuditEvent::new(EventType::Authentication)
            .with_timestamp(Utc::now() - Duration::days(10));
        let recent_event = AuditEvent::authentication_success("user123");

        storage.store(&old_event).await.unwrap();
        storage.store(&recent_event).await.unwrap();

        // Delete events older than 5 days
        let cutoff = Utc::now() - Duration::days(5);
        let deleted = storage.delete_before(cutoff).await.unwrap();

        assert_eq!(deleted, 1);

        // Old event should be gone
        assert!(storage.retrieve(&old_event.id).await.unwrap().is_none());

        // Recent event should remain
        assert!(storage.retrieve(&recent_event.id).await.unwrap().is_some());
    }
}

// ============================================================================
// Signature Tests
// ============================================================================

#[cfg(test)]
mod signature_tests {
    use super::*;

    #[test]
    fn test_hmac_signing_and_verification() {
        let key = b"test_signing_key_32_bytes_long!!".to_vec();
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);

        let event = AuditEvent::authentication_success("user123");
        let signature = signer.sign(&event).unwrap();

        assert!(!signature.is_empty());

        // Verify signature
        let valid = signer.verify(&event, &signature).unwrap();
        assert!(valid);

        // Modify event and verify signature fails
        let mut modified_event = event.clone();
        modified_event.user_id = Some("user456".to_string());
        let valid = signer.verify(&modified_event, &signature).unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_hmac_sha512() {
        let key = b"test_signing_key_32_bytes_long!!".to_vec();
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA512);

        let event = AuditEvent::authentication_success("user123");
        let signature = signer.sign(&event).unwrap();

        // SHA512 produces longer signatures
        assert!(signature.len() > 32);

        let valid = signer.verify(&event, &signature).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_ed25519_signing_and_verification() {
        let signer = Ed25519Signer::generate();

        let event = AuditEvent::authentication_success("user123");
        let signature = signer.sign(&event).unwrap();

        assert_eq!(signature.len(), 64); // Ed25519 signatures are 64 bytes

        // Verify signature
        let valid = signer.verify(&event, &signature).unwrap();
        assert!(valid);

        // Modify event and verify signature fails
        let mut modified_event = event.clone();
        modified_event.user_id = Some("user456".to_string());
        let valid = signer.verify(&modified_event, &signature).unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_event_serialization_for_signing() {
        let event = AuditEvent::new(EventType::Authentication)
            .with_user("user123".to_string())
            .with_resource("api".to_string())
            .with_detail("key1".to_string(), serde_json::json!("value1"))
            .with_detail("key2".to_string(), serde_json::json!(42));

        let serialized = event.serialize_for_signing();

        // Should be deterministic
        let serialized2 = event.serialize_for_signing();
        assert_eq!(serialized, serialized2);

        // Should not include signature field
        assert!(!serialized.contains("signature"));

        // Should be valid JSON
        let _: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    }

    #[test]
    fn test_merkle_tree_construction() {
        let events: Vec<_> = (0..8)
            .map(|i| AuditEvent::authentication_success(&format!("user{}", i)))
            .collect();

        let merkle_tree = MerkleTree::new(&events);
        let root = merkle_tree.root();

        assert!(!root.is_empty());
        assert_eq!(root.len(), 32); // SHA-256 hash
    }

    #[test]
    fn test_merkle_proof_verification() {
        let events: Vec<_> = (0..8)
            .map(|i| AuditEvent::authentication_success(&format!("user{}", i)))
            .collect();

        let merkle_tree = MerkleTree::new(&events);
        let root = merkle_tree.root();

        // Get proof for event at index 3
        let proof = merkle_tree.proof(3);
        let leaf_hash = events[3].hash();

        // Verify proof
        let valid = MerkleTree::verify_proof(&leaf_hash, &proof, root);
        assert!(valid);

        // Verify with wrong leaf fails
        let wrong_leaf = events[5].hash();
        let valid = MerkleTree::verify_proof(&wrong_leaf, &proof, root);
        assert!(!valid);
    }

    #[test]
    fn test_key_rotation() {
        let key1 = b"old_key_32_bytes_long_padding!!".to_vec();
        let key2 = b"new_key_32_bytes_long_padding!!".to_vec();

        let signer1 = HmacSigner::new(key1, SignatureAlgorithm::HMACSHA256);
        let signer2 = HmacSigner::new(key2, SignatureAlgorithm::HMACSHA256);

        let event = AuditEvent::authentication_success("user123");

        // Sign with old key
        let signature1 = signer1.sign(&event).unwrap();
        assert!(signer1.verify(&event, &signature1).unwrap());

        // Sign with new key
        let signature2 = signer2.sign(&event).unwrap();
        assert!(signer2.verify(&event, &signature2).unwrap());

        // Signatures should be different
        assert_ne!(signature1, signature2);

        // Old signature should not verify with new key
        assert!(!signer2.verify(&event, &signature1).unwrap());
    }

    #[test]
    fn test_tamper_detection() {
        let key = b"test_signing_key_32_bytes_long!!".to_vec();
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);

        let mut event = AuditEvent::authentication_success("user123");
        let signature = signer.sign(&event).unwrap();
        event.signature = Some(signature.clone());

        // Verify original event
        assert!(signer.verify(&event, &signature).unwrap());

        // Tamper with event
        event.user_id = Some("attacker".to_string());

        // Verification should fail
        assert!(!signer.verify(&event, &signature).unwrap());
    }

    #[test]
    fn test_signature_with_different_algorithms() {
        let event = AuditEvent::authentication_success("user123");

        // HMAC SHA-256
        let key = b"test_key_32_bytes_long_padding!!".to_vec();
        let signer_sha256 = HmacSigner::new(key.clone(), SignatureAlgorithm::HMACSHA256);
        let sig_sha256 = signer_sha256.sign(&event).unwrap();

        // HMAC SHA-512
        let signer_sha512 = HmacSigner::new(key, SignatureAlgorithm::HMACSHA512);
        let sig_sha512 = signer_sha512.sign(&event).unwrap();

        // Ed25519
        let signer_ed25519 = Ed25519Signer::generate();
        let sig_ed25519 = signer_ed25519.sign(&event).unwrap();

        // All should produce different signatures
        assert_ne!(sig_sha256, sig_sha512);
        assert_ne!(sig_sha256, sig_ed25519);
        assert_ne!(sig_sha512, sig_ed25519);

        // Each should verify with its own algorithm
        assert!(signer_sha256.verify(&event, &sig_sha256).unwrap());
        assert!(signer_sha512.verify(&event, &sig_sha512).unwrap());
        assert!(signer_ed25519.verify(&event, &sig_ed25519).unwrap());
    }
}

// ============================================================================
// Retention Tests
// ============================================================================

#[cfg(test)]
mod retention_tests {
    use super::*;

    #[tokio::test]
    async fn test_retention_policy_evaluation() {
        let policy = RetentionPolicy::new(Duration::days(30));

        let old_event = AuditEvent::new(EventType::Authentication)
            .with_timestamp(Utc::now() - Duration::days(60));
        let recent_event = AuditEvent::authentication_success("user123");

        assert!(policy.should_delete(&old_event));
        assert!(!policy.should_delete(&recent_event));
    }

    #[tokio::test]
    async fn test_archival_process() {
        let temp_dir = TempDir::new().unwrap();
        let archive_dir = TempDir::new().unwrap();

        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let archive_storage = FileArchiveStorage::new(
            archive_dir.path().to_path_buf(),
        ).unwrap();

        let policy = RetentionPolicy::new(Duration::days(30))
            .with_archive(Duration::days(7), Box::new(archive_storage));

        // Store old event that should be archived
        let old_event = AuditEvent::new(EventType::Authentication)
            .with_timestamp(Utc::now() - Duration::days(15));
        storage.store(&old_event).await.unwrap();

        // Apply retention policy
        let stats = policy.apply(&storage).await.unwrap();

        assert_eq!(stats.events_archived, 1);
        assert_eq!(stats.events_deleted, 0);
    }

    #[tokio::test]
    async fn test_deletion_process() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let policy = RetentionPolicy::new(Duration::days(30))
            .with_deletion_policy(DeletionPolicy::Immediate);

        // Store old events
        for i in 0..5 {
            let old_event = AuditEvent::new(EventType::Authentication)
                .with_timestamp(Utc::now() - Duration::days(60))
                .with_user(format!("user{}", i));
            storage.store(&old_event).await.unwrap();
        }

        // Store recent event
        let recent_event = AuditEvent::authentication_success("user123");
        storage.store(&recent_event).await.unwrap();

        // Apply retention policy
        let stats = policy.apply(&storage).await.unwrap();

        assert_eq!(stats.events_deleted, 5);

        // Recent event should still exist
        assert!(storage.retrieve(&recent_event.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_legal_hold_enforcement() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let mut policy = RetentionPolicy::new(Duration::days(30));
        policy.legal_hold = true;

        // Store old event
        let old_event = AuditEvent::new(EventType::Authentication)
            .with_timestamp(Utc::now() - Duration::days(60));
        storage.store(&old_event).await.unwrap();

        // Apply retention policy
        let stats = policy.apply(&storage).await.unwrap();

        // Nothing should be deleted due to legal hold
        assert_eq!(stats.events_deleted, 0);
        assert!(storage.retrieve(&old_event.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_compliance_based_retention_gdpr() {
        let policy = RetentionPolicy::gdpr();

        // GDPR typically requires shorter retention for personal data
        assert!(policy.retention_period <= Duration::days(365 * 2)); // 2 years max for most data
    }

    #[tokio::test]
    async fn test_compliance_based_retention_hipaa() {
        let policy = RetentionPolicy::hipaa();

        // HIPAA requires 6 years retention
        assert_eq!(policy.retention_period, Duration::days(365 * 6));
    }

    #[tokio::test]
    async fn test_compliance_based_retention_pci_dss() {
        let policy = RetentionPolicy::pci_dss();

        // PCI-DSS requires at least 1 year retention
        assert!(policy.retention_period >= Duration::days(365));
    }

    #[tokio::test]
    async fn test_compliance_based_retention_sox() {
        let policy = RetentionPolicy::sox();

        // SOX requires 7 years retention
        assert_eq!(policy.retention_period, Duration::days(365 * 7));
    }

    #[tokio::test]
    async fn test_gradual_deletion() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let policy = RetentionPolicy::new(Duration::days(30))
            .with_deletion_policy(DeletionPolicy::Gradual { batch_size: 2 });

        // Store 5 old events
        for i in 0..5 {
            let old_event = AuditEvent::new(EventType::Authentication)
                .with_timestamp(Utc::now() - Duration::days(60))
                .with_user(format!("user{}", i));
            storage.store(&old_event).await.unwrap();
        }

        // Apply retention policy (should delete in batches of 2)
        let stats = policy.apply(&storage).await.unwrap();

        // Should delete in batches
        assert!(stats.events_deleted <= 2);
    }
}

// ============================================================================
// Query Tests
// ============================================================================

#[cfg(test)]
mod query_tests {
    use super::*;

    #[test]
    fn test_query_builder_functionality() {
        let start = Utc::now() - Duration::days(7);
        let end = Utc::now();

        let query = AuditQuery::builder()
            .time_range(start, end)
            .user_id("user123".to_string())
            .event_type(EventType::Authentication)
            .severity(Severity::Critical)
            .resource("database:users".to_string())
            .action("delete".to_string())
            .result(EventResult::Success)
            .limit(100)
            .offset(0)
            .order_by(OrderBy::TimestampDesc)
            .build();

        assert_eq!(query.start_time, Some(start));
        assert_eq!(query.end_time, Some(end));
        assert_eq!(query.user_ids, Some(vec!["user123".to_string()]));
        assert_eq!(query.event_types, Some(vec![EventType::Authentication]));
        assert_eq!(query.severities, Some(vec![Severity::Critical]));
        assert_eq!(query.limit, Some(100));
        assert_eq!(query.offset, Some(0));
    }

    #[tokio::test]
    async fn test_query_execution_with_filters() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        // Store diverse events
        storage.store(&AuditEvent::authentication_success("user123")).await.unwrap();
        storage.store(&AuditEvent::authentication_failure("user456", "Invalid")).await.unwrap();
        storage.store(&AuditEvent::data_access("user123", "db:users", "SELECT")).await.unwrap();
        storage.store(&AuditEvent::authorization_denied("user789", "db:admin", "DELETE")).await.unwrap();

        // Query by user
        let query = AuditQuery::builder()
            .user_id("user123".to_string())
            .build();
        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 2);

        // Query by event type
        let query = AuditQuery::builder()
            .event_type(EventType::Authentication)
            .build();
        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 2);

        // Query by result
        let query = AuditQuery::builder()
            .result(EventResult::Denied)
            .build();
        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 1);
    }

    #[tokio::test]
    async fn test_pagination() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        // Store 20 events
        for i in 0..20 {
            let event = AuditEvent::authentication_success(&format!("user{}", i));
            storage.store(&event).await.unwrap();
        }

        // First page
        let query = AuditQuery::builder()
            .limit(10)
            .offset(0)
            .build();
        let page1 = storage.query(&query).await.unwrap();
        assert_eq!(page1.len(), 10);

        // Second page
        let query = AuditQuery::builder()
            .limit(10)
            .offset(10)
            .build();
        let page2 = storage.query(&query).await.unwrap();
        assert_eq!(page2.len(), 10);

        // Pages should have different events
        assert_ne!(page1[0].id, page2[0].id);
    }

    #[tokio::test]
    async fn test_aggregation_queries() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        // Store events from different users
        for i in 0..5 {
            storage.store(&AuditEvent::authentication_success("user1")).await.unwrap();
            storage.store(&AuditEvent::authentication_success("user2")).await.unwrap();
        }

        let query = AuditQuery::builder().build();

        // Count by user
        let counts = storage.count_by_user(&query).await.unwrap();
        assert_eq!(counts.get("user1"), Some(&5));
        assert_eq!(counts.get("user2"), Some(&5));

        // Count by event type
        let counts = storage.count_by_event_type(&query).await.unwrap();
        assert_eq!(counts.get(&EventType::Authentication), Some(&10));
    }

    #[tokio::test]
    async fn test_report_generation() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        // Store various events
        storage.store(&AuditEvent::authentication_success("user123")).await.unwrap();
        storage.store(&AuditEvent::data_access("user123", "db:users", "SELECT")).await.unwrap();
        storage.store(&AuditEvent::data_modification("user123", "db:users", "UPDATE")).await.unwrap();

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now();

        // Generate access report
        let report = storage.generate_access_report("user123", start, end).await.unwrap();
        assert_eq!(report.user_id, "user123");
        assert!(report.total_accesses >= 2);

        // Generate change report
        let report = storage.generate_change_report("db:users", start, end).await.unwrap();
        assert_eq!(report.resource, "db:users");
        assert!(report.total_changes >= 1);
    }

    #[tokio::test]
    async fn test_time_range_query() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let now = Utc::now();

        // Store events at different times
        let old_event = AuditEvent::new(EventType::Authentication)
            .with_timestamp(now - Duration::days(10));
        let recent_event = AuditEvent::authentication_success("user123");

        storage.store(&old_event).await.unwrap();
        storage.store(&recent_event).await.unwrap();

        // Query recent events only
        let query = AuditQuery::builder()
            .time_range(now - Duration::days(1), now)
            .build();
        let results = storage.query(&query).await.unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, recent_event.id);
    }

    #[tokio::test]
    async fn test_search_text_query() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        let event1 = AuditEvent::authentication_success("user123")
            .with_detail("message".to_string(), serde_json::json!("Login from mobile app"));
        let event2 = AuditEvent::authentication_success("user456")
            .with_detail("message".to_string(), serde_json::json!("Login from web browser"));

        storage.store(&event1).await.unwrap();
        storage.store(&event2).await.unwrap();

        // Search for "mobile"
        let query = AuditQuery::builder()
            .search("mobile".to_string())
            .build();
        let results = storage.query(&query).await.unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, event1.id);
    }
}

// ============================================================================
// Integration Tests
// ============================================================================

#[cfg(test)]
mod integration_tests {
    use super::*;

    #[tokio::test]
    async fn test_audit_logging_with_authentication() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig::default();
        let logger = AsyncAuditLogger::new(config, storage.clone(), None);
        logger.start().await;

        // Simulate authentication flow
        logger.log_authentication("user123", true, HashMap::new()).await.unwrap();
        
        sleep(TokioDuration::from_millis(100)).await;

        // Query authentication events
        let query = AuditQuery::builder()
            .event_type(EventType::Authentication)
            .user_id("user123".to_string())
            .build();
        let events = storage.query(&query).await.unwrap();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].result, EventResult::Success);

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_audit_logging_with_rbac() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig::default();
        let logger = AsyncAuditLogger::new(config, storage.clone(), None);
        logger.start().await;

        // Simulate authorization checks
        logger.log_authorization("user123", "database:users", "read", true).await.unwrap();
        logger.log_authorization("user123", "database:admin", "write", false).await.unwrap();

        sleep(TokioDuration::from_millis(100)).await;

        // Query authorization events
        let query = AuditQuery::builder()
            .event_type(EventType::Authorization)
            .user_id("user123".to_string())
            .build();
        let events = storage.query(&query).await.unwrap();

        assert_eq!(events.len(), 2);
        assert_eq!(events.iter().filter(|e| e.result == EventResult::Success).count(), 1);
        assert_eq!(events.iter().filter(|e| e.result == EventResult::Denied).count(), 1);

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_end_to_end_audit_trail() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let key = b"test_signing_key_32_bytes_long!!".to_vec();
        let signer = Arc::new(HmacSigner::new(key, SignatureAlgorithm::HMACSHA256));

        let config = AuditConfig::default();
        let logger = AsyncAuditLogger::new(config, storage.clone(), Some(signer.clone()));
        logger.start().await;

        // Simulate complete user session
        logger.log_authentication("user123", true, HashMap::new()).await.unwrap();
        sleep(TokioDuration::from_millis(50)).await;

        logger.log_authorization("user123", "database:users", "read", true).await.unwrap();
        sleep(TokioDuration::from_millis(50)).await;

        logger.log_data_access("user123", "database:users", "SELECT").await.unwrap();
        sleep(TokioDuration::from_millis(50)).await;

        logger.log_data_modification("user123", "database:users", "UPDATE").await.unwrap();
        sleep(TokioDuration::from_millis(100)).await;

        // Query all events for user
        let query = AuditQuery::builder()
            .user_id("user123".to_string())
            .order_by(OrderBy::TimestampAsc)
            .build();
        let events = storage.query(&query).await.unwrap();

        assert_eq!(events.len(), 4);

        // Verify event chain
        for i in 1..events.len() {
            assert!(events[i].previous_event_hash.is_some());
            assert_eq!(events[i].previous_event_hash.as_ref().unwrap(), &events[i-1].hash());
        }

        // Verify signatures
        for event in &events {
            assert!(event.signature.is_some());
            let valid = signer.verify(event, event.signature.as_ref().unwrap()).unwrap();
            assert!(valid);
        }

        logger.stop().await;
    }

    #[tokio::test]
    async fn test_audit_with_retention_and_compliance() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig::default();
        let logger = AsyncAuditLogger::new(config, storage.clone(), None);
        logger.start().await;

        // Log events
        for i in 0..10 {
            logger.log_authentication(&format!("user{}", i), true, HashMap::new()).await.unwrap();
        }

        sleep(TokioDuration::from_millis(200)).await;

        // Apply retention policy
        let policy = RetentionPolicy::hipaa(); // 6 years
        let stats = policy.apply(storage.as_ref()).await.unwrap();

        // No events should be deleted (all recent)
        assert_eq!(stats.events_deleted, 0);

        // Verify all events still exist
        let query = AuditQuery::builder().build();
        let events = storage.query(&query).await.unwrap();
        assert_eq!(events.len(), 10);

        logger.stop().await;
    }
}

// ============================================================================
// Performance Tests
// ============================================================================

#[cfg(test)]
mod performance_tests {
    use super::*;
    use std::time::Instant;

    #[tokio::test]
    async fn benchmark_logging_throughput() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig {
            async_logging: true,
            batch_size: 100,
            ..Default::default()
        };
        let logger = AsyncAuditLogger::new(config, storage, None);
        logger.start().await;

        let start = Instant::now();
        let num_events = 1000;

        for i in 0..num_events {
            let event = AuditEvent::authentication_success(&format!("user{}", i % 100));
            logger.log(event).await.unwrap();
        }

        sleep(TokioDuration::from_millis(500)).await;
        let duration = start.elapsed();

        let throughput = num_events as f64 / duration.as_secs_f64();
        println!("Logging throughput: {:.2} events/second", throughput);

        assert!(throughput > 100.0, "Throughput too low: {}", throughput);

        logger.stop().await;
    }

    #[tokio::test]
    async fn benchmark_query_performance() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap();

        // Store 1000 events
        for i in 0..1000 {
            let event = AuditEvent::authentication_success(&format!("user{}", i % 10));
            storage.store(&event).await.unwrap();
        }

        // Benchmark query
        let start = Instant::now();
        let query = AuditQuery::builder()
            .user_id("user5".to_string())
            .build();
        let results = storage.query(&query).await.unwrap();
        let duration = start.elapsed();

        println!("Query duration: {:?} for {} results", duration, results.len());
        assert!(duration.as_millis() < 1000, "Query too slow: {:?}", duration);
    }

    #[tokio::test]
    async fn benchmark_signature_verification() {
        let key = b"test_signing_key_32_bytes_long!!".to_vec();
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);

        let event = AuditEvent::authentication_success("user123");
        let signature = signer.sign(&event).unwrap();

        let start = Instant::now();
        let iterations = 10000;

        for _ in 0..iterations {
            let _ = signer.verify(&event, &signature).unwrap();
        }

        let duration = start.elapsed();
        let throughput = iterations as f64 / duration.as_secs_f64();

        println!("Signature verification throughput: {:.2} verifications/second", throughput);
        assert!(throughput > 1000.0, "Verification too slow: {}", throughput);
    }

    #[tokio::test]
    async fn benchmark_concurrent_logging() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        ).unwrap());

        let config = AuditConfig::default();
        let logger = Arc::new(AsyncAuditLogger::new(config, storage, None));
        logger.start().await;

        let start = Instant::now();
        let num_tasks = 10;
        let events_per_task = 100;

        let mut handles = vec![];
        for task_id in 0..num_tasks {
            let logger_clone = logger.clone();
            let handle = tokio::spawn(async move {
                for i in 0..events_per_task {
                    let event = AuditEvent::authentication_success(
                        &format!("user_{}_{}", task_id, i)
                    );
                    logger_clone.log(event).await.unwrap();
                }
            });
            handles.push(handle);
        }

        for handle in handles {
            handle.await.unwrap();
        }

        sleep(TokioDuration::from_millis(500)).await;
        let duration = start.elapsed();

        let total_events = num_tasks * events_per_task;
        let throughput = total_events as f64 / duration.as_secs_f64();

        println!("Concurrent logging throughput: {:.2} events/second", throughput);
        assert!(throughput > 100.0, "Concurrent throughput too low: {}", throughput);

        logger.stop().await;
    }
}

// ============================================================================
// Mock Implementations for Testing
// ============================================================================

/// Mock storage that fails for the first N attempts
struct FailingStorage {
    attempts: Arc<RwLock<usize>>,
    fail_count: usize,
    inner: Arc<RwLock<HashMap<String, AuditEvent>>>,
}

impl FailingStorage {
    fn new(fail_count: usize) -> Self {
        Self {
            attempts: Arc::new(RwLock::new(0)),
            fail_count,
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn attempt_count(&self) -> usize {
        *self.attempts.blocking_read()
    }
}

#[async_trait::async_trait]
impl AuditStorage for FailingStorage {
    async fn store(&self, event: &AuditEvent) -> AuditResult<()> {
        let mut attempts = self.attempts.write().await;
        *attempts += 1;

        if *attempts <= self.fail_count {
            return Err(AuditError::StorageError("Simulated failure".to_string()));
        }

        let mut inner = self.inner.write().await;
        inner.insert(event.id.clone(), event.clone());
        Ok(())
    }

    async fn store_batch(&self, events: &[AuditEvent]) -> AuditResult<()> {
        for event in events {
            self.store(event).await?;
        }
        Ok(())
    }

    async fn retrieve(&self, event_id: &str) -> AuditResult<Option<AuditEvent>> {
        let inner = self.inner.read().await;
        Ok(inner.get(event_id).cloned())
    }

    async fn query(&self, _query: &AuditQuery) -> AuditResult<Vec<AuditEvent>> {
        let inner = self.inner.read().await;
        Ok(inner.values().cloned().collect())
    }

    async fn delete_before(&self, _timestamp: DateTime<Utc>) -> AuditResult<u64> {
        Ok(0)
    }

    async fn count(&self) -> AuditResult<u64> {
        let inner = self.inner.read().await;
        Ok(inner.len() as u64)
    }
}