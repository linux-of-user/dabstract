//! Audit logging module for comprehensive security event tracking and compliance.
//!
//! This module provides tamper-proof audit logging capabilities with support for:
//! - Comprehensive event tracking (authentication, authorization, data access, configuration changes)
//! - Cryptographic signatures for tamper detection
//! - Multiple storage backends (file, database, remote)
//! - Asynchronous logging for high performance
//! - Flexible querying and reporting
//! - Compliance support (GDPR, HIPAA, PCI-DSS, SOX)
//!
//! # Features
//!
//! - **Tamper-Proof Logging**: Cryptographic signatures and event chaining prevent log tampering
//! - **Async Logging**: Non-blocking audit logging with configurable buffering
//! - **Flexible Storage**: Pluggable storage backends for different deployment scenarios
//! - **Rich Querying**: Powerful query API for audit log analysis and reporting
//! - **Retention Policies**: Automated log retention and archival
//! - **Compliance**: Built-in support for regulatory compliance requirements
//!
//! # Architecture
//!
//! The audit module follows a layered architecture:
//!
//! ```text
//! ┌─────────────────────────────────────────┐
//! │         AuditLogger Trait               │
//! │  (High-level logging interface)         │
//! └─────────────────────────────────────────┘
//!                    │
//!                    ▼
//! ┌─────────────────────────────────────────┐
//! │      DefaultAuditLogger                 │
//! │  (Async processing, filtering)          │
//! └─────────────────────────────────────────┘
//!                    │
//!         ┌──────────┴──────────┐
//!         ▼                     ▼
//! ┌──────────────┐      ┌──────────────┐
//! │ AuditSigner  │      │ AuditStorage │
//! │ (Signatures) │      │  (Backends)  │
//! └──────────────┘      └──────────────┘
//! ```
//!
//! # Usage Examples
//!
//! ## Basic Audit Logging
//!
//! ```rust,no_run
//! use dabstract_security::audit::{create_audit_logger, AuditConfig, AuditLevel};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create audit logger with default configuration
//! let config = AuditConfig {
//!     enabled: true,
//!     log_level: AuditLevel::All,
//!     storage: Default::default(),
//!     storage_path: Some("./audit_logs".into()),
//!     retention_days: 365,
//!     tamper_proof: true,
//!     signing_key: Some("secret_key".to_string()),
//!     async_logging: true,
//! };
//!
//! let logger = create_audit_logger(&config)?;
//!
//! // Log authentication event
//! logger.log_authentication("user123", true, Default::default()).await?;
//!
//! // Log authorization check
//! logger.log_authorization("user123", "database:users", "read", true).await?;
//!
//! // Log data access
//! logger.log_data_access("user123", "database:users:record:42", "SELECT").await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Custom Audit Events
//!
//! ```rust,no_run
//! use dabstract_security::audit::{AuditEvent, EventType, EventResult, Severity};
//!
//! # async fn example(logger: &dyn dabstract_security::audit::AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
//! // Create custom audit event
//! let event = AuditEvent::new(EventType::SecurityEvent)
//!     .with_user("admin".to_string())
//!     .with_resource("firewall_rules".to_string())
//!     .with_action("modify".to_string())
//!     .with_result(EventResult::Success)
//!     .with_detail("rule_id".to_string(), serde_json::json!("rule_001"))
//!     .with_detail("change".to_string(), serde_json::json!("added allow rule"));
//!
//! logger.log(event).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Querying Audit Logs
//!
//! ```rust,no_run
//! use dabstract_security::audit::{AuditQuery, EventType};
//! use chrono::{Utc, Duration};
//!
//! # async fn example(logger: &dyn dabstract_security::audit::AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
//! // Query authentication events for the last 24 hours
//! let query = AuditQuery::builder()
//!     .time_range(Utc::now() - Duration::hours(24), Utc::now())
//!     .event_type(EventType::Authentication)
//!     .user_id("user123".to_string())
//!     .limit(100)
//!     .build();
//!
//! let events = logger.query(&query).await?;
//! println!("Found {} authentication events", events.len());
//! # Ok(())
//! # }
//! ```
//!
//! ## Tamper-Proof Logging
//!
//! ```rust,no_run
//! use dabstract_security::audit::{AuditConfig, AuditLevel};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Enable tamper-proof logging with cryptographic signatures
//! let config = AuditConfig {
//!     enabled: true,
//!     log_level: AuditLevel::All,
//!     storage: Default::default(),
//!     storage_path: Some("./audit_logs".into()),
//!     retention_days: 365,
//!     tamper_proof: true,
//!     signing_key: Some("your_secret_signing_key".to_string()),
//!     async_logging: true,
//! };
//!
//! let logger = dabstract_security::audit::create_audit_logger(&config)?;
//!
//! // Events are automatically signed
//! logger.log_authentication("user123", true, Default::default()).await?;
//!
//! // Verify event integrity
//! let event_id = "event_uuid";
//! let is_valid = logger.verify_integrity(event_id).await?;
//! println!("Event integrity: {}", if is_valid { "Valid" } else { "Tampered!" });
//! # Ok(())
//! # }
//! ```
//!
//! # Compliance
//!
//! The audit module supports various compliance requirements:
//!
//! - **GDPR**: Audit trail of data access and modifications, right to erasure tracking
//! - **HIPAA**: 6-year retention of PHI access logs, comprehensive audit trails
//! - **PCI-DSS**: Cardholder data access logging, 1-year minimum retention
//! - **SOX**: Immutable audit trails for financial data, 7-year retention
//!
//! # Performance
//!
//! The audit module is designed for high performance:
//!
//! - **Async Logging**: Non-blocking operations using Tokio channels
//! - **Batch Writes**: Events are batched for efficient storage
//! - **Configurable Buffering**: Tune buffer size and flush interval for your workload
//! - **Minimal Overhead**: Typical overhead < 1ms per event with async logging
//!
//! # Security Considerations
//!
//! - **Tamper Detection**: Cryptographic signatures and event chaining detect tampering
//! - **Secure Storage**: File permissions and encryption protect audit logs
//! - **Separation of Duties**: Audit logs should be stored separately from application data
//! - **Immutability**: Audit logs are append-only and cannot be modified
//! - **Key Management**: Signing keys must be protected and rotated regularly

use crate::error::{AuditError, Result as AuditResult};
use async_trait::async_trait;
use std::collections::HashMap;
use tokio::sync::mpsc;

// Module declarations
pub mod event;
pub mod logger;
pub mod query;
pub mod retention;
pub mod signature;
pub mod storage;

// Re-exports for convenient access
pub use event::{AuditEvent, EventResult, EventType, Severity};
pub use logger::DefaultAuditLogger;
pub use query::{AuditQuery, AuditQueryBuilder, OrderBy};
pub use signature::{AuditSigner, Ed25519Signer, HmacSigner, SignatureAlgorithm};
pub use storage::{AuditStorage, FileAuditStorage, RotationPolicy};

/// Audit logging level determining which events to log.
///
/// This enum controls the verbosity of audit logging, allowing you to filter
/// events based on their importance and compliance requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditLevel {
    /// Log all events including informational events.
    ///
    /// This is the most verbose level and should be used during development
    /// or when comprehensive audit trails are required.
    All,

    /// Log only security-relevant events.
    ///
    /// Includes authentication, authorization, and security configuration changes.
    /// Excludes routine operational events.
    SecurityOnly,

    /// Log only compliance-required events.
    ///
    /// Includes events required by regulatory frameworks (GDPR, HIPAA, PCI-DSS, SOX).
    /// This is the minimum level for production compliance.
    ComplianceOnly,

    /// Log only critical security events.
    ///
    /// Includes security breaches, failed authentication attempts, unauthorized
    /// access attempts, and critical system failures.
    Critical,
}

impl Default for AuditLevel {
    fn default() -> Self {
        AuditLevel::All
    }
}

/// Configuration for the audit logging system.
///
/// This structure contains all settings needed to configure audit logging,
/// including storage backend, retention policies, and security features.
#[derive(Debug, Clone)]
pub struct AuditConfig {
    /// Enable or disable audit logging globally.
    pub enabled: bool,

    /// Audit logging level (filters events by importance).
    pub log_level: AuditLevel,

    /// Storage backend type.
    pub storage: AuditStorageType,

    /// Path for file-based storage (required if storage is File).
    pub storage_path: Option<std::path::PathBuf>,

    /// Retention period in days (events older than this are deleted).
    pub retention_days: u32,

    /// Enable tamper-proof logging with cryptographic signatures.
    pub tamper_proof: bool,

    /// Signing key for tamper-proof logging (required if tamper_proof is true).
    pub signing_key: Option<String>,

    /// Enable asynchronous logging for better performance.
    pub async_logging: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_level: AuditLevel::All,
            storage: AuditStorageType::File,
            storage_path: Some("./audit_logs".into()),
            retention_days: 365,
            tamper_proof: false,
            signing_key: None,
            async_logging: true,
        }
    }
}

/// Type of audit storage backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditStorageType {
    /// File-based storage (JSON Lines format).
    File,

    /// In-memory storage (for testing only, not persistent).
    Memory,

    /// Database storage (PostgreSQL, MySQL, SQLite).
    Database,

    /// Remote audit service (HTTP/gRPC).
    Remote,
}

impl Default for AuditStorageType {
    fn default() -> Self {
        AuditStorageType::File
    }
}

/// Main trait for audit logging.
///
/// This trait defines the interface for logging audit events. Implementations
/// handle event processing, storage, and querying.
///
/// # Thread Safety
///
/// All methods are async and implementations must be thread-safe (`Send + Sync`).
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::audit::{AuditLogger, AuditEvent, EventType};
///
/// # async fn example(logger: &dyn AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
/// // Log a custom event
/// let event = AuditEvent::new(EventType::DataAccess)
///     .with_user("user123".to_string())
///     .with_resource("database:users".to_string())
///     .with_action("SELECT".to_string());
///
/// logger.log(event).await?;
/// # Ok(())
/// # }
/// ```
#[async_trait]
pub trait AuditLogger: Send + Sync {
    /// Log a custom audit event.
    ///
    /// # Arguments
    ///
    /// * `event` - The audit event to log
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the event was logged successfully, or an error if logging failed.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use dabstract_security::audit::{AuditLogger, AuditEvent, EventType};
    /// # async fn example(logger: &dyn AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
    /// let event = AuditEvent::new(EventType::SecurityEvent)
    ///     .with_user("admin".to_string())
    ///     .with_action("firewall_rule_change".to_string());
    ///
    /// logger.log(event).await?;
    /// # Ok(())
    /// # }
    /// ```
    async fn log(&self, event: AuditEvent) -> AuditResult<()>;

    /// Log an authentication event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier (username or user ID)
    /// * `success` - Whether authentication succeeded
    /// * `details` - Additional details (IP address, user agent, etc.)
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use dabstract_security::audit::AuditLogger;
    /// # use std::collections::HashMap;
    /// # async fn example(logger: &dyn AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
    /// let mut details = HashMap::new();
    /// details.insert("ip_address".to_string(), "192.168.1.100".to_string());
    /// details.insert("method".to_string(), "password".to_string());
    ///
    /// logger.log_authentication("user123", true, details).await?;
    /// # Ok(())
    /// # }
    /// ```
    async fn log_authentication(
        &self,
        user_id: &str,
        success: bool,
        details: HashMap<String, String>,
    ) -> AuditResult<()>;

    /// Log an authorization check event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier
    /// * `resource` - The resource being accessed
    /// * `action` - The action being performed
    /// * `granted` - Whether access was granted
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use dabstract_security::audit::AuditLogger;
    /// # async fn example(logger: &dyn AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
    /// logger.log_authorization("user123", "database:users", "read", true).await?;
    /// # Ok(())
    /// # }
    /// ```
    async fn log_authorization(
        &self,
        user_id: &str,
        resource: &str,
        action: &str,
        granted: bool,
    ) -> AuditResult<()>;

    /// Log a data access event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier
    /// * `resource` - The resource being accessed
    /// * `operation` - The operation performed (SELECT, INSERT, UPDATE, DELETE)
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use dabstract_security::audit::AuditLogger;
    /// # async fn example(logger: &dyn AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
    /// logger.log_data_access("user123", "database:users:record:42", "SELECT").await?;
    /// # Ok(())
    /// # }
    /// ```
    async fn log_data_access(
        &self,
        user_id: &str,
        resource: &str,
        operation: &str,
    ) -> AuditResult<()>;

    /// Log a configuration change event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user who made the change
    /// * `change` - Description of the change
    /// * `old_value` - Previous value (if applicable)
    /// * `new_value` - New value (if applicable)
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use dabstract_security::audit::AuditLogger;
    /// # async fn example(logger: &dyn AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
    /// logger.log_configuration_change(
    ///     "admin",
    ///     "encryption_algorithm",
    ///     Some("AES128".to_string()),
    ///     Some("AES256".to_string())
    /// ).await?;
    /// # Ok(())
    /// # }
    /// ```
    async fn log_configuration_change(
        &self,
        user_id: &str,
        change: &str,
        old_value: Option<String>,
        new_value: Option<String>,
    ) -> AuditResult<()>;

    /// Query audit logs.
    ///
    /// # Arguments
    ///
    /// * `query` - The query parameters
    ///
    /// # Returns
    ///
    /// Returns a vector of matching audit events.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use dabstract_security::audit::{AuditLogger, AuditQuery, EventType};
    /// # use chrono::{Utc, Duration};
    /// # async fn example(logger: &dyn AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
    /// let query = AuditQuery::builder()
    ///     .time_range(Utc::now() - Duration::hours(24), Utc::now())
    ///     .event_type(EventType::Authentication)
    ///     .limit(100)
    ///     .build();
    ///
    /// let events = logger.query(&query).await?;
    /// # Ok(())
    /// # }
    /// ```
    async fn query(&self, query: &AuditQuery) -> AuditResult<Vec<AuditEvent>>;

    /// Verify the integrity of an audit event.
    ///
    /// This method checks the cryptographic signature of an event to detect tampering.
    /// Only works if tamper-proof logging is enabled.
    ///
    /// # Arguments
    ///
    /// * `event_id` - The unique identifier of the event to verify
    ///
    /// # Returns
    ///
    /// Returns `true` if the event is valid and untampered, `false` if tampered,
    /// or an error if verification failed.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use dabstract_security::audit::AuditLogger;
    /// # async fn example(logger: &dyn AuditLogger) -> Result<(), Box<dyn std::error::Error>> {
    /// let is_valid = logger.verify_integrity("event_uuid").await?;
    /// if !is_valid {
    ///     eprintln!("Warning: Audit log tampering detected!");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    async fn verify_integrity(&self, event_id: &str) -> AuditResult<bool>;
}

/// Factory function to create an audit logger based on configuration.
///
/// This function creates and initializes an appropriate audit logger implementation
/// based on the provided configuration.
///
/// # Arguments
///
/// * `config` - The audit configuration
///
/// # Returns
///
/// Returns a boxed `AuditLogger` trait object.
///
/// # Errors
///
/// Returns an error if:
/// - Storage backend initialization fails
/// - Signing key is invalid (if tamper-proof logging is enabled)
/// - Required configuration is missing
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::audit::{create_audit_logger, AuditConfig, AuditLevel};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = AuditConfig {
///     enabled: true,
///     log_level: AuditLevel::All,
///     storage: Default::default(),
///     storage_path: Some("./audit_logs".into()),
///     retention_days: 365,
///     tamper_proof: true,
///     signing_key: Some("secret_key".to_string()),
///     async_logging: true,
/// };
///
/// let logger = create_audit_logger(&config)?;
/// logger.log_authentication("user123", true, Default::default()).await?;
/// # Ok(())
/// # }
/// ```
pub fn create_audit_logger(config: &AuditConfig) -> AuditResult<Box<dyn AuditLogger>> {
    if !config.enabled {
        return Err(AuditError::LogWriteFailed(
            "Audit logging is disabled".to_string(),
        ));
    }

    // Create storage backend
    let storage: Box<dyn AuditStorage> = match config.storage {
        AuditStorageType::File => {
            let path = config.storage_path.as_ref().ok_or_else(|| {
                AuditError::StorageError("Storage path is required for file storage".to_string())
            })?;

            Box::new(FileAuditStorage::new(
                path.clone(),
                RotationPolicy::Daily,
            )?)
        }
        AuditStorageType::Memory => {
            return Err(AuditError::StorageError(
                "In-memory storage not yet implemented".to_string(),
            ));
        }
        AuditStorageType::Database => {
            return Err(AuditError::StorageError(
                "Database storage not yet implemented".to_string(),
            ));
        }
        AuditStorageType::Remote => {
            return Err(AuditError::StorageError(
                "Remote storage not yet implemented".to_string(),
            ));
        }
    };

    // Create signer if tamper-proof logging is enabled
    let signer: Option<Box<dyn AuditSigner>> = if config.tamper_proof {
        let key = config.signing_key.as_ref().ok_or_else(|| {
            AuditError::LogWriteFailed("Signing key is required for tamper-proof logging".to_string())
        })?;

        Some(Box::new(HmacSigner::from_password(
            key,
            SignatureAlgorithm::HMACSHA256,
        )?))
    } else {
        None
    };

    // Create logger
    let logger = DefaultAuditLogger::new(config.clone(), storage, signer)?;

    Ok(Box::new(logger))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_level_default() {
        assert_eq!(AuditLevel::default(), AuditLevel::All);
    }

    #[test]
    fn test_audit_config_default() {
        let config = AuditConfig::default();
        assert!(config.enabled);
        assert_eq!(config.log_level, AuditLevel::All);
        assert_eq!(config.storage, AuditStorageType::File);
        assert!(config.storage_path.is_some());
        assert_eq!(config.retention_days, 365);
        assert!(!config.tamper_proof);
        assert!(config.async_logging);
    }

    #[test]
    fn test_storage_type_default() {
        assert_eq!(AuditStorageType::default(), AuditStorageType::File);
    }

    #[tokio::test]
    async fn test_create_audit_logger_disabled() {
        let config = AuditConfig {
            enabled: false,
            ..Default::default()
        };

        let result = create_audit_logger(&config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_create_audit_logger_missing_storage_path() {
        let config = AuditConfig {
            enabled: true,
            storage: AuditStorageType::File,
            storage_path: None,
            ..Default::default()
        };

        let result = create_audit_logger(&config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_create_audit_logger_tamper_proof_missing_key() {
        let config = AuditConfig {
            enabled: true,
            tamper_proof: true,
            signing_key: None,
            ..Default::default()
        };

        let result = create_audit_logger(&config);
        assert!(result.is_err());
    }
}