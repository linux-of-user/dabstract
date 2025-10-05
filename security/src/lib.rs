//! # Universal Database Abstraction Layer - Security Module
//!
//! This module provides comprehensive security features for database operations including
//! encryption, authentication, authorization, audit logging, and compliance management.
//!
//! ## Features
//!
//! - **Encryption**: At-rest and in-transit encryption with multiple algorithms (AES-256-GCM, ChaCha20-Poly1305)
//! - **Key Management**: Secure key generation, rotation, and storage with KMS integration
//! - **Authentication**: JWT, OAuth2, SAML, and multi-factor authentication support
//! - **Authorization**: Role-based (RBAC) and attribute-based (ABAC) access control
//! - **Audit Logging**: Tamper-proof audit trails with cryptographic signatures
//! - **Compliance**: GDPR, HIPAA, PCI-DSS, and SOX compliance features
//!
//! ## Architecture
//!
//! The security module is organized into several submodules:
//!
//! - `error`: Comprehensive error types for security operations
//! - `config`: Configuration structures with builder pattern and presets
//! - `encryption`: Encryption implementations and key management
//! - `rbac`: Role-based and attribute-based access control
//! - `authentication`: Authentication mechanisms (JWT, OAuth2, SAML, MFA)
//! - `audit`: Audit logging with tamper-proof storage
//! - `compliance`: Compliance features for various regulations
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use universal_db_security::{SecurityContext, SecurityConfig};
//!
//! # async fn example() -> universal_db_security::Result<()> {
//! // Create security configuration
//! let config = SecurityConfig::production();
//!
//! // Initialize security context
//! let security = SecurityContext::new(config).await?;
//!
//! // Encrypt sensitive data
//! let plaintext = b"Sensitive data";
//! let ciphertext = security.encrypt(plaintext).await?;
//!
//! // Authenticate user
//! let credentials = Credentials::UsernamePassword {
//!     username: "user@example.com".to_string(),
//!     password: "secure_password".to_string(),
//! };
//! let token = security.authenticate(&credentials).await?;
//!
//! // Check permissions
//! let user = security.get_user(&token.access_token).await?;
//! let allowed = security.check_permission(
//!     &user,
//!     "users",
//!     Action::Read,
//!     &Context::default()
//! ).await?;
//!
//! // Log audit event
//! security.log_authentication(&user.id, true, Default::default()).await?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Encryption Example
//!
//! ```rust,no_run
//! use universal_db_security::{
//!     EncryptionConfig, EncryptionAlgorithm, create_encryptor, EncryptionContext
//! };
//!
//! # async fn example() -> universal_db_security::Result<()> {
//! // Configure encryption
//! let config = EncryptionConfig::builder()
//!     .algorithm(EncryptionAlgorithm::AES256GCM)
//!     .key_rotation_days(90)
//!     .build()?;
//!
//! // Create encryptor
//! let encryptor = create_encryptor(&config)?;
//!
//! // Encrypt data
//! let context = EncryptionContext {
//!     key_id: "primary".to_string(),
//!     additional_data: None,
//!     nonce: None,
//! };
//! let ciphertext = encryptor.encrypt(b"secret data", &context).await?;
//!
//! // Decrypt data
//! let plaintext = encryptor.decrypt(&ciphertext, &context).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## RBAC Example
//!
//! ```rust,no_run
//! use universal_db_security::{
//!     RbacConfig, create_access_control, User, Permission, Action, Context
//! };
//!
//! # async fn example() -> universal_db_security::Result<()> {
//! // Configure RBAC
//! let config = RbacConfig::builder()
//!     .cache_enabled(true)
//!     .cache_ttl_seconds(300)
//!     .build()?;
//!
//! // Create access control system
//! let rbac = create_access_control(&config)?;
//!
//! // Grant role to user
//! rbac.grant_role("user123", "admin").await?;
//!
//! // Check permission
//! let user = User::new("user123").with_role("admin");
//! let allowed = rbac.check_permission(
//!     &user,
//!     "database:users",
//!     Action::Read,
//!     &Context::default()
//! ).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Audit Logging Example
//!
//! ```rust,no_run
//! use universal_db_security::{
//!     AuditConfig, create_audit_logger, AuditEvent, EventType, Severity
//! };
//!
//! # async fn example() -> universal_db_security::Result<()> {
//! // Configure audit logging
//! let config = AuditConfig::builder()
//!     .tamper_proof(true)
//!     .retention_days(365)
//!     .build()?;
//!
//! // Create audit logger
//! let logger = create_audit_logger(&config)?;
//!
//! // Log security event
//! let event = AuditEvent::new(EventType::Authentication)
//!     .with_user("user123".to_string())
//!     .with_result(EventResult::Success);
//!
//! logger.log(event).await?;
//! # Ok(())
//! # }
//! ```

#![deny(unsafe_code)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::too_many_lines)]

// ============================================================================
// Module Declarations
// ============================================================================

pub mod error;
pub mod config;
pub mod encryption;
pub mod rbac;
pub mod authentication;
pub mod audit;
pub mod compliance;

// ============================================================================
// External Crate Imports
// ============================================================================

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

// ============================================================================
// Re-exports
// ============================================================================

// Error types
pub use error::{SecurityError, Result};
pub use error::{EncryptionError, AuthenticationError, AuthorizationError, AuditError};

// Configuration types
pub use config::{SecurityConfig, SecurityConfigBuilder};
pub use config::{EncryptionConfig, RbacConfig, AuthenticationConfig, AuditConfig, ComplianceConfig};

// Encryption types
pub use encryption::{Encryptor, EncryptionContext, EncryptionAlgorithm, EncryptionKey};
pub use encryption::{create_encryptor, generate_key, derive_key};

// RBAC types
pub use rbac::{AccessControl, User, Role, Permission, Policy, Action, Effect, Context};
pub use rbac::{create_access_control, AttributeValue};

// Authentication types
pub use authentication::{Authenticator, Credentials, AuthToken, Claims};
pub use authentication::{create_authenticator, hash_password, verify_password};

// Audit types
pub use audit::{AuditLogger, AuditEvent, AuditLevel, EventType, Severity, EventResult};
pub use audit::{create_audit_logger, AuditQuery};

// Compliance types
pub use compliance::{ComplianceCheck, ComplianceStatus, ComplianceSeverity, ComplianceReport};

// ============================================================================
// Core Trait Definitions
// ============================================================================

/// Encryption trait for data encryption and decryption operations
///
/// This trait defines the interface for encryption operations. Implementations
/// provide algorithm-specific functionality while maintaining a consistent API.
#[async_trait]
pub trait EncryptorTrait: Send + Sync {
    /// Encrypt plaintext data
    ///
    /// # Arguments
    ///
    /// * `plaintext` - Data to encrypt
    /// * `context` - Encryption context (key ID, AAD, nonce)
    ///
    /// # Returns
    ///
    /// Encrypted ciphertext or an error
    async fn encrypt(&self, plaintext: &[u8], context: &EncryptionContext) -> Result<Vec<u8>>;
    
    /// Decrypt ciphertext data
    ///
    /// # Arguments
    ///
    /// * `ciphertext` - Data to decrypt
    /// * `context` - Encryption context (key ID, AAD, nonce)
    ///
    /// # Returns
    ///
    /// Decrypted plaintext or an error
    async fn decrypt(&self, ciphertext: &[u8], context: &EncryptionContext) -> Result<Vec<u8>>;
    
    /// Rotate encryption keys
    ///
    /// Generates a new encryption key and optionally re-encrypts existing data.
    ///
    /// # Returns
    ///
    /// Ok if rotation succeeded, error otherwise
    async fn rotate_keys(&mut self) -> Result<()>;
    
    /// Get the encryption algorithm used by this encryptor
    ///
    /// # Returns
    ///
    /// The encryption algorithm
    fn algorithm(&self) -> EncryptionAlgorithm;
}

/// Access control trait for authorization operations
///
/// This trait defines the interface for role-based and attribute-based access control.
#[async_trait]
pub trait AccessControlTrait: Send + Sync {
    /// Check if a user has permission to perform an action on a resource
    ///
    /// # Arguments
    ///
    /// * `user` - User requesting access
    /// * `resource` - Resource being accessed
    /// * `action` - Action to perform
    /// * `context` - Additional context for evaluation
    ///
    /// # Returns
    ///
    /// True if access is granted, false otherwise, or an error
    async fn check_permission(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> Result<bool>;
    
    /// Grant a role to a user
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    /// * `role` - Role name to grant
    ///
    /// # Returns
    ///
    /// Ok if role granted, error otherwise
    async fn grant_role(&self, user_id: &str, role: &str) -> Result<()>;
    
    /// Revoke a role from a user
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    /// * `role` - Role name to revoke
    ///
    /// # Returns
    ///
    /// Ok if role revoked, error otherwise
    async fn revoke_role(&self, user_id: &str, role: &str) -> Result<()>;
    
    /// Evaluate access policies for a request
    ///
    /// # Arguments
    ///
    /// * `user` - User requesting access
    /// * `resource` - Resource being accessed
    /// * `action` - Action to perform
    /// * `context` - Additional context for evaluation
    ///
    /// # Returns
    ///
    /// Effect (Allow or Deny) or an error
    async fn evaluate_policy(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> Result<Effect>;
}

/// Authentication trait for user authentication operations
///
/// This trait defines the interface for various authentication mechanisms.
#[async_trait]
pub trait AuthenticatorTrait: Send + Sync {
    /// Authenticate a user with provided credentials
    ///
    /// # Arguments
    ///
    /// * `credentials` - User credentials (username/password, token, etc.)
    ///
    /// # Returns
    ///
    /// Authentication token or an error
    async fn authenticate(&self, credentials: &Credentials) -> Result<AuthToken>;
    
    /// Verify an authentication token
    ///
    /// # Arguments
    ///
    /// * `token` - Token to verify
    ///
    /// # Returns
    ///
    /// Token claims if valid, error otherwise
    async fn verify_token(&self, token: &str) -> Result<Claims>;
    
    /// Refresh an access token using a refresh token
    ///
    /// # Arguments
    ///
    /// * `refresh_token` - Refresh token
    ///
    /// # Returns
    ///
    /// New authentication token or an error
    async fn refresh_token(&self, refresh_token: &str) -> Result<AuthToken>;
    
    /// Logout a user by revoking their token
    ///
    /// # Arguments
    ///
    /// * `token` - Token to revoke
    ///
    /// # Returns
    ///
    /// Ok if logout succeeded, error otherwise
    async fn logout(&self, token: &str) -> Result<()>;
}

/// Audit logging trait for security event logging
///
/// This trait defines the interface for audit logging with tamper-proof storage.
#[async_trait]
pub trait AuditLoggerTrait: Send + Sync {
    /// Log an audit event
    ///
    /// # Arguments
    ///
    /// * `event` - Audit event to log
    ///
    /// # Returns
    ///
    /// Ok if event logged, error otherwise
    async fn log_event(&self, event: AuditEvent) -> Result<()>;
    
    /// Query audit logs
    ///
    /// # Arguments
    ///
    /// * `query` - Query parameters
    ///
    /// # Returns
    ///
    /// Matching audit events or an error
    async fn query_logs(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>>;
    
    /// Verify the integrity of an audit event
    ///
    /// # Arguments
    ///
    /// * `event_id` - Event identifier
    ///
    /// # Returns
    ///
    /// True if event is unmodified, false if tampered, or an error
    async fn verify_integrity(&self, event_id: &str) -> Result<bool>;
}

// ============================================================================
// Security Context
// ============================================================================

/// Unified security context aggregating all security components
///
/// This structure provides a single entry point for all security operations,
/// integrating encryption, access control, authentication, and audit logging.
///
/// # Example
///
/// ```rust,no_run
/// use universal_db_security::{SecurityContext, SecurityConfig};
///
/// # async fn example() -> universal_db_security::Result<()> {
/// let config = SecurityConfig::production();
/// let security = SecurityContext::new(config).await?;
///
/// // Use security context for various operations
/// let ciphertext = security.encrypt(b"data").await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct SecurityContext {
    /// Security configuration
    config: Arc<SecurityConfig>,
    
    /// Encryption component
    encryptor: Option<Arc<dyn EncryptorTrait>>,
    
    /// Access control component
    access_control: Option<Arc<dyn AccessControlTrait>>,
    
    /// Authentication component
    authenticator: Option<Arc<dyn AuthenticatorTrait>>,
    
    /// Audit logging component
    audit_logger: Option<Arc<dyn AuditLoggerTrait>>,
}

impl SecurityContext {
    /// Create a new security context with the given configuration
    ///
    /// # Arguments
    ///
    /// * `config` - Security configuration
    ///
    /// # Returns
    ///
    /// A new security context or an error
    ///
    /// # Errors
    ///
    /// Returns an error if any security component fails to initialize
    pub async fn new(config: SecurityConfig) -> Result<Self> {
        let config = Arc::new(config);
        
        // Initialize encryptor if encryption is enabled
        let encryptor = if config.encryption.enabled {
            Some(Arc::new(create_encryptor(&config.encryption)?) as Arc<dyn EncryptorTrait>)
        } else {
            None
        };
        
        // Initialize access control if RBAC is enabled
        let access_control = if config.rbac.enabled {
            Some(Arc::new(create_access_control(&config.rbac)?) as Arc<dyn AccessControlTrait>)
        } else {
            None
        };
        
        // Initialize authenticator
        let authenticator = Some(Arc::new(create_authenticator(&config.authentication)?) as Arc<dyn AuthenticatorTrait>);
        
        // Initialize audit logger if enabled
        let audit_logger = if config.audit.enabled {
            Some(Arc::new(create_audit_logger(&config.audit)?) as Arc<dyn AuditLoggerTrait>)
        } else {
            None
        };
        
        Ok(Self {
            config,
            encryptor,
            access_control,
            authenticator,
            audit_logger,
        })
    }
    
    /// Encrypt data using the configured encryptor
    ///
    /// # Arguments
    ///
    /// * `plaintext` - Data to encrypt
    ///
    /// # Returns
    ///
    /// Encrypted ciphertext or an error
    ///
    /// # Errors
    ///
    /// Returns an error if encryption is not enabled or encryption fails
    pub async fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let encryptor = self.encryptor.as_ref()
            .ok_or_else(|| SecurityError::Configuration("Encryption not enabled".to_string()))?;
        
        let context = EncryptionContext {
            key_id: "default".to_string(),
            additional_data: None,
            nonce: None,
        };
        
        encryptor.encrypt(plaintext, &context).await
    }
    
    /// Decrypt data using the configured encryptor
    ///
    /// # Arguments
    ///
    /// * `ciphertext` - Data to decrypt
    ///
    /// # Returns
    ///
    /// Decrypted plaintext or an error
    ///
    /// # Errors
    ///
    /// Returns an error if encryption is not enabled or decryption fails
    pub async fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let encryptor = self.encryptor.as_ref()
            .ok_or_else(|| SecurityError::Configuration("Encryption not enabled".to_string()))?;
        
        let context = EncryptionContext {
            key_id: "default".to_string(),
            additional_data: None,
            nonce: None,
        };
        
        encryptor.decrypt(ciphertext, &context).await
    }
    
    /// Check if a user has permission to perform an action
    ///
    /// # Arguments
    ///
    /// * `user` - User requesting access
    /// * `resource` - Resource being accessed
    /// * `action` - Action to perform
    /// * `context` - Additional context
    ///
    /// # Returns
    ///
    /// True if access is granted, false otherwise, or an error
    ///
    /// # Errors
    ///
    /// Returns an error if RBAC is not enabled or permission check fails
    pub async fn check_permission(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> Result<bool> {
        let access_control = self.access_control.as_ref()
            .ok_or_else(|| SecurityError::Configuration("RBAC not enabled".to_string()))?;
        
        access_control.check_permission(user, resource, action, context).await
    }
    
    /// Authenticate a user with provided credentials
    ///
    /// # Arguments
    ///
    /// * `credentials` - User credentials
    ///
    /// # Returns
    ///
    /// Authentication token or an error
    pub async fn authenticate(&self, credentials: &Credentials) -> Result<AuthToken> {
        let authenticator = self.authenticator.as_ref()
            .ok_or_else(|| SecurityError::Configuration("Authentication not configured".to_string()))?;
        
        authenticator.authenticate(credentials).await
    }
    
    /// Log an authentication event
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    /// * `success` - Whether authentication succeeded
    /// * `details` - Additional event details
    ///
    /// # Returns
    ///
    /// Ok if event logged, error otherwise
    pub async fn log_authentication(
        &self,
        user_id: &str,
        success: bool,
        details: HashMap<String, String>,
    ) -> Result<()> {
        if let Some(logger) = &self.audit_logger {
            let event = if success {
                AuditEvent::authentication_success(user_id)
            } else {
                AuditEvent::authentication_failure(user_id, "Authentication failed")
            };
            
            logger.log_event(event).await?;
        }
        Ok(())
    }
    
    /// Get the security configuration
    ///
    /// # Returns
    ///
    /// Reference to the security configuration
    pub fn config(&self) -> &SecurityConfig {
        &self.config
    }
    
    /// Get the encryptor if available
    ///
    /// # Returns
    ///
    /// Optional reference to the encryptor
    pub fn encryptor(&self) -> Option<&Arc<dyn EncryptorTrait>> {
        self.encryptor.as_ref()
    }
    
    /// Get the access control if available
    ///
    /// # Returns
    ///
    /// Optional reference to the access control
    pub fn access_control(&self) -> Option<&Arc<dyn AccessControlTrait>> {
        self.access_control.as_ref()
    }
    
    /// Get the authenticator if available
    ///
    /// # Returns
    ///
    /// Optional reference to the authenticator
    pub fn authenticator(&self) -> Option<&Arc<dyn AuthenticatorTrait>> {
        self.authenticator.as_ref()
    }
    
    /// Get the audit logger if available
    ///
    /// # Returns
    ///
    /// Optional reference to the audit logger
    pub fn audit_logger(&self) -> Option<&Arc<dyn AuditLoggerTrait>> {
        self.audit_logger.as_ref()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_error_display() {
        let error = SecurityError::Configuration("Test error".to_string());
        assert!(error.to_string().contains("Test error"));
    }

    #[test]
    fn test_encryption_algorithm_equality() {
        assert_eq!(EncryptionAlgorithm::AES256GCM, EncryptionAlgorithm::AES256GCM);
        assert_ne!(EncryptionAlgorithm::AES256GCM, EncryptionAlgorithm::ChaCha20Poly1305);
    }

    #[test]
    fn test_action_equality() {
        assert_eq!(Action::Read, Action::Read);
        assert_ne!(Action::Read, Action::Write);
    }

    #[test]
    fn test_effect_equality() {
        assert_eq!(Effect::Allow, Effect::Allow);
        assert_ne!(Effect::Allow, Effect::Deny);
    }
}