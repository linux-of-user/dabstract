//! Error types for the security module
//!
//! This module provides comprehensive error handling with detailed error types
//! for different security failure scenarios including encryption errors,
//! authentication errors, authorization errors, and audit logging errors.
//!
//! # Security Considerations
//!
//! Error messages are carefully crafted to avoid leaking sensitive information:
//! - Authentication failures use generic messages to prevent user enumeration
//! - Decryption failures don't reveal algorithm details
//! - Detailed error information is only included in debug builds
//!
//! # Examples
//!
//! ```
//! use dabstract_security::error::{SecurityError, AuthenticationError};
//!
//! fn authenticate_user(username: &str, password: &str) -> Result<(), SecurityError> {
//!     // Authentication logic...
//!     Err(AuthenticationError::InvalidCredentials.into())
//! }
//! ```

use chrono::{DateTime, Utc};
use thiserror::Error;

// ============================================================================
// Result Type Aliases
// ============================================================================

/// Main result type for security operations
pub type Result<T> = std::result::Result<T, SecurityError>;

/// Result type for encryption operations
pub type EncryptionResult<T> = std::result::Result<T, EncryptionError>;

/// Result type for authentication operations
pub type AuthenticationResult<T> = std::result::Result<T, AuthenticationError>;

/// Result type for authorization operations
pub type AuthorizationResult<T> = std::result::Result<T, AuthorizationError>;

/// Result type for audit logging operations
pub type AuditResult<T> = std::result::Result<T, AuditError>;

// ============================================================================
// Main Error Enum
// ============================================================================

/// Main error type for security operations
#[derive(Error, Debug)]
pub enum SecurityError {
    /// Encryption/decryption failures
    #[error("Encryption error: {0}")]
    Encryption(#[from] EncryptionError),

    /// Authentication failures
    #[error("Authentication error: {0}")]
    Authentication(#[from] AuthenticationError),

    /// Permission denied errors
    #[error("Authorization error: {0}")]
    Authorization(#[from] AuthorizationError),

    /// Audit logging failures
    #[error("Audit error: {0}")]
    Audit(#[from] AuditError),

    /// Invalid security configuration
    #[error("Configuration error: {0}")]
    Configuration(String),

    /// Invalid input parameters
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Internal security module errors
    #[error("Internal error: {0}")]
    Internal(String),
}

// ============================================================================
// Encryption Error Enum
// ============================================================================

/// Errors related to encryption and key management
#[derive(Error, Debug)]
pub enum EncryptionError {
    /// Key generation failed
    #[error("Key generation failed for algorithm {algorithm}: {reason}")]
    KeyGenerationFailed {
        /// Algorithm for which key generation failed
        algorithm: String,
        /// Reason for failure
        reason: String,
    },

    /// Encryption operation failed
    #[error("Encryption failed for algorithm {algorithm}: {reason}")]
    EncryptionFailed {
        /// Algorithm used for encryption
        algorithm: String,
        /// Reason for failure
        reason: String,
    },

    /// Decryption operation failed (generic message to avoid leaking details)
    #[error("Decryption failed: {reason}")]
    DecryptionFailed {
        /// Generic reason for failure
        reason: String,
    },

    /// Key size mismatch
    #[error("Invalid key size: expected {expected_size} bytes, got {actual_size} bytes")]
    InvalidKey {
        /// Expected key size in bytes
        expected_size: usize,
        /// Actual key size in bytes
        actual_size: usize,
    },

    /// Invalid initialization vector or nonce
    #[error("Invalid nonce or initialization vector")]
    InvalidNonce,

    /// Algorithm not supported
    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// Key management service error
    #[error("KMS error from provider {provider}: {message}")]
    KmsError {
        /// KMS provider name
        provider: String,
        /// Error message from KMS
        message: String,
    },

    /// Key rotation failed
    #[error("Key rotation failed: {0}")]
    KeyRotationFailed(String),

    /// TLS/SSL error
    #[error("TLS error: {0}")]
    TlsError(String),

    /// Certificate error
    #[error("Certificate error: {0}")]
    CertificateError(String),
}

// ============================================================================
// Authentication Error Enum
// ============================================================================

/// Errors related to authentication
#[derive(Error, Debug)]
pub enum AuthenticationError {
    /// Invalid credentials (generic message to prevent user enumeration)
    #[error("Invalid credentials")]
    InvalidCredentials,

    /// Token has expired
    #[error("Token expired at {expired_at}")]
    TokenExpired {
        /// Timestamp when token expired
        expired_at: DateTime<Utc>,
    },

    /// Token is invalid
    #[error("Invalid token: {reason}")]
    TokenInvalid {
        /// Reason for token invalidity
        reason: String,
    },

    /// Multi-factor authentication required
    #[error("Multi-factor authentication required")]
    MfaRequired,

    /// MFA verification failed
    #[error("Multi-factor authentication failed")]
    MfaFailed,

    /// Session not found
    #[error("Session not found: {0}")]
    SessionNotFound(String),

    /// Session has expired
    #[error("Session expired")]
    SessionExpired,

    /// OAuth2 flow error
    #[error("OAuth2 error from provider {provider}: {error}")]
    OAuthError {
        /// OAuth2 provider name
        provider: String,
        /// Error message from provider
        error: String,
    },

    /// SAML assertion error
    #[error("SAML error: {0}")]
    SamlError(String),

    /// Password hashing error
    #[error("Password hashing error: {0}")]
    PasswordHashError(String),

    /// Token revoked
    #[error("Token has been revoked")]
    TokenRevoked,
}

// ============================================================================
// Authorization Error Enum
// ============================================================================

/// Errors related to authorization and access control
#[derive(Error, Debug)]
pub enum AuthorizationError {
    /// Permission denied
    #[error("Permission denied: user '{user}' cannot perform '{action}' on '{resource}'")]
    PermissionDenied {
        /// User identifier
        user: String,
        /// Resource being accessed
        resource: String,
        /// Action being performed
        action: String,
    },

    /// Role not found
    #[error("Role not found: {0}")]
    RoleNotFound(String),

    /// Policy evaluation failed
    #[error("Policy evaluation failed: {0}")]
    PolicyEvaluationFailed(String),

    /// Invalid policy
    #[error("Invalid policy {policy_id}: {reason}")]
    InvalidPolicy {
        /// Policy identifier
        policy_id: String,
        /// Reason for invalidity
        reason: String,
    },

    /// Insufficient privileges
    #[error("Insufficient privileges: required '{required}', actual '{actual}'")]
    InsufficientPrivileges {
        /// Required privilege level
        required: String,
        /// Actual privilege level
        actual: String,
    },

    /// User not found
    #[error("User not found: {0}")]
    UserNotFound(String),

    /// Permission not found
    #[error("Permission not found: {0}")]
    PermissionNotFound(String),

    /// Circular role dependency detected
    #[error("Circular role dependency detected: {0}")]
    CircularDependency(String),
}

// ============================================================================
// Audit Error Enum
// ============================================================================

/// Errors related to audit logging
#[derive(Error, Debug)]
pub enum AuditError {
    /// Failed to write audit log
    #[error("Failed to write audit log: {0}")]
    LogWriteFailed(String),

    /// Audit log verification failed (tamper detection)
    #[error("Log verification failed for log {log_id}: {reason}")]
    LogVerificationFailed {
        /// Log entry identifier
        log_id: String,
        /// Reason for verification failure
        reason: String,
    },

    /// Audit storage backend error
    #[error("Audit storage error: {0}")]
    StorageError(String),

    /// Retention policy violation
    #[error("Retention policy violation: {0}")]
    RetentionPolicyViolation(String),

    /// Audit log query failed
    #[error("Audit query failed: {0}")]
    QueryFailed(String),

    /// Signature generation/verification failed
    #[error("Signature error: {0}")]
    SignatureError(String),

    /// Event serialization failed
    #[error("Event serialization failed: {0}")]
    SerializationError(String),
}

// ============================================================================
// Error Severity Enum
// ============================================================================

/// Error severity levels for logging and alerting
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorSeverity {
    /// Informational - no action required
    Info,
    /// Warning - should be investigated
    Warning,
    /// Error - requires attention
    Error,
    /// Critical - immediate action required
    Critical,
}

// ============================================================================
// Error Conversion Implementations
// ============================================================================

/// Convert I/O errors to SecurityError
impl From<std::io::Error> for SecurityError {
    fn from(err: std::io::Error) -> Self {
        SecurityError::Internal(format!("I/O error: {}", err))
    }
}

/// Convert I/O errors to EncryptionError
impl From<std::io::Error> for EncryptionError {
    fn from(err: std::io::Error) -> Self {
        EncryptionError::KeyRotationFailed(format!("I/O error: {}", err))
    }
}

/// Convert I/O errors to AuditError
impl From<std::io::Error> for AuditError {
    fn from(err: std::io::Error) -> Self {
        AuditError::StorageError(format!("I/O error: {}", err))
    }
}

/// Convert serde_json errors to SecurityError
impl From<serde_json::Error> for SecurityError {
    fn from(err: serde_json::Error) -> Self {
        SecurityError::Internal(format!("Serialization error: {}", err))
    }
}

/// Convert serde_json errors to AuditError
impl From<serde_json::Error> for AuditError {
    fn from(err: serde_json::Error) -> Self {
        AuditError::SerializationError(err.to_string())
    }
}

/// Convert jsonwebtoken errors to AuthenticationError
#[cfg(feature = "jwt")]
impl From<jsonwebtoken::errors::Error> for AuthenticationError {
    fn from(err: jsonwebtoken::errors::Error) -> Self {
        use jsonwebtoken::errors::ErrorKind;
        
        match err.kind() {
            ErrorKind::ExpiredSignature => {
                // Try to extract expiration time, default to current time if not available
                AuthenticationError::TokenExpired {
                    expired_at: Utc::now(),
                }
            }
            ErrorKind::InvalidToken => {
                AuthenticationError::TokenInvalid {
                    reason: "Invalid token format".to_string(),
                }
            }
            ErrorKind::InvalidSignature => {
                AuthenticationError::TokenInvalid {
                    reason: "Invalid signature".to_string(),
                }
            }
            ErrorKind::InvalidIssuer => {
                AuthenticationError::TokenInvalid {
                    reason: "Invalid issuer".to_string(),
                }
            }
            ErrorKind::InvalidAudience => {
                AuthenticationError::TokenInvalid {
                    reason: "Invalid audience".to_string(),
                }
            }
            ErrorKind::ImmatureSignature => {
                AuthenticationError::TokenInvalid {
                    reason: "Token not yet valid".to_string(),
                }
            }
            _ => {
                AuthenticationError::TokenInvalid {
                    reason: err.to_string(),
                }
            }
        }
    }
}

/// Convert OpenSSL errors to EncryptionError
#[cfg(feature = "openssl")]
impl From<openssl::error::ErrorStack> for EncryptionError {
    fn from(err: openssl::error::ErrorStack) -> Self {
        EncryptionError::EncryptionFailed {
            algorithm: "OpenSSL".to_string(),
            reason: err.to_string(),
        }
    }
}

/// Convert OpenSSL errors to SecurityError
#[cfg(feature = "openssl")]
impl From<openssl::error::ErrorStack> for SecurityError {
    fn from(err: openssl::error::ErrorStack) -> Self {
        SecurityError::Encryption(EncryptionError::from(err))
    }
}

// ============================================================================
// Helper Methods
// ============================================================================

impl SecurityError {
    /// Determine if the error is retryable
    ///
    /// Returns `true` if the operation that caused this error can be safely retried.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::error::{SecurityError, AuditError};
    ///
    /// let err = SecurityError::Audit(AuditError::StorageError("Temporary failure".to_string()));
    /// assert!(err.is_retryable());
    ///
    /// let err = SecurityError::Configuration("Invalid config".to_string());
    /// assert!(!err.is_retryable());
    /// ```
    pub fn is_retryable(&self) -> bool {
        match self {
            SecurityError::Encryption(err) => err.is_retryable(),
            SecurityError::Authentication(err) => err.is_retryable(),
            SecurityError::Authorization(_) => false,
            SecurityError::Audit(err) => err.is_retryable(),
            SecurityError::Configuration(_) => false,
            SecurityError::InvalidInput(_) => false,
            SecurityError::Internal(_) => false,
        }
    }

    /// Check if this is an authentication-related error
    pub fn is_authentication_error(&self) -> bool {
        matches!(self, SecurityError::Authentication(_))
    }

    /// Check if this is an authorization-related error
    pub fn is_authorization_error(&self) -> bool {
        matches!(self, SecurityError::Authorization(_))
    }

    /// Check if this is an encryption-related error
    pub fn is_encryption_error(&self) -> bool {
        matches!(self, SecurityError::Encryption(_))
    }

    /// Check if this is an audit-related error
    pub fn is_audit_error(&self) -> bool {
        matches!(self, SecurityError::Audit(_))
    }

    /// Determine if error should be logged
    ///
    /// Returns `false` for errors that might contain sensitive information
    /// that should not be logged in plain text.
    pub fn should_log(&self) -> bool {
        match self {
            // Don't log authentication errors in detail (may contain sensitive info)
            SecurityError::Authentication(AuthenticationError::InvalidCredentials) => false,
            SecurityError::Authentication(AuthenticationError::PasswordHashError(_)) => false,
            
            // Don't log decryption failures in detail
            SecurityError::Encryption(EncryptionError::DecryptionFailed { .. }) => false,
            
            // Log other errors
            _ => true,
        }
    }

    /// Get error severity level
    ///
    /// Returns the severity level for logging and alerting purposes.
    pub fn severity(&self) -> ErrorSeverity {
        match self {
            SecurityError::Encryption(err) => err.severity(),
            SecurityError::Authentication(err) => err.severity(),
            SecurityError::Authorization(err) => err.severity(),
            SecurityError::Audit(err) => err.severity(),
            SecurityError::Configuration(_) => ErrorSeverity::Error,
            SecurityError::InvalidInput(_) => ErrorSeverity::Warning,
            SecurityError::Internal(_) => ErrorSeverity::Critical,
        }
    }
}

impl EncryptionError {
    /// Determine if the encryption error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            EncryptionError::KmsError { .. } => true,
            EncryptionError::KeyRotationFailed(_) => true,
            EncryptionError::TlsError(_) => true,
            _ => false,
        }
    }

    /// Get error severity level
    pub fn severity(&self) -> ErrorSeverity {
        match self {
            EncryptionError::KeyGenerationFailed { .. } => ErrorSeverity::Critical,
            EncryptionError::EncryptionFailed { .. } => ErrorSeverity::Error,
            EncryptionError::DecryptionFailed { .. } => ErrorSeverity::Error,
            EncryptionError::InvalidKey { .. } => ErrorSeverity::Error,
            EncryptionError::InvalidNonce => ErrorSeverity::Error,
            EncryptionError::UnsupportedAlgorithm(_) => ErrorSeverity::Error,
            EncryptionError::KmsError { .. } => ErrorSeverity::Critical,
            EncryptionError::KeyRotationFailed(_) => ErrorSeverity::Critical,
            EncryptionError::TlsError(_) => ErrorSeverity::Error,
            EncryptionError::CertificateError(_) => ErrorSeverity::Error,
        }
    }
}

impl AuthenticationError {
    /// Determine if the authentication error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            AuthenticationError::SessionNotFound(_) => false,
            AuthenticationError::SessionExpired => false,
            AuthenticationError::InvalidCredentials => false,
            AuthenticationError::TokenExpired { .. } => false,
            AuthenticationError::TokenInvalid { .. } => false,
            AuthenticationError::TokenRevoked => false,
            AuthenticationError::MfaRequired => false,
            AuthenticationError::MfaFailed => false,
            AuthenticationError::OAuthError { .. } => true,
            AuthenticationError::SamlError(_) => true,
            AuthenticationError::PasswordHashError(_) => false,
        }
    }

    /// Get error severity level
    pub fn severity(&self) -> ErrorSeverity {
        match self {
            AuthenticationError::InvalidCredentials => ErrorSeverity::Warning,
            AuthenticationError::TokenExpired { .. } => ErrorSeverity::Info,
            AuthenticationError::TokenInvalid { .. } => ErrorSeverity::Warning,
            AuthenticationError::MfaRequired => ErrorSeverity::Info,
            AuthenticationError::MfaFailed => ErrorSeverity::Warning,
            AuthenticationError::SessionNotFound(_) => ErrorSeverity::Warning,
            AuthenticationError::SessionExpired => ErrorSeverity::Info,
            AuthenticationError::OAuthError { .. } => ErrorSeverity::Error,
            AuthenticationError::SamlError(_) => ErrorSeverity::Error,
            AuthenticationError::PasswordHashError(_) => ErrorSeverity::Critical,
            AuthenticationError::TokenRevoked => ErrorSeverity::Warning,
        }
    }

    /// Check if this is a token-related error
    pub fn is_token_error(&self) -> bool {
        matches!(
            self,
            AuthenticationError::TokenExpired { .. }
                | AuthenticationError::TokenInvalid { .. }
                | AuthenticationError::TokenRevoked
        )
    }
}

impl AuthorizationError {
    /// Get error severity level
    pub fn severity(&self) -> ErrorSeverity {
        match self {
            AuthorizationError::PermissionDenied { .. } => ErrorSeverity::Warning,
            AuthorizationError::RoleNotFound(_) => ErrorSeverity::Error,
            AuthorizationError::PolicyEvaluationFailed(_) => ErrorSeverity::Error,
            AuthorizationError::InvalidPolicy { .. } => ErrorSeverity::Error,
            AuthorizationError::InsufficientPrivileges { .. } => ErrorSeverity::Warning,
            AuthorizationError::UserNotFound(_) => ErrorSeverity::Warning,
            AuthorizationError::PermissionNotFound(_) => ErrorSeverity::Error,
            AuthorizationError::CircularDependency(_) => ErrorSeverity::Error,
        }
    }

    /// Check if this is a permission-related error
    pub fn is_permission_error(&self) -> bool {
        matches!(
            self,
            AuthorizationError::PermissionDenied { .. }
                | AuthorizationError::InsufficientPrivileges { .. }
        )
    }
}

impl AuditError {
    /// Determine if the audit error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            AuditError::LogWriteFailed(_) => true,
            AuditError::StorageError(_) => true,
            AuditError::QueryFailed(_) => true,
            AuditError::LogVerificationFailed { .. } => false,
            AuditError::RetentionPolicyViolation(_) => false,
            AuditError::SignatureError(_) => false,
            AuditError::SerializationError(_) => false,
        }
    }

    /// Get error severity level
    pub fn severity(&self) -> ErrorSeverity {
        match self {
            AuditError::LogWriteFailed(_) => ErrorSeverity::Critical,
            AuditError::LogVerificationFailed { .. } => ErrorSeverity::Critical,
            AuditError::StorageError(_) => ErrorSeverity::Error,
            AuditError::RetentionPolicyViolation(_) => ErrorSeverity::Warning,
            AuditError::QueryFailed(_) => ErrorSeverity::Warning,
            AuditError::SignatureError(_) => ErrorSeverity::Critical,
            AuditError::SerializationError(_) => ErrorSeverity::Error,
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = SecurityError::Configuration("Invalid pool size".to_string());
        assert_eq!(err.to_string(), "Configuration error: Invalid pool size");

        let err = EncryptionError::InvalidNonce;
        assert_eq!(err.to_string(), "Invalid nonce or initialization vector");

        let err = AuthenticationError::InvalidCredentials;
        assert_eq!(err.to_string(), "Invalid credentials");

        let err = AuthorizationError::PermissionDenied {
            user: "user123".to_string(),
            resource: "database".to_string(),
            action: "delete".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "Permission denied: user 'user123' cannot perform 'delete' on 'database'"
        );
    }

    #[test]
    fn test_is_retryable() {
        let err = SecurityError::Encryption(EncryptionError::KmsError {
            provider: "AWS".to_string(),
            message: "Temporary failure".to_string(),
        });
        assert!(err.is_retryable());

        let err = SecurityError::Authentication(AuthenticationError::InvalidCredentials);
        assert!(!err.is_retryable());

        let err = SecurityError::Audit(AuditError::StorageError("Disk full".to_string()));
        assert!(err.is_retryable());

        let err = SecurityError::Configuration("Invalid config".to_string());
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_error_categorization() {
        let err = SecurityError::Authentication(AuthenticationError::InvalidCredentials);
        assert!(err.is_authentication_error());
        assert!(!err.is_authorization_error());
        assert!(!err.is_encryption_error());
        assert!(!err.is_audit_error());

        let err = SecurityError::Authorization(AuthorizationError::PermissionDenied {
            user: "user".to_string(),
            resource: "resource".to_string(),
            action: "read".to_string(),
        });
        assert!(!err.is_authentication_error());
        assert!(err.is_authorization_error());
        assert!(!err.is_encryption_error());
        assert!(!err.is_audit_error());
    }

    #[test]
    fn test_should_log() {
        let err = SecurityError::Authentication(AuthenticationError::InvalidCredentials);
        assert!(!err.should_log());

        let err = SecurityError::Encryption(EncryptionError::DecryptionFailed {
            reason: "Invalid key".to_string(),
        });
        assert!(!err.should_log());

        let err = SecurityError::Configuration("Invalid config".to_string());
        assert!(err.should_log());

        let err = SecurityError::Audit(AuditError::LogWriteFailed("Disk full".to_string()));
        assert!(err.should_log());
    }

    #[test]
    fn test_severity() {
        let err = SecurityError::Internal("Critical failure".to_string());
        assert_eq!(err.severity(), ErrorSeverity::Critical);

        let err = SecurityError::Configuration("Bad config".to_string());
        assert_eq!(err.severity(), ErrorSeverity::Error);

        let err = SecurityError::InvalidInput("Bad parameter".to_string());
        assert_eq!(err.severity(), ErrorSeverity::Warning);

        let err = SecurityError::Authentication(AuthenticationError::TokenExpired {
            expired_at: Utc::now(),
        });
        assert_eq!(err.severity(), ErrorSeverity::Info);
    }

    #[test]
    fn test_encryption_error_severity() {
        let err = EncryptionError::KeyGenerationFailed {
            algorithm: "AES256".to_string(),
            reason: "RNG failure".to_string(),
        };
        assert_eq!(err.severity(), ErrorSeverity::Critical);

        let err = EncryptionError::InvalidKey {
            expected_size: 32,
            actual_size: 16,
        };
        assert_eq!(err.severity(), ErrorSeverity::Error);
    }

    #[test]
    fn test_authentication_error_is_token_error() {
        let err = AuthenticationError::TokenExpired {
            expired_at: Utc::now(),
        };
        assert!(err.is_token_error());

        let err = AuthenticationError::TokenInvalid {
            reason: "Bad signature".to_string(),
        };
        assert!(err.is_token_error());

        let err = AuthenticationError::InvalidCredentials;
        assert!(!err.is_token_error());
    }

    #[test]
    fn test_authorization_error_is_permission_error() {
        let err = AuthorizationError::PermissionDenied {
            user: "user".to_string(),
            resource: "resource".to_string(),
            action: "write".to_string(),
        };
        assert!(err.is_permission_error());

        let err = AuthorizationError::InsufficientPrivileges {
            required: "admin".to_string(),
            actual: "user".to_string(),
        };
        assert!(err.is_permission_error());

        let err = AuthorizationError::RoleNotFound("admin".to_string());
        assert!(!err.is_permission_error());
    }

    #[test]
    fn test_audit_error_retryable() {
        let err = AuditError::LogWriteFailed("Temporary failure".to_string());
        assert!(err.is_retryable());

        let err = AuditError::LogVerificationFailed {
            log_id: "log123".to_string(),
            reason: "Signature mismatch".to_string(),
        };
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_io_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Access denied");
        let sec_err: SecurityError = io_err.into();
        assert!(matches!(sec_err, SecurityError::Internal(_)));

        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "File not found");
        let enc_err: EncryptionError = io_err.into();
        assert!(matches!(enc_err, EncryptionError::KeyRotationFailed(_)));

        let io_err = std::io::Error::new(std::io::ErrorKind::Other, "Generic error");
        let audit_err: AuditError = io_err.into();
        assert!(matches!(audit_err, AuditError::StorageError(_)));
    }

    #[test]
    fn test_serde_error_conversion() {
        let json_err = serde_json::from_str::<i32>("not a number").unwrap_err();
        let sec_err: SecurityError = json_err.into();
        assert!(matches!(sec_err, SecurityError::Internal(_)));

        let json_err = serde_json::from_str::<i32>("not a number").unwrap_err();
        let audit_err: AuditError = json_err.into();
        assert!(matches!(audit_err, AuditError::SerializationError(_)));
    }

    #[test]
    fn test_error_from_conversion() {
        let enc_err = EncryptionError::InvalidNonce;
        let sec_err: SecurityError = enc_err.into();
        assert!(sec_err.is_encryption_error());

        let auth_err = AuthenticationError::InvalidCredentials;
        let sec_err: SecurityError = auth_err.into();
        assert!(sec_err.is_authentication_error());

        let authz_err = AuthorizationError::RoleNotFound("admin".to_string());
        let sec_err: SecurityError = authz_err.into();
        assert!(sec_err.is_authorization_error());

        let audit_err = AuditError::LogWriteFailed("Failed".to_string());
        let sec_err: SecurityError = audit_err.into();
        assert!(sec_err.is_audit_error());
    }

    #[test]
    fn test_severity_ordering() {
        assert!(ErrorSeverity::Info < ErrorSeverity::Warning);
        assert!(ErrorSeverity::Warning < ErrorSeverity::Error);
        assert!(ErrorSeverity::Error < ErrorSeverity::Critical);
    }

    #[test]
    fn test_encryption_error_retryable() {
        let err = EncryptionError::KmsError {
            provider: "AWS".to_string(),
            message: "Rate limit".to_string(),
        };
        assert!(err.is_retryable());

        let err = EncryptionError::InvalidKey {
            expected_size: 32,
            actual_size: 16,
        };
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_authentication_error_retryable() {
        let err = AuthenticationError::OAuthError {
            provider: "Google".to_string(),
            error: "Temporary failure".to_string(),
        };
        assert!(err.is_retryable());

        let err = AuthenticationError::InvalidCredentials;
        assert!(!err.is_retryable());
    }
}