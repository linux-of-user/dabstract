//! Authentication Module
//!
//! This module provides comprehensive authentication mechanisms for the security module,
//! including JWT, OAuth2, SAML, MFA, and session management.
//!
//! # Features
//!
//! - **JWT Authentication**: JSON Web Token-based authentication with support for multiple algorithms
//! - **OAuth2**: OAuth2 authorization code flow with PKCE support
//! - **SAML**: SAML 2.0 authentication (requires `saml` feature)
//! - **Multi-Factor Authentication**: TOTP, SMS, and hardware token support (requires `mfa` feature)
//! - **Session Management**: Secure session handling with configurable expiration
//! - **Password Hashing**: Secure password hashing using Argon2id
//!
//! # Authentication Flow
//!
//! The typical authentication flow involves:
//!
//! 1. **Credential Submission**: User provides credentials (username/password, OAuth2 code, etc.)
//! 2. **Verification**: Credentials are verified against the authentication backend
//! 3. **Token Generation**: Upon successful authentication, an access token (and optionally refresh token) is generated
//! 4. **Token Usage**: Client includes access token in subsequent requests
//! 5. **Token Verification**: Server verifies token on each request
//! 6. **Token Refresh**: When access token expires, client uses refresh token to obtain new access token
//! 7. **Logout**: User logs out, tokens are revoked
//!
//! # Examples
//!
//! ## JWT Authentication
//!
//! ```rust,no_run
//! use dabstract_security::authentication::{Authenticator, Credentials, JwtAuthenticator};
//! use dabstract_security::config::JwtConfig;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create JWT authenticator
//! let config = JwtConfig {
//!     secret: "your-secret-key".to_string(),
//!     algorithm: dabstract_security::config::JwtAlgorithm::HS256,
//!     access_token_ttl_minutes: 15,
//!     refresh_token_ttl_days: 7,
//!     issuer: "my-app".to_string(),
//!     audience: vec!["api".to_string()],
//! };
//! let authenticator = JwtAuthenticator::new(config)?;
//!
//! // Authenticate user
//! let credentials = Credentials::UsernamePassword {
//!     username: "user@example.com".to_string(),
//!     password: "secure-password".to_string(),
//! };
//! let token = authenticator.authenticate(&credentials).await?;
//!
//! // Verify token
//! let claims = authenticator.verify_token(&token.access_token).await?;
//! println!("Authenticated user: {}", claims.sub);
//!
//! // Refresh token
//! if let Some(refresh_token) = token.refresh_token {
//!     let new_token = authenticator.refresh_token(&refresh_token).await?;
//!     println!("New access token: {}", new_token.access_token);
//! }
//!
//! // Logout
//! authenticator.logout(&token.access_token).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Password Hashing
//!
//! ```rust,no_run
//! use dabstract_security::authentication::{hash_password, verify_password};
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Hash password
//! let password = "user-password";
//! let hash = hash_password(password)?;
//!
//! // Verify password
//! let is_valid = verify_password(password, &hash)?;
//! assert!(is_valid);
//!
//! // Wrong password fails
//! let is_valid = verify_password("wrong-password", &hash)?;
//! assert!(!is_valid);
//! # Ok(())
//! # }
//! ```
//!
//! ## Multi-Factor Authentication
//!
//! ```rust,no_run
//! # #[cfg(feature = "mfa")]
//! use dabstract_security::authentication::mfa::{MfaAuthenticator, TotpAuthenticator};
//!
//! # #[cfg(feature = "mfa")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Enroll user in TOTP
//! let totp = TotpAuthenticator::new(Default::default());
//! let enrollment = totp.enroll("user123").await?;
//!
//! // User scans QR code and enters code from authenticator app
//! let user_code = "123456";
//! let is_valid = totp.verify_challenge("user123", user_code).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Security Best Practices
//!
//! - **Use Strong Secrets**: JWT secrets should be at least 256 bits (32 bytes) for HMAC algorithms
//! - **Short Token Lifetimes**: Access tokens should have short lifetimes (15-60 minutes)
//! - **Secure Token Storage**: Store tokens securely on the client (HttpOnly cookies, secure storage)
//! - **Token Rotation**: Implement refresh token rotation to limit exposure
//! - **Password Hashing**: Always use Argon2id or similar strong KDF for password hashing
//! - **Rate Limiting**: Implement rate limiting for authentication attempts
//! - **MFA**: Enable multi-factor authentication for sensitive operations
//! - **Audit Logging**: Log all authentication events for security monitoring
//! - **HTTPS Only**: Always use HTTPS for authentication endpoints
//! - **CSRF Protection**: Implement CSRF protection for web applications
//!
//! # Token Lifecycle
//!
//! 1. **Generation**: Token is generated upon successful authentication
//! 2. **Active**: Token is valid and can be used for authentication
//! 3. **Expired**: Token has exceeded its TTL and must be refreshed
//! 4. **Revoked**: Token has been explicitly revoked (logout, security event)
//! 5. **Refreshed**: New token generated using refresh token
//!
//! # Error Handling
//!
//! Authentication operations return `AuthenticationResult<T>` which is an alias for
//! `Result<T, AuthenticationError>`. Common errors include:
//!
//! - `InvalidCredentials`: Wrong username/password
//! - `TokenExpired`: Token has expired
//! - `TokenInvalid`: Token signature or format is invalid
//! - `MfaRequired`: Multi-factor authentication is required
//! - `SessionNotFound`: Session does not exist

use crate::error::{AuthenticationError, AuthenticationResult};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// Module declarations
pub mod jwt;
pub mod oauth2;
pub mod session;

#[cfg(feature = "saml")]
pub mod saml;

#[cfg(feature = "mfa")]
pub mod mfa;

// Re-exports
pub use jwt::{JwtAuthenticator, JwtToken};
pub use oauth2::{OAuth2Authenticator, OAuth2Token};
pub use session::{Session, SessionManager};

#[cfg(feature = "mfa")]
pub use mfa::{MfaAuthenticator, TotpAuthenticator};

/// Main authentication trait
///
/// This trait defines the core authentication operations that all authenticators must implement.
/// It provides a unified interface for different authentication mechanisms (JWT, OAuth2, SAML, etc.).
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Authenticate user with provided credentials
    ///
    /// # Arguments
    ///
    /// * `credentials` - User credentials (username/password, token, OAuth2 code, etc.)
    ///
    /// # Returns
    ///
    /// * `AuthToken` - Authentication token with access token and optional refresh token
    ///
    /// # Errors
    ///
    /// * `AuthenticationError::InvalidCredentials` - Credentials are invalid
    /// * `AuthenticationError::MfaRequired` - Multi-factor authentication is required
    async fn authenticate(&self, credentials: &Credentials) -> AuthenticationResult<AuthToken>;

    /// Verify authentication token
    ///
    /// # Arguments
    ///
    /// * `token` - Token string to verify
    ///
    /// # Returns
    ///
    /// * `Claims` - Token claims if valid
    ///
    /// # Errors
    ///
    /// * `AuthenticationError::TokenInvalid` - Token is malformed or signature is invalid
    /// * `AuthenticationError::TokenExpired` - Token has expired
    async fn verify_token(&self, token: &str) -> AuthenticationResult<Claims>;

    /// Refresh access token using refresh token
    ///
    /// # Arguments
    ///
    /// * `refresh_token` - Refresh token string
    ///
    /// # Returns
    ///
    /// * `AuthToken` - New authentication token
    ///
    /// # Errors
    ///
    /// * `AuthenticationError::TokenInvalid` - Refresh token is invalid
    /// * `AuthenticationError::TokenExpired` - Refresh token has expired
    async fn refresh_token(&self, refresh_token: &str) -> AuthenticationResult<AuthToken>;

    /// Revoke authentication token
    ///
    /// # Arguments
    ///
    /// * `token` - Token to revoke
    ///
    /// # Errors
    ///
    /// * `AuthenticationError::TokenInvalid` - Token is invalid
    async fn revoke_token(&self, token: &str) -> AuthenticationResult<()>;

    /// Logout user by revoking all tokens
    ///
    /// # Arguments
    ///
    /// * `token` - Access token of user to logout
    ///
    /// # Errors
    ///
    /// * `AuthenticationError::TokenInvalid` - Token is invalid
    async fn logout(&self, token: &str) -> AuthenticationResult<()>;
}

/// Authentication credentials
///
/// Represents different types of credentials that can be used for authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Credentials {
    /// Traditional username and password authentication
    UsernamePassword {
        /// Username or email
        username: String,
        /// Password (will be hashed)
        password: String,
    },

    /// Token-based authentication (existing token)
    Token {
        /// Authentication token
        token: String,
    },

    /// API key authentication
    ApiKey {
        /// API key
        key: String,
    },

    /// Certificate-based authentication
    Certificate {
        /// X.509 certificate in DER format
        cert: Vec<u8>,
    },

    /// OAuth2 authorization code
    OAuth2 {
        /// Authorization code from OAuth2 provider
        code: String,
        /// State parameter for CSRF protection
        state: String,
    },

    /// SAML assertion
    #[cfg(feature = "saml")]
    Saml {
        /// SAML assertion XML
        assertion: String,
    },
}

/// Authentication token
///
/// Represents an authentication token returned after successful authentication.
/// Follows OAuth2 token response format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthToken {
    /// Access token (JWT or opaque token)
    pub access_token: String,

    /// Token type (typically "Bearer")
    pub token_type: String,

    /// Token expiration time in seconds
    pub expires_in: u64,

    /// Optional refresh token for obtaining new access tokens
    pub refresh_token: Option<String>,

    /// Optional scope of the token
    pub scope: Option<String>,
}

impl AuthToken {
    /// Create a new authentication token
    ///
    /// # Arguments
    ///
    /// * `access_token` - Access token string
    /// * `expires_in` - Expiration time in seconds
    pub fn new(access_token: String, expires_in: u64) -> Self {
        Self {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in,
            refresh_token: None,
            scope: None,
        }
    }

    /// Add refresh token
    pub fn with_refresh_token(mut self, refresh_token: String) -> Self {
        self.refresh_token = Some(refresh_token);
        self
    }

    /// Add scope
    pub fn with_scope(mut self, scope: String) -> Self {
        self.scope = Some(scope);
        self
    }
}

/// Token claims
///
/// Represents the claims contained in a JWT or similar token.
/// Follows JWT standard claims (RFC 7519).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Subject (user ID)
    pub sub: String,

    /// Issuer
    pub iss: String,

    /// Audience (list of intended recipients)
    pub aud: Vec<String>,

    /// Expiration time (Unix timestamp)
    pub exp: i64,

    /// Issued at time (Unix timestamp)
    pub iat: i64,

    /// Not before time (Unix timestamp)
    pub nbf: Option<i64>,

    /// JWT ID (unique identifier)
    pub jti: Option<String>,

    /// Custom claims
    #[serde(flatten)]
    pub custom: HashMap<String, serde_json::Value>,
}

impl Claims {
    /// Create new claims
    ///
    /// # Arguments
    ///
    /// * `sub` - Subject (user ID)
    /// * `iss` - Issuer
    /// * `aud` - Audience
    /// * `exp` - Expiration timestamp
    /// * `iat` - Issued at timestamp
    pub fn new(sub: String, iss: String, aud: Vec<String>, exp: i64, iat: i64) -> Self {
        Self {
            sub,
            iss,
            aud,
            exp,
            iat,
            nbf: None,
            jti: None,
            custom: HashMap::new(),
        }
    }

    /// Check if token is expired
    pub fn is_expired(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        self.exp < now
    }

    /// Check if token is not yet valid
    pub fn is_not_yet_valid(&self) -> bool {
        if let Some(nbf) = self.nbf {
            let now = chrono::Utc::now().timestamp();
            nbf > now
        } else {
            false
        }
    }

    /// Add custom claim
    pub fn with_custom_claim(mut self, key: String, value: serde_json::Value) -> Self {
        self.custom.insert(key, value);
        self
    }
}

/// Create authenticator based on configuration
///
/// Factory function that creates the appropriate authenticator implementation
/// based on the provided configuration.
///
/// # Arguments
///
/// * `config` - Authentication configuration
///
/// # Returns
///
/// * Boxed authenticator implementation
///
/// # Errors
///
/// * Configuration validation errors
pub fn create_authenticator(
    config: &crate::config::AuthenticationConfig,
) -> AuthenticationResult<Box<dyn Authenticator>> {
    // Create JWT authenticator (default)
    let authenticator = JwtAuthenticator::new(config.jwt.clone())?;
    Ok(Box::new(authenticator))
}

/// Hash password using Argon2id
///
/// Uses Argon2id with secure parameters:
/// - Memory cost: 64 MB (65536 KB)
/// - Time cost: 3 iterations
/// - Parallelism: 4 threads
/// - Salt: 16 bytes random
///
/// # Arguments
///
/// * `password` - Password to hash
///
/// # Returns
///
/// * Password hash in PHC string format
///
/// # Errors
///
/// * Hashing errors
///
/// # Security
///
/// - Uses cryptographically secure random salt
/// - Argon2id provides resistance to side-channel attacks
/// - Parameters chosen for balance of security and performance
///
/// # Example
///
/// ```rust,no_run
/// use dabstract_security::authentication::hash_password;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let password = "user-password";
/// let hash = hash_password(password)?;
/// println!("Password hash: {}", hash);
/// # Ok(())
/// # }
/// ```
pub fn hash_password(password: &str) -> AuthenticationResult<String> {
    use argon2::{
        password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
        Argon2, ParamsBuilder,
    };

    // Configure Argon2id parameters
    let mut params = ParamsBuilder::new();
    params
        .m_cost(65536) // 64 MB
        .t_cost(3) // 3 iterations
        .p_cost(4) // 4 threads
        .map_err(|e| {
            AuthenticationError::Internal(format!("Failed to configure Argon2 parameters: {}", e))
        })?;

    let params = params.params();
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    // Generate random salt
    let salt = SaltString::generate(&mut OsRng);

    // Hash password
    let password_hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AuthenticationError::Internal(format!("Failed to hash password: {}", e)))?;

    Ok(password_hash.to_string())
}

/// Verify password against hash
///
/// Uses constant-time comparison to prevent timing attacks.
///
/// # Arguments
///
/// * `password` - Password to verify
/// * `hash` - Password hash in PHC string format
///
/// # Returns
///
/// * `true` if password matches hash, `false` otherwise
///
/// # Errors
///
/// * Hash parsing errors
///
/// # Security
///
/// - Uses constant-time comparison
/// - Prevents timing attacks
/// - Validates hash format
///
/// # Example
///
/// ```rust,no_run
/// use dabstract_security::authentication::{hash_password, verify_password};
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let password = "user-password";
/// let hash = hash_password(password)?;
///
/// // Verify correct password
/// assert!(verify_password(password, &hash)?);
///
/// // Verify wrong password
/// assert!(!verify_password("wrong-password", &hash)?);
/// # Ok(())
/// # }
/// ```
pub fn verify_password(password: &str, hash: &str) -> AuthenticationResult<bool> {
    use argon2::{
        password_hash::{PasswordHash, PasswordVerifier},
        Argon2,
    };

    // Parse hash
    let parsed_hash = PasswordHash::new(hash).map_err(|e| {
        AuthenticationError::Internal(format!("Failed to parse password hash: {}", e))
    })?;

    // Verify password (constant-time comparison)
    let argon2 = Argon2::default();
    match argon2.verify_password(password.as_bytes(), &parsed_hash) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(e) => Err(AuthenticationError::Internal(format!(
            "Failed to verify password: {}",
            e
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_token_creation() {
        let token = AuthToken::new("access123".to_string(), 3600);
        assert_eq!(token.access_token, "access123");
        assert_eq!(token.token_type, "Bearer");
        assert_eq!(token.expires_in, 3600);
        assert!(token.refresh_token.is_none());
        assert!(token.scope.is_none());
    }

    #[test]
    fn test_auth_token_with_refresh() {
        let token = AuthToken::new("access123".to_string(), 3600)
            .with_refresh_token("refresh456".to_string())
            .with_scope("read write".to_string());

        assert_eq!(token.refresh_token, Some("refresh456".to_string()));
        assert_eq!(token.scope, Some("read write".to_string()));
    }

    #[test]
    fn test_claims_creation() {
        let claims = Claims::new(
            "user123".to_string(),
            "my-app".to_string(),
            vec!["api".to_string()],
            1234567890,
            1234567800,
        );

        assert_eq!(claims.sub, "user123");
        assert_eq!(claims.iss, "my-app");
        assert_eq!(claims.aud, vec!["api".to_string()]);
        assert_eq!(claims.exp, 1234567890);
        assert_eq!(claims.iat, 1234567800);
    }

    #[test]
    fn test_claims_expiration() {
        let now = chrono::Utc::now().timestamp();

        // Expired token
        let expired_claims = Claims::new(
            "user123".to_string(),
            "my-app".to_string(),
            vec!["api".to_string()],
            now - 3600, // Expired 1 hour ago
            now - 7200,
        );
        assert!(expired_claims.is_expired());

        // Valid token
        let valid_claims = Claims::new(
            "user123".to_string(),
            "my-app".to_string(),
            vec!["api".to_string()],
            now + 3600, // Expires in 1 hour
            now,
        );
        assert!(!valid_claims.is_expired());
    }

    #[test]
    fn test_claims_not_before() {
        let now = chrono::Utc::now().timestamp();

        // Not yet valid
        let mut future_claims = Claims::new(
            "user123".to_string(),
            "my-app".to_string(),
            vec!["api".to_string()],
            now + 7200,
            now,
        );
        future_claims.nbf = Some(now + 3600); // Valid in 1 hour
        assert!(future_claims.is_not_yet_valid());

        // Already valid
        let mut valid_claims = Claims::new(
            "user123".to_string(),
            "my-app".to_string(),
            vec!["api".to_string()],
            now + 7200,
            now,
        );
        valid_claims.nbf = Some(now - 3600); // Valid since 1 hour ago
        assert!(!valid_claims.is_not_yet_valid());
    }

    #[test]
    fn test_password_hashing() {
        let password = "test-password-123";
        let hash = hash_password(password).expect("Failed to hash password");

        // Hash should not be empty
        assert!(!hash.is_empty());

        // Hash should start with $argon2id$
        assert!(hash.starts_with("$argon2id$"));

        // Verify correct password
        assert!(verify_password(password, &hash).expect("Failed to verify password"));

        // Verify wrong password
        assert!(!verify_password("wrong-password", &hash).expect("Failed to verify password"));
    }

    #[test]
    fn test_password_hashing_different_salts() {
        let password = "test-password";
        let hash1 = hash_password(password).expect("Failed to hash password");
        let hash2 = hash_password(password).expect("Failed to hash password");

        // Same password should produce different hashes (different salts)
        assert_ne!(hash1, hash2);

        // Both hashes should verify correctly
        assert!(verify_password(password, &hash1).expect("Failed to verify password"));
        assert!(verify_password(password, &hash2).expect("Failed to verify password"));
    }

    #[test]
    fn test_credentials_serialization() {
        let creds = Credentials::UsernamePassword {
            username: "user@example.com".to_string(),
            password: "password123".to_string(),
        };

        let json = serde_json::to_string(&creds).expect("Failed to serialize");
        let deserialized: Credentials =
            serde_json::from_str(&json).expect("Failed to deserialize");

        match deserialized {
            Credentials::UsernamePassword { username, password } => {
                assert_eq!(username, "user@example.com");
                assert_eq!(password, "password123");
            }
            _ => panic!("Wrong credentials type"),
        }
    }
}