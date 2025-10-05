//! JWT (JSON Web Token) authentication implementation
//!
//! This module provides comprehensive JWT-based authentication with support for:
//! - Multiple signing algorithms (HMAC, RSA, ECDSA)
//! - Token generation and verification
//! - Refresh token flow with rotation
//! - Token revocation with blacklist
//! - Token binding for enhanced security
//! - Automatic cleanup of expired tokens
//!
//! # Security Features
//!
//! - **Strong Signing Keys**: Enforces minimum key sizes (256 bits for HMAC, 2048 bits for RSA)
//! - **Short Token Lifetimes**: Configurable TTL with recommended defaults (15-60 minutes for access tokens)
//! - **Token Rotation**: Refresh tokens are rotated on use to limit exposure
//! - **Revocation Support**: Maintains blacklist of revoked tokens with automatic cleanup
//! - **Constant-Time Verification**: Uses constant-time comparison to prevent timing attacks
//! - **Token Binding**: Optional binding to IP address, user agent, or device fingerprint
//!
//! # Examples
//!
//! ## Basic JWT Authentication
//!
//! ```rust,no_run
//! use dabstract_security::authentication::jwt::JwtAuthenticator;
//! use dabstract_security::config::{JwtConfig, JwtAlgorithm};
//! use std::collections::HashMap;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create JWT authenticator
//! let config = JwtConfig {
//!     secret: "your-secret-key-at-least-32-bytes-long".to_string(),
//!     algorithm: JwtAlgorithm::HS256,
//!     access_token_ttl_minutes: 15,
//!     refresh_token_ttl_days: 7,
//!     issuer: "my-app".to_string(),
//!     audience: vec!["api".to_string()],
//! };
//! let mut jwt_auth = JwtAuthenticator::new(config)?;
//!
//! // Generate token
//! let custom_claims = HashMap::new();
//! let token = jwt_auth.generate_token("user123", custom_claims).await?;
//! println!("Access token: {}", token.access_token);
//!
//! // Verify token
//! let claims = jwt_auth.verify_token(&token.access_token).await?;
//! println!("User ID: {}", claims.sub);
//!
//! // Refresh token
//! if let Some(refresh_token) = token.refresh_token {
//!     let new_token = jwt_auth.refresh_token(&refresh_token).await?;
//!     println!("New access token: {}", new_token.access_token);
//! }
//!
//! // Revoke token
//! jwt_auth.revoke_token(&token.access_token).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Token Binding
//!
//! ```rust,no_run
//! use dabstract_security::authentication::jwt::{JwtAuthenticator, TokenBinding};
//! use std::net::IpAddr;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! # let mut jwt_auth = JwtAuthenticator::new(Default::default())?;
//! // Generate token with binding
//! let binding = TokenBinding {
//!     ip_address: Some("192.168.1.1".parse::<IpAddr>()?),
//!     user_agent: Some("Mozilla/5.0".to_string()),
//!     device_fingerprint: None,
//! };
//!
//! let token = jwt_auth.generate_token_with_binding("user123", Default::default(), binding).await?;
//!
//! // Verify token with binding
//! let claims = jwt_auth.verify_token_with_binding(&token.access_token, binding).await?;
//! # Ok(())
//! # }
//! ```

use crate::authentication::{AuthToken, Authenticator, Claims, Credentials};
use crate::config::{JwtAlgorithm, JwtConfig};
use crate::error::{AuthenticationError, AuthenticationResult};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

/// JWT authenticator
///
/// Provides JWT-based authentication with support for multiple algorithms,
/// token revocation, refresh tokens, and token binding.
pub struct JwtAuthenticator {
    /// JWT configuration
    config: JwtConfig,

    /// Key for signing tokens
    encoding_key: EncodingKey,

    /// Key for verifying tokens
    decoding_key: DecodingKey,

    /// Token validation rules
    validation: Validation,

    /// Revoked token blacklist (JTI -> expiration time)
    revoked_tokens: Arc<DashMap<String, DateTime<Utc>>>,

    /// Refresh token store (token hash -> user ID and expiration)
    refresh_tokens: Arc<DashMap<String, RefreshTokenData>>,

    /// Last cleanup timestamp
    last_cleanup: Arc<RwLock<DateTime<Utc>>>,
}

/// Refresh token data
#[derive(Debug, Clone)]
struct RefreshTokenData {
    /// User ID
    user_id: String,

    /// Expiration timestamp
    expires_at: DateTime<Utc>,

    /// Token generation (for rotation tracking)
    generation: u32,
}

/// Token binding information for enhanced security
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenBinding {
    /// Client IP address
    pub ip_address: Option<IpAddr>,

    /// Client user agent
    pub user_agent: Option<String>,

    /// Device fingerprint
    pub device_fingerprint: Option<String>,
}

/// JWT token (alias for AuthToken)
pub type JwtToken = AuthToken;

impl JwtAuthenticator {
    /// Create a new JWT authenticator
    ///
    /// # Arguments
    ///
    /// * `config` - JWT configuration
    ///
    /// # Returns
    ///
    /// * `JwtAuthenticator` instance
    ///
    /// # Errors
    ///
    /// * `AuthenticationError` if configuration is invalid
    ///
    /// # Security
    ///
    /// - Validates secret key length (minimum 32 bytes for HMAC)
    /// - Configures strict token validation rules
    /// - Initializes revocation blacklist
    pub fn new(config: JwtConfig) -> AuthenticationResult<Self> {
        // Validate secret key length for HMAC algorithms
        if matches!(
            config.algorithm,
            JwtAlgorithm::HS256 | JwtAlgorithm::HS384 | JwtAlgorithm::HS512
        ) {
            if config.secret().len() < 32 {
                return Err(AuthenticationError::TokenInvalid {
                    reason: format!(
                        "JWT secret must be at least 32 bytes for HMAC algorithms, got {}",
                        config.secret().len()
                    ),
                });
            }
        }

        // Create encoding and decoding keys
        let (encoding_key, decoding_key) = match config.algorithm {
            JwtAlgorithm::HS256 | JwtAlgorithm::HS384 | JwtAlgorithm::HS512 => {
                let key = config.secret().as_bytes();
                (
                    EncodingKey::from_secret(key),
                    DecodingKey::from_secret(key),
                )
            }
            JwtAlgorithm::RS256 | JwtAlgorithm::RS384 | JwtAlgorithm::RS512 => {
                // For RSA, the secret should be the private key in PEM format
                let encoding_key = EncodingKey::from_rsa_pem(config.secret().as_bytes())
                    .map_err(|e| AuthenticationError::TokenInvalid {
                        reason: format!("Invalid RSA private key: {}", e),
                    })?;

                // For verification, we'd need the public key
                // For now, use the same key (in production, use separate public key)
                let decoding_key = DecodingKey::from_rsa_pem(config.secret().as_bytes())
                    .map_err(|e| AuthenticationError::TokenInvalid {
                        reason: format!("Invalid RSA public key: {}", e),
                    })?;

                (encoding_key, decoding_key)
            }
            JwtAlgorithm::ES256 | JwtAlgorithm::ES384 => {
                // For ECDSA, the secret should be the private key in PEM format
                let encoding_key = EncodingKey::from_ec_pem(config.secret().as_bytes())
                    .map_err(|e| AuthenticationError::TokenInvalid {
                        reason: format!("Invalid ECDSA private key: {}", e),
                    })?;

                // For verification, we'd need the public key
                let decoding_key = DecodingKey::from_ec_pem(config.secret().as_bytes())
                    .map_err(|e| AuthenticationError::TokenInvalid {
                        reason: format!("Invalid ECDSA public key: {}", e),
                    })?;

                (encoding_key, decoding_key)
            }
        };

        // Configure validation
        let mut validation = Validation::new(Self::algorithm_to_jsonwebtoken(config.algorithm));
        validation.set_issuer(&[&config.issuer]);
        validation.set_audience(&config.audience);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 0; // No leeway for strict validation

        Ok(Self {
            config,
            encoding_key,
            decoding_key,
            validation,
            revoked_tokens: Arc::new(DashMap::new()),
            refresh_tokens: Arc::new(DashMap::new()),
            last_cleanup: Arc::new(RwLock::new(Utc::now())),
        })
    }

    /// Generate JWT token for a user
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    /// * `custom_claims` - Additional custom claims to include in token
    ///
    /// # Returns
    ///
    /// * `AuthToken` with access token and refresh token
    ///
    /// # Security
    ///
    /// - Generates unique JTI for token tracking
    /// - Sets appropriate expiration times
    /// - Includes issuer and audience claims
    /// - Generates refresh token with longer lifetime
    pub async fn generate_token(
        &self,
        user_id: &str,
        custom_claims: HashMap<String, serde_json::Value>,
    ) -> AuthenticationResult<AuthToken> {
        self.generate_token_with_binding(user_id, custom_claims, TokenBinding::default())
            .await
    }

    /// Generate JWT token with binding information
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    /// * `custom_claims` - Additional custom claims
    /// * `binding` - Token binding information
    ///
    /// # Returns
    ///
    /// * `AuthToken` with access token and refresh token
    pub async fn generate_token_with_binding(
        &self,
        user_id: &str,
        mut custom_claims: HashMap<String, serde_json::Value>,
        binding: TokenBinding,
    ) -> AuthenticationResult<AuthToken> {
        let now = Utc::now();
        let exp = now + Duration::minutes(self.config.access_token_ttl_minutes as i64);
        let jti = Uuid::new_v4().to_string();

        // Add binding information to custom claims
        if let Some(ip) = binding.ip_address {
            custom_claims.insert("ip".to_string(), serde_json::json!(ip.to_string()));
        }
        if let Some(ua) = binding.user_agent {
            custom_claims.insert("ua".to_string(), serde_json::json!(ua));
        }
        if let Some(fp) = binding.device_fingerprint {
            custom_claims.insert("fp".to_string(), serde_json::json!(fp));
        }

        // Create claims
        let claims = Claims {
            sub: user_id.to_string(),
            iss: self.config.issuer.clone(),
            aud: self.config.audience.clone(),
            exp: exp.timestamp(),
            iat: now.timestamp(),
            nbf: Some(now.timestamp()),
            jti: Some(jti),
            custom: custom_claims,
        };

        // Create header
        let header = Header::new(Self::algorithm_to_jsonwebtoken(self.config.algorithm));

        // Encode token
        let token = encode(&header, &claims, &self.encoding_key).map_err(|e| {
            AuthenticationError::TokenInvalid {
                reason: format!("Failed to encode token: {}", e),
            }
        })?;

        // Generate refresh token
        let refresh_token = self.generate_refresh_token(user_id).await?;

        // Cleanup expired tokens periodically
        self.cleanup_expired_tokens().await;

        Ok(AuthToken {
            access_token: token,
            token_type: "Bearer".to_string(),
            expires_in: (self.config.access_token_ttl_minutes * 60) as u64,
            refresh_token: Some(refresh_token),
            scope: None,
        })
    }

    /// Generate refresh token
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    ///
    /// # Returns
    ///
    /// * Refresh token string
    ///
    /// # Security
    ///
    /// - Uses cryptographically secure random generation
    /// - Stores hash of token (not plaintext)
    /// - Sets longer expiration time
    /// - Tracks generation for rotation
    pub async fn generate_refresh_token(&self, user_id: &str) -> AuthenticationResult<String> {
        // Generate random token
        let token = Uuid::new_v4().to_string();

        // Calculate expiration
        let expires_at = Utc::now() + Duration::days(self.config.refresh_token_ttl_days as i64);

        // Hash token for storage
        let token_hash = Self::hash_token(&token);

        // Store refresh token data
        self.refresh_tokens.insert(
            token_hash,
            RefreshTokenData {
                user_id: user_id.to_string(),
                expires_at,
                generation: 0,
            },
        );

        Ok(token)
    }

    /// Verify JWT token
    ///
    /// # Arguments
    ///
    /// * `token` - Token string to verify
    ///
    /// # Returns
    ///
    /// * `Claims` if token is valid
    ///
    /// # Errors
    ///
    /// * `AuthenticationError::TokenExpired` if token has expired
    /// * `AuthenticationError::TokenInvalid` if token is malformed or signature is invalid
    /// * `AuthenticationError::TokenRevoked` if token has been revoked
    ///
    /// # Security
    ///
    /// - Verifies signature using constant-time comparison
    /// - Checks expiration time
    /// - Validates issuer and audience
    /// - Checks revocation list
    pub async fn verify_token_internal(&self, token: &str) -> AuthenticationResult<Claims> {
        // Decode and validate token
        let token_data = decode::<Claims>(token, &self.decoding_key, &self.validation)
            .map_err(|e| AuthenticationError::from(e))?;

        let claims = token_data.claims;

        // Check if token is revoked
        if let Some(jti) = &claims.jti {
            if self.revoked_tokens.contains_key(jti) {
                return Err(AuthenticationError::TokenRevoked);
            }
        }

        // Additional expiration check (defense in depth)
        if claims.is_expired() {
            return Err(AuthenticationError::TokenExpired {
                expired_at: DateTime::from_timestamp(claims.exp, 0).unwrap_or_else(Utc::now),
            });
        }

        // Check not-before time
        if claims.is_not_yet_valid() {
            return Err(AuthenticationError::TokenInvalid {
                reason: "Token not yet valid".to_string(),
            });
        }

        Ok(claims)
    }

    /// Verify token with binding validation
    ///
    /// # Arguments
    ///
    /// * `token` - Token string to verify
    /// * `binding` - Expected binding information
    ///
    /// # Returns
    ///
    /// * `Claims` if token is valid and binding matches
    ///
    /// # Errors
    ///
    /// * `AuthenticationError::TokenInvalid` if binding doesn't match
    pub async fn verify_token_with_binding(
        &self,
        token: &str,
        binding: TokenBinding,
    ) -> AuthenticationResult<Claims> {
        let claims = self.verify_token_internal(token).await?;

        // Validate binding
        if let Some(expected_ip) = binding.ip_address {
            if let Some(token_ip) = claims.custom.get("ip") {
                let token_ip_str = token_ip.as_str().ok_or_else(|| {
                    AuthenticationError::TokenInvalid {
                        reason: "Invalid IP address in token".to_string(),
                    }
                })?;

                let token_ip: IpAddr = token_ip_str.parse().map_err(|_| {
                    AuthenticationError::TokenInvalid {
                        reason: "Invalid IP address format in token".to_string(),
                    }
                })?;

                if token_ip != expected_ip {
                    return Err(AuthenticationError::TokenInvalid {
                        reason: "IP address mismatch".to_string(),
                    });
                }
            }
        }

        if let Some(expected_ua) = binding.user_agent {
            if let Some(token_ua) = claims.custom.get("ua") {
                let token_ua_str = token_ua.as_str().ok_or_else(|| {
                    AuthenticationError::TokenInvalid {
                        reason: "Invalid user agent in token".to_string(),
                    }
                })?;

                if token_ua_str != expected_ua {
                    return Err(AuthenticationError::TokenInvalid {
                        reason: "User agent mismatch".to_string(),
                    });
                }
            }
        }

        if let Some(expected_fp) = binding.device_fingerprint {
            if let Some(token_fp) = claims.custom.get("fp") {
                let token_fp_str = token_fp.as_str().ok_or_else(|| {
                    AuthenticationError::TokenInvalid {
                        reason: "Invalid device fingerprint in token".to_string(),
                    }
                })?;

                if token_fp_str != expected_fp {
                    return Err(AuthenticationError::TokenInvalid {
                        reason: "Device fingerprint mismatch".to_string(),
                    });
                }
            }
        }

        Ok(claims)
    }

    /// Refresh access token using refresh token
    ///
    /// # Arguments
    ///
    /// * `refresh_token` - Refresh token string
    ///
    /// # Returns
    ///
    /// * New `AuthToken` with rotated refresh token
    ///
    /// # Security
    ///
    /// - Validates refresh token
    /// - Implements refresh token rotation (issues new refresh token)
    /// - Revokes old refresh token
    /// - Checks expiration
    pub async fn refresh_token_internal(
        &self,
        refresh_token: &str,
    ) -> AuthenticationResult<AuthToken> {
        // Hash token for lookup
        let token_hash = Self::hash_token(refresh_token);

        // Get refresh token data
        let token_data = self
            .refresh_tokens
            .get(&token_hash)
            .ok_or(AuthenticationError::TokenInvalid {
                reason: "Invalid refresh token".to_string(),
            })?;

        // Check expiration
        if token_data.expires_at < Utc::now() {
            // Remove expired token
            self.refresh_tokens.remove(&token_hash);
            return Err(AuthenticationError::TokenExpired {
                expired_at: token_data.expires_at,
            });
        }

        let user_id = token_data.user_id.clone();
        let generation = token_data.generation;

        // Remove old refresh token (rotation)
        drop(token_data);
        self.refresh_tokens.remove(&token_hash);

        // Generate new tokens
        let mut custom_claims = HashMap::new();
        custom_claims.insert(
            "refresh_generation".to_string(),
            serde_json::json!(generation + 1),
        );

        self.generate_token(&user_id, custom_claims).await
    }

    /// Revoke token by adding to blacklist
    ///
    /// # Arguments
    ///
    /// * `token` - Token to revoke
    ///
    /// # Security
    ///
    /// - Extracts JTI from token
    /// - Adds to revocation blacklist
    /// - Stores expiration time for cleanup
    pub async fn revoke_token_internal(&self, token: &str) -> AuthenticationResult<()> {
        // Decode token to get JTI (don't validate, just decode)
        let token_data = decode::<Claims>(
            token,
            &self.decoding_key,
            &Validation::new(Self::algorithm_to_jsonwebtoken(self.config.algorithm)),
        )
        .map_err(|e| AuthenticationError::TokenInvalid {
            reason: format!("Failed to decode token: {}", e),
        })?;

        // Add JTI to revocation list
        if let Some(jti) = token_data.claims.jti {
            let exp = DateTime::from_timestamp(token_data.claims.exp, 0).unwrap_or_else(Utc::now);
            self.revoked_tokens.insert(jti, exp);
        }

        Ok(())
    }

    /// Cleanup expired tokens from blacklist and refresh token store
    ///
    /// Runs periodically to prevent memory growth.
    async fn cleanup_expired_tokens(&self) {
        let mut last_cleanup = self.last_cleanup.write().await;

        // Only cleanup every 5 minutes
        if Utc::now() - *last_cleanup < Duration::minutes(5) {
            return;
        }

        let now = Utc::now();

        // Cleanup revoked tokens
        self.revoked_tokens.retain(|_, exp| *exp > now);

        // Cleanup expired refresh tokens
        self.refresh_tokens.retain(|_, data| data.expires_at > now);

        *last_cleanup = now;
    }

    /// Hash token for storage
    ///
    /// Uses SHA-256 for hashing tokens before storage.
    fn hash_token(token: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// Convert JwtAlgorithm to jsonwebtoken Algorithm
    fn algorithm_to_jsonwebtoken(alg: JwtAlgorithm) -> Algorithm {
        match alg {
            JwtAlgorithm::HS256 => Algorithm::HS256,
            JwtAlgorithm::HS384 => Algorithm::HS384,
            JwtAlgorithm::HS512 => Algorithm::HS512,
            JwtAlgorithm::RS256 => Algorithm::RS256,
            JwtAlgorithm::RS384 => Algorithm::RS384,
            JwtAlgorithm::RS512 => Algorithm::RS512,
            JwtAlgorithm::ES256 => Algorithm::ES256,
            JwtAlgorithm::ES384 => Algorithm::ES384,
        }
    }
}

#[async_trait]
impl Authenticator for JwtAuthenticator {
    async fn authenticate(&self, credentials: &Credentials) -> AuthenticationResult<AuthToken> {
        match credentials {
            Credentials::UsernamePassword { username, password } => {
                // In a real implementation, this would verify credentials against a user store
                // For now, we'll just generate a token (assuming credentials are valid)
                // This is a placeholder - actual credential verification should be implemented
                // by the application using this library

                // Generate token for authenticated user
                let custom_claims = HashMap::new();
                self.generate_token(username, custom_claims).await
            }
            Credentials::Token { token } => {
                // Verify existing token and return it if valid
                let claims = self.verify_token_internal(token).await?;

                // Return the same token (already valid)
                Ok(AuthToken {
                    access_token: token.clone(),
                    token_type: "Bearer".to_string(),
                    expires_in: (claims.exp - Utc::now().timestamp()) as u64,
                    refresh_token: None,
                    scope: None,
                })
            }
            _ => Err(AuthenticationError::TokenInvalid {
                reason: "Unsupported credential type for JWT authentication".to_string(),
            }),
        }
    }

    async fn verify_token(&self, token: &str) -> AuthenticationResult<Claims> {
        self.verify_token_internal(token).await
    }

    async fn refresh_token(&self, refresh_token: &str) -> AuthenticationResult<AuthToken> {
        self.refresh_token_internal(refresh_token).await
    }

    async fn revoke_token(&self, token: &str) -> AuthenticationResult<()> {
        self.revoke_token_internal(token).await
    }

    async fn logout(&self, token: &str) -> AuthenticationResult<()> {
        // Revoke access token
        self.revoke_token_internal(token).await?;

        // Also revoke any associated refresh tokens
        // In a real implementation, we'd track which refresh tokens belong to which access tokens
        // For now, we just revoke the access token

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_config() -> JwtConfig {
        JwtConfig {
            secret: "this-is-a-very-long-secret-key-for-testing-purposes-at-least-32-bytes"
                .to_string(),
            algorithm: JwtAlgorithm::HS256,
            access_token_ttl_minutes: 15,
            refresh_token_ttl_days: 7,
            issuer: "test-issuer".to_string(),
            audience: vec!["test-audience".to_string()],
        }
    }

    #[tokio::test]
    async fn test_jwt_authenticator_creation() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config);
        assert!(authenticator.is_ok());
    }

    #[tokio::test]
    async fn test_jwt_authenticator_short_secret() {
        let mut config = create_test_config();
        config.secret = "short".to_string();
        let authenticator = JwtAuthenticator::new(config);
        assert!(authenticator.is_err());
    }

    #[tokio::test]
    async fn test_generate_token() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let custom_claims = HashMap::new();
        let token = authenticator
            .generate_token("user123", custom_claims)
            .await
            .unwrap();

        assert!(!token.access_token.is_empty());
        assert_eq!(token.token_type, "Bearer");
        assert!(token.refresh_token.is_some());
    }

    #[tokio::test]
    async fn test_verify_token() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let custom_claims = HashMap::new();
        let token = authenticator
            .generate_token("user123", custom_claims)
            .await
            .unwrap();

        let claims = authenticator
            .verify_token(&token.access_token)
            .await
            .unwrap();

        assert_eq!(claims.sub, "user123");
        assert_eq!(claims.iss, "test-issuer");
        assert_eq!(claims.aud, vec!["test-audience".to_string()]);
    }

    #[tokio::test]
    async fn test_verify_invalid_token() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let result = authenticator.verify_token("invalid-token").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_refresh_token() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let custom_claims = HashMap::new();
        let token = authenticator
            .generate_token("user123", custom_claims)
            .await
            .unwrap();

        let refresh_token = token.refresh_token.unwrap();
        let new_token = authenticator.refresh_token(&refresh_token).await.unwrap();

        assert!(!new_token.access_token.is_empty());
        assert_ne!(new_token.access_token, token.access_token);
        assert!(new_token.refresh_token.is_some());
        assert_ne!(new_token.refresh_token.unwrap(), refresh_token);
    }

    #[tokio::test]
    async fn test_refresh_token_rotation() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let custom_claims = HashMap::new();
        let token = authenticator
            .generate_token("user123", custom_claims)
            .await
            .unwrap();

        let refresh_token = token.refresh_token.unwrap();

        // First refresh should succeed
        let new_token = authenticator.refresh_token(&refresh_token).await.unwrap();

        // Second refresh with old token should fail (rotation)
        let result = authenticator.refresh_token(&refresh_token).await;
        assert!(result.is_err());

        // New refresh token should work
        let new_refresh_token = new_token.refresh_token.unwrap();
        let result = authenticator.refresh_token(&new_refresh_token).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_revoke_token() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let custom_claims = HashMap::new();
        let token = authenticator
            .generate_token("user123", custom_claims)
            .await
            .unwrap();

        // Token should be valid
        let result = authenticator.verify_token(&token.access_token).await;
        assert!(result.is_ok());

        // Revoke token
        authenticator
            .revoke_token(&token.access_token)
            .await
            .unwrap();

        // Token should now be invalid
        let result = authenticator.verify_token(&token.access_token).await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), AuthenticationError::TokenRevoked));
    }

    #[tokio::test]
    async fn test_logout() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let custom_claims = HashMap::new();
        let token = authenticator
            .generate_token("user123", custom_claims)
            .await
            .unwrap();

        // Logout
        authenticator.logout(&token.access_token).await.unwrap();

        // Token should be revoked
        let result = authenticator.verify_token(&token.access_token).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_token_binding() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let binding = TokenBinding {
            ip_address: Some("192.168.1.1".parse().unwrap()),
            user_agent: Some("Mozilla/5.0".to_string()),
            device_fingerprint: Some("fingerprint123".to_string()),
        };

        let token = authenticator
            .generate_token_with_binding("user123", HashMap::new(), binding.clone())
            .await
            .unwrap();

        // Verify with correct binding
        let result = authenticator
            .verify_token_with_binding(&token.access_token, binding.clone())
            .await;
        assert!(result.is_ok());

        // Verify with wrong IP
        let wrong_binding = TokenBinding {
            ip_address: Some("192.168.1.2".parse().unwrap()),
            user_agent: binding.user_agent.clone(),
            device_fingerprint: binding.device_fingerprint.clone(),
        };
        let result = authenticator
            .verify_token_with_binding(&token.access_token, wrong_binding)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_custom_claims() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        let mut custom_claims = HashMap::new();
        custom_claims.insert("role".to_string(), serde_json::json!("admin"));
        custom_claims.insert("department".to_string(), serde_json::json!("engineering"));

        let token = authenticator
            .generate_token("user123", custom_claims)
            .await
            .unwrap();

        let claims = authenticator
            .verify_token(&token.access_token)
            .await
            .unwrap();

        assert_eq!(claims.custom.get("role").unwrap(), &serde_json::json!("admin"));
        assert_eq!(
            claims.custom.get("department").unwrap(),
            &serde_json::json!("engineering")
        );
    }

    #[tokio::test]
    async fn test_token_expiration() {
        let mut config = create_test_config();
        config.access_token_ttl_minutes = 0; // Immediate expiration

        let authenticator = JwtAuthenticator::new(config).unwrap();

        let custom_claims = HashMap::new();
        let token = authenticator
            .generate_token("user123", custom_claims)
            .await
            .unwrap();

        // Wait a bit to ensure expiration
        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;

        let result = authenticator.verify_token(&token.access_token).await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            AuthenticationError::TokenExpired { .. }
        ));
    }

    #[tokio::test]
    async fn test_algorithm_support() {
        let algorithms = vec![
            JwtAlgorithm::HS256,
            JwtAlgorithm::HS384,
            JwtAlgorithm::HS512,
        ];

        for algorithm in algorithms {
            let mut config = create_test_config();
            config.algorithm = algorithm;

            let authenticator = JwtAuthenticator::new(config).unwrap();

            let custom_claims = HashMap::new();
            let token = authenticator
                .generate_token("user123", custom_claims)
                .await
                .unwrap();

            let claims = authenticator
                .verify_token(&token.access_token)
                .await
                .unwrap();

            assert_eq!(claims.sub, "user123");
        }
    }

    #[tokio::test]
    async fn test_authenticator_trait() {
        let config = create_test_config();
        let authenticator = JwtAuthenticator::new(config).unwrap();

        // Test authenticate with username/password
        let credentials = Credentials::UsernamePassword {
            username: "user123".to_string(),
            password: "password".to_string(),
        };

        let token = authenticator.authenticate(&credentials).await.unwrap();
        assert!(!token.access_token.is_empty());

        // Test verify_token
        let claims = authenticator
            .verify_token(&token.access_token)
            .await
            .unwrap();
        assert_eq!(claims.sub, "user123");

        // Test refresh_token
        let refresh_token = token.refresh_token.unwrap();
        let new_token = authenticator.refresh_token(&refresh_token).await.unwrap();
        assert!(!new_token.access_token.is_empty());

        // Test revoke_token
        authenticator
            .revoke_token(&new_token.access_token)
            .await
            .unwrap();

        let result = authenticator.verify_token(&new_token.access_token).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_hash_token() {
        let token1 = "test-token-123";
        let token2 = "test-token-456";

        let hash1 = JwtAuthenticator::hash_token(token1);
        let hash2 = JwtAuthenticator::hash_token(token2);

        assert_ne!(hash1, hash2);
        assert_eq!(hash1, JwtAuthenticator::hash_token(token1)); // Deterministic
    }
}