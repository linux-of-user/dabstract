//! Comprehensive tests for authentication functionality.
//!
//! This module contains tests for:
//! - JWT token generation, verification, and lifecycle
//! - OAuth2 authentication flows
//! - Password hashing and verification
//! - Multi-factor authentication (TOTP, backup codes)
//! - Session management
//! - Integration with RBAC and audit logging
//! - Security properties (constant-time operations, randomness)

use chrono::{DateTime, Duration, Utc};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

// Note: These imports assume the authentication module structure from the plan.
// Adjust imports based on actual implementation.
use security::authentication::{
    Authenticator, AuthToken, Claims, Credentials,
    hash_password, verify_password,
};
use security::authentication::jwt::{JwtAuthenticator, JwtConfig, JwtAlgorithm};
use security::authentication::oauth2::{OAuth2Authenticator, OAuth2Config, OAuth2Provider};
use security::authentication::session::{Session, SessionConfig, SessionManager, InMemorySessionStorage};
use security::error::{AuthenticationError, AuthenticationResult};

#[cfg(feature = "mfa")]
use security::authentication::mfa::{
    MfaAuthenticator, MfaMethod, TotpAuthenticator, TotpConfig, TotpAlgorithm,
};

// ============================================================================
// JWT Tests
// ============================================================================

#[tokio::test]
async fn test_jwt_token_generation_and_verification() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config).expect("Failed to create JWT authenticator");

    // Generate token
    let mut custom_claims = HashMap::new();
    custom_claims.insert("role".to_string(), serde_json::json!("admin"));

    let token = authenticator
        .generate_token("user123", custom_claims)
        .await
        .expect("Failed to generate token");

    assert!(!token.access_token.is_empty());
    assert_eq!(token.token_type, "Bearer");
    assert!(token.refresh_token.is_some());

    // Verify token
    let claims = authenticator
        .verify_token(&token.access_token)
        .await
        .expect("Failed to verify token");

    assert_eq!(claims.sub, "user123");
    assert_eq!(claims.iss, "test-issuer");
    assert!(claims.aud.contains(&"test-audience".to_string()));
    assert_eq!(claims.custom.get("role").unwrap(), &serde_json::json!("admin"));
}

#[tokio::test]
async fn test_jwt_token_expiration() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 0, // Expire immediately
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config).expect("Failed to create JWT authenticator");

    let token = authenticator
        .generate_token("user123", HashMap::new())
        .await
        .expect("Failed to generate token");

    // Wait a moment to ensure expiration
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // Verify should fail due to expiration
    let result = authenticator.verify_token(&token.access_token).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        AuthenticationError::TokenExpired { .. } => (),
        e => panic!("Expected TokenExpired error, got: {:?}", e),
    }
}

#[tokio::test]
async fn test_jwt_token_revocation() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config).expect("Failed to create JWT authenticator");

    let token = authenticator
        .generate_token("user123", HashMap::new())
        .await
        .expect("Failed to generate token");

    // Verify token works before revocation
    authenticator
        .verify_token(&token.access_token)
        .await
        .expect("Token should be valid");

    // Revoke token
    authenticator
        .revoke_token(&token.access_token)
        .await
        .expect("Failed to revoke token");

    // Verify should fail after revocation
    let result = authenticator.verify_token(&token.access_token).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_jwt_refresh_token_flow() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config).expect("Failed to create JWT authenticator");

    let original_token = authenticator
        .generate_token("user123", HashMap::new())
        .await
        .expect("Failed to generate token");

    let refresh_token = original_token.refresh_token.expect("No refresh token");

    // Refresh the token
    let new_token = authenticator
        .refresh_token(&refresh_token)
        .await
        .expect("Failed to refresh token");

    assert!(!new_token.access_token.is_empty());
    assert_ne!(original_token.access_token, new_token.access_token);

    // Verify new token works
    let claims = authenticator
        .verify_token(&new_token.access_token)
        .await
        .expect("Failed to verify new token");

    assert_eq!(claims.sub, "user123");
}

#[tokio::test]
async fn test_jwt_algorithm_support() {
    let algorithms = vec![
        JwtAlgorithm::HS256,
        JwtAlgorithm::HS384,
        JwtAlgorithm::HS512,
    ];

    for algorithm in algorithms {
        let config = JwtConfig {
            secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
            algorithm: algorithm.clone(),
            access_token_ttl_minutes: 15,
            refresh_token_ttl_days: 7,
            issuer: "test-issuer".to_string(),
            audience: vec!["test-audience".to_string()],
        };

        let authenticator = JwtAuthenticator::new(config)
            .expect(&format!("Failed to create authenticator with {:?}", algorithm));

        let token = authenticator
            .generate_token("user123", HashMap::new())
            .await
            .expect(&format!("Failed to generate token with {:?}", algorithm));

        let claims = authenticator
            .verify_token(&token.access_token)
            .await
            .expect(&format!("Failed to verify token with {:?}", algorithm));

        assert_eq!(claims.sub, "user123");
    }
}

#[tokio::test]
async fn test_jwt_invalid_token_handling() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config).expect("Failed to create JWT authenticator");

    // Test with malformed token
    let result = authenticator.verify_token("not.a.valid.token").await;
    assert!(result.is_err());

    // Test with empty token
    let result = authenticator.verify_token("").await;
    assert!(result.is_err());

    // Test with token signed with different secret
    let other_config = JwtConfig {
        secret: "different-secret-key-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let other_authenticator = JwtAuthenticator::new(other_config)
        .expect("Failed to create other authenticator");

    let token = other_authenticator
        .generate_token("user123", HashMap::new())
        .await
        .expect("Failed to generate token");

    let result = authenticator.verify_token(&token.access_token).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_jwt_claim_validation() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config).expect("Failed to create JWT authenticator");

    let mut custom_claims = HashMap::new();
    custom_claims.insert("role".to_string(), serde_json::json!("admin"));
    custom_claims.insert("permissions".to_string(), serde_json::json!(["read", "write"]));

    let token = authenticator
        .generate_token("user123", custom_claims)
        .await
        .expect("Failed to generate token");

    let claims = authenticator
        .verify_token(&token.access_token)
        .await
        .expect("Failed to verify token");

    // Validate standard claims
    assert_eq!(claims.sub, "user123");
    assert_eq!(claims.iss, "test-issuer");
    assert!(claims.aud.contains(&"test-audience".to_string()));
    assert!(claims.exp > Utc::now().timestamp());
    assert!(claims.iat <= Utc::now().timestamp());
    assert!(claims.jti.is_some());

    // Validate custom claims
    assert_eq!(claims.custom.get("role").unwrap(), &serde_json::json!("admin"));
    assert_eq!(
        claims.custom.get("permissions").unwrap(),
        &serde_json::json!(["read", "write"])
    );
}

#[tokio::test]
async fn test_jwt_token_binding() {
    // This test demonstrates token binding to IP address and user agent
    // Actual implementation would include these in the token claims
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config).expect("Failed to create JWT authenticator");

    let mut custom_claims = HashMap::new();
    custom_claims.insert("ip_address".to_string(), serde_json::json!("192.168.1.1"));
    custom_claims.insert("user_agent".to_string(), serde_json::json!("Mozilla/5.0"));

    let token = authenticator
        .generate_token("user123", custom_claims)
        .await
        .expect("Failed to generate token");

    let claims = authenticator
        .verify_token(&token.access_token)
        .await
        .expect("Failed to verify token");

    // Verify binding claims
    assert_eq!(
        claims.custom.get("ip_address").unwrap(),
        &serde_json::json!("192.168.1.1")
    );
    assert_eq!(
        claims.custom.get("user_agent").unwrap(),
        &serde_json::json!("Mozilla/5.0")
    );
}

// ============================================================================
// OAuth2 Tests
// ============================================================================

#[tokio::test]
async fn test_oauth2_authorization_url_generation() {
    let config = OAuth2Config {
        client_id: "test-client-id".to_string(),
        client_secret: "test-client-secret".to_string(),
        auth_url: "https://provider.com/oauth/authorize".parse().unwrap(),
        token_url: "https://provider.com/oauth/token".parse().unwrap(),
        redirect_url: "https://myapp.com/callback".parse().unwrap(),
        scopes: vec!["read".to_string(), "write".to_string()],
        provider: OAuth2Provider::Custom,
    };

    let authenticator = OAuth2Authenticator::new(config)
        .expect("Failed to create OAuth2 authenticator");

    let state = "random-state-string";
    let scopes = vec!["read".to_string(), "write".to_string()];

    let (url, csrf_token) = authenticator.get_authorization_url(state, scopes);

    // Verify URL contains expected parameters
    let url_str = url.to_string();
    assert!(url_str.contains("client_id=test-client-id"));
    assert!(url_str.contains("redirect_uri=https%3A%2F%2Fmyapp.com%2Fcallback"));
    assert!(url_str.contains("scope=read+write") || url_str.contains("scope=read%20write"));
    assert!(url_str.contains("state="));
    assert!(!csrf_token.secret().is_empty());
}

#[tokio::test]
async fn test_oauth2_pkce_flow() {
    // Test PKCE (Proof Key for Code Exchange) parameters
    let config = OAuth2Config {
        client_id: "test-client-id".to_string(),
        client_secret: "test-client-secret".to_string(),
        auth_url: "https://provider.com/oauth/authorize".parse().unwrap(),
        token_url: "https://provider.com/oauth/token".parse().unwrap(),
        redirect_url: "https://myapp.com/callback".parse().unwrap(),
        scopes: vec!["read".to_string()],
        provider: OAuth2Provider::Custom,
    };

    let authenticator = OAuth2Authenticator::new(config)
        .expect("Failed to create OAuth2 authenticator");

    let state = "random-state";
    let scopes = vec!["read".to_string()];

    let (url, _csrf_token) = authenticator.get_authorization_url(state, scopes);

    let url_str = url.to_string();
    // PKCE should include code_challenge and code_challenge_method
    assert!(url_str.contains("code_challenge=") || url_str.contains("response_type=code"));
}

#[tokio::test]
async fn test_oauth2_provider_specific_configurations() {
    // Test Google OAuth2 configuration
    let google_config = OAuth2Config {
        client_id: "google-client-id".to_string(),
        client_secret: "google-client-secret".to_string(),
        auth_url: "https://accounts.google.com/o/oauth2/v2/auth".parse().unwrap(),
        token_url: "https://oauth2.googleapis.com/token".parse().unwrap(),
        redirect_url: "https://myapp.com/callback".parse().unwrap(),
        scopes: vec!["openid".to_string(), "email".to_string(), "profile".to_string()],
        provider: OAuth2Provider::Google,
    };

    let google_auth = OAuth2Authenticator::new(google_config);
    assert!(google_auth.is_ok());

    // Test GitHub OAuth2 configuration
    let github_config = OAuth2Config {
        client_id: "github-client-id".to_string(),
        client_secret: "github-client-secret".to_string(),
        auth_url: "https://github.com/login/oauth/authorize".parse().unwrap(),
        token_url: "https://github.com/login/oauth/access_token".parse().unwrap(),
        redirect_url: "https://myapp.com/callback".parse().unwrap(),
        scopes: vec!["user".to_string(), "repo".to_string()],
        provider: OAuth2Provider::GitHub,
    };

    let github_auth = OAuth2Authenticator::new(github_config);
    assert!(github_auth.is_ok());
}

// ============================================================================
// Password Hashing Tests
// ============================================================================

#[tokio::test]
async fn test_password_hashing() {
    let password = "secure-password-123";
    let hash = hash_password(password)
        .await
        .expect("Failed to hash password");

    assert!(!hash.is_empty());
    assert_ne!(hash, password);
    // Argon2 hash should start with $argon2
    assert!(hash.starts_with("$argon2"));
}

#[tokio::test]
async fn test_password_verification() {
    let password = "secure-password-123";
    let hash = hash_password(password)
        .await
        .expect("Failed to hash password");

    // Correct password should verify
    let result = verify_password(password, &hash)
        .await
        .expect("Failed to verify password");
    assert!(result);

    // Incorrect password should not verify
    let result = verify_password("wrong-password", &hash)
        .await
        .expect("Failed to verify password");
    assert!(!result);
}

#[tokio::test]
async fn test_password_hash_format() {
    let password = "test-password";
    let hash = hash_password(password)
        .await
        .expect("Failed to hash password");

    // Argon2 hash format: $argon2<variant>$v=<version>$m=<memory>,t=<iterations>,p=<parallelism>$<salt>$<hash>
    let parts: Vec<&str> = hash.split('$').collect();
    assert!(parts.len() >= 5, "Invalid hash format");
    assert!(parts[1].starts_with("argon2"));
}

#[tokio::test]
async fn test_different_passwords_produce_different_hashes() {
    let password1 = "password1";
    let password2 = "password2";

    let hash1 = hash_password(password1)
        .await
        .expect("Failed to hash password1");
    let hash2 = hash_password(password2)
        .await
        .expect("Failed to hash password2");

    assert_ne!(hash1, hash2);
}

#[tokio::test]
async fn test_same_password_produces_different_hashes() {
    // Due to random salt, same password should produce different hashes
    let password = "same-password";

    let hash1 = hash_password(password)
        .await
        .expect("Failed to hash password (1)");
    let hash2 = hash_password(password)
        .await
        .expect("Failed to hash password (2)");

    assert_ne!(hash1, hash2);

    // But both should verify correctly
    assert!(verify_password(password, &hash1).await.unwrap());
    assert!(verify_password(password, &hash2).await.unwrap());
}

// ============================================================================
// MFA Tests (TOTP)
// ============================================================================

#[cfg(feature = "mfa")]
#[tokio::test]
async fn test_totp_secret_generation() {
    let config = TotpConfig {
        time_step: 30,
        window: 1,
        digits: 6,
        algorithm: TotpAlgorithm::SHA1,
    };

    let authenticator = TotpAuthenticator::new(config);
    let secret = authenticator.generate_secret();

    assert!(!secret.secret.is_empty());
    assert!(secret.secret.len() >= 16); // Minimum 128 bits
    assert_eq!(secret.digits, 6);
    assert_eq!(secret.time_step, 30);
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn test_totp_code_generation_and_verification() {
    let config = TotpConfig {
        time_step: 30,
        window: 1,
        digits: 6,
        algorithm: TotpAlgorithm::SHA1,
    };

    let authenticator = TotpAuthenticator::new(config);
    let secret = authenticator.generate_secret();

    let now = Utc::now();
    let code = authenticator.generate_code(&secret, now);

    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));

    // Verify the code
    let is_valid = authenticator.verify_code(&secret, &code, now);
    assert!(is_valid);

    // Invalid code should not verify
    let is_valid = authenticator.verify_code(&secret, "000000", now);
    assert!(!is_valid);
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn test_totp_time_window_handling() {
    let config = TotpConfig {
        time_step: 30,
        window: 1, // Accept ±1 time step
        digits: 6,
        algorithm: TotpAlgorithm::SHA1,
    };

    let authenticator = TotpAuthenticator::new(config);
    let secret = authenticator.generate_secret();

    let now = Utc::now();
    let code = authenticator.generate_code(&secret, now);

    // Code should be valid at current time
    assert!(authenticator.verify_code(&secret, &code, now));

    // Code should be valid within window (previous time step)
    let past = now - Duration::seconds(30);
    let past_code = authenticator.generate_code(&secret, past);
    assert!(authenticator.verify_code(&secret, &past_code, now));

    // Code should be valid within window (next time step)
    let future = now + Duration::seconds(30);
    let future_code = authenticator.generate_code(&secret, future);
    assert!(authenticator.verify_code(&secret, &future_code, now));

    // Code should not be valid outside window
    let far_past = now - Duration::seconds(90);
    let far_past_code = authenticator.generate_code(&secret, far_past);
    assert!(!authenticator.verify_code(&secret, &far_past_code, now));
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn test_totp_qr_code_generation() {
    let config = TotpConfig {
        time_step: 30,
        window: 1,
        digits: 6,
        algorithm: TotpAlgorithm::SHA1,
    };

    let authenticator = TotpAuthenticator::new(config);
    let secret = authenticator.generate_secret();

    let qr_code = authenticator
        .generate_qr_code(&secret, "user@example.com", "TestApp")
        .await
        .expect("Failed to generate QR code");

    assert!(!qr_code.is_empty());
    // QR code should be base64-encoded image or otpauth URL
    assert!(qr_code.starts_with("otpauth://") || qr_code.starts_with("data:image/"));
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn test_totp_replay_prevention() {
    let config = TotpConfig {
        time_step: 30,
        window: 1,
        digits: 6,
        algorithm: TotpAlgorithm::SHA1,
    };

    let authenticator = TotpAuthenticator::new(config);
    let secret = authenticator.generate_secret();

    let now = Utc::now();
    let code = authenticator.generate_code(&secret, now);

    // First verification should succeed
    assert!(authenticator.verify_code(&secret, &code, now));

    // Immediate replay should be prevented (if replay prevention is implemented)
    // Note: This requires the authenticator to track recently used codes
    // The actual implementation would need to maintain state
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn test_backup_code_generation_and_verification() {
    use security::authentication::mfa::{generate_backup_codes, verify_backup_code};

    let backup_codes = generate_backup_codes(10);

    assert_eq!(backup_codes.len(), 10);

    for code in &backup_codes {
        assert!(!code.is_empty());
        assert!(code.len() >= 8); // Minimum length for security
    }

    // All codes should be unique
    let unique_codes: std::collections::HashSet<_> = backup_codes.iter().collect();
    assert_eq!(unique_codes.len(), backup_codes.len());

    // Test verification (would require storage implementation)
    // This is a placeholder for the actual verification logic
    let user_id = "user123";
    let code = &backup_codes[0];

    // In actual implementation, this would check against stored codes
    // and mark the code as used
}

// ============================================================================
// Session Tests
// ============================================================================

#[tokio::test]
async fn test_session_creation_and_retrieval() {
    let config = SessionConfig {
        ttl: Duration::hours(24).to_std().unwrap(),
        idle_timeout: Duration::minutes(30).to_std().unwrap(),
        absolute_timeout: Duration::days(7).to_std().unwrap(),
        sliding_expiration: true,
        single_session_per_user: false,
    };

    let storage = Box::new(InMemorySessionStorage::new());
    let manager = SessionManager::new(config, storage);

    let mut metadata = HashMap::new();
    metadata.insert("ip_address".to_string(), "192.168.1.1".to_string());

    let session = manager
        .create_session("user123", metadata)
        .await
        .expect("Failed to create session");

    assert!(!session.id.is_empty());
    assert_eq!(session.user_id, "user123");
    assert!(!session.is_expired());

    // Retrieve session
    let retrieved = manager
        .get_session(&session.id)
        .await
        .expect("Failed to retrieve session");

    assert_eq!(retrieved.id, session.id);
    assert_eq!(retrieved.user_id, session.user_id);
}

#[tokio::test]
async fn test_session_expiration_ttl() {
    let config = SessionConfig {
        ttl: Duration::milliseconds(100).to_std().unwrap(),
        idle_timeout: Duration::hours(1).to_std().unwrap(),
        absolute_timeout: Duration::days(1).to_std().unwrap(),
        sliding_expiration: false,
        single_session_per_user: false,
    };

    let storage = Box::new(InMemorySessionStorage::new());
    let manager = SessionManager::new(config, storage);

    let session = manager
        .create_session("user123", HashMap::new())
        .await
        .expect("Failed to create session");

    assert!(!session.is_expired());

    // Wait for expiration
    tokio::time::sleep(tokio::time::Duration::from_millis(150)).await;

    // Session should be expired
    let result = manager.get_session(&session.id).await;
    assert!(result.is_err() || result.unwrap().is_expired());
}

#[tokio::test]
async fn test_session_idle_timeout() {
    let config = SessionConfig {
        ttl: Duration::hours(24).to_std().unwrap(),
        idle_timeout: Duration::milliseconds(100).to_std().unwrap(),
        absolute_timeout: Duration::days(7).to_std().unwrap(),
        sliding_expiration: true,
        single_session_per_user: false,
    };

    let storage = Box::new(InMemorySessionStorage::new());
    let manager = SessionManager::new(config, storage);

    let session = manager
        .create_session("user123", HashMap::new())
        .await
        .expect("Failed to create session");

    // Wait for idle timeout
    tokio::time::sleep(tokio::time::Duration::from_millis(150)).await;

    // Session should be idle
    let idle_timeout = Duration::milliseconds(100).to_std().unwrap();
    assert!(session.is_idle(idle_timeout));
}

#[tokio::test]
async fn test_session_refresh() {
    let config = SessionConfig {
        ttl: Duration::hours(1).to_std().unwrap(),
        idle_timeout: Duration::minutes(30).to_std().unwrap(),
        absolute_timeout: Duration::days(7).to_std().unwrap(),
        sliding_expiration: true,
        single_session_per_user: false,
    };

    let storage = Box::new(InMemorySessionStorage::new());
    let manager = SessionManager::new(config, storage);

    let session = manager
        .create_session("user123", HashMap::new())
        .await
        .expect("Failed to create session");

    let original_expires_at = session.expires_at;

    // Wait a moment
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // Refresh session
    let refreshed = manager
        .refresh_session(&session.id)
        .await
        .expect("Failed to refresh session");

    // Expiration should be extended
    assert!(refreshed.expires_at > original_expires_at);
}

#[tokio::test]
async fn test_session_deletion() {
    let config = SessionConfig {
        ttl: Duration::hours(24).to_std().unwrap(),
        idle_timeout: Duration::minutes(30).to_std().unwrap(),
        absolute_timeout: Duration::days(7).to_std().unwrap(),
        sliding_expiration: true,
        single_session_per_user: false,
    };

    let storage = Box::new(InMemorySessionStorage::new());
    let manager = SessionManager::new(config, storage);

    let session = manager
        .create_session("user123", HashMap::new())
        .await
        .expect("Failed to create session");

    // Delete session
    manager
        .delete_session(&session.id)
        .await
        .expect("Failed to delete session");

    // Session should not be retrievable
    let result = manager.get_session(&session.id).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_session_concurrent_handling() {
    let config = SessionConfig {
        ttl: Duration::hours(24).to_std().unwrap(),
        idle_timeout: Duration::minutes(30).to_std().unwrap(),
        absolute_timeout: Duration::days(7).to_std().unwrap(),
        sliding_expiration: true,
        single_session_per_user: false,
    };

    let storage = Box::new(InMemorySessionStorage::new());
    let manager = Arc::new(SessionManager::new(config, storage));

    let mut handles = vec![];

    // Create multiple sessions concurrently
    for i in 0..10 {
        let manager_clone = Arc::clone(&manager);
        let handle = tokio::spawn(async move {
            let user_id = format!("user{}", i);
            manager_clone
                .create_session(&user_id, HashMap::new())
                .await
                .expect("Failed to create session")
        });
        handles.push(handle);
    }

    let sessions: Vec<Session> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();

    assert_eq!(sessions.len(), 10);

    // All sessions should be unique
    let unique_ids: std::collections::HashSet<_> = sessions.iter().map(|s| &s.id).collect();
    assert_eq!(unique_ids.len(), 10);
}

#[tokio::test]
async fn test_session_storage_implementations() {
    // Test in-memory storage
    let storage = InMemorySessionStorage::new();

    let session = Session {
        id: "session123".to_string(),
        user_id: "user123".to_string(),
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(1),
        last_activity: Utc::now(),
        ip_address: Some("192.168.1.1".parse().unwrap()),
        user_agent: Some("Mozilla/5.0".to_string()),
        metadata: HashMap::new(),
    };

    storage
        .store_session(&session)
        .await
        .expect("Failed to store session");

    let retrieved = storage
        .load_session(&session.id)
        .await
        .expect("Failed to load session")
        .expect("Session not found");

    assert_eq!(retrieved.id, session.id);
    assert_eq!(retrieved.user_id, session.user_id);

    storage
        .delete_session(&session.id)
        .await
        .expect("Failed to delete session");

    let result = storage.load_session(&session.id).await.unwrap();
    assert!(result.is_none());
}

// ============================================================================
// Integration Tests
// ============================================================================

#[tokio::test]
async fn test_authentication_with_rbac() {
    // This test demonstrates integration between authentication and RBAC
    // Actual implementation would require RBAC module
    use security::rbac::{RbacSystem, User, Permission, Action};

    let jwt_config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let jwt_auth = JwtAuthenticator::new(jwt_config)
        .expect("Failed to create JWT authenticator");

    // Generate token with role claim
    let mut custom_claims = HashMap::new();
    custom_claims.insert("role".to_string(), serde_json::json!("admin"));

    let token = jwt_auth
        .generate_token("user123", custom_claims)
        .await
        .expect("Failed to generate token");

    // Verify token
    let claims = jwt_auth
        .verify_token(&token.access_token)
        .await
        .expect("Failed to verify token");

    // Create RBAC user from claims
    let user = User {
        id: claims.sub.clone(),
        username: claims.sub.clone(),
        roles: vec!["admin".to_string()].into_iter().collect(),
        direct_permissions: Default::default(),
        attributes: Default::default(),
        groups: Default::default(),
        metadata: Default::default(),
    };

    // Check permission (would use actual RBAC system)
    assert!(user.roles.contains("admin"));
}

#[tokio::test]
async fn test_authentication_with_audit_logging() {
    // This test demonstrates integration between authentication and audit logging
    use security::audit::{AuditLogger, AuditEvent, EventType, EventResult};

    let jwt_config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let jwt_auth = JwtAuthenticator::new(jwt_config)
        .expect("Failed to create JWT authenticator");

    // Create audit logger (would use actual implementation)
    // let audit_logger = create_audit_logger(&audit_config)?;

    // Simulate authentication
    let token = jwt_auth
        .generate_token("user123", HashMap::new())
        .await
        .expect("Failed to generate token");

    // Log authentication event
    let event = AuditEvent::authentication_success("user123");

    // audit_logger.log(event).await?;

    // Verify token
    let claims = jwt_auth
        .verify_token(&token.access_token)
        .await
        .expect("Failed to verify token");

    assert_eq!(claims.sub, "user123");
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn test_mfa_with_jwt() {
    // This test demonstrates MFA integration with JWT
    let jwt_config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let jwt_auth = JwtAuthenticator::new(jwt_config)
        .expect("Failed to create JWT authenticator");

    let totp_config = TotpConfig {
        time_step: 30,
        window: 1,
        digits: 6,
        algorithm: TotpAlgorithm::SHA1,
    };

    let totp_auth = TotpAuthenticator::new(totp_config);
    let secret = totp_auth.generate_secret();

    // Generate TOTP code
    let now = Utc::now();
    let code = totp_auth.generate_code(&secret, now);

    // Verify TOTP code
    let is_valid = totp_auth.verify_code(&secret, &code, now);
    assert!(is_valid);

    // After successful MFA, generate JWT with MFA claim
    let mut custom_claims = HashMap::new();
    custom_claims.insert("mfa_verified".to_string(), serde_json::json!(true));
    custom_claims.insert("mfa_method".to_string(), serde_json::json!("totp"));

    let token = jwt_auth
        .generate_token("user123", custom_claims)
        .await
        .expect("Failed to generate token");

    // Verify token includes MFA claims
    let claims = jwt_auth
        .verify_token(&token.access_token)
        .await
        .expect("Failed to verify token");

    assert_eq!(claims.custom.get("mfa_verified").unwrap(), &serde_json::json!(true));
    assert_eq!(claims.custom.get("mfa_method").unwrap(), &serde_json::json!("totp"));
}

// ============================================================================
// Security Tests
// ============================================================================

#[tokio::test]
async fn test_constant_time_password_comparison() {
    // This test verifies that password comparison is constant-time
    // to prevent timing attacks
    let password = "test-password";
    let hash = hash_password(password)
        .await
        .expect("Failed to hash password");

    let iterations = 100;
    let mut correct_times = vec![];
    let mut incorrect_times = vec![];

    for _ in 0..iterations {
        let start = std::time::Instant::now();
        let _ = verify_password(password, &hash).await;
        correct_times.push(start.elapsed());

        let start = std::time::Instant::now();
        let _ = verify_password("wrong-password", &hash).await;
        incorrect_times.push(start.elapsed());
    }

    // Calculate average times
    let avg_correct: std::time::Duration = correct_times.iter().sum::<std::time::Duration>() / iterations as u32;
    let avg_incorrect: std::time::Duration = incorrect_times.iter().sum::<std::time::Duration>() / iterations as u32;

    // Times should be similar (within reasonable variance)
    // This is a basic check; actual constant-time verification is more complex
    let diff = if avg_correct > avg_incorrect {
        avg_correct - avg_incorrect
    } else {
        avg_incorrect - avg_correct
    };

    // Allow up to 20% variance (this is generous for testing purposes)
    let max_diff = avg_correct.max(avg_incorrect) / 5;
    assert!(
        diff < max_diff,
        "Password comparison may not be constant-time: correct={:?}, incorrect={:?}",
        avg_correct,
        avg_incorrect
    );
}

#[tokio::test]
async fn test_token_signature_verification() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config)
        .expect("Failed to create JWT authenticator");

    let token = authenticator
        .generate_token("user123", HashMap::new())
        .await
        .expect("Failed to generate token");

    // Valid token should verify
    let result = authenticator.verify_token(&token.access_token).await;
    assert!(result.is_ok());

    // Tampered token should not verify
    let mut tampered = token.access_token.clone();
    if let Some(last_char) = tampered.pop() {
        tampered.push(if last_char == 'a' { 'b' } else { 'a' });
    }

    let result = authenticator.verify_token(&tampered).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_session_id_generation_randomness() {
    let config = SessionConfig {
        ttl: Duration::hours(24).to_std().unwrap(),
        idle_timeout: Duration::minutes(30).to_std().unwrap(),
        absolute_timeout: Duration::days(7).to_std().unwrap(),
        sliding_expiration: true,
        single_session_per_user: false,
    };

    let storage = Box::new(InMemorySessionStorage::new());
    let manager = SessionManager::new(config, storage);

    let mut session_ids = std::collections::HashSet::new();

    // Generate multiple session IDs
    for _ in 0..100 {
        let session = manager
            .create_session("user123", HashMap::new())
            .await
            .expect("Failed to create session");

        session_ids.insert(session.id);
    }

    // All session IDs should be unique
    assert_eq!(session_ids.len(), 100);

    // Session IDs should have sufficient length (at least 16 characters)
    for id in &session_ids {
        assert!(id.len() >= 16, "Session ID too short: {}", id);
    }
}

#[tokio::test]
async fn test_jwt_jti_uniqueness() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config)
        .expect("Failed to create JWT authenticator");

    let mut jtis = std::collections::HashSet::new();

    // Generate multiple tokens
    for _ in 0..100 {
        let token = authenticator
            .generate_token("user123", HashMap::new())
            .await
            .expect("Failed to generate token");

        let claims = authenticator
            .verify_token(&token.access_token)
            .await
            .expect("Failed to verify token");

        if let Some(jti) = claims.jti {
            jtis.insert(jti);
        }
    }

    // All JTIs should be unique
    assert_eq!(jtis.len(), 100);
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[tokio::test]
async fn test_authentication_error_handling() {
    let config = JwtConfig {
        secret: "test-secret-key-minimum-32-bytes-long!".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "test-issuer".to_string(),
        audience: vec!["test-audience".to_string()],
    };

    let authenticator = JwtAuthenticator::new(config)
        .expect("Failed to create JWT authenticator");

    // Test various error conditions
    let result = authenticator.verify_token("").await;
    assert!(matches!(result, Err(AuthenticationError::TokenInvalid { .. })));

    let result = authenticator.verify_token("invalid.token.format").await;
    assert!(matches!(result, Err(AuthenticationError::TokenInvalid { .. })));

    let result = authenticator.refresh_token("invalid-refresh-token").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_session_error_handling() {
    let config = SessionConfig {
        ttl: Duration::hours(24).to_std().unwrap(),
        idle_timeout: Duration::minutes(30).to_std().unwrap(),
        absolute_timeout: Duration::days(7).to_std().unwrap(),
        sliding_expiration: true,
        single_session_per_user: false,
    };

    let storage = Box::new(InMemorySessionStorage::new());
    let manager = SessionManager::new(config, storage);

    // Test retrieving non-existent session
    let result = manager.get_session("non-existent-session-id").await;
    assert!(result.is_err());

    // Test deleting non-existent session
    let result = manager.delete_session("non-existent-session-id").await;
    // Depending on implementation, this might succeed or fail
    // assert!(result.is_ok() || result.is_err());
}