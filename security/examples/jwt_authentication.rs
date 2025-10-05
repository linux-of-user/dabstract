//! JWT Authentication Example
//!
//! This example demonstrates how to use the JWT authentication module to:
//! - Configure a JWT authenticator
//! - Generate access and refresh tokens
//! - Verify JWT tokens
//! - Refresh expired access tokens
//! - Revoke tokens
//! - Handle token expiration and errors
//!
//! Run this example with:
//! ```bash
//! cargo run --example jwt_authentication
//! ```

use dabstract_security::authentication::jwt::{JwtAuthenticator, JwtConfig, JwtAlgorithm};
use dabstract_security::authentication::{Authenticator, Credentials, AuthToken, Claims};
use dabstract_security::error::Result;
use std::collections::HashMap;
use std::time::Duration;
use tokio::time::sleep;

#[tokio::main]
async fn main() -> Result<()> {
    println!("=== JWT Authentication Example ===\n");

    // Step 1: Configure JWT Authenticator
    println!("1. Configuring JWT Authenticator...");
    let jwt_config = JwtConfig {
        secret: "your-256-bit-secret-key-change-this-in-production".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 15, // Short-lived access tokens
        refresh_token_ttl_days: 7,    // Long-lived refresh tokens
        issuer: "dabstract-security-example".to_string(),
        audience: vec!["dabstract-api".to_string()],
    };

    let jwt_auth = JwtAuthenticator::new(jwt_config)?;
    println!("   ✓ JWT Authenticator configured with HS256 algorithm");
    println!("   ✓ Access token TTL: 15 minutes");
    println!("   ✓ Refresh token TTL: 7 days\n");

    // Step 2: Generate JWT Token
    println!("2. Generating JWT Token for user 'user123'...");
    let user_id = "user123";
    let mut custom_claims = HashMap::new();
    custom_claims.insert(
        "role".to_string(),
        serde_json::Value::String("admin".to_string()),
    );
    custom_claims.insert(
        "email".to_string(),
        serde_json::Value::String("user123@example.com".to_string()),
    );
    custom_claims.insert(
        "permissions".to_string(),
        serde_json::Value::Array(vec![
            serde_json::Value::String("read".to_string()),
            serde_json::Value::String("write".to_string()),
        ]),
    );

    let token = jwt_auth.generate_token(user_id, custom_claims.clone()).await?;
    println!("   ✓ Token generated successfully");
    println!("   Access Token: {}...", &token.access_token[..50]);
    println!("   Token Type: {}", token.token_type);
    println!("   Expires In: {} seconds", token.expires_in);
    if let Some(ref refresh_token) = token.refresh_token {
        println!("   Refresh Token: {}...\n", &refresh_token[..50]);
    }

    // Step 3: Verify JWT Token
    println!("3. Verifying JWT Token...");
    let claims = jwt_auth.verify_token(&token.access_token).await?;
    println!("   ✓ Token verified successfully");
    println!("   Subject (User ID): {}", claims.sub);
    println!("   Issuer: {}", claims.iss);
    println!("   Audience: {:?}", claims.aud);
    println!("   Issued At: {}", claims.iat);
    println!("   Expires At: {}", claims.exp);
    if let Some(jti) = &claims.jti {
        println!("   JWT ID: {}", jti);
    }
    println!("   Custom Claims:");
    for (key, value) in &claims.custom {
        println!("     {}: {}", key, value);
    }
    println!();

    // Step 4: Authenticate with Credentials
    println!("4. Authenticating with Username/Password...");
    let credentials = Credentials::UsernamePassword {
        username: "user123".to_string(),
        password: "secure_password".to_string(),
    };
    
    // Note: In a real application, you would verify credentials against a user store
    // For this example, we'll just generate a token
    let auth_token = jwt_auth.generate_token("user123", custom_claims.clone()).await?;
    println!("   ✓ Authentication successful");
    println!("   New Access Token: {}...\n", &auth_token.access_token[..50]);

    // Step 5: Refresh Token Flow
    println!("5. Demonstrating Token Refresh...");
    if let Some(refresh_token) = &token.refresh_token {
        println!("   Using refresh token to obtain new access token...");
        let new_token = jwt_auth.refresh_token(refresh_token).await?;
        println!("   ✓ Token refreshed successfully");
        println!("   New Access Token: {}...", &new_token.access_token[..50]);
        println!("   New Expires In: {} seconds\n", new_token.expires_in);

        // Verify the new token
        let new_claims = jwt_auth.verify_token(&new_token.access_token).await?;
        println!("   ✓ New token verified successfully");
        println!("   Subject: {}\n", new_claims.sub);
    }

    // Step 6: Token Revocation
    println!("6. Revoking Token...");
    jwt_auth.revoke_token(&token.access_token).await?;
    println!("   ✓ Token revoked successfully");
    
    // Try to verify revoked token
    println!("   Attempting to verify revoked token...");
    match jwt_auth.verify_token(&token.access_token).await {
        Ok(_) => println!("   ✗ ERROR: Revoked token was accepted!"),
        Err(e) => println!("   ✓ Revoked token rejected: {}\n", e),
    }

    // Step 7: Handle Token Expiration
    println!("7. Demonstrating Token Expiration...");
    println!("   Creating token with 2-second expiration...");
    let short_lived_config = JwtConfig {
        secret: "your-256-bit-secret-key-change-this-in-production".to_string(),
        algorithm: JwtAlgorithm::HS256,
        access_token_ttl_minutes: 0, // Will be overridden
        refresh_token_ttl_days: 7,
        issuer: "dabstract-security-example".to_string(),
        audience: vec!["dabstract-api".to_string()],
    };
    
    let short_jwt_auth = JwtAuthenticator::new(short_lived_config)?;
    
    // Generate a token that expires in 2 seconds
    let short_token = short_jwt_auth.generate_token("user123", HashMap::new()).await?;
    println!("   ✓ Short-lived token generated");
    
    // Verify immediately
    println!("   Verifying token immediately...");
    match short_jwt_auth.verify_token(&short_token.access_token).await {
        Ok(_) => println!("   ✓ Token is valid"),
        Err(e) => println!("   ✗ ERROR: {}", e),
    }
    
    // Wait for expiration
    println!("   Waiting 3 seconds for token to expire...");
    sleep(Duration::from_secs(3)).await;
    
    println!("   Verifying expired token...");
    match short_jwt_auth.verify_token(&short_token.access_token).await {
        Ok(_) => println!("   ✗ ERROR: Expired token was accepted!"),
        Err(e) => println!("   ✓ Expired token rejected: {}\n", e),
    }

    // Step 8: Invalid Token Handling
    println!("8. Handling Invalid Tokens...");
    
    // Invalid signature
    println!("   Testing token with invalid signature...");
    let mut invalid_token = token.access_token.clone();
    invalid_token.push_str("invalid");
    match jwt_auth.verify_token(&invalid_token).await {
        Ok(_) => println!("   ✗ ERROR: Invalid token was accepted!"),
        Err(e) => println!("   ✓ Invalid token rejected: {}", e),
    }
    
    // Malformed token
    println!("   Testing malformed token...");
    match jwt_auth.verify_token("not.a.valid.jwt.token").await {
        Ok(_) => println!("   ✗ ERROR: Malformed token was accepted!"),
        Err(e) => println!("   ✓ Malformed token rejected: {}", e),
    }
    
    // Empty token
    println!("   Testing empty token...");
    match jwt_auth.verify_token("").await {
        Ok(_) => println!("   ✗ ERROR: Empty token was accepted!"),
        Err(e) => println!("   ✓ Empty token rejected: {}\n", e),
    }

    // Step 9: Multiple Algorithm Support
    println!("9. Demonstrating Multiple Algorithms...");
    
    // HS256 (already demonstrated)
    println!("   ✓ HS256 (HMAC with SHA-256) - demonstrated above");
    
    // HS384
    println!("   Testing HS384 (HMAC with SHA-384)...");
    let hs384_config = JwtConfig {
        secret: "your-384-bit-secret-key-change-this-in-production-longer".to_string(),
        algorithm: JwtAlgorithm::HS384,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "dabstract-security-example".to_string(),
        audience: vec!["dabstract-api".to_string()],
    };
    let hs384_auth = JwtAuthenticator::new(hs384_config)?;
    let hs384_token = hs384_auth.generate_token("user123", HashMap::new()).await?;
    let hs384_claims = hs384_auth.verify_token(&hs384_token.access_token).await?;
    println!("   ✓ HS384 token generated and verified: {}", hs384_claims.sub);
    
    // HS512
    println!("   Testing HS512 (HMAC with SHA-512)...");
    let hs512_config = JwtConfig {
        secret: "your-512-bit-secret-key-change-this-in-production-even-longer-key".to_string(),
        algorithm: JwtAlgorithm::HS512,
        access_token_ttl_minutes: 15,
        refresh_token_ttl_days: 7,
        issuer: "dabstract-security-example".to_string(),
        audience: vec!["dabstract-api".to_string()],
    };
    let hs512_auth = JwtAuthenticator::new(hs512_config)?;
    let hs512_token = hs512_auth.generate_token("user123", HashMap::new()).await?;
    let hs512_claims = hs512_auth.verify_token(&hs512_token.access_token).await?;
    println!("   ✓ HS512 token generated and verified: {}\n", hs512_claims.sub);

    // Step 10: Logout Flow
    println!("10. Demonstrating Logout Flow...");
    let logout_token = jwt_auth.generate_token("user123", HashMap::new()).await?;
    println!("   User logged in with token: {}...", &logout_token.access_token[..50]);
    
    println!("   User logging out...");
    jwt_auth.logout(&logout_token.access_token).await?;
    println!("   ✓ User logged out successfully");
    
    println!("   Verifying token after logout...");
    match jwt_auth.verify_token(&logout_token.access_token).await {
        Ok(_) => println!("   ✗ ERROR: Token still valid after logout!"),
        Err(e) => println!("   ✓ Token invalid after logout: {}\n", e),
    }

    // Summary
    println!("=== Example Complete ===");
    println!("\nKey Takeaways:");
    println!("  • JWT tokens provide stateless authentication");
    println!("  • Access tokens should be short-lived (15-60 minutes)");
    println!("  • Refresh tokens enable obtaining new access tokens without re-authentication");
    println!("  • Token revocation is important for security (logout, compromised tokens)");
    println!("  • Always verify tokens before trusting claims");
    println!("  • Handle token expiration gracefully in your application");
    println!("  • Use strong secrets (minimum 256 bits for HMAC)");
    println!("  • Consider using asymmetric algorithms (RS256, ES256) for distributed systems");
    println!("\nSecurity Best Practices:");
    println!("  • Store secrets securely (environment variables, secret management systems)");
    println!("  • Use HTTPS for token transmission");
    println!("  • Implement token binding (IP address, user agent) for enhanced security");
    println!("  • Rotate signing keys periodically");
    println!("  • Monitor for suspicious token usage patterns");
    println!("  • Implement rate limiting for token generation and verification");

    Ok(())
}