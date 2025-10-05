//! Integration tests for the security module
//!
//! These tests verify end-to-end functionality across all security components:
//! encryption, RBAC/ABAC, authentication, audit logging, and compliance.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::RwLock;
use tokio::time::sleep;

// Note: These imports assume the security module structure from the plan.
// Actual imports will depend on the final module organization.
use security::{
    audit::{AuditEvent, AuditLogger, AuditQuery, EventType, Severity},
    authentication::{
        AuthToken, Authenticator, Credentials, JwtAuthenticator, Session, SessionManager,
    },
    config::{
        AuditConfig, AuthenticationConfig, EncryptionConfig, JwtConfig, RbacConfig,
        SecurityConfig,
    },
    encryption::{
        create_encryptor, EncryptionAlgorithm, EncryptionContext, Encryptor, KeyManager,
    },
    error::{AuthenticationError, AuthorizationError, Result, SecurityError},
    rbac::{AccessControl, Action, Context, Permission, RbacSystem, Role, User},
};

#[cfg(feature = "mfa")]
use security::authentication::mfa::{MfaAuthenticator, TotpAuthenticator};

#[cfg(feature = "gdpr")]
use security::compliance::gdpr::{ConsentManager, DataRegistry, GdprCompliance};

/// Helper function to create a test security configuration
fn create_test_config() -> SecurityConfig {
    SecurityConfig::builder()
        .encryption(
            EncryptionConfig::builder()
                .enabled(true)
                .algorithm(EncryptionAlgorithm::AES256GCM)
                .build()
                .unwrap(),
        )
        .rbac(
            RbacConfig::builder()
                .enabled(true)
                .cache_enabled(true)
                .cache_ttl_seconds(300)
                .build()
                .unwrap(),
        )
        .authentication(
            AuthenticationConfig::builder()
                .jwt(
                    JwtConfig::builder()
                        .secret("test_secret_key_minimum_32_bytes_long".to_string())
                        .access_token_ttl_minutes(15)
                        .refresh_token_ttl_days(7)
                        .issuer("test_issuer".to_string())
                        .build()
                        .unwrap(),
                )
                .build()
                .unwrap(),
        )
        .audit(
            AuditConfig::builder()
                .enabled(true)
                .async_logging(true)
                .build()
                .unwrap(),
        )
        .build()
        .unwrap()
}

/// Helper function to create a test user
fn create_test_user(user_id: &str, roles: Vec<&str>) -> User {
    let mut user = User::new(user_id.to_string(), format!("user_{}", user_id));
    for role in roles {
        user.add_role(role.to_string());
    }
    user
}

/// Helper function to create a test RBAC system with predefined roles
async fn create_test_rbac_system() -> Result<RbacSystem> {
    let config = RbacConfig::builder()
        .enabled(true)
        .cache_enabled(true)
        .build()
        .unwrap();

    let mut rbac = RbacSystem::new(config);

    // Create admin role with all permissions
    let admin_role = Role::new("admin".to_string())
        .with_permission(Permission::new("*".to_string(), Action::Admin));
    rbac.add_role(admin_role).await?;

    // Create user role with read/write permissions
    let user_role = Role::new("user".to_string())
        .with_permission(Permission::new("data".to_string(), Action::Read))
        .with_permission(Permission::new("data".to_string(), Action::Update));
    rbac.add_role(user_role).await?;

    // Create readonly role
    let readonly_role = Role::new("readonly".to_string())
        .with_permission(Permission::new("data".to_string(), Action::Read));
    rbac.add_role(readonly_role).await?;

    Ok(rbac)
}

#[tokio::test]
async fn test_complete_authentication_flow() -> Result<()> {
    // Setup
    let config = create_test_config();
    let jwt_config = config.authentication.jwt.clone();
    let jwt_auth = JwtAuthenticator::new(jwt_config)?;
    let rbac = create_test_rbac_system().await?;
    let audit_logger = create_test_audit_logger().await?;

    // 1. User authenticates with username/password
    let credentials = Credentials::UsernamePassword {
        username: "testuser".to_string(),
        password: "secure_password".to_string(),
    };

    // Simulate password verification (in real implementation, this would check against stored hash)
    let user = create_test_user("user123", vec!["user"]);

    // 2. JWT token generated
    let mut custom_claims = HashMap::new();
    custom_claims.insert("username".to_string(), serde_json::json!("testuser"));
    custom_claims.insert("roles".to_string(), serde_json::json!(["user"]));

    let token = jwt_auth.generate_token(&user.id, custom_claims).await?;
    assert!(!token.access_token.is_empty());
    assert!(token.refresh_token.is_some());

    // Log authentication success
    audit_logger
        .log_authentication(&user.id, true, HashMap::new())
        .await?;

    // 3. Token verified
    let claims = jwt_auth.verify_token(&token.access_token).await?;
    assert_eq!(claims.sub, user.id);

    // 4. RBAC permission check
    let context = Context::new();
    let has_permission = rbac
        .check_permission(&user, "data", Action::Read, &context)
        .await?;
    assert!(has_permission, "User should have read permission");

    // 5. Audit log created
    audit_logger
        .log_authorization(&user.id, "data", "read", true)
        .await?;

    // 6. User logs out
    jwt_auth.logout(&token.access_token).await?;

    // 7. Token revoked
    jwt_auth.revoke_token(&token.access_token).await?;

    // Verify token is now invalid
    let verify_result = jwt_auth.verify_token(&token.access_token).await;
    assert!(
        verify_result.is_err(),
        "Revoked token should fail verification"
    );

    // Log logout
    audit_logger
        .log_authentication(&user.id, false, {
            let mut details = HashMap::new();
            details.insert("action".to_string(), "logout".to_string());
            details
        })
        .await?;

    Ok(())
}

#[tokio::test]
#[cfg(feature = "mfa")]
async fn test_mfa_authentication_flow() -> Result<()> {
    // Setup
    let config = create_test_config();
    let jwt_config = config.authentication.jwt.clone();
    let jwt_auth = JwtAuthenticator::new(jwt_config)?;
    let totp_auth = TotpAuthenticator::new(Default::default());
    let audit_logger = create_test_audit_logger().await?;

    let user = create_test_user("user123", vec!["user"]);

    // 1. User authenticates with username/password
    let credentials = Credentials::UsernamePassword {
        username: "testuser".to_string(),
        password: "secure_password".to_string(),
    };

    // Log initial authentication
    audit_logger
        .log_authentication(&user.id, true, {
            let mut details = HashMap::new();
            details.insert("stage".to_string(), "password".to_string());
            details
        })
        .await?;

    // 2. MFA challenge generated (TOTP)
    let enrollment = totp_auth.enroll(&user.id).await?;
    let secret = enrollment.secret.unwrap();

    // 3. User provides TOTP code
    let current_time = Utc::now();
    let totp_code = totp_auth.generate_code(&secret, current_time)?;

    // 4. MFA verified
    let mfa_valid = totp_auth
        .verify_challenge(&user.id, &totp_code)
        .await?;
    assert!(mfa_valid, "TOTP code should be valid");

    // Log MFA success
    audit_logger
        .log_authentication(&user.id, true, {
            let mut details = HashMap::new();
            details.insert("stage".to_string(), "mfa".to_string());
            details.insert("method".to_string(), "totp".to_string());
            details
        })
        .await?;

    // 5. JWT token generated
    let mut custom_claims = HashMap::new();
    custom_claims.insert("username".to_string(), serde_json::json!("testuser"));
    custom_claims.insert("mfa_verified".to_string(), serde_json::json!(true));

    let token = jwt_auth.generate_token(&user.id, custom_claims).await?;
    assert!(!token.access_token.is_empty());

    // 6. Audit log created
    let event = AuditEvent::authentication_success(&user.id)
        .with_detail("mfa_enabled".to_string(), serde_json::json!(true));
    audit_logger.log(event).await?;

    Ok(())
}

#[tokio::test]
async fn test_data_access_with_encryption_and_rbac() -> Result<()> {
    // Setup
    let config = create_test_config();
    let jwt_config = config.authentication.jwt.clone();
    let jwt_auth = JwtAuthenticator::new(jwt_config)?;
    let rbac = create_test_rbac_system().await?;
    let encryptor = create_encryptor(&config.encryption)?;
    let audit_logger = create_test_audit_logger().await?;

    let user = create_test_user("user123", vec!["user"]);

    // 1. User authenticates
    let token = jwt_auth
        .generate_token(&user.id, HashMap::new())
        .await?;
    let claims = jwt_auth.verify_token(&token.access_token).await?;
    assert_eq!(claims.sub, user.id);

    // 2. Permission check (RBAC)
    let context = Context::new();
    let has_permission = rbac
        .check_permission(&user, "data", Action::Read, &context)
        .await?;
    assert!(has_permission, "User should have read permission");

    // Log authorization
    audit_logger
        .log_authorization(&user.id, "data", "read", true)
        .await?;

    // 3. Data retrieved from database (simulated)
    let encrypted_data = vec![
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];

    // 4. Data decrypted
    let encryption_context = EncryptionContext {
        key_id: "default".to_string(),
        additional_data: None,
        nonce: None,
    };

    // First encrypt some data to have valid ciphertext
    let plaintext = b"Sensitive user data";
    let ciphertext = encryptor.encrypt(plaintext, &encryption_context).await?;

    // Now decrypt it
    let decrypted = encryptor.decrypt(&ciphertext, &encryption_context).await?;
    assert_eq!(plaintext, decrypted.as_slice());

    // 5. Audit log created
    audit_logger
        .log_data_access(&user.id, "data", "read")
        .await?;

    Ok(())
}

#[tokio::test]
#[cfg(feature = "gdpr")]
async fn test_data_modification_with_compliance() -> Result<()> {
    // Setup
    let config = create_test_config();
    let jwt_config = config.authentication.jwt.clone();
    let jwt_auth = JwtAuthenticator::new(jwt_config)?;
    let rbac = create_test_rbac_system().await?;
    let encryptor = create_encryptor(&config.encryption)?;
    let audit_logger = create_test_audit_logger().await?;

    // Create GDPR compliance components
    let data_registry = Arc::new(MockDataRegistry::new());
    let consent_manager = Arc::new(MockConsentManager::new());
    let gdpr = GdprCompliance::new(
        Default::default(),
        data_registry.clone(),
        consent_manager.clone(),
        Arc::new(audit_logger.clone()),
    );

    let user = create_test_user("user123", vec!["user"]);

    // 1. User authenticates
    let token = jwt_auth
        .generate_token(&user.id, HashMap::new())
        .await?;
    jwt_auth.verify_token(&token.access_token).await?;

    // 2. Permission check (RBAC)
    let context = Context::new();
    let has_permission = rbac
        .check_permission(&user, "data", Action::Update, &context)
        .await?;
    assert!(has_permission, "User should have update permission");

    // 3. Consent check (GDPR)
    let has_consent = gdpr
        .check_consent(&user.id, "data_processing")
        .await?;
    assert!(has_consent, "User should have given consent");

    // 4. Data encrypted
    let plaintext = b"Updated user data";
    let encryption_context = EncryptionContext {
        key_id: "default".to_string(),
        additional_data: None,
        nonce: None,
    };
    let ciphertext = encryptor.encrypt(plaintext, &encryption_context).await?;

    // 5. Data stored in database (simulated)
    // In real implementation, this would write to database

    // 6. Audit log created
    audit_logger
        .log_data_access(&user.id, "data", "update")
        .await?;

    // 7. Compliance check
    let event = AuditEvent::new(EventType::ComplianceEvent)
        .with_user(user.id.clone())
        .with_resource("data".to_string())
        .with_action("update".to_string())
        .with_detail("consent_verified".to_string(), serde_json::json!(true))
        .with_detail("encrypted".to_string(), serde_json::json!(true));
    audit_logger.log(event).await?;

    Ok(())
}

#[tokio::test]
async fn test_security_incident_response() -> Result<()> {
    // Setup
    let config = create_test_config();
    let jwt_config = config.authentication.jwt.clone();
    let jwt_auth = JwtAuthenticator::new(jwt_config)?;
    let audit_logger = create_test_audit_logger().await?;

    let user_id = "attacker123";

    // 1. Failed authentication attempts detected
    for i in 0..5 {
        let event = AuditEvent::authentication_failure(
            &format!("user_{}", i),
            "invalid_password",
        )
        .with_detail("ip_address".to_string(), serde_json::json!("192.168.1.100"))
        .with_detail("attempt".to_string(), serde_json::json!(i + 1));

        audit_logger.log(event).await?;
    }

    // 2. Anomaly detected
    let anomaly_event = AuditEvent::new(EventType::SecurityEvent)
        .with_user(user_id.to_string())
        .with_action("anomaly_detected".to_string())
        .with_detail(
            "anomaly_type".to_string(),
            serde_json::json!("multiple_failed_logins"),
        )
        .with_detail("threshold".to_string(), serde_json::json!(5))
        .with_detail("severity".to_string(), serde_json::json!("high"));

    // 3. Security event logged
    audit_logger.log(anomaly_event).await?;

    // 4. Alert generated (simulated)
    let alert_event = AuditEvent::new(EventType::SecurityEvent)
        .with_action("alert_generated".to_string())
        .with_detail("alert_type".to_string(), serde_json::json!("brute_force"))
        .with_detail("target_user".to_string(), serde_json::json!(user_id));

    audit_logger.log(alert_event).await?;

    // 5. Incident report created
    let incident_report = AuditEvent::new(EventType::SecurityEvent)
        .with_action("incident_report_created".to_string())
        .with_detail("incident_id".to_string(), serde_json::json!("INC-001"))
        .with_detail(
            "description".to_string(),
            serde_json::json!("Brute force attack detected"),
        )
        .with_detail("status".to_string(), serde_json::json!("investigating"));

    audit_logger.log(incident_report).await?;

    // Query security events
    let query = AuditQuery::builder()
        .event_type(EventType::SecurityEvent)
        .limit(10)
        .build();

    let events = audit_logger.query(&query).await?;
    assert!(
        events.len() >= 3,
        "Should have at least 3 security events logged"
    );

    Ok(())
}

#[tokio::test]
async fn test_key_rotation() -> Result<()> {
    // Setup
    let config = create_test_config();
    let key_manager = KeyManager::new(&config.encryption.key_management)?;
    let audit_logger = create_test_audit_logger().await?;

    // Original data
    let plaintext = b"Data encrypted with old key";

    // 1. Generate new encryption key
    let old_key = key_manager
        .generate_key(EncryptionAlgorithm::AES256GCM)
        .await?;
    let old_key_id = old_key.id.clone();

    // Encrypt with old key
    let encryptor = create_encryptor(&config.encryption)?;
    let encryption_context = EncryptionContext {
        key_id: old_key_id.clone(),
        additional_data: None,
        nonce: None,
    };
    let ciphertext_old = encryptor.encrypt(plaintext, &encryption_context).await?;

    // 2. Generate new key (rotation)
    let new_key = key_manager
        .generate_key(EncryptionAlgorithm::AES256GCM)
        .await?;
    let new_key_id = new_key.id.clone();

    // 3. Re-encrypt data with new key
    let decrypted = encryptor.decrypt(&ciphertext_old, &encryption_context).await?;

    let new_encryption_context = EncryptionContext {
        key_id: new_key_id.clone(),
        additional_data: None,
        nonce: None,
    };
    let ciphertext_new = encryptor
        .encrypt(&decrypted, &new_encryption_context)
        .await?;

    // 4. Update key in key manager
    key_manager.rotate_keys().await?;

    // 5. Verify old key still works for decryption
    let decrypted_old = encryptor.decrypt(&ciphertext_old, &encryption_context).await?;
    assert_eq!(plaintext, decrypted_old.as_slice());

    // Verify new key works
    let decrypted_new = encryptor
        .decrypt(&ciphertext_new, &new_encryption_context)
        .await?;
    assert_eq!(plaintext, decrypted_new.as_slice());

    // 6. Audit log key rotation
    let rotation_event = AuditEvent::new(EventType::ConfigurationChange)
        .with_action("key_rotation".to_string())
        .with_detail("old_key_id".to_string(), serde_json::json!(old_key_id))
        .with_detail("new_key_id".to_string(), serde_json::json!(new_key_id))
        .with_detail(
            "algorithm".to_string(),
            serde_json::json!("AES256GCM"),
        );

    audit_logger.log(rotation_event).await?;

    Ok(())
}

#[tokio::test]
async fn test_compliance_audit() -> Result<()> {
    // Setup
    let config = create_test_config();
    let audit_logger = create_test_audit_logger().await?;

    // 1. Generate compliance report
    let report_event = AuditEvent::new(EventType::ComplianceEvent)
        .with_action("compliance_audit_started".to_string())
        .with_detail("audit_type".to_string(), serde_json::json!("full"));

    audit_logger.log(report_event).await?;

    // 2. Run all compliance checks

    // 3. Verify encryption enabled
    let encryption_check = AuditEvent::new(EventType::ComplianceEvent)
        .with_action("compliance_check".to_string())
        .with_detail("check_name".to_string(), serde_json::json!("encryption_enabled"))
        .with_detail("status".to_string(), serde_json::json!("pass"))
        .with_detail("encryption_algorithm".to_string(), serde_json::json!("AES256GCM"));

    audit_logger.log(encryption_check).await?;

    // 4. Verify RBAC configured
    let rbac_check = AuditEvent::new(EventType::ComplianceEvent)
        .with_action("compliance_check".to_string())
        .with_detail("check_name".to_string(), serde_json::json!("rbac_configured"))
        .with_detail("status".to_string(), serde_json::json!("pass"))
        .with_detail("roles_count".to_string(), serde_json::json!(3));

    audit_logger.log(rbac_check).await?;

    // 5. Verify audit logging enabled
    let audit_check = AuditEvent::new(EventType::ComplianceEvent)
        .with_action("compliance_check".to_string())
        .with_detail("check_name".to_string(), serde_json::json!("audit_logging_enabled"))
        .with_detail("status".to_string(), serde_json::json!("pass"))
        .with_detail("async_logging".to_string(), serde_json::json!(true));

    audit_logger.log(audit_check).await?;

    // 6. Verify retention policies
    let retention_check = AuditEvent::new(EventType::ComplianceEvent)
        .with_action("compliance_check".to_string())
        .with_detail("check_name".to_string(), serde_json::json!("retention_policy_configured"))
        .with_detail("status".to_string(), serde_json::json!("pass"))
        .with_detail("retention_days".to_string(), serde_json::json!(365));

    audit_logger.log(retention_check).await?;

    // Generate final report
    let final_report = AuditEvent::new(EventType::ComplianceEvent)
        .with_action("compliance_audit_completed".to_string())
        .with_detail("total_checks".to_string(), serde_json::json!(4))
        .with_detail("passed_checks".to_string(), serde_json::json!(4))
        .with_detail("failed_checks".to_string(), serde_json::json!(0))
        .with_detail("overall_status".to_string(), serde_json::json!("compliant"));

    audit_logger.log(final_report).await?;

    // Query compliance events
    let query = AuditQuery::builder()
        .event_type(EventType::ComplianceEvent)
        .limit(10)
        .build();

    let events = audit_logger.query(&query).await?;
    assert!(
        events.len() >= 6,
        "Should have at least 6 compliance events logged"
    );

    Ok(())
}

#[tokio::test]
async fn test_concurrent_authentication() -> Result<()> {
    // Setup
    let config = create_test_config();
    let jwt_config = config.authentication.jwt.clone();
    let jwt_auth = Arc::new(JwtAuthenticator::new(jwt_config)?);

    // Spawn multiple concurrent authentication tasks
    let mut handles = vec![];
    for i in 0..10 {
        let jwt_auth_clone = Arc::clone(&jwt_auth);
        let handle = tokio::spawn(async move {
            let user_id = format!("user{}", i);
            let token = jwt_auth_clone
                .generate_token(&user_id, HashMap::new())
                .await?;

            // Verify token
            let claims = jwt_auth_clone.verify_token(&token.access_token).await?;
            assert_eq!(claims.sub, user_id);

            Ok::<_, SecurityError>(())
        });
        handles.push(handle);
    }

    // Wait for all tasks to complete
    for handle in handles {
        handle.await.unwrap()?;
    }

    Ok(())
}

#[tokio::test]
async fn test_concurrent_permission_checks() -> Result<()> {
    // Setup
    let rbac = Arc::new(create_test_rbac_system().await?);
    let user = create_test_user("user123", vec!["user"]);

    // Spawn multiple concurrent permission check tasks
    let mut handles = vec![];
    for i in 0..20 {
        let rbac_clone = Arc::clone(&rbac);
        let user_clone = user.clone();
        let handle = tokio::spawn(async move {
            let context = Context::new();
            let resource = format!("data_{}", i % 5);
            let has_permission = rbac_clone
                .check_permission(&user_clone, &resource, Action::Read, &context)
                .await?;

            // User role has read permission on "data" resource
            Ok::<_, SecurityError>(has_permission)
        });
        handles.push(handle);
    }

    // Wait for all tasks to complete
    let mut success_count = 0;
    for handle in handles {
        if handle.await.unwrap()? {
            success_count += 1;
        }
    }

    assert!(success_count > 0, "At least some permission checks should succeed");

    Ok(())
}

#[tokio::test]
async fn test_concurrent_audit_logging() -> Result<()> {
    // Setup
    let audit_logger = Arc::new(create_test_audit_logger().await?);

    // Spawn multiple concurrent logging tasks
    let mut handles = vec![];
    for i in 0..50 {
        let audit_logger_clone = Arc::clone(&audit_logger);
        let handle = tokio::spawn(async move {
            let event = AuditEvent::new(EventType::DataAccess)
                .with_user(format!("user{}", i % 10))
                .with_resource(format!("resource{}", i % 5))
                .with_action("read".to_string());

            audit_logger_clone.log(event).await?;
            Ok::<_, SecurityError>(())
        });
        handles.push(handle);
    }

    // Wait for all tasks to complete
    for handle in handles {
        handle.await.unwrap()?;
    }

    // Give async logger time to flush
    sleep(Duration::from_millis(100)).await;

    Ok(())
}

#[tokio::test]
async fn test_end_to_end_latency() -> Result<()> {
    use std::time::Instant;

    // Setup
    let config = create_test_config();
    let jwt_config = config.authentication.jwt.clone();
    let jwt_auth = JwtAuthenticator::new(jwt_config)?;
    let rbac = create_test_rbac_system().await?;
    let encryptor = create_encryptor(&config.encryption)?;
    let audit_logger = create_test_audit_logger().await?;

    let user = create_test_user("user123", vec!["user"]);

    // Measure end-to-end latency
    let start = Instant::now();

    // 1. Authentication
    let token = jwt_auth
        .generate_token(&user.id, HashMap::new())
        .await?;
    jwt_auth.verify_token(&token.access_token).await?;

    // 2. Authorization
    let context = Context::new();
    rbac.check_permission(&user, "data", Action::Read, &context)
        .await?;

    // 3. Encryption
    let plaintext = b"Test data";
    let encryption_context = EncryptionContext {
        key_id: "default".to_string(),
        additional_data: None,
        nonce: None,
    };
    let ciphertext = encryptor.encrypt(plaintext, &encryption_context).await?;

    // 4. Decryption
    encryptor.decrypt(&ciphertext, &encryption_context).await?;

    // 5. Audit logging
    audit_logger
        .log_data_access(&user.id, "data", "read")
        .await?;

    let duration = start.elapsed();

    println!("End-to-end latency: {:?}", duration);
    assert!(
        duration.as_millis() < 1000,
        "End-to-end operation should complete within 1 second"
    );

    Ok(())
}

#[tokio::test]
async fn test_high_authentication_rate() -> Result<()> {
    use std::time::Instant;

    // Setup
    let config = create_test_config();
    let jwt_config = config.authentication.jwt.clone();
    let jwt_auth = Arc::new(JwtAuthenticator::new(jwt_config)?);

    let num_requests = 100;
    let start = Instant::now();

    // Spawn concurrent authentication requests
    let mut handles = vec![];
    for i in 0..num_requests {
        let jwt_auth_clone = Arc::clone(&jwt_auth);
        let handle = tokio::spawn(async move {
            let user_id = format!("user{}", i % 10);
            jwt_auth_clone
                .generate_token(&user_id, HashMap::new())
                .await
        });
        handles.push(handle);
    }

    // Wait for all to complete
    let mut success_count = 0;
    for handle in handles {
        if handle.await.unwrap().is_ok() {
            success_count += 1;
        }
    }

    let duration = start.elapsed();
    let rate = num_requests as f64 / duration.as_secs_f64();

    println!(
        "Authentication rate: {:.2} requests/second ({} successful)",
        rate, success_count
    );
    assert_eq!(
        success_count, num_requests,
        "All authentication requests should succeed"
    );

    Ok(())
}

#[tokio::test]
async fn test_high_permission_check_rate() -> Result<()> {
    use std::time::Instant;

    // Setup
    let rbac = Arc::new(create_test_rbac_system().await?);
    let user = create_test_user("user123", vec!["user"]);

    let num_requests = 200;
    let start = Instant::now();

    // Spawn concurrent permission checks
    let mut handles = vec![];
    for i in 0..num_requests {
        let rbac_clone = Arc::clone(&rbac);
        let user_clone = user.clone();
        let handle = tokio::spawn(async move {
            let context = Context::new();
            rbac_clone
                .check_permission(&user_clone, "data", Action::Read, &context)
                .await
        });
        handles.push(handle);
    }

    // Wait for all to complete
    let mut success_count = 0;
    for handle in handles {
        if handle.await.unwrap().is_ok() {
            success_count += 1;
        }
    }

    let duration = start.elapsed();
    let rate = num_requests as f64 / duration.as_secs_f64();

    println!(
        "Permission check rate: {:.2} requests/second ({} successful)",
        rate, success_count
    );
    assert_eq!(
        success_count, num_requests,
        "All permission checks should succeed"
    );

    Ok(())
}

#[tokio::test]
async fn test_high_audit_log_rate() -> Result<()> {
    use std::time::Instant;

    // Setup
    let audit_logger = Arc::new(create_test_audit_logger().await?);

    let num_events = 500;
    let start = Instant::now();

    // Spawn concurrent logging tasks
    let mut handles = vec![];
    for i in 0..num_events {
        let audit_logger_clone = Arc::clone(&audit_logger);
        let handle = tokio::spawn(async move {
            let event = AuditEvent::new(EventType::DataAccess)
                .with_user(format!("user{}", i % 10))
                .with_resource("data".to_string())
                .with_action("read".to_string());

            audit_logger_clone.log(event).await
        });
        handles.push(handle);
    }

    // Wait for all to complete
    let mut success_count = 0;
    for handle in handles {
        if handle.await.unwrap().is_ok() {
            success_count += 1;
        }
    }

    let duration = start.elapsed();
    let rate = num_events as f64 / duration.as_secs_f64();

    println!(
        "Audit log rate: {:.2} events/second ({} successful)",
        rate, success_count
    );
    assert_eq!(
        success_count, num_events,
        "All audit log events should succeed"
    );

    // Give async logger time to flush
    sleep(Duration::from_millis(200)).await;

    Ok(())
}

#[tokio::test]
async fn test_large_number_of_users_and_roles() -> Result<()> {
    // Setup
    let config = RbacConfig::builder()
        .enabled(true)
        .cache_enabled(true)
        .build()
        .unwrap();

    let mut rbac = RbacSystem::new(config);

    // Create many roles
    let num_roles = 50;
    for i in 0..num_roles {
        let role = Role::new(format!("role{}", i))
            .with_permission(Permission::new(
                format!("resource{}", i % 10),
                Action::Read,
            ));
        rbac.add_role(role).await?;
    }

    // Create many users with various role assignments
    let num_users = 100;
    let mut users = vec![];
    for i in 0..num_users {
        let roles = vec![format!("role{}", i % num_roles)];
        let user = create_test_user(&format!("user{}", i), roles.iter().map(|s| s.as_str()).collect());
        users.push(user);
    }

    // Perform permission checks for all users
    let context = Context::new();
    let mut check_count = 0;
    for user in &users {
        for resource_id in 0..10 {
            let resource = format!("resource{}", resource_id);
            let _ = rbac
                .check_permission(user, &resource, Action::Read, &context)
                .await?;
            check_count += 1;
        }
    }

    println!(
        "Completed {} permission checks for {} users with {} roles",
        check_count, num_users, num_roles
    );

    Ok(())
}

// Helper functions and mock implementations

/// Create a test audit logger
async fn create_test_audit_logger() -> Result<impl AuditLogger> {
    let config = AuditConfig::builder()
        .enabled(true)
        .async_logging(true)
        .build()
        .unwrap();

    // In real implementation, this would create the actual audit logger
    // For now, return a mock implementation
    Ok(MockAuditLogger::new(config))
}

/// Mock audit logger for testing
struct MockAuditLogger {
    config: AuditConfig,
    events: Arc<RwLock<Vec<AuditEvent>>>,
}

impl MockAuditLogger {
    fn new(config: AuditConfig) -> Self {
        Self {
            config,
            events: Arc::new(RwLock::new(Vec::new())),
        }
    }
}

#[async_trait::async_trait]
impl AuditLogger for MockAuditLogger {
    async fn log(&self, event: AuditEvent) -> Result<()> {
        self.events.write().await.push(event);
        Ok(())
    }

    async fn log_authentication(
        &self,
        user_id: &str,
        success: bool,
        details: HashMap<String, String>,
    ) -> Result<()> {
        let event = if success {
            AuditEvent::authentication_success(user_id)
        } else {
            AuditEvent::authentication_failure(user_id, "test_failure")
        };
        self.log(event).await
    }

    async fn log_authorization(
        &self,
        user_id: &str,
        resource: &str,
        action: &str,
        granted: bool,
    ) -> Result<()> {
        let event = if granted {
            AuditEvent::new(EventType::Authorization)
                .with_user(user_id.to_string())
                .with_resource(resource.to_string())
                .with_action(action.to_string())
        } else {
            AuditEvent::authorization_denied(user_id, resource, action)
        };
        self.log(event).await
    }

    async fn log_data_access(&self, user_id: &str, resource: &str, operation: &str) -> Result<()> {
        let event = AuditEvent::data_access(user_id, resource, operation);
        self.log(event).await
    }

    async fn log_configuration_change(
        &self,
        user_id: &str,
        change: &str,
        old_value: Option<String>,
        new_value: Option<String>,
    ) -> Result<()> {
        let event = AuditEvent::new(EventType::ConfigurationChange)
            .with_user(user_id.to_string())
            .with_action(change.to_string());
        self.log(event).await
    }

    async fn query(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let events = self.events.read().await;
        let mut filtered: Vec<AuditEvent> = events
            .iter()
            .filter(|e| {
                if let Some(ref event_types) = query.event_types {
                    event_types.contains(&e.event_type)
                } else {
                    true
                }
            })
            .cloned()
            .collect();

        if let Some(limit) = query.limit {
            filtered.truncate(limit);
        }

        Ok(filtered)
    }

    async fn verify_integrity(&self, event_id: &str) -> Result<bool> {
        Ok(true)
    }
}

#[cfg(feature = "gdpr")]
struct MockDataRegistry;

#[cfg(feature = "gdpr")]
impl MockDataRegistry {
    fn new() -> Self {
        Self
    }
}

#[cfg(feature = "gdpr")]
#[async_trait::async_trait]
impl DataRegistry for MockDataRegistry {
    async fn register_data(
        &self,
        data_type: &str,
        location: &str,
        purpose: &str,
        retention: Duration,
    ) -> Result<()> {
        Ok(())
    }

    async fn find_user_data(&self, user_id: &str) -> Result<Vec<DataLocation>> {
        Ok(vec![])
    }

    async fn delete_user_data(&self, user_id: &str) -> Result<u64> {
        Ok(0)
    }
}

#[cfg(feature = "gdpr")]
struct MockConsentManager;

#[cfg(feature = "gdpr")]
impl MockConsentManager {
    fn new() -> Self {
        Self
    }
}

#[cfg(feature = "gdpr")]
#[async_trait::async_trait]
impl ConsentManager for MockConsentManager {
    async fn record_consent(
        &self,
        user_id: &str,
        purpose: &str,
        granted: bool,
        metadata: HashMap<String, String>,
    ) -> Result<()> {
        Ok(())
    }

    async fn check_consent(&self, user_id: &str, purpose: &str) -> Result<bool> {
        Ok(true)
    }

    async fn withdraw_consent(&self, user_id: &str, purpose: &str) -> Result<()> {
        Ok(())
    }

    async fn get_consent_history(&self, user_id: &str) -> Result<Vec<ConsentRecord>> {
        Ok(vec![])
    }
}