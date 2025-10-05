//! Multi-Factor Authentication (MFA) Module
//!
//! This module provides comprehensive multi-factor authentication support including:
//! - **TOTP (Time-based One-Time Password)**: RFC 6238 compliant authenticator app support
//! - **SMS**: SMS-based verification codes
//! - **Email**: Email-based verification codes
//! - **Hardware Tokens**: YubiKey, FIDO U2F/FIDO2, WebAuthn support
//! - **Biometric**: Biometric authentication support
//!
//! # MFA Concepts
//!
//! Multi-factor authentication adds an additional layer of security beyond passwords by requiring
//! users to provide a second form of verification. This significantly reduces the risk of
//! unauthorized access even if passwords are compromised.
//!
//! ## Benefits of MFA
//!
//! - **Enhanced Security**: Protects against password theft, phishing, and brute force attacks
//! - **Compliance**: Required by many security standards (PCI-DSS, HIPAA, SOX)
//! - **Reduced Risk**: Significantly lowers the risk of account takeover
//! - **User Trust**: Demonstrates commitment to security
//!
//! ## MFA Methods
//!
//! Different MFA methods provide varying levels of security and user convenience:
//!
//! - **TOTP**: Most common, works offline, supported by authenticator apps (Google Authenticator, Authy)
//! - **SMS**: Convenient but vulnerable to SIM swapping attacks
//! - **Hardware Tokens**: Most secure, resistant to phishing, requires physical device
//! - **Biometric**: Convenient, device-dependent
//!
//! # Enrollment Process
//!
//! 1. User initiates MFA enrollment
//! 2. System generates MFA secret/credentials
//! 3. User configures their MFA device (e.g., scans QR code for TOTP)
//! 4. User verifies setup by providing a code
//! 5. System stores MFA credentials and generates backup codes
//! 6. User saves backup codes securely
//!
//! # Challenge-Response Flow
//!
//! 1. User authenticates with primary credentials (username/password)
//! 2. System generates MFA challenge
//! 3. User receives/generates MFA response (e.g., TOTP code)
//! 4. User submits MFA response
//! 5. System verifies response
//! 6. Access granted if verification succeeds
//!
//! # Backup Codes
//!
//! Backup codes provide a recovery mechanism if the primary MFA device is lost or unavailable:
//!
//! - Generated during enrollment (typically 8-10 codes)
//! - Single-use only (consumed after verification)
//! - Should be stored securely by the user
//! - Can be regenerated if needed
//!
//! # Usage Example
//!
//! ```rust,no_run
//! use dabstract_security::authentication::mfa::{MfaAuthenticator, TotpAuthenticator, MfaMethod};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create TOTP authenticator
//! let totp_config = TotpConfig::default();
//! let totp_auth = TotpAuthenticator::new(totp_config);
//!
//! // Enroll user in MFA
//! let enrollment = totp_auth.enroll("user123").await?;
//! println!("Backup codes: {:?}", enrollment.backup_codes);
//!
//! // Generate challenge
//! let challenge = totp_auth.generate_challenge("user123").await?;
//! println!("Challenge ID: {}", challenge.challenge_id);
//!
//! // Verify user's response
//! let user_code = "123456"; // User provides this
//! let verified = totp_auth.verify_challenge("user123", user_code).await?;
//!
//! if verified {
//!     println!("MFA verification successful!");
//! } else {
//!     println!("MFA verification failed!");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Security Considerations
//!
//! - **Rate Limiting**: Implement rate limiting to prevent brute force attacks on MFA codes
//! - **Time Windows**: Use appropriate time windows for TOTP (typically ±1 time step)
//! - **Replay Prevention**: Track used codes to prevent replay attacks
//! - **Secure Storage**: Encrypt MFA secrets at rest
//! - **Backup Codes**: Generate cryptographically secure backup codes
//! - **Recovery Process**: Implement secure account recovery for lost MFA devices
//! - **User Education**: Educate users about MFA security and backup code storage

#![cfg(feature = "mfa")]

use crate::error::{AuthenticationResult, AuthenticationError};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// Submodule declarations
pub mod totp;
pub mod sms;
pub mod hardware_token;

// Re-exports
pub use totp::{TotpAuthenticator, TotpSecret, TotpConfig, TotpAlgorithm};

/// Multi-factor authentication method types
///
/// Represents the different types of MFA methods supported by the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MfaMethod {
    /// Time-based One-Time Password (RFC 6238)
    ///
    /// Uses authenticator apps like Google Authenticator, Authy, or Microsoft Authenticator.
    /// Generates 6-8 digit codes that change every 30 seconds.
    Totp,

    /// SMS verification code
    ///
    /// Sends a verification code via SMS to the user's registered phone number.
    /// Convenient but vulnerable to SIM swapping attacks.
    Sms,

    /// Email verification code
    ///
    /// Sends a verification code via email to the user's registered email address.
    /// Less secure than other methods but useful as a fallback.
    Email,

    /// Hardware token (YubiKey, FIDO U2F/FIDO2, WebAuthn)
    ///
    /// Uses physical hardware tokens for authentication. Most secure method,
    /// resistant to phishing attacks.
    HardwareToken,

    /// Biometric authentication
    ///
    /// Uses biometric data (fingerprint, face recognition) for authentication.
    /// Convenience depends on device capabilities.
    Biometric,
}

impl std::fmt::Display for MfaMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MfaMethod::Totp => write!(f, "TOTP"),
            MfaMethod::Sms => write!(f, "SMS"),
            MfaMethod::Email => write!(f, "Email"),
            MfaMethod::HardwareToken => write!(f, "Hardware Token"),
            MfaMethod::Biometric => write!(f, "Biometric"),
        }
    }
}

/// MFA challenge issued to a user
///
/// Represents a challenge that must be completed for MFA verification.
/// Contains metadata about the challenge including expiration time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaChallenge {
    /// Unique challenge identifier
    ///
    /// Used to track and correlate challenge with response.
    pub challenge_id: String,

    /// MFA method used for this challenge
    pub method: MfaMethod,

    /// Challenge expiration timestamp
    ///
    /// After this time, the challenge is no longer valid.
    pub expires_at: DateTime<Utc>,

    /// Method-specific metadata
    ///
    /// Contains additional information specific to the MFA method:
    /// - For SMS/Email: May contain masked phone number or email
    /// - For TOTP: May contain time step information
    /// - For Hardware Token: May contain challenge data
    pub metadata: HashMap<String, String>,
}

impl MfaChallenge {
    /// Create a new MFA challenge
    ///
    /// # Arguments
    ///
    /// * `challenge_id` - Unique identifier for the challenge
    /// * `method` - MFA method for this challenge
    /// * `expires_at` - Expiration timestamp
    ///
    /// # Returns
    ///
    /// A new `MfaChallenge` instance
    pub fn new(challenge_id: String, method: MfaMethod, expires_at: DateTime<Utc>) -> Self {
        Self {
            challenge_id,
            method,
            expires_at,
            metadata: HashMap::new(),
        }
    }

    /// Add metadata to the challenge
    ///
    /// # Arguments
    ///
    /// * `key` - Metadata key
    /// * `value` - Metadata value
    ///
    /// # Returns
    ///
    /// Self for method chaining
    pub fn with_metadata(mut self, key: String, value: String) -> Self {
        self.metadata.insert(key, value);
        self
    }

    /// Check if the challenge has expired
    ///
    /// # Returns
    ///
    /// `true` if the challenge has expired, `false` otherwise
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }
}

/// MFA enrollment information
///
/// Contains all information about a user's MFA enrollment including
/// backup codes and enrollment timestamp.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaEnrollment {
    /// User identifier
    pub user_id: String,

    /// MFA method enrolled
    pub method: MfaMethod,

    /// Secret for TOTP (encrypted)
    ///
    /// For TOTP, this contains the shared secret. Should be encrypted at rest.
    /// For other methods, this may be `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,

    /// Backup codes for account recovery
    ///
    /// Single-use codes that can be used if the primary MFA device is unavailable.
    /// Should be stored securely by the user.
    pub backup_codes: Vec<String>,

    /// Enrollment timestamp
    pub enrolled_at: DateTime<Utc>,
}

impl MfaEnrollment {
    /// Create a new MFA enrollment
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    /// * `method` - MFA method
    /// * `backup_codes` - Generated backup codes
    ///
    /// # Returns
    ///
    /// A new `MfaEnrollment` instance
    pub fn new(user_id: String, method: MfaMethod, backup_codes: Vec<String>) -> Self {
        Self {
            user_id,
            method,
            secret: None,
            backup_codes,
            enrolled_at: Utc::now(),
        }
    }

    /// Set the secret for this enrollment
    ///
    /// # Arguments
    ///
    /// * `secret` - The secret to set (should be encrypted)
    ///
    /// # Returns
    ///
    /// Self for method chaining
    pub fn with_secret(mut self, secret: String) -> Self {
        self.secret = Some(secret);
        self
    }
}

/// Multi-factor authentication trait
///
/// Defines the interface for MFA implementations. All MFA methods must implement
/// this trait to provide consistent authentication behavior.
#[async_trait]
pub trait MfaAuthenticator: Send + Sync {
    /// Generate an MFA challenge for a user
    ///
    /// Creates a new challenge that the user must respond to. The challenge
    /// contains all necessary information for the user to generate a response.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier
    ///
    /// # Returns
    ///
    /// An `MfaChallenge` containing challenge details
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - User is not enrolled in MFA
    /// - Challenge generation fails
    /// - User ID is invalid
    async fn generate_challenge(&self, user_id: &str) -> AuthenticationResult<MfaChallenge>;

    /// Verify an MFA challenge response
    ///
    /// Validates the user's response to an MFA challenge. The response format
    /// depends on the MFA method (e.g., 6-digit code for TOTP, signature for hardware token).
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier
    /// * `response` - The user's response to the challenge
    ///
    /// # Returns
    ///
    /// `true` if verification succeeds, `false` otherwise
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - User is not enrolled in MFA
    /// - Verification process fails
    /// - Response format is invalid
    ///
    /// # Security
    ///
    /// Implementations should:
    /// - Use constant-time comparison to prevent timing attacks
    /// - Implement rate limiting to prevent brute force attacks
    /// - Track used codes to prevent replay attacks
    async fn verify_challenge(&self, user_id: &str, response: &str) -> AuthenticationResult<bool>;

    /// Enroll a user in MFA
    ///
    /// Initiates the MFA enrollment process for a user. Generates necessary
    /// credentials (e.g., TOTP secret) and backup codes.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier
    ///
    /// # Returns
    ///
    /// An `MfaEnrollment` containing enrollment details and backup codes
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - User is already enrolled
    /// - Enrollment generation fails
    /// - User ID is invalid
    ///
    /// # Security
    ///
    /// The returned enrollment contains sensitive information (secret, backup codes)
    /// that should be:
    /// - Encrypted before storage
    /// - Transmitted securely to the user
    /// - Never logged or exposed in error messages
    async fn enroll(&self, user_id: &str) -> AuthenticationResult<MfaEnrollment>;

    /// Remove MFA enrollment for a user
    ///
    /// Unenrolls a user from MFA, removing all associated credentials and backup codes.
    /// This should typically require additional verification (e.g., password confirmation).
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier
    ///
    /// # Returns
    ///
    /// `Ok(())` if unenrollment succeeds
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - User is not enrolled
    /// - Unenrollment fails
    /// - User ID is invalid
    ///
    /// # Security
    ///
    /// Implementations should:
    /// - Require additional verification before unenrollment
    /// - Audit log the unenrollment event
    /// - Securely delete all MFA credentials
    async fn unenroll(&self, user_id: &str) -> AuthenticationResult<()>;

    /// Get the MFA method type
    ///
    /// # Returns
    ///
    /// The `MfaMethod` implemented by this authenticator
    fn method(&self) -> MfaMethod;
}

/// Generate cryptographically secure backup codes
///
/// Creates a specified number of random backup codes that can be used for
/// account recovery if the primary MFA device is unavailable.
///
/// # Arguments
///
/// * `count` - Number of backup codes to generate (typically 8-10)
///
/// # Returns
///
/// A vector of backup codes as strings
///
/// # Format
///
/// Backup codes are formatted as: `XXXX-XXXX-XXXX` (12 alphanumeric characters)
/// This format is:
/// - Easy to read and type
/// - Unambiguous (excludes similar-looking characters like 0/O, 1/I)
/// - Sufficient entropy (36^12 ≈ 4.7 × 10^18 combinations)
///
/// # Security
///
/// - Uses cryptographically secure random number generator
/// - Each code has sufficient entropy to resist brute force attacks
/// - Codes should be single-use only
/// - Codes should be stored hashed (like passwords)
///
/// # Example
///
/// ```rust
/// use dabstract_security::authentication::mfa::generate_backup_codes;
///
/// let codes = generate_backup_codes(10);
/// assert_eq!(codes.len(), 10);
/// for code in codes {
///     println!("Backup code: {}", code);
/// }
/// ```
pub fn generate_backup_codes(count: usize) -> Vec<String> {
    use rand::Rng;
    use rand::distributions::Alphanumeric;

    let mut rng = rand::thread_rng();
    let mut codes = Vec::with_capacity(count);

    // Character set excluding ambiguous characters (0, O, 1, I, l)
    const CHARSET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    for _ in 0..count {
        // Generate 12 random characters
        let code: String = (0..12)
            .map(|_| {
                let idx = rng.gen_range(0..CHARSET.len());
                CHARSET[idx] as char
            })
            .collect();

        // Format as XXXX-XXXX-XXXX for readability
        let formatted = format!(
            "{}-{}-{}",
            &code[0..4],
            &code[4..8],
            &code[8..12]
        );

        codes.push(formatted);
    }

    codes
}

/// Verify and consume a backup code
///
/// Verifies that a backup code is valid for the given user and marks it as used.
/// Backup codes are single-use only and cannot be reused after verification.
///
/// # Arguments
///
/// * `user_id` - The user identifier
/// * `code` - The backup code to verify
///
/// # Returns
///
/// `true` if the code is valid and unused, `false` otherwise
///
/// # Errors
///
/// Returns an error if:
/// - User is not enrolled in MFA
/// - Database/storage access fails
/// - User ID is invalid
///
/// # Security
///
/// - Uses constant-time comparison to prevent timing attacks
/// - Marks code as used immediately after verification
/// - Codes should be stored hashed (not plaintext)
/// - Rate limit verification attempts
///
/// # Note
///
/// This is a placeholder function. Actual implementation requires access to
/// user storage to retrieve and update backup codes. Implementations should
/// integrate with their user management system.
///
/// # Example Implementation
///
/// ```rust,ignore
/// pub async fn verify_backup_code(
///     user_id: &str,
///     code: &str,
///     user_store: &dyn UserStore,
/// ) -> AuthenticationResult<bool> {
///     // 1. Retrieve user's backup codes from storage
///     let user = user_store.get_user(user_id).await?;
///     
///     // 2. Hash the provided code
///     let code_hash = hash_backup_code(code);
///     
///     // 3. Check if code exists and is unused
///     for stored_code in &user.backup_codes {
///         if constant_time_compare(&code_hash, &stored_code.hash) && !stored_code.used {
///             // 4. Mark code as used
///             user_store.mark_backup_code_used(user_id, &stored_code.id).await?;
///             return Ok(true);
///         }
///     }
///     
///     Ok(false)
/// }
/// ```
pub async fn verify_backup_code(user_id: &str, code: &str) -> AuthenticationResult<bool> {
    // This is a placeholder implementation
    // Actual implementation requires access to user storage
    // and should be implemented by the application using this library
    
    // Validate input
    if user_id.is_empty() || code.is_empty() {
        return Err(AuthenticationError::InvalidCredentials);
    }

    // TODO: Implement actual verification logic with user storage
    // 1. Retrieve user's backup codes from storage
    // 2. Hash the provided code
    // 3. Compare with stored hashes (constant-time comparison)
    // 4. If match found and code is unused, mark as used and return true
    // 5. Otherwise return false

    Err(AuthenticationError::Internal(
        "Backup code verification requires integration with user storage".to_string()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mfa_method_display() {
        assert_eq!(MfaMethod::Totp.to_string(), "TOTP");
        assert_eq!(MfaMethod::Sms.to_string(), "SMS");
        assert_eq!(MfaMethod::Email.to_string(), "Email");
        assert_eq!(MfaMethod::HardwareToken.to_string(), "Hardware Token");
        assert_eq!(MfaMethod::Biometric.to_string(), "Biometric");
    }

    #[test]
    fn test_mfa_challenge_creation() {
        let challenge_id = "challenge123".to_string();
        let method = MfaMethod::Totp;
        let expires_at = Utc::now() + chrono::Duration::minutes(5);

        let challenge = MfaChallenge::new(challenge_id.clone(), method, expires_at);

        assert_eq!(challenge.challenge_id, challenge_id);
        assert_eq!(challenge.method, method);
        assert_eq!(challenge.expires_at, expires_at);
        assert!(challenge.metadata.is_empty());
    }

    #[test]
    fn test_mfa_challenge_with_metadata() {
        let challenge = MfaChallenge::new(
            "challenge123".to_string(),
            MfaMethod::Sms,
            Utc::now() + chrono::Duration::minutes(5),
        )
        .with_metadata("phone".to_string(), "***-***-1234".to_string());

        assert_eq!(challenge.metadata.get("phone").unwrap(), "***-***-1234");
    }

    #[test]
    fn test_mfa_challenge_expiration() {
        let expired_challenge = MfaChallenge::new(
            "challenge123".to_string(),
            MfaMethod::Totp,
            Utc::now() - chrono::Duration::minutes(1),
        );

        assert!(expired_challenge.is_expired());

        let valid_challenge = MfaChallenge::new(
            "challenge456".to_string(),
            MfaMethod::Totp,
            Utc::now() + chrono::Duration::minutes(5),
        );

        assert!(!valid_challenge.is_expired());
    }

    #[test]
    fn test_mfa_enrollment_creation() {
        let user_id = "user123".to_string();
        let method = MfaMethod::Totp;
        let backup_codes = vec!["CODE1".to_string(), "CODE2".to_string()];

        let enrollment = MfaEnrollment::new(user_id.clone(), method, backup_codes.clone());

        assert_eq!(enrollment.user_id, user_id);
        assert_eq!(enrollment.method, method);
        assert_eq!(enrollment.backup_codes, backup_codes);
        assert!(enrollment.secret.is_none());
    }

    #[test]
    fn test_mfa_enrollment_with_secret() {
        let enrollment = MfaEnrollment::new(
            "user123".to_string(),
            MfaMethod::Totp,
            vec!["CODE1".to_string()],
        )
        .with_secret("encrypted_secret".to_string());

        assert_eq!(enrollment.secret.unwrap(), "encrypted_secret");
    }

    #[test]
    fn test_generate_backup_codes() {
        let codes = generate_backup_codes(10);

        assert_eq!(codes.len(), 10);

        for code in &codes {
            // Check format: XXXX-XXXX-XXXX
            assert_eq!(code.len(), 14); // 12 chars + 2 hyphens
            assert_eq!(code.chars().nth(4).unwrap(), '-');
            assert_eq!(code.chars().nth(9).unwrap(), '-');

            // Check that all characters are from the allowed charset
            for ch in code.chars() {
                if ch != '-' {
                    assert!(ch.is_ascii_alphanumeric());
                    // Should not contain ambiguous characters
                    assert!(ch != '0' && ch != 'O' && ch != '1' && ch != 'I' && ch != 'l');
                }
            }
        }

        // Check uniqueness (very high probability with cryptographic RNG)
        let unique_codes: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(unique_codes.len(), 10);
    }

    #[test]
    fn test_generate_backup_codes_different_counts() {
        for count in [1, 5, 8, 10, 20] {
            let codes = generate_backup_codes(count);
            assert_eq!(codes.len(), count);
        }
    }

    #[tokio::test]
    async fn test_verify_backup_code_invalid_input() {
        let result = verify_backup_code("", "CODE").await;
        assert!(result.is_err());

        let result = verify_backup_code("user123", "").await;
        assert!(result.is_err());
    }

    #[test]
    fn test_mfa_challenge_serialization() {
        let challenge = MfaChallenge::new(
            "challenge123".to_string(),
            MfaMethod::Totp,
            Utc::now() + chrono::Duration::minutes(5),
        );

        let json = serde_json::to_string(&challenge).unwrap();
        let deserialized: MfaChallenge = serde_json::from_str(&json).unwrap();

        assert_eq!(challenge.challenge_id, deserialized.challenge_id);
        assert_eq!(challenge.method, deserialized.method);
    }

    #[test]
    fn test_mfa_enrollment_serialization() {
        let enrollment = MfaEnrollment::new(
            "user123".to_string(),
            MfaMethod::Totp,
            vec!["CODE1".to_string()],
        )
        .with_secret("secret".to_string());

        let json = serde_json::to_string(&enrollment).unwrap();
        let deserialized: MfaEnrollment = serde_json::from_str(&json).unwrap();

        assert_eq!(enrollment.user_id, deserialized.user_id);
        assert_eq!(enrollment.method, deserialized.method);
        assert_eq!(enrollment.secret, deserialized.secret);
    }
}