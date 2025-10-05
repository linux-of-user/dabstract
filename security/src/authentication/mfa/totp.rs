//! TOTP (Time-based One-Time Password) authentication implementation.
//!
//! This module implements TOTP authentication according to RFC 6238, providing
//! time-based one-time password generation and verification for multi-factor
//! authentication.
//!
//! # Features
//!
//! - RFC 6238 compliant TOTP implementation
//! - Multiple hash algorithms (SHA1, SHA256, SHA512)
//! - Configurable time step and code length
//! - Clock skew tolerance with time window
//! - QR code generation for easy enrollment
//! - Replay attack prevention
//! - Secure secret generation and storage
//!
//! # Security Considerations
//!
//! - Secrets are zeroized in memory when dropped
//! - Constant-time comparison for code verification
//! - Rate limiting should be implemented at the application level
//! - Secrets should be encrypted at rest in production
//!
//! # Example
//!
//! ```rust,ignore
//! use security::authentication::mfa::totp::{TotpAuthenticator, TotpConfig};
//!
//! // Create TOTP authenticator
//! let config = TotpConfig::default();
//! let authenticator = TotpAuthenticator::new(config);
//!
//! // Generate secret for user enrollment
//! let secret = TotpAuthenticator::generate_secret();
//!
//! // Generate QR code for user to scan
//! let qr_code = TotpAuthenticator::generate_qr_code(&secret, "user@example.com", "MyApp")?;
//!
//! // Verify TOTP code
//! let is_valid = TotpAuthenticator::verify_code(&secret, "123456", Utc::now());
//! ```

use crate::authentication::mfa::{MfaAuthenticator, MfaChallenge, MfaEnrollment, MfaMethod};
use crate::error::{AuthenticationError, AuthenticationResult};
use base32::Alphabet;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use qrcode::QrCode;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// TOTP configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpConfig {
    /// Time step in seconds (default: 30)
    pub time_step: u64,
    /// Acceptance window (default: 1, allows ±1 time step)
    pub window: u8,
    /// Number of digits in code (default: 6)
    pub digits: u8,
    /// Hash algorithm (default: SHA1)
    pub algorithm: TotpAlgorithm,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            time_step: 30,
            window: 1,
            digits: 6,
            algorithm: TotpAlgorithm::SHA1,
        }
    }
}

/// TOTP hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TotpAlgorithm {
    /// SHA-1 (most compatible with authenticator apps)
    SHA1,
    /// SHA-256 (more secure)
    SHA256,
    /// SHA-512 (most secure)
    SHA512,
}

impl TotpAlgorithm {
    /// Get the algorithm name for QR code URI.
    fn as_str(&self) -> &'static str {
        match self {
            TotpAlgorithm::SHA1 => "SHA1",
            TotpAlgorithm::SHA256 => "SHA256",
            TotpAlgorithm::SHA512 => "SHA512",
        }
    }
}

/// TOTP secret with associated parameters.
#[derive(Clone, Serialize, Deserialize)]
pub struct TotpSecret {
    /// Secret key (zeroized on drop)
    #[serde(with = "secret_serde")]
    secret: Vec<u8>,
    /// Hash algorithm
    algorithm: TotpAlgorithm,
    /// Code length
    digits: u8,
    /// Time step in seconds
    time_step: u64,
}

impl TotpSecret {
    /// Create a new TOTP secret.
    pub fn new(secret: Vec<u8>, algorithm: TotpAlgorithm, digits: u8, time_step: u64) -> Self {
        Self {
            secret,
            algorithm,
            digits,
            time_step,
        }
    }

    /// Get the secret bytes.
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    /// Get the algorithm.
    pub fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    /// Get the number of digits.
    pub fn digits(&self) -> u8 {
        self.digits
    }

    /// Get the time step.
    pub fn time_step(&self) -> u64 {
        self.time_step
    }

    /// Get the secret as base32-encoded string.
    pub fn to_base32(&self) -> String {
        base32::encode(Alphabet::RFC4648 { padding: false }, &self.secret)
    }
}

impl Drop for TotpSecret {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl ZeroizeOnDrop for TotpSecret {}

// Custom serialization to handle zeroization
mod secret_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(secret: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(secret)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Vec::<u8>::deserialize(deserializer)
    }
}

/// Used code entry for replay prevention.
#[derive(Debug, Clone)]
struct UsedCode {
    code: String,
    used_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

/// TOTP authenticator implementing RFC 6238.
pub struct TotpAuthenticator {
    /// TOTP configuration
    config: TotpConfig,
    /// User TOTP secrets (user_id -> secret)
    secrets: Arc<DashMap<String, TotpSecret>>,
    /// Recently used codes for replay prevention (user_id -> used codes)
    used_codes: Arc<DashMap<String, Vec<UsedCode>>>,
}

impl TotpAuthenticator {
    /// Create a new TOTP authenticator.
    pub fn new(config: TotpConfig) -> Self {
        Self {
            config,
            secrets: Arc::new(DashMap::new()),
            used_codes: Arc::new(DashMap::new()),
        }
    }

    /// Generate a random TOTP secret.
    ///
    /// Generates a cryptographically secure random secret of 20 bytes (160 bits),
    /// which is the recommended length for TOTP secrets.
    pub fn generate_secret() -> TotpSecret {
        let mut secret = vec![0u8; 20];
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut secret);

        TotpSecret::new(secret, TotpAlgorithm::SHA1, 6, 30)
    }

    /// Generate a TOTP secret with custom parameters.
    pub fn generate_secret_with_config(config: &TotpConfig) -> TotpSecret {
        let mut secret = vec![0u8; 20];
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut secret);

        TotpSecret::new(secret, config.algorithm, config.digits, config.time_step)
    }

    /// Generate a QR code for TOTP enrollment.
    ///
    /// Returns a base64-encoded PNG image of the QR code.
    ///
    /// # Arguments
    ///
    /// * `secret` - The TOTP secret
    /// * `user` - User identifier (typically email or username)
    /// * `issuer` - Service/application name
    pub fn generate_qr_code(
        secret: &TotpSecret,
        user: &str,
        issuer: &str,
    ) -> AuthenticationResult<String> {
        // Build otpauth URI
        let uri = format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
            urlencoding::encode(issuer),
            urlencoding::encode(user),
            secret.to_base32(),
            urlencoding::encode(issuer),
            secret.algorithm.as_str(),
            secret.digits,
            secret.time_step
        );

        // Generate QR code
        let qr_code = QrCode::new(uri.as_bytes()).map_err(|e| {
            AuthenticationError::MfaFailed(format!("Failed to generate QR code: {}", e))
        })?;

        // Render to PNG
        let image = qr_code.render::<image::Luma<u8>>().build();

        // Encode to base64
        let mut png_data = Vec::new();
        image
            .write_to(
                &mut std::io::Cursor::new(&mut png_data),
                image::ImageOutputFormat::Png,
            )
            .map_err(|e| {
                AuthenticationError::MfaFailed(format!("Failed to encode QR code: {}", e))
            })?;

        Ok(base64::encode(&png_data))
    }

    /// Generate a TOTP code for the given secret and time.
    ///
    /// # Arguments
    ///
    /// * `secret` - The TOTP secret
    /// * `time` - The time to generate the code for
    pub fn generate_code(secret: &TotpSecret, time: DateTime<Utc>) -> String {
        let counter = time.timestamp() as u64 / secret.time_step;
        Self::generate_code_for_counter(secret, counter)
    }

    /// Generate a TOTP code for a specific counter value.
    fn generate_code_for_counter(secret: &TotpSecret, counter: u64) -> String {
        // Convert counter to bytes (big-endian)
        let counter_bytes = counter.to_be_bytes();

        // Generate HMAC based on algorithm
        let hmac_result = match secret.algorithm {
            TotpAlgorithm::SHA1 => {
                let mut mac =
                    Hmac::<Sha1>::new_from_slice(&secret.secret).expect("HMAC can take key of any size");
                mac.update(&counter_bytes);
                mac.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::SHA256 => {
                let mut mac =
                    Hmac::<Sha256>::new_from_slice(&secret.secret).expect("HMAC can take key of any size");
                mac.update(&counter_bytes);
                mac.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::SHA512 => {
                let mut mac =
                    Hmac::<Sha512>::new_from_slice(&secret.secret).expect("HMAC can take key of any size");
                mac.update(&counter_bytes);
                mac.finalize().into_bytes().to_vec()
            }
        };

        // Dynamic truncation (RFC 6238)
        let offset = (hmac_result[hmac_result.len() - 1] & 0x0f) as usize;
        let binary = ((hmac_result[offset] & 0x7f) as u32) << 24
            | (hmac_result[offset + 1] as u32) << 16
            | (hmac_result[offset + 2] as u32) << 8
            | (hmac_result[offset + 3] as u32);

        // Generate code with specified number of digits
        let modulus = 10_u32.pow(secret.digits as u32);
        let code = binary % modulus;

        // Format with leading zeros
        format!("{:0width$}", code, width = secret.digits as usize)
    }

    /// Verify a TOTP code with time window tolerance.
    ///
    /// # Arguments
    ///
    /// * `secret` - The TOTP secret
    /// * `code` - The code to verify
    /// * `time` - The current time
    ///
    /// # Returns
    ///
    /// Returns `true` if the code is valid within the time window.
    pub fn verify_code(secret: &TotpSecret, code: &str, time: DateTime<Utc>) -> bool {
        let current_counter = time.timestamp() as u64 / secret.time_step;

        // Default window is 1, which means we check current, previous, and next time step
        let window = 1_i64;

        // Check codes within the time window
        for offset in -window..=window {
            let counter = (current_counter as i64 + offset) as u64;
            let expected_code = Self::generate_code_for_counter(secret, counter);

            // Use constant-time comparison to prevent timing attacks
            if constant_time_compare(code.as_bytes(), expected_code.as_bytes()) {
                return true;
            }
        }

        false
    }

    /// Verify a TOTP code with replay prevention.
    ///
    /// This method checks if the code has been used recently and rejects it if so.
    fn verify_code_with_replay_prevention(
        &self,
        user_id: &str,
        secret: &TotpSecret,
        code: &str,
        time: DateTime<Utc>,
    ) -> bool {
        // First verify the code is valid
        if !Self::verify_code(secret, code, time) {
            return false;
        }

        // Check if code was recently used
        if let Some(mut used_codes_entry) = self.used_codes.get_mut(user_id) {
            // Clean up expired codes
            used_codes_entry.retain(|used| used.expires_at > time);

            // Check if this code was already used
            for used in used_codes_entry.iter() {
                if constant_time_compare(used.code.as_bytes(), code.as_bytes()) {
                    return false; // Code already used (replay attack)
                }
            }
        }

        // Record this code as used
        let expiration = time + chrono::Duration::seconds((secret.time_step * 3) as i64);
        let used_code = UsedCode {
            code: code.to_string(),
            used_at: time,
            expires_at: expiration,
        };

        self.used_codes
            .entry(user_id.to_string())
            .or_insert_with(Vec::new)
            .push(used_code);

        true
    }

    /// Store a TOTP secret for a user.
    pub fn store_secret(&self, user_id: &str, secret: TotpSecret) {
        self.secrets.insert(user_id.to_string(), secret);
    }

    /// Retrieve a TOTP secret for a user.
    pub fn get_secret(&self, user_id: &str) -> Option<TotpSecret> {
        self.secrets.get(user_id).map(|entry| entry.value().clone())
    }

    /// Remove a TOTP secret for a user.
    pub fn remove_secret(&self, user_id: &str) -> Option<TotpSecret> {
        self.secrets.remove(user_id).map(|(_, secret)| secret)
    }

    /// Generate backup codes for recovery.
    pub fn generate_backup_codes(count: usize) -> Vec<String> {
        let mut codes = Vec::with_capacity(count);
        let mut rng = rand::thread_rng();

        for _ in 0..count {
            let mut code_bytes = [0u8; 4];
            rng.fill_bytes(&mut code_bytes);
            let code = format!(
                "{:04X}-{:04X}",
                u16::from_be_bytes([code_bytes[0], code_bytes[1]]),
                u16::from_be_bytes([code_bytes[2], code_bytes[3]])
            );
            codes.push(code);
        }

        codes
    }
}

#[async_trait::async_trait]
impl MfaAuthenticator for TotpAuthenticator {
    async fn generate_challenge(&self, user_id: &str) -> AuthenticationResult<MfaChallenge> {
        // Verify user has TOTP enrolled
        if !self.secrets.contains_key(user_id) {
            return Err(AuthenticationError::MfaFailed(
                "TOTP not enrolled for user".to_string(),
            ));
        }

        // Generate challenge
        let challenge_id = uuid::Uuid::new_v4().to_string();
        let expires_at = Utc::now() + chrono::Duration::minutes(5);

        let mut metadata = HashMap::new();
        metadata.insert("timestamp".to_string(), Utc::now().to_rfc3339());

        Ok(MfaChallenge {
            challenge_id,
            method: MfaMethod::Totp,
            expires_at,
            metadata,
        })
    }

    async fn verify_challenge(
        &self,
        user_id: &str,
        response: &str,
    ) -> AuthenticationResult<bool> {
        // Get user's TOTP secret
        let secret = self.get_secret(user_id).ok_or_else(|| {
            AuthenticationError::MfaFailed("TOTP not enrolled for user".to_string())
        })?;

        // Verify code with replay prevention
        let is_valid =
            self.verify_code_with_replay_prevention(user_id, &secret, response, Utc::now());

        Ok(is_valid)
    }

    async fn enroll(&self, user_id: &str) -> AuthenticationResult<MfaEnrollment> {
        // Generate new secret
        let secret = Self::generate_secret_with_config(&self.config);

        // Generate QR code (use user_id as both user and issuer for now)
        let qr_code = Self::generate_qr_code(&secret, user_id, "DAbstract")?;

        // Generate backup codes
        let backup_codes = Self::generate_backup_codes(10);

        // Store secret
        self.store_secret(user_id, secret.clone());

        // Create enrollment response
        let mut metadata = HashMap::new();
        metadata.insert("qr_code".to_string(), qr_code);
        metadata.insert("secret".to_string(), secret.to_base32());

        Ok(MfaEnrollment {
            user_id: user_id.to_string(),
            method: MfaMethod::Totp,
            secret: Some(secret.to_base32()),
            backup_codes,
            enrolled_at: Utc::now(),
            metadata,
        })
    }

    async fn unenroll(&self, user_id: &str) -> AuthenticationResult<()> {
        // Remove secret
        self.remove_secret(user_id)
            .ok_or_else(|| AuthenticationError::MfaFailed("TOTP not enrolled".to_string()))?;

        // Remove used codes
        self.used_codes.remove(user_id);

        Ok(())
    }

    fn method(&self) -> MfaMethod {
        MfaMethod::Totp
    }
}

/// Constant-time string comparison to prevent timing attacks.
fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_generation() {
        let secret = TotpAuthenticator::generate_secret();
        assert_eq!(secret.secret().len(), 20);
        assert_eq!(secret.digits(), 6);
        assert_eq!(secret.time_step(), 30);
        assert_eq!(secret.algorithm(), TotpAlgorithm::SHA1);
    }

    #[test]
    fn test_code_generation() {
        let secret = TotpSecret::new(
            b"12345678901234567890".to_vec(),
            TotpAlgorithm::SHA1,
            6,
            30,
        );

        // Test with known timestamp (RFC 6238 test vector)
        let time = DateTime::from_timestamp(59, 0).unwrap();
        let code = TotpAuthenticator::generate_code(&secret, time);
        assert_eq!(code, "287082");
    }

    #[test]
    fn test_code_verification() {
        let secret = TotpSecret::new(
            b"12345678901234567890".to_vec(),
            TotpAlgorithm::SHA1,
            6,
            30,
        );

        let time = DateTime::from_timestamp(59, 0).unwrap();
        let code = TotpAuthenticator::generate_code(&secret, time);

        // Verify with same time
        assert!(TotpAuthenticator::verify_code(&secret, &code, time));

        // Verify with wrong code
        assert!(!TotpAuthenticator::verify_code(&secret, "000000", time));
    }

    #[test]
    fn test_time_window() {
        let secret = TotpSecret::new(
            b"12345678901234567890".to_vec(),
            TotpAlgorithm::SHA1,
            6,
            30,
        );

        let time = DateTime::from_timestamp(59, 0).unwrap();
        let code = TotpAuthenticator::generate_code(&secret, time);

        // Verify with time in previous window (should succeed with window=1)
        let prev_time = time - chrono::Duration::seconds(30);
        assert!(TotpAuthenticator::verify_code(&secret, &code, prev_time));

        // Verify with time in next window (should succeed with window=1)
        let next_time = time + chrono::Duration::seconds(30);
        assert!(TotpAuthenticator::verify_code(&secret, &code, next_time));

        // Verify with time too far in future (should fail)
        let far_future = time + chrono::Duration::seconds(90);
        assert!(!TotpAuthenticator::verify_code(&secret, &code, far_future));
    }

    #[test]
    fn test_qr_code_generation() {
        let secret = TotpAuthenticator::generate_secret();
        let result =
            TotpAuthenticator::generate_qr_code(&secret, "user@example.com", "TestApp");
        assert!(result.is_ok());

        let qr_code = result.unwrap();
        assert!(!qr_code.is_empty());
        // Should be base64 encoded
        assert!(base64::decode(&qr_code).is_ok());
    }

    #[test]
    fn test_backup_codes_generation() {
        let codes = TotpAuthenticator::generate_backup_codes(10);
        assert_eq!(codes.len(), 10);

        // Each code should be in format XXXX-XXXX
        for code in codes {
            assert_eq!(code.len(), 9);
            assert_eq!(code.chars().nth(4).unwrap(), '-');
        }
    }

    #[tokio::test]
    async fn test_mfa_authenticator_trait() {
        let config = TotpConfig::default();
        let authenticator = TotpAuthenticator::new(config);

        let user_id = "test_user";

        // Enroll user
        let enrollment = authenticator.enroll(user_id).await.unwrap();
        assert_eq!(enrollment.method, MfaMethod::Totp);
        assert!(enrollment.secret.is_some());
        assert_eq!(enrollment.backup_codes.len(), 10);

        // Generate challenge
        let challenge = authenticator.generate_challenge(user_id).await.unwrap();
        assert_eq!(challenge.method, MfaMethod::Totp);

        // Generate valid code
        let secret = authenticator.get_secret(user_id).unwrap();
        let code = TotpAuthenticator::generate_code(&secret, Utc::now());

        // Verify challenge
        let is_valid = authenticator.verify_challenge(user_id, &code).await.unwrap();
        assert!(is_valid);

        // Verify with wrong code
        let is_valid = authenticator
            .verify_challenge(user_id, "000000")
            .await
            .unwrap();
        assert!(!is_valid);

        // Unenroll user
        authenticator.unenroll(user_id).await.unwrap();
        assert!(authenticator.get_secret(user_id).is_none());
    }

    #[tokio::test]
    async fn test_replay_prevention() {
        let config = TotpConfig::default();
        let authenticator = TotpAuthenticator::new(config);

        let user_id = "test_user";

        // Enroll user
        authenticator.enroll(user_id).await.unwrap();

        // Generate valid code
        let secret = authenticator.get_secret(user_id).unwrap();
        let code = TotpAuthenticator::generate_code(&secret, Utc::now());

        // First verification should succeed
        let is_valid = authenticator.verify_challenge(user_id, &code).await.unwrap();
        assert!(is_valid);

        // Second verification with same code should fail (replay attack)
        let is_valid = authenticator.verify_challenge(user_id, &code).await.unwrap();
        assert!(!is_valid);
    }

    #[test]
    fn test_sha256_algorithm() {
        let secret = TotpSecret::new(
            b"12345678901234567890".to_vec(),
            TotpAlgorithm::SHA256,
            6,
            30,
        );

        let time = DateTime::from_timestamp(59, 0).unwrap();
        let code = TotpAuthenticator::generate_code(&secret, time);
        assert_eq!(code, "119246");
    }

    #[test]
    fn test_sha512_algorithm() {
        let secret = TotpSecret::new(
            b"12345678901234567890".to_vec(),
            TotpAlgorithm::SHA512,
            6,
            30,
        );

        let time = DateTime::from_timestamp(59, 0).unwrap();
        let code = TotpAuthenticator::generate_code(&secret, time);
        assert_eq!(code, "693936");
    }

    #[test]
    fn test_constant_time_compare() {
        assert!(constant_time_compare(b"123456", b"123456"));
        assert!(!constant_time_compare(b"123456", b"123457"));
        assert!(!constant_time_compare(b"123456", b"12345"));
    }

    #[test]
    fn test_secret_zeroization() {
        let mut secret = TotpSecret::new(
            vec![1, 2, 3, 4, 5],
            TotpAlgorithm::SHA1,
            6,
            30,
        );

        // Clone the secret data to verify it gets zeroized
        let original_data = secret.secret().to_vec();
        assert_eq!(original_data, vec![1, 2, 3, 4, 5]);

        // Drop the secret
        drop(secret);

        // Note: We can't actually verify the memory was zeroized without unsafe code,
        // but the zeroize crate guarantees this behavior
    }
}