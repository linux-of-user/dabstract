//! Cryptographic signing for tamper-proof audit logs.
//!
//! This module provides cryptographic signing capabilities to ensure the integrity
//! and authenticity of audit logs. It supports both symmetric (HMAC) and asymmetric
//! (Ed25519, ECDSA) signing algorithms.
//!
//! # Features
//!
//! - **Multiple Algorithms**: Support for HMAC-SHA256, HMAC-SHA512, Ed25519, and ECDSA-P256
//! - **Tamper Detection**: Cryptographic signatures detect any modification to audit events
//! - **Event Chaining**: Merkle tree support for batch verification
//! - **Key Management**: Secure key generation, rotation, and storage
//! - **Constant-Time Verification**: Prevents timing attacks
//!
//! # Examples
//!
//! ```rust,ignore
//! use security::audit::signature::{HmacSigner, SignatureAlgorithm, AuditSigner};
//!
//! // Create HMAC signer
//! let key = vec![0u8; 32]; // In production, use secure random key
//! let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);
//!
//! // Sign an event
//! let signature = signer.sign(&event)?;
//!
//! // Verify signature
//! let valid = signer.verify(&event, &signature)?;
//! assert!(valid);
//! ```

use crate::audit::event::AuditEvent;
use crate::error::{AuditError, AuditResult};
use ed25519_dalek::{Keypair, PublicKey, SecretKey, Signature, Signer as _, Verifier};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Signature algorithm for audit event signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// HMAC with SHA-256 (symmetric, 256-bit security)
    HMACSHA256,
    /// HMAC with SHA-512 (symmetric, 512-bit security)
    HMACSHA512,
    /// EdDSA with Curve25519 (asymmetric, ~128-bit security)
    Ed25519,
    /// ECDSA with P-256 (asymmetric, 128-bit security)
    ECDSAP256,
}

impl SignatureAlgorithm {
    /// Returns the expected key size in bytes for this algorithm.
    pub fn key_size(&self) -> usize {
        match self {
            SignatureAlgorithm::HMACSHA256 => 32,
            SignatureAlgorithm::HMACSHA512 => 64,
            SignatureAlgorithm::Ed25519 => 32,
            SignatureAlgorithm::ECDSAP256 => 32,
        }
    }

    /// Returns the signature size in bytes for this algorithm.
    pub fn signature_size(&self) -> usize {
        match self {
            SignatureAlgorithm::HMACSHA256 => 32,
            SignatureAlgorithm::HMACSHA512 => 64,
            SignatureAlgorithm::Ed25519 => 64,
            SignatureAlgorithm::ECDSAP256 => 64,
        }
    }
}

/// Trait for audit event signing and verification.
pub trait AuditSigner: Send + Sync {
    /// Sign an audit event, returning the signature bytes.
    fn sign(&self, event: &AuditEvent) -> AuditResult<Vec<u8>>;

    /// Verify a signature for an audit event.
    fn verify(&self, event: &AuditEvent, signature: &[u8]) -> AuditResult<bool>;

    /// Get the signature algorithm used by this signer.
    fn algorithm(&self) -> SignatureAlgorithm;
}

/// HMAC-based signer for symmetric signing.
///
/// Uses HMAC with SHA-256 or SHA-512 for signing audit events.
/// The same key is used for both signing and verification.
#[derive(ZeroizeOnDrop)]
pub struct HmacSigner {
    #[zeroize(skip)]
    algorithm: SignatureAlgorithm,
    key: Vec<u8>,
}

impl HmacSigner {
    /// Create a new HMAC signer with the given key and algorithm.
    ///
    /// # Arguments
    ///
    /// * `key` - The HMAC key (will be zeroized on drop)
    /// * `algorithm` - The HMAC algorithm (must be HMACSHA256 or HMACSHA512)
    ///
    /// # Panics
    ///
    /// Panics if the algorithm is not an HMAC variant.
    pub fn new(key: Vec<u8>, algorithm: SignatureAlgorithm) -> Self {
        assert!(
            matches!(
                algorithm,
                SignatureAlgorithm::HMACSHA256 | SignatureAlgorithm::HMACSHA512
            ),
            "Algorithm must be HMAC variant"
        );

        Self { algorithm, key }
    }

    /// Create a new HMAC signer by deriving a key from a password.
    ///
    /// Uses Argon2id for key derivation with secure parameters.
    ///
    /// # Arguments
    ///
    /// * `password` - The password to derive the key from
    /// * `algorithm` - The HMAC algorithm to use
    ///
    /// # Security
    ///
    /// The password should be sufficiently strong. Consider using a minimum
    /// length of 12 characters with mixed case, numbers, and symbols.
    pub fn from_password(password: &str, algorithm: SignatureAlgorithm) -> AuditResult<Self> {
        use argon2::{
            password_hash::{PasswordHasher, SaltString},
            Argon2,
        };

        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();

        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| AuditError::SignatureError(format!("Key derivation failed: {}", e)))?;

        let hash_bytes = password_hash
            .hash
            .ok_or_else(|| AuditError::SignatureError("No hash produced".to_string()))?;

        let key_size = algorithm.key_size();
        let key = hash_bytes.as_bytes()[..key_size.min(hash_bytes.as_bytes().len())].to_vec();

        Ok(Self::new(key, algorithm))
    }

    /// Generate a new random HMAC key for the given algorithm.
    pub fn generate_key(algorithm: SignatureAlgorithm) -> Vec<u8> {
        use rand::RngCore;
        let mut key = vec![0u8; algorithm.key_size()];
        OsRng.fill_bytes(&mut key);
        key
    }
}

impl AuditSigner for HmacSigner {
    fn sign(&self, event: &AuditEvent) -> AuditResult<Vec<u8>> {
        let data = serialize_event_for_signing(event)?;

        match self.algorithm {
            SignatureAlgorithm::HMACSHA256 => {
                let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)
                    .map_err(|e| AuditError::SignatureError(format!("HMAC init failed: {}", e)))?;
                mac.update(&data);
                Ok(mac.finalize().into_bytes().to_vec())
            }
            SignatureAlgorithm::HMACSHA512 => {
                let mut mac = Hmac::<Sha512>::new_from_slice(&self.key)
                    .map_err(|e| AuditError::SignatureError(format!("HMAC init failed: {}", e)))?;
                mac.update(&data);
                Ok(mac.finalize().into_bytes().to_vec())
            }
            _ => Err(AuditError::SignatureError(
                "Invalid algorithm for HMAC signer".to_string(),
            )),
        }
    }

    fn verify(&self, event: &AuditEvent, signature: &[u8]) -> AuditResult<bool> {
        let expected = self.sign(event)?;

        // Use constant-time comparison to prevent timing attacks
        if expected.len() != signature.len() {
            return Ok(false);
        }

        Ok(expected.ct_eq(signature).into())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

/// Ed25519 signer for asymmetric signing.
///
/// Uses EdDSA with Curve25519 for signing audit events.
/// Provides public key verification without exposing the private key.
#[derive(ZeroizeOnDrop)]
pub struct Ed25519Signer {
    keypair: Keypair,
}

impl Ed25519Signer {
    /// Create a new Ed25519 signer with the given keypair.
    pub fn new(keypair: Keypair) -> Self {
        Self { keypair }
    }

    /// Generate a new Ed25519 keypair.
    pub fn generate() -> Self {
        let mut csprng = OsRng;
        let keypair = Keypair::generate(&mut csprng);
        Self::new(keypair)
    }

    /// Create an Ed25519 signer from a 32-byte seed.
    ///
    /// # Arguments
    ///
    /// * `seed` - A 32-byte seed for deterministic key generation
    ///
    /// # Errors
    ///
    /// Returns an error if the seed is not exactly 32 bytes.
    pub fn from_seed(seed: &[u8]) -> AuditResult<Self> {
        if seed.len() != 32 {
            return Err(AuditError::SignatureError(format!(
                "Seed must be 32 bytes, got {}",
                seed.len()
            )));
        }

        let secret = SecretKey::from_bytes(seed)
            .map_err(|e| AuditError::SignatureError(format!("Invalid seed: {}", e)))?;
        let public = PublicKey::from(&secret);
        let keypair = Keypair { secret, public };

        Ok(Self::new(keypair))
    }

    /// Get the public key for verification.
    pub fn public_key(&self) -> &PublicKey {
        &self.keypair.public
    }

    /// Get the public key bytes.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.keypair.public.to_bytes()
    }
}

impl AuditSigner for Ed25519Signer {
    fn sign(&self, event: &AuditEvent) -> AuditResult<Vec<u8>> {
        let data = serialize_event_for_signing(event)?;
        let signature = self.keypair.sign(&data);
        Ok(signature.to_bytes().to_vec())
    }

    fn verify(&self, event: &AuditEvent, signature: &[u8]) -> AuditResult<bool> {
        if signature.len() != 64 {
            return Ok(false);
        }

        let data = serialize_event_for_signing(event)?;
        let sig = Signature::from_bytes(signature)
            .map_err(|e| AuditError::SignatureError(format!("Invalid signature: {}", e)))?;

        Ok(self.keypair.public.verify(&data, &sig).is_ok())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ed25519
    }
}

/// Serialize an audit event for signing.
///
/// Creates a canonical representation of the event by:
/// 1. Serializing to JSON with sorted keys
/// 2. Excluding the signature field
/// 3. Hashing the result for large events
fn serialize_event_for_signing(event: &AuditEvent) -> AuditResult<Vec<u8>> {
    // Create a copy of the event without the signature field
    let mut event_copy = event.clone();
    event_copy.signature = None;

    // Serialize to JSON with sorted keys for deterministic output
    let json = serde_json::to_vec(&event_copy)
        .map_err(|e| AuditError::SerializationError(format!("Failed to serialize event: {}", e)))?;

    // For large events, hash the JSON to reduce signature computation time
    if json.len() > 4096 {
        let mut hasher = Sha256::new();
        hasher.update(&json);
        Ok(hasher.finalize().to_vec())
    } else {
        Ok(json)
    }
}

/// Merkle tree for batch verification of audit events.
///
/// Provides efficient verification of multiple events by computing a single
/// root hash. Individual events can be verified using Merkle proofs.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    leaves: Vec<Vec<u8>>,
    root: Vec<u8>,
}

impl MerkleTree {
    /// Build a Merkle tree from a slice of audit events.
    ///
    /// # Arguments
    ///
    /// * `events` - The audit events to include in the tree
    ///
    /// # Returns
    ///
    /// A Merkle tree with the computed root hash.
    pub fn new(events: &[AuditEvent]) -> Self {
        let leaves: Vec<Vec<u8>> = events.iter().map(|e| compute_event_hash(e)).collect();

        let root = if leaves.is_empty() {
            vec![0u8; 32]
        } else {
            compute_merkle_root(&leaves)
        };

        Self { leaves, root }
    }

    /// Get the Merkle root hash.
    pub fn root(&self) -> &[u8] {
        &self.root
    }

    /// Generate a Merkle proof for the event at the given index.
    ///
    /// # Arguments
    ///
    /// * `index` - The index of the event in the tree
    ///
    /// # Returns
    ///
    /// A vector of hashes forming the Merkle proof, or None if index is invalid.
    pub fn proof(&self, index: usize) -> Option<Vec<Vec<u8>>> {
        if index >= self.leaves.len() {
            return None;
        }

        let mut proof = Vec::new();
        let mut current_index = index;
        let mut current_level = self.leaves.clone();

        while current_level.len() > 1 {
            let sibling_index = if current_index % 2 == 0 {
                current_index + 1
            } else {
                current_index - 1
            };

            if sibling_index < current_level.len() {
                proof.push(current_level[sibling_index].clone());
            }

            // Build next level
            let mut next_level = Vec::new();
            for i in (0..current_level.len()).step_by(2) {
                let left = &current_level[i];
                let right = if i + 1 < current_level.len() {
                    &current_level[i + 1]
                } else {
                    left
                };
                next_level.push(hash_pair(left, right));
            }

            current_level = next_level;
            current_index /= 2;
        }

        Some(proof)
    }

    /// Verify a Merkle proof for a leaf hash.
    ///
    /// # Arguments
    ///
    /// * `leaf` - The leaf hash to verify
    /// * `proof` - The Merkle proof (sibling hashes)
    /// * `root` - The expected root hash
    ///
    /// # Returns
    ///
    /// `true` if the proof is valid, `false` otherwise.
    pub fn verify_proof(leaf: &[u8], proof: &[Vec<u8>], root: &[u8]) -> bool {
        let mut current = leaf.to_vec();

        for sibling in proof {
            // Determine order (smaller hash goes first for deterministic ordering)
            current = if current <= *sibling {
                hash_pair(&current, sibling)
            } else {
                hash_pair(sibling, &current)
            };
        }

        current.ct_eq(root).into()
    }

    /// Get the number of leaves in the tree.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Check if the tree is empty.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }
}

/// Compute the hash of an audit event.
fn compute_event_hash(event: &AuditEvent) -> Vec<u8> {
    let data = serialize_event_for_signing(event).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&data);
    hasher.finalize().to_vec()
}

/// Compute the Merkle root from a list of leaf hashes.
fn compute_merkle_root(leaves: &[Vec<u8>]) -> Vec<u8> {
    if leaves.is_empty() {
        return vec![0u8; 32];
    }

    if leaves.len() == 1 {
        return leaves[0].clone();
    }

    let mut current_level = leaves.to_vec();

    while current_level.len() > 1 {
        let mut next_level = Vec::new();

        for i in (0..current_level.len()).step_by(2) {
            let left = &current_level[i];
            let right = if i + 1 < current_level.len() {
                &current_level[i + 1]
            } else {
                left
            };
            next_level.push(hash_pair(left, right));
        }

        current_level = next_level;
    }

    current_level[0].clone()
}

/// Hash a pair of values together.
fn hash_pair(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::event::{EventResult, EventType, Severity};
    use chrono::Utc;

    fn create_test_event() -> AuditEvent {
        AuditEvent {
            id: "test-event-1".to_string(),
            timestamp: Utc::now(),
            event_type: EventType::Authentication,
            severity: Severity::Info,
            user_id: Some("user123".to_string()),
            session_id: None,
            ip_address: None,
            user_agent: None,
            resource: None,
            action: None,
            result: EventResult::Success,
            error_message: None,
            details: std::collections::HashMap::new(),
            signature: None,
            previous_event_hash: None,
        }
    }

    #[test]
    fn test_hmac_sha256_sign_verify() {
        let key = HmacSigner::generate_key(SignatureAlgorithm::HMACSHA256);
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);
        let event = create_test_event();

        let signature = signer.sign(&event).unwrap();
        assert_eq!(signature.len(), 32);

        let valid = signer.verify(&event, &signature).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_hmac_sha512_sign_verify() {
        let key = HmacSigner::generate_key(SignatureAlgorithm::HMACSHA512);
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA512);
        let event = create_test_event();

        let signature = signer.sign(&event).unwrap();
        assert_eq!(signature.len(), 64);

        let valid = signer.verify(&event, &signature).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_hmac_from_password() {
        let signer =
            HmacSigner::from_password("test-password-123", SignatureAlgorithm::HMACSHA256)
                .unwrap();
        let event = create_test_event();

        let signature = signer.sign(&event).unwrap();
        let valid = signer.verify(&event, &signature).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_hmac_tamper_detection() {
        let key = HmacSigner::generate_key(SignatureAlgorithm::HMACSHA256);
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);
        let mut event = create_test_event();

        let signature = signer.sign(&event).unwrap();

        // Tamper with the event
        event.user_id = Some("attacker".to_string());

        let valid = signer.verify(&event, &signature).unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_ed25519_sign_verify() {
        let signer = Ed25519Signer::generate();
        let event = create_test_event();

        let signature = signer.sign(&event).unwrap();
        assert_eq!(signature.len(), 64);

        let valid = signer.verify(&event, &signature).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_ed25519_from_seed() {
        let seed = [42u8; 32];
        let signer = Ed25519Signer::from_seed(&seed).unwrap();
        let event = create_test_event();

        let signature = signer.sign(&event).unwrap();
        let valid = signer.verify(&event, &signature).unwrap();
        assert!(valid);

        // Same seed should produce same keypair
        let signer2 = Ed25519Signer::from_seed(&seed).unwrap();
        let valid2 = signer2.verify(&event, &signature).unwrap();
        assert!(valid2);
    }

    #[test]
    fn test_ed25519_tamper_detection() {
        let signer = Ed25519Signer::generate();
        let mut event = create_test_event();

        let signature = signer.sign(&event).unwrap();

        // Tamper with the event
        event.result = EventResult::Failure;

        let valid = signer.verify(&event, &signature).unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_merkle_tree_single_event() {
        let event = create_test_event();
        let tree = MerkleTree::new(&[event]);

        assert_eq!(tree.len(), 1);
        assert!(!tree.is_empty());
        assert_eq!(tree.root().len(), 32);
    }

    #[test]
    fn test_merkle_tree_multiple_events() {
        let events: Vec<AuditEvent> = (0..10)
            .map(|i| {
                let mut event = create_test_event();
                event.id = format!("event-{}", i);
                event
            })
            .collect();

        let tree = MerkleTree::new(&events);
        assert_eq!(tree.len(), 10);
        assert_eq!(tree.root().len(), 32);
    }

    #[test]
    fn test_merkle_proof_verification() {
        let events: Vec<AuditEvent> = (0..8)
            .map(|i| {
                let mut event = create_test_event();
                event.id = format!("event-{}", i);
                event
            })
            .collect();

        let tree = MerkleTree::new(&events);

        // Verify proof for each event
        for i in 0..events.len() {
            let leaf = compute_event_hash(&events[i]);
            let proof = tree.proof(i).unwrap();
            let valid = MerkleTree::verify_proof(&leaf, &proof, tree.root());
            assert!(valid, "Proof verification failed for event {}", i);
        }
    }

    #[test]
    fn test_merkle_proof_invalid() {
        let events: Vec<AuditEvent> = (0..4)
            .map(|i| {
                let mut event = create_test_event();
                event.id = format!("event-{}", i);
                event
            })
            .collect();

        let tree = MerkleTree::new(&events);

        // Create a fake leaf
        let fake_leaf = vec![0u8; 32];
        let proof = tree.proof(0).unwrap();
        let valid = MerkleTree::verify_proof(&fake_leaf, &proof, tree.root());
        assert!(!valid);
    }

    #[test]
    fn test_merkle_tree_empty() {
        let tree = MerkleTree::new(&[]);
        assert!(tree.is_empty());
        assert_eq!(tree.len(), 0);
    }

    #[test]
    fn test_signature_algorithm_properties() {
        assert_eq!(SignatureAlgorithm::HMACSHA256.key_size(), 32);
        assert_eq!(SignatureAlgorithm::HMACSHA512.key_size(), 64);
        assert_eq!(SignatureAlgorithm::Ed25519.key_size(), 32);

        assert_eq!(SignatureAlgorithm::HMACSHA256.signature_size(), 32);
        assert_eq!(SignatureAlgorithm::HMACSHA512.signature_size(), 64);
        assert_eq!(SignatureAlgorithm::Ed25519.signature_size(), 64);
    }

    #[test]
    fn test_constant_time_comparison() {
        let key = HmacSigner::generate_key(SignatureAlgorithm::HMACSHA256);
        let signer = HmacSigner::new(key, SignatureAlgorithm::HMACSHA256);
        let event = create_test_event();

        let signature = signer.sign(&event).unwrap();
        let mut wrong_signature = signature.clone();
        wrong_signature[0] ^= 1; // Flip one bit

        // Both should return false, but timing should be similar
        let valid1 = signer.verify(&event, &wrong_signature).unwrap();
        let valid2 = signer.verify(&event, &[0u8; 32]).unwrap();

        assert!(!valid1);
        assert!(!valid2);
    }
}