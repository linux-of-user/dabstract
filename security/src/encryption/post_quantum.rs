//! Post-Quantum Cryptography Module
//!
//! This module provides experimental support for post-quantum cryptographic algorithms
//! that are designed to be secure against attacks by quantum computers. This is a
//! scaffold implementation intended for future development as NIST standards evolve.
//!
//! # ⚠️ EXPERIMENTAL WARNING
//!
//! This module is **EXPERIMENTAL** and should **NOT** be used in production systems.
//! Post-quantum cryptography standards are still evolving, and this implementation
//! is a placeholder for future development.
//!
//! # Quantum Computing Threat
//!
//! Quantum computers pose a significant threat to current public-key cryptography:
//!
//! - **RSA**: Vulnerable to Shor's algorithm, which can factor large numbers efficiently
//! - **ECC**: Vulnerable to Shor's algorithm for discrete logarithm problem
//! - **Diffie-Hellman**: Vulnerable to quantum attacks
//! - **Symmetric Crypto**: Less vulnerable, but key sizes need doubling (AES-256 instead of AES-128)
//!
//! A sufficiently powerful quantum computer could break these algorithms in polynomial time,
//! compromising encrypted communications, digital signatures, and authentication systems.
//!
//! # NIST Post-Quantum Standardization
//!
//! The National Institute of Standards and Technology (NIST) has been running a
//! standardization process since 2016 to identify quantum-resistant algorithms:
//!
//! ## Selected Algorithms (2022)
//!
//! ### Key Encapsulation Mechanisms (KEMs)
//! - **CRYSTALS-Kyber**: Lattice-based KEM (primary standard)
//!   - Kyber-512: NIST Security Level 1 (equivalent to AES-128)
//!   - Kyber-768: NIST Security Level 3 (equivalent to AES-192)
//!   - Kyber-1024: NIST Security Level 5 (equivalent to AES-256)
//!
//! ### Digital Signatures
//! - **CRYSTALS-Dilithium**: Lattice-based signatures (primary standard)
//!   - Dilithium2: NIST Security Level 2
//!   - Dilithium3: NIST Security Level 3
//!   - Dilithium5: NIST Security Level 5
//! - **FALCON**: Lattice-based signatures (alternative)
//! - **SPHINCS+**: Hash-based signatures (stateless)
//!
//! ## Algorithm Characteristics
//!
//! | Algorithm | Type | Key Size | Ciphertext/Sig Size | Performance |
//! |-----------|------|----------|---------------------|-------------|
//! | Kyber-512 | KEM | 800B pub, 1632B priv | 768B | Fast |
//! | Kyber-768 | KEM | 1184B pub, 2400B priv | 1088B | Fast |
//! | Kyber-1024 | KEM | 1568B pub, 3168B priv | 1568B | Fast |
//! | Dilithium2 | Sig | 1312B pub, 2528B priv | ~2420B | Fast |
//! | Dilithium3 | Sig | 1952B pub, 4000B priv | ~3293B | Fast |
//! | Dilithium5 | Sig | 2592B pub, 4864B priv | ~4595B | Fast |
//!
//! Note: Post-quantum algorithms have significantly larger key and ciphertext sizes
//! compared to classical algorithms (e.g., RSA-2048 has 256B keys).
//!
//! # Hybrid Encryption
//!
//! The recommended approach for transitioning to post-quantum cryptography is
//! **hybrid encryption**, which combines classical and post-quantum algorithms:
//!
//! ```text
//! Hybrid KEM = Classical KEM || Post-Quantum KEM
//! Shared Secret = KDF(Classical Secret || PQ Secret)
//! ```
//!
//! Benefits:
//! - Security against both classical and quantum attacks
//! - Gradual migration path
//! - Fallback if PQ algorithm is broken
//! - "Fail-secure" design
//!
//! # Migration Guidance
//!
//! ## Phase 1: Inventory (Now)
//! - Identify all cryptographic systems
//! - Document key sizes, algorithms, and lifetimes
//! - Assess quantum risk for each system
//!
//! ## Phase 2: Preparation (2024-2025)
//! - Test post-quantum algorithms in non-production environments
//! - Evaluate performance impact
//! - Plan for larger key/ciphertext sizes
//! - Update protocols to support hybrid encryption
//!
//! ## Phase 3: Hybrid Deployment (2025-2030)
//! - Deploy hybrid classical+PQ encryption
//! - Maintain backward compatibility
//! - Monitor NIST standardization progress
//! - Update implementations as standards finalize
//!
//! ## Phase 4: Post-Quantum Only (2030+)
//! - Transition to pure post-quantum algorithms
//! - Deprecate classical algorithms
//! - Maintain hybrid for legacy systems
//!
//! # Implementation Status
//!
//! This module is currently a **SCAFFOLD** for future implementation:
//!
//! - ✅ Type definitions and trait interfaces
//! - ✅ Comprehensive documentation
//! - ❌ Actual cryptographic implementations (requires `pqcrypto` or similar)
//! - ❌ Key generation and encapsulation
//! - ❌ Hybrid encryption implementation
//! - ❌ Performance optimizations
//! - ❌ Hardware acceleration support
//!
//! # Future Work
//!
//! - Integrate `pqcrypto` or `liboqs` crate for actual implementations
//! - Implement hybrid encryption with AES-GCM + Kyber
//! - Add support for FALCON and SPHINCS+ signatures
//! - Implement key serialization and deserialization
//! - Add comprehensive test vectors from NIST
//! - Performance benchmarking and optimization
//! - Hardware acceleration (AVX2, NEON)
//!
//! # References
//!
//! - [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
//! - [CRYSTALS-Kyber](https://pq-crystals.org/kyber/)
//! - [CRYSTALS-Dilithium](https://pq-crystals.org/dilithium/)
//! - [Hybrid Key Exchange RFC Draft](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/)
//!
//! # Examples
//!
//! ```rust,ignore
//! use dabstract_security::encryption::post_quantum::{
//!     PostQuantumAlgorithm, PostQuantumEncryptor, HybridEncryptor
//! };
//!
//! // Future API (not yet implemented)
//! async fn example() -> Result<(), Box<dyn std::error::Error>> {
//!     // Generate post-quantum keypair
//!     let encryptor = PostQuantumEncryptor::new(PostQuantumAlgorithm::Kyber768)?;
//!     let (public_key, private_key) = encryptor.generate_keypair()?;
//!     
//!     // Key encapsulation (sender side)
//!     let (shared_secret, ciphertext) = encryptor.encapsulate(&public_key)?;
//!     
//!     // Key decapsulation (receiver side)
//!     let decapsulated_secret = encryptor.decapsulate(&private_key, &ciphertext)?;
//!     
//!     assert_eq!(shared_secret, decapsulated_secret);
//!     
//!     // Hybrid encryption (recommended)
//!     let hybrid = HybridEncryptor::new(
//!         ClassicalAlgorithm::AES256GCM,
//!         PostQuantumAlgorithm::Kyber768
//!     )?;
//!     
//!     let encrypted = hybrid.encrypt(b"sensitive data").await?;
//!     let decrypted = hybrid.decrypt(&encrypted).await?;
//!     
//!     Ok(())
//! }
//! ```

#![cfg(feature = "quantum-resistant")]

use crate::error::{EncryptionError, EncryptionResult};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Post-quantum cryptographic algorithms
///
/// These algorithms are designed to be secure against attacks by quantum computers.
/// The security levels correspond to NIST's standardized levels:
///
/// - **Level 1**: Equivalent to AES-128 (143 bits of security)
/// - **Level 2**: Equivalent to SHA-256 collision resistance (207 bits)
/// - **Level 3**: Equivalent to AES-192 (207 bits of security)
/// - **Level 5**: Equivalent to AES-256 (272 bits of security)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PostQuantumAlgorithm {
    /// CRYSTALS-Kyber-512: Key Encapsulation Mechanism
    ///
    /// - **Security Level**: NIST Level 1 (equivalent to AES-128)
    /// - **Public Key Size**: ~800 bytes
    /// - **Private Key Size**: ~1632 bytes
    /// - **Ciphertext Size**: ~768 bytes
    /// - **Use Case**: IoT devices, resource-constrained environments
    ///
    /// Kyber-512 provides the smallest key sizes and fastest performance,
    /// suitable for applications where AES-128 level security is acceptable.
    Kyber512,

    /// CRYSTALS-Kyber-768: Key Encapsulation Mechanism
    ///
    /// - **Security Level**: NIST Level 3 (equivalent to AES-192)
    /// - **Public Key Size**: ~1184 bytes
    /// - **Private Key Size**: ~2400 bytes
    /// - **Ciphertext Size**: ~1088 bytes
    /// - **Use Case**: General-purpose applications (recommended default)
    ///
    /// Kyber-768 is the recommended parameter set for most applications,
    /// providing a good balance between security and performance.
    Kyber768,

    /// CRYSTALS-Kyber-1024: Key Encapsulation Mechanism
    ///
    /// - **Security Level**: NIST Level 5 (equivalent to AES-256)
    /// - **Public Key Size**: ~1568 bytes
    /// - **Private Key Size**: ~3168 bytes
    /// - **Ciphertext Size**: ~1568 bytes
    /// - **Use Case**: High-security applications, long-term protection
    ///
    /// Kyber-1024 provides the highest security level, suitable for
    /// applications requiring maximum protection against quantum attacks.
    Kyber1024,

    /// CRYSTALS-Dilithium2: Digital Signature Algorithm
    ///
    /// - **Security Level**: NIST Level 2
    /// - **Public Key Size**: ~1312 bytes
    /// - **Private Key Size**: ~2528 bytes
    /// - **Signature Size**: ~2420 bytes
    /// - **Use Case**: General-purpose signatures
    ///
    /// Dilithium2 provides efficient signatures with moderate security.
    Dilithium2,

    /// CRYSTALS-Dilithium3: Digital Signature Algorithm
    ///
    /// - **Security Level**: NIST Level 3
    /// - **Public Key Size**: ~1952 bytes
    /// - **Private Key Size**: ~4000 bytes
    /// - **Signature Size**: ~3293 bytes
    /// - **Use Case**: Recommended for most applications
    ///
    /// Dilithium3 is the recommended parameter set for digital signatures,
    /// providing strong security with reasonable performance.
    Dilithium3,

    /// CRYSTALS-Dilithium5: Digital Signature Algorithm
    ///
    /// - **Security Level**: NIST Level 5
    /// - **Public Key Size**: ~2592 bytes
    /// - **Private Key Size**: ~4864 bytes
    /// - **Signature Size**: ~4595 bytes
    /// - **Use Case**: High-security signatures, long-term validity
    ///
    /// Dilithium5 provides the highest security level for digital signatures.
    Dilithium5,
}

impl PostQuantumAlgorithm {
    /// Returns the NIST security level for this algorithm
    ///
    /// Security levels:
    /// - Level 1: AES-128 equivalent (143 bits)
    /// - Level 2: SHA-256 collision resistance (207 bits)
    /// - Level 3: AES-192 equivalent (207 bits)
    /// - Level 5: AES-256 equivalent (272 bits)
    #[must_use]
    pub const fn security_level(&self) -> u8 {
        match self {
            Self::Kyber512 => 1,
            Self::Kyber768 => 3,
            Self::Kyber1024 => 5,
            Self::Dilithium2 => 2,
            Self::Dilithium3 => 3,
            Self::Dilithium5 => 5,
        }
    }

    /// Returns whether this algorithm is a Key Encapsulation Mechanism (KEM)
    #[must_use]
    pub const fn is_kem(&self) -> bool {
        matches!(self, Self::Kyber512 | Self::Kyber768 | Self::Kyber1024)
    }

    /// Returns whether this algorithm is a digital signature algorithm
    #[must_use]
    pub const fn is_signature(&self) -> bool {
        matches!(
            self,
            Self::Dilithium2 | Self::Dilithium3 | Self::Dilithium5
        )
    }

    /// Returns the approximate public key size in bytes
    #[must_use]
    pub const fn public_key_size(&self) -> usize {
        match self {
            Self::Kyber512 => 800,
            Self::Kyber768 => 1184,
            Self::Kyber1024 => 1568,
            Self::Dilithium2 => 1312,
            Self::Dilithium3 => 1952,
            Self::Dilithium5 => 2592,
        }
    }

    /// Returns the approximate private key size in bytes
    #[must_use]
    pub const fn private_key_size(&self) -> usize {
        match self {
            Self::Kyber512 => 1632,
            Self::Kyber768 => 2400,
            Self::Kyber1024 => 3168,
            Self::Dilithium2 => 2528,
            Self::Dilithium3 => 4000,
            Self::Dilithium5 => 4864,
        }
    }

    /// Returns the approximate ciphertext or signature size in bytes
    #[must_use]
    pub const fn output_size(&self) -> usize {
        match self {
            Self::Kyber512 => 768,
            Self::Kyber768 => 1088,
            Self::Kyber1024 => 1568,
            Self::Dilithium2 => 2420,
            Self::Dilithium3 => 3293,
            Self::Dilithium5 => 4595,
        }
    }
}

impl fmt::Display for PostQuantumAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kyber512 => write!(f, "Kyber-512"),
            Self::Kyber768 => write!(f, "Kyber-768"),
            Self::Kyber1024 => write!(f, "Kyber-1024"),
            Self::Dilithium2 => write!(f, "Dilithium2"),
            Self::Dilithium3 => write!(f, "Dilithium3"),
            Self::Dilithium5 => write!(f, "Dilithium5"),
        }
    }
}

/// Public key for post-quantum cryptography
///
/// This is an opaque wrapper around the actual key bytes. The internal
/// representation depends on the specific algorithm used.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    algorithm: PostQuantumAlgorithm,
    key_bytes: Vec<u8>,
}

impl PublicKey {
    /// Creates a new public key from raw bytes
    ///
    /// # Arguments
    ///
    /// * `algorithm` - The post-quantum algorithm this key is for
    /// * `key_bytes` - The raw key material
    #[must_use]
    pub fn new(algorithm: PostQuantumAlgorithm, key_bytes: Vec<u8>) -> Self {
        Self {
            algorithm,
            key_bytes,
        }
    }

    /// Returns the algorithm this key is for
    #[must_use]
    pub const fn algorithm(&self) -> PostQuantumAlgorithm {
        self.algorithm
    }

    /// Returns a reference to the raw key bytes
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.key_bytes
    }

    /// Returns the key size in bytes
    #[must_use]
    pub fn len(&self) -> usize {
        self.key_bytes.len()
    }

    /// Returns whether the key is empty (should never be true for valid keys)
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.key_bytes.is_empty()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &self.algorithm)
            .field("size", &self.key_bytes.len())
            .finish()
    }
}

/// Private key for post-quantum cryptography
///
/// This is an opaque wrapper around the actual key bytes. The key material
/// is zeroized when dropped to prevent memory leaks.
///
/// # Security
///
/// Private keys should be:
/// - Generated using cryptographically secure random number generators
/// - Stored encrypted at rest
/// - Never logged or displayed
/// - Zeroized from memory after use
pub struct PrivateKey {
    algorithm: PostQuantumAlgorithm,
    key_bytes: Vec<u8>,
}

impl PrivateKey {
    /// Creates a new private key from raw bytes
    ///
    /// # Arguments
    ///
    /// * `algorithm` - The post-quantum algorithm this key is for
    /// * `key_bytes` - The raw key material (will be zeroized on drop)
    #[must_use]
    pub fn new(algorithm: PostQuantumAlgorithm, key_bytes: Vec<u8>) -> Self {
        Self {
            algorithm,
            key_bytes,
        }
    }

    /// Returns the algorithm this key is for
    #[must_use]
    pub const fn algorithm(&self) -> PostQuantumAlgorithm {
        self.algorithm
    }

    /// Returns a reference to the raw key bytes
    ///
    /// # Security Warning
    ///
    /// Be careful when accessing raw key bytes. Avoid copying or logging them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.key_bytes
    }

    /// Returns the key size in bytes
    #[must_use]
    pub fn len(&self) -> usize {
        self.key_bytes.len()
    }

    /// Returns whether the key is empty (should never be true for valid keys)
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.key_bytes.is_empty()
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // Zeroize key material to prevent memory leaks
        // TODO: Use zeroize crate for secure memory clearing
        for byte in &mut self.key_bytes {
            *byte = 0;
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm)
            .field("size", &self.key_bytes.len())
            .finish()
    }
}

/// Shared secret derived from key encapsulation
///
/// This is the symmetric key material that results from the KEM operation.
/// It should be used with a symmetric encryption algorithm (e.g., AES-GCM).
///
/// The shared secret is zeroized when dropped.
pub struct SharedSecret {
    secret_bytes: Vec<u8>,
}

impl SharedSecret {
    /// Creates a new shared secret from raw bytes
    ///
    /// # Arguments
    ///
    /// * `secret_bytes` - The raw secret material (will be zeroized on drop)
    #[must_use]
    pub fn new(secret_bytes: Vec<u8>) -> Self {
        Self { secret_bytes }
    }

    /// Returns a reference to the raw secret bytes
    ///
    /// # Security Warning
    ///
    /// Be careful when accessing raw secret bytes. Use them immediately
    /// for key derivation and avoid copying or logging.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.secret_bytes
    }

    /// Returns the secret size in bytes
    #[must_use]
    pub fn len(&self) -> usize {
        self.secret_bytes.len()
    }

    /// Returns whether the secret is empty (should never be true for valid secrets)
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.secret_bytes.is_empty()
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        // Zeroize secret material to prevent memory leaks
        // TODO: Use zeroize crate for secure memory clearing
        for byte in &mut self.secret_bytes {
            *byte = 0;
        }
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret")
            .field("size", &self.secret_bytes.len())
            .finish()
    }
}

/// Ciphertext from key encapsulation
///
/// This is the encrypted form of the shared secret that can be transmitted
/// to the recipient. The recipient uses their private key to decapsulate
/// and recover the shared secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ciphertext {
    algorithm: PostQuantumAlgorithm,
    ciphertext_bytes: Vec<u8>,
}

impl Ciphertext {
    /// Creates a new ciphertext from raw bytes
    ///
    /// # Arguments
    ///
    /// * `algorithm` - The post-quantum algorithm used
    /// * `ciphertext_bytes` - The raw ciphertext
    #[must_use]
    pub fn new(algorithm: PostQuantumAlgorithm, ciphertext_bytes: Vec<u8>) -> Self {
        Self {
            algorithm,
            ciphertext_bytes,
        }
    }

    /// Returns the algorithm used for this ciphertext
    #[must_use]
    pub const fn algorithm(&self) -> PostQuantumAlgorithm {
        self.algorithm
    }

    /// Returns a reference to the raw ciphertext bytes
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.ciphertext_bytes
    }

    /// Returns the ciphertext size in bytes
    #[must_use]
    pub fn len(&self) -> usize {
        self.ciphertext_bytes.len()
    }

    /// Returns whether the ciphertext is empty (should never be true for valid ciphertext)
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ciphertext_bytes.is_empty()
    }
}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ciphertext")
            .field("algorithm", &self.algorithm)
            .field("size", &self.ciphertext_bytes.len())
            .finish()
    }
}

/// Trait for post-quantum encryption operations
///
/// This trait defines the interface for post-quantum Key Encapsulation Mechanisms (KEMs).
/// KEMs are used to establish shared secrets between parties using public-key cryptography.
///
/// # KEM Protocol
///
/// 1. **Key Generation**: Recipient generates a keypair (public key, private key)
/// 2. **Encapsulation**: Sender uses recipient's public key to generate (shared secret, ciphertext)
/// 3. **Transmission**: Sender transmits ciphertext to recipient
/// 4. **Decapsulation**: Recipient uses private key and ciphertext to recover shared secret
/// 5. **Symmetric Encryption**: Both parties use shared secret for symmetric encryption (e.g., AES-GCM)
///
/// # Example Flow
///
/// ```text
/// Alice (Sender)                          Bob (Recipient)
/// --------------                          ---------------
///                                         (pk, sk) = generate_keypair()
///                                         send pk to Alice
/// (ss, ct) = encapsulate(pk)
/// send ct to Bob
/// encrypt data with ss
/// send encrypted data to Bob
///                                         ss = decapsulate(sk, ct)
///                                         decrypt data with ss
/// ```
pub trait PostQuantumEncryptor {
    /// Generates a new keypair for this algorithm
    ///
    /// # Returns
    ///
    /// A tuple of (public_key, private_key)
    ///
    /// # Errors
    ///
    /// Returns an error if key generation fails (e.g., insufficient randomness)
    ///
    /// # Security
    ///
    /// - Uses cryptographically secure random number generator
    /// - Private key should be stored securely (encrypted at rest)
    /// - Public key can be freely distributed
    fn generate_keypair(&self) -> EncryptionResult<(PublicKey, PrivateKey)>;

    /// Encapsulates a shared secret using the recipient's public key
    ///
    /// This is performed by the sender to establish a shared secret with the recipient.
    ///
    /// # Arguments
    ///
    /// * `public_key` - The recipient's public key
    ///
    /// # Returns
    ///
    /// A tuple of (shared_secret, ciphertext):
    /// - `shared_secret`: The symmetric key to use for encryption (keep secret)
    /// - `ciphertext`: The encapsulated secret to send to recipient (can be public)
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The public key is invalid or corrupted
    /// - The algorithm doesn't match the public key
    /// - Encapsulation fails due to internal error
    ///
    /// # Security
    ///
    /// - Generates a fresh shared secret for each encapsulation
    /// - Shared secret should be used immediately and then zeroized
    /// - Ciphertext provides no information about the shared secret
    fn encapsulate(&self, public_key: &PublicKey) -> EncryptionResult<(SharedSecret, Ciphertext)>;

    /// Decapsulates a shared secret using the private key and ciphertext
    ///
    /// This is performed by the recipient to recover the shared secret.
    ///
    /// # Arguments
    ///
    /// * `private_key` - The recipient's private key
    /// * `ciphertext` - The ciphertext received from the sender
    ///
    /// # Returns
    ///
    /// The shared secret that matches the sender's shared secret
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The private key is invalid or corrupted
    /// - The ciphertext is invalid or corrupted
    /// - The algorithm doesn't match the key/ciphertext
    /// - Decapsulation fails (e.g., ciphertext was tampered with)
    ///
    /// # Security
    ///
    /// - Constant-time operation to prevent timing attacks
    /// - Validates ciphertext integrity
    /// - Shared secret should be used immediately and then zeroized
    fn decapsulate(
        &self,
        private_key: &PrivateKey,
        ciphertext: &Ciphertext,
    ) -> EncryptionResult<SharedSecret>;
}

/// Hybrid encryption combining classical and post-quantum algorithms
///
/// Hybrid encryption provides security against both classical and quantum attacks
/// by combining traditional cryptography with post-quantum algorithms.
///
/// # Design
///
/// ```text
/// Classical KEM (e.g., ECDH)  →  Classical Shared Secret (ss_classical)
/// Post-Quantum KEM (e.g., Kyber) →  PQ Shared Secret (ss_pq)
/// Combined Shared Secret = KDF(ss_classical || ss_pq)
/// ```
///
/// # Benefits
///
/// - **Quantum-Resistant**: Secure even if quantum computers break classical crypto
/// - **Classical-Resistant**: Secure even if PQ algorithms are broken
/// - **Fail-Secure**: Both algorithms must be broken to compromise security
/// - **Migration Path**: Allows gradual transition to post-quantum crypto
///
/// # Recommended Combinations
///
/// - **High Security**: X25519 + Kyber-1024
/// - **Balanced**: X25519 + Kyber-768 (recommended)
/// - **Performance**: X25519 + Kyber-512
///
/// # Example
///
/// ```rust,ignore
/// use dabstract_security::encryption::post_quantum::{
///     HybridEncryptor, ClassicalAlgorithm, PostQuantumAlgorithm
/// };
///
/// // Create hybrid encryptor
/// let hybrid = HybridEncryptor::new(
///     ClassicalAlgorithm::X25519,
///     PostQuantumAlgorithm::Kyber768
/// )?;
///
/// // Generate keypair
/// let (public_key, private_key) = hybrid.generate_keypair()?;
///
/// // Encapsulate (sender)
/// let (shared_secret, ciphertext) = hybrid.encapsulate(&public_key)?;
///
/// // Decapsulate (receiver)
/// let recovered_secret = hybrid.decapsulate(&private_key, &ciphertext)?;
///
/// assert_eq!(shared_secret.as_bytes(), recovered_secret.as_bytes());
/// ```
pub struct HybridEncryptor {
    classical_algorithm: ClassicalAlgorithm,
    pq_algorithm: PostQuantumAlgorithm,
}

impl HybridEncryptor {
    /// Creates a new hybrid encryptor
    ///
    /// # Arguments
    ///
    /// * `classical_algorithm` - The classical algorithm to use (e.g., X25519)
    /// * `pq_algorithm` - The post-quantum algorithm to use (e.g., Kyber-768)
    ///
    /// # Returns
    ///
    /// A new `HybridEncryptor` instance
    ///
    /// # Errors
    ///
    /// Returns an error if the algorithm combination is not supported
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let hybrid = HybridEncryptor::new(
    ///     ClassicalAlgorithm::X25519,
    ///     PostQuantumAlgorithm::Kyber768
    /// )?;
    /// ```
    pub fn new(
        classical_algorithm: ClassicalAlgorithm,
        pq_algorithm: PostQuantumAlgorithm,
    ) -> EncryptionResult<Self> {
        // Validate that PQ algorithm is a KEM
        if !pq_algorithm.is_kem() {
            return Err(EncryptionError::UnsupportedAlgorithm(format!(
                "{} is not a KEM algorithm",
                pq_algorithm
            )));
        }

        Ok(Self {
            classical_algorithm,
            pq_algorithm,
        })
    }

    /// Returns the classical algorithm used
    #[must_use]
    pub const fn classical_algorithm(&self) -> ClassicalAlgorithm {
        self.classical_algorithm
    }

    /// Returns the post-quantum algorithm used
    #[must_use]
    pub const fn pq_algorithm(&self) -> PostQuantumAlgorithm {
        self.pq_algorithm
    }

    /// Generates a hybrid keypair
    ///
    /// # Returns
    ///
    /// A tuple of (public_key, private_key) containing both classical and PQ keys
    ///
    /// # Errors
    ///
    /// Returns an error if key generation fails for either algorithm
    pub fn generate_keypair(&self) -> EncryptionResult<(HybridPublicKey, HybridPrivateKey)> {
        // TODO: Implement actual key generation
        // This requires integrating classical crypto (e.g., ring for X25519)
        // and post-quantum crypto (e.g., pqcrypto for Kyber)
        Err(EncryptionError::UnsupportedAlgorithm(
            "Hybrid key generation not yet implemented".to_string(),
        ))
    }

    /// Encapsulates a shared secret using hybrid encryption
    ///
    /// # Arguments
    ///
    /// * `public_key` - The recipient's hybrid public key
    ///
    /// # Returns
    ///
    /// A tuple of (shared_secret, ciphertext) where the shared secret is derived
    /// from both classical and post-quantum shared secrets
    ///
    /// # Errors
    ///
    /// Returns an error if encapsulation fails for either algorithm
    pub fn encapsulate(
        &self,
        _public_key: &HybridPublicKey,
    ) -> EncryptionResult<(SharedSecret, HybridCiphertext)> {
        // TODO: Implement actual encapsulation
        // 1. Perform classical KEM (e.g., X25519 ECDH)
        // 2. Perform post-quantum KEM (e.g., Kyber encapsulation)
        // 3. Combine shared secrets using KDF: KDF(ss_classical || ss_pq)
        Err(EncryptionError::UnsupportedAlgorithm(
            "Hybrid encapsulation not yet implemented".to_string(),
        ))
    }

    /// Decapsulates a shared secret using hybrid encryption
    ///
    /// # Arguments
    ///
    /// * `private_key` - The recipient's hybrid private key
    /// * `ciphertext` - The hybrid ciphertext received from the sender
    ///
    /// # Returns
    ///
    /// The shared secret derived from both classical and post-quantum operations
    ///
    /// # Errors
    ///
    /// Returns an error if decapsulation fails for either algorithm
    pub fn decapsulate(
        &self,
        _private_key: &HybridPrivateKey,
        _ciphertext: &HybridCiphertext,
    ) -> EncryptionResult<SharedSecret> {
        // TODO: Implement actual decapsulation
        // 1. Perform classical KEM decapsulation
        // 2. Perform post-quantum KEM decapsulation
        // 3. Combine shared secrets using KDF: KDF(ss_classical || ss_pq)
        Err(EncryptionError::UnsupportedAlgorithm(
            "Hybrid decapsulation not yet implemented".to_string(),
        ))
    }
}

/// Classical cryptographic algorithms for hybrid encryption
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ClassicalAlgorithm {
    /// X25519 Elliptic Curve Diffie-Hellman
    ///
    /// - **Key Size**: 32 bytes
    /// - **Security**: ~128 bits (pre-quantum)
    /// - **Performance**: Very fast
    /// - **Recommended**: Yes (for hybrid encryption)
    X25519,

    /// P-256 (secp256r1) Elliptic Curve Diffie-Hellman
    ///
    /// - **Key Size**: 32 bytes
    /// - **Security**: ~128 bits (pre-quantum)
    /// - **Performance**: Fast
    /// - **Recommended**: For compatibility with existing systems
    P256,

    /// RSA-2048 Key Encapsulation
    ///
    /// - **Key Size**: 256 bytes
    /// - **Security**: ~112 bits (pre-quantum)
    /// - **Performance**: Slow
    /// - **Recommended**: No (use ECC instead)
    RSA2048,
}

impl fmt::Display for ClassicalAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X25519 => write!(f, "X25519"),
            Self::P256 => write!(f, "P-256"),
            Self::RSA2048 => write!(f, "RSA-2048"),
        }
    }
}

/// Hybrid public key containing both classical and post-quantum keys
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    classical_key: Vec<u8>,
    pq_key: PublicKey,
}

impl HybridPublicKey {
    /// Creates a new hybrid public key
    #[must_use]
    pub fn new(classical_key: Vec<u8>, pq_key: PublicKey) -> Self {
        Self {
            classical_key,
            pq_key,
        }
    }

    /// Returns a reference to the classical key bytes
    #[must_use]
    pub fn classical_key(&self) -> &[u8] {
        &self.classical_key
    }

    /// Returns a reference to the post-quantum key
    #[must_use]
    pub const fn pq_key(&self) -> &PublicKey {
        &self.pq_key
    }
}

impl fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPublicKey")
            .field("classical_size", &self.classical_key.len())
            .field("pq_key", &self.pq_key)
            .finish()
    }
}

/// Hybrid private key containing both classical and post-quantum keys
pub struct HybridPrivateKey {
    classical_key: Vec<u8>,
    pq_key: PrivateKey,
}

impl HybridPrivateKey {
    /// Creates a new hybrid private key
    #[must_use]
    pub fn new(classical_key: Vec<u8>, pq_key: PrivateKey) -> Self {
        Self {
            classical_key,
            pq_key,
        }
    }

    /// Returns a reference to the classical key bytes
    #[must_use]
    pub fn classical_key(&self) -> &[u8] {
        &self.classical_key
    }

    /// Returns a reference to the post-quantum key
    #[must_use]
    pub const fn pq_key(&self) -> &PrivateKey {
        &self.pq_key
    }
}

impl Drop for HybridPrivateKey {
    fn drop(&mut self) {
        // Zeroize classical key material
        for byte in &mut self.classical_key {
            *byte = 0;
        }
        // PQ key is zeroized by its own Drop implementation
    }
}

impl fmt::Debug for HybridPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPrivateKey")
            .field("classical_size", &self.classical_key.len())
            .field("pq_key", &self.pq_key)
            .finish()
    }
}

/// Hybrid ciphertext containing both classical and post-quantum ciphertexts
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridCiphertext {
    classical_ciphertext: Vec<u8>,
    pq_ciphertext: Ciphertext,
}

impl HybridCiphertext {
    /// Creates a new hybrid ciphertext
    #[must_use]
    pub fn new(classical_ciphertext: Vec<u8>, pq_ciphertext: Ciphertext) -> Self {
        Self {
            classical_ciphertext,
            pq_ciphertext,
        }
    }

    /// Returns a reference to the classical ciphertext bytes
    #[must_use]
    pub fn classical_ciphertext(&self) -> &[u8] {
        &self.classical_ciphertext
    }

    /// Returns a reference to the post-quantum ciphertext
    #[must_use]
    pub const fn pq_ciphertext(&self) -> &Ciphertext {
        &self.pq_ciphertext
    }

    /// Returns the total size of the hybrid ciphertext
    #[must_use]
    pub fn total_size(&self) -> usize {
        self.classical_ciphertext.len() + self.pq_ciphertext.len()
    }
}

impl fmt::Debug for HybridCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridCiphertext")
            .field("classical_size", &self.classical_ciphertext.len())
            .field("pq_ciphertext", &self.pq_ciphertext)
            .field("total_size", &self.total_size())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_algorithm_properties() {
        // Test Kyber algorithms
        assert_eq!(PostQuantumAlgorithm::Kyber512.security_level(), 1);
        assert_eq!(PostQuantumAlgorithm::Kyber768.security_level(), 3);
        assert_eq!(PostQuantumAlgorithm::Kyber1024.security_level(), 5);

        assert!(PostQuantumAlgorithm::Kyber512.is_kem());
        assert!(PostQuantumAlgorithm::Kyber768.is_kem());
        assert!(PostQuantumAlgorithm::Kyber1024.is_kem());

        assert!(!PostQuantumAlgorithm::Kyber512.is_signature());

        // Test Dilithium algorithms
        assert_eq!(PostQuantumAlgorithm::Dilithium2.security_level(), 2);
        assert_eq!(PostQuantumAlgorithm::Dilithium3.security_level(), 3);
        assert_eq!(PostQuantumAlgorithm::Dilithium5.security_level(), 5);

        assert!(PostQuantumAlgorithm::Dilithium2.is_signature());
        assert!(PostQuantumAlgorithm::Dilithium3.is_signature());
        assert!(PostQuantumAlgorithm::Dilithium5.is_signature());

        assert!(!PostQuantumAlgorithm::Dilithium2.is_kem());
    }

    #[test]
    fn test_algorithm_sizes() {
        // Kyber-768 sizes
        assert_eq!(PostQuantumAlgorithm::Kyber768.public_key_size(), 1184);
        assert_eq!(PostQuantumAlgorithm::Kyber768.private_key_size(), 2400);
        assert_eq!(PostQuantumAlgorithm::Kyber768.output_size(), 1088);

        // Dilithium3 sizes
        assert_eq!(PostQuantumAlgorithm::Dilithium3.public_key_size(), 1952);
        assert_eq!(PostQuantumAlgorithm::Dilithium3.private_key_size(), 4000);
        assert_eq!(PostQuantumAlgorithm::Dilithium3.output_size(), 3293);
    }

    #[test]
    fn test_algorithm_display() {
        assert_eq!(PostQuantumAlgorithm::Kyber768.to_string(), "Kyber-768");
        assert_eq!(PostQuantumAlgorithm::Dilithium3.to_string(), "Dilithium3");
    }

    #[test]
    fn test_public_key() {
        let key_bytes = vec![1, 2, 3, 4];
        let public_key = PublicKey::new(PostQuantumAlgorithm::Kyber768, key_bytes.clone());

        assert_eq!(public_key.algorithm(), PostQuantumAlgorithm::Kyber768);
        assert_eq!(public_key.as_bytes(), &key_bytes);
        assert_eq!(public_key.len(), 4);
        assert!(!public_key.is_empty());
    }

    #[test]
    fn test_private_key_zeroization() {
        let key_bytes = vec![1, 2, 3, 4];
        let mut private_key = PrivateKey::new(PostQuantumAlgorithm::Kyber768, key_bytes);

        assert_eq!(private_key.len(), 4);
        assert!(!private_key.is_empty());

        // Drop should zeroize
        drop(private_key);
    }

    #[test]
    fn test_shared_secret_zeroization() {
        let secret_bytes = vec![1, 2, 3, 4];
        let mut shared_secret = SharedSecret::new(secret_bytes);

        assert_eq!(shared_secret.len(), 4);
        assert!(!shared_secret.is_empty());

        // Drop should zeroize
        drop(shared_secret);
    }

    #[test]
    fn test_ciphertext() {
        let ct_bytes = vec![1, 2, 3, 4];
        let ciphertext = Ciphertext::new(PostQuantumAlgorithm::Kyber768, ct_bytes.clone());

        assert_eq!(ciphertext.algorithm(), PostQuantumAlgorithm::Kyber768);
        assert_eq!(ciphertext.as_bytes(), &ct_bytes);
        assert_eq!(ciphertext.len(), 4);
        assert!(!ciphertext.is_empty());
    }

    #[test]
    fn test_hybrid_encryptor_creation() {
        // Valid KEM algorithm
        let result = HybridEncryptor::new(
            ClassicalAlgorithm::X25519,
            PostQuantumAlgorithm::Kyber768,
        );
        assert!(result.is_ok());

        // Invalid: signature algorithm instead of KEM
        let result = HybridEncryptor::new(
            ClassicalAlgorithm::X25519,
            PostQuantumAlgorithm::Dilithium3,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_hybrid_public_key() {
        let classical = vec![1, 2, 3];
        let pq = PublicKey::new(PostQuantumAlgorithm::Kyber768, vec![4, 5, 6]);
        let hybrid = HybridPublicKey::new(classical.clone(), pq.clone());

        assert_eq!(hybrid.classical_key(), &classical);
        assert_eq!(hybrid.pq_key().as_bytes(), pq.as_bytes());
    }

    #[test]
    fn test_hybrid_ciphertext() {
        let classical = vec![1, 2, 3];
        let pq = Ciphertext::new(PostQuantumAlgorithm::Kyber768, vec![4, 5, 6]);
        let hybrid = HybridCiphertext::new(classical.clone(), pq.clone());

        assert_eq!(hybrid.classical_ciphertext(), &classical);
        assert_eq!(hybrid.pq_ciphertext().as_bytes(), pq.as_bytes());
        assert_eq!(hybrid.total_size(), 6);
    }

    #[test]
    fn test_classical_algorithm_display() {
        assert_eq!(ClassicalAlgorithm::X25519.to_string(), "X25519");
        assert_eq!(ClassicalAlgorithm::P256.to_string(), "P-256");
        assert_eq!(ClassicalAlgorithm::RSA2048.to_string(), "RSA-2048");
    }
}