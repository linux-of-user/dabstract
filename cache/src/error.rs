//! Error types for cache operations
//!
//! This module provides comprehensive error handling with detailed error types
//! for different failure scenarios including memory cache errors, Redis cache errors,
//! distributed cache errors, and serialization errors.

use thiserror::Error;

// ============================================================================
// Result Type Aliases
// ============================================================================

/// Main result type for cache operations
pub type Result<T> = std::result::Result<T, CacheError>;

/// Result type for memory cache operations
pub type MemoryResult<T> = std::result::Result<T, MemoryError>;

/// Result type for Redis cache operations
pub type RedisResult<T> = std::result::Result<T, RedisError>;

/// Result type for distributed cache operations
pub type DistributedResult<T> = std::result::Result<T, DistributedError>;

// ============================================================================
// Main Error Enum
// ============================================================================

/// Main error type for cache operations
#[derive(Error, Debug)]
pub enum CacheError {
    /// In-memory cache errors
    #[error("Memory cache error: {0}")]
    Memory(#[from] MemoryError),

    /// Redis cache errors
    #[error("Redis cache error: {0}")]
    Redis(#[from] RedisError),

    /// Distributed cache errors
    #[error("Distributed cache error: {0}")]
    Distributed(#[from] DistributedError),

    /// Serialization/deserialization errors
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// Configuration validation errors
    #[error("Configuration error: {0}")]
    Configuration(String),

    /// Cache invalidation errors
    #[error("Invalidation error: {0}")]
    Invalidation(String),

    /// Compression/decompression errors
    #[error("Compression error: {0}")]
    Compression(String),

    /// Internal library errors
    #[error("Internal error: {0}")]
    Internal(String),
}

// ============================================================================
// Memory Error Enum
// ============================================================================

/// Errors related to in-memory cache operations
#[derive(Error, Debug)]
pub enum MemoryError {
    /// Cache capacity exceeded
    #[error("Capacity exceeded: current={current}, max={max}")]
    CapacityExceeded {
        /// Current cache size
        current: usize,
        /// Maximum allowed size
        max: usize,
    },

    /// Entry size exceeds maximum allowed
    #[error("Entry too large: size={size}, max={max}")]
    EntryTooLarge {
        /// Size of the entry
        size: usize,
        /// Maximum allowed entry size
        max: usize,
    },

    /// Cache eviction failed
    #[error("Eviction failed: {0}")]
    EvictionFailed(String),

    /// Entry not found in cache
    #[error("Entry not found: {0}")]
    EntryNotFound(String),

    /// Lock acquisition failed
    #[error("Lock acquisition failed: {0}")]
    LockFailed(String),
}

// ============================================================================
// Redis Error Enum
// ============================================================================

/// Errors related to Redis cache operations
#[derive(Error, Debug)]
pub enum RedisError {
    /// Failed to establish Redis connection
    #[error("Connection failed: {message}")]
    ConnectionFailed {
        /// Error message
        message: String,
    },

    /// Redis command execution failed
    #[error("Command '{command}' failed: {message}")]
    CommandFailed {
        /// Redis command that failed
        command: String,
        /// Error message
        message: String,
    },

    /// Redis cluster-related errors
    #[error("Cluster error: {0}")]
    ClusterError(String),

    /// Redis pub/sub errors
    #[error("Pub/Sub error: {0}")]
    PubSubError(String),

    /// Connection pool exhausted
    #[error("Connection pool exhausted")]
    PoolExhausted,

    /// Connection timeout
    #[error("Connection timeout after {timeout_ms}ms")]
    Timeout {
        /// Timeout duration in milliseconds
        timeout_ms: u64,
    },

    /// Authentication failed
    #[error("Authentication failed: {0}")]
    AuthenticationFailed(String),

    /// Invalid Redis URL
    #[error("Invalid Redis URL: {0}")]
    InvalidUrl(String),
}

// ============================================================================
// Distributed Error Enum
// ============================================================================

/// Errors related to distributed cache operations
#[derive(Error, Debug)]
pub enum DistributedError {
    /// Cache node unavailable
    #[error("Node unavailable: {node_id}")]
    NodeUnavailable {
        /// ID of the unavailable node
        node_id: String,
    },

    /// Cache consistency violation
    #[error("Consistency violation: {0}")]
    ConsistencyViolation(String),

    /// Replication failed
    #[error("Replication failed: {0}")]
    ReplicationFailed(String),

    /// Partition error
    #[error("Partition error: {0}")]
    PartitionError(String),

    /// Quorum not reached
    #[error("Quorum not reached: required={required}, available={available}")]
    QuorumNotReached {
        /// Required number of nodes
        required: usize,
        /// Available number of nodes
        available: usize,
    },

    /// Conflict resolution failed
    #[error("Conflict resolution failed: {0}")]
    ConflictResolutionFailed(String),

    /// Gossip protocol error
    #[error("Gossip protocol error: {0}")]
    GossipError(String),

    /// Network partition detected
    #[error("Network partition detected")]
    NetworkPartition,
}

// ============================================================================
// Error Conversion Implementations
// ============================================================================

/// Convert redis crate errors to RedisError
#[cfg(feature = "redis")]
impl From<redis::RedisError> for RedisError {
    fn from(err: redis::RedisError) -> Self {
        use redis::ErrorKind;

        match err.kind() {
            ErrorKind::AuthenticationFailed => {
                RedisError::AuthenticationFailed(err.to_string())
            }
            ErrorKind::InvalidClientConfig => RedisError::InvalidUrl(err.to_string()),
            ErrorKind::IoError => RedisError::ConnectionFailed {
                message: err.to_string(),
            },
            ErrorKind::ClusterDown => RedisError::ClusterError(err.to_string()),
            ErrorKind::ReadOnly => RedisError::CommandFailed {
                command: "unknown".to_string(),
                message: err.to_string(),
            },
            _ => RedisError::CommandFailed {
                command: "unknown".to_string(),
                message: err.to_string(),
            },
        }
    }
}

/// Convert redis errors to CacheError
#[cfg(feature = "redis")]
impl From<redis::RedisError> for CacheError {
    fn from(err: redis::RedisError) -> Self {
        CacheError::Redis(RedisError::from(err))
    }
}

/// Convert serde_json errors to CacheError
impl From<serde_json::Error> for CacheError {
    fn from(err: serde_json::Error) -> Self {
        CacheError::Serialization(err.to_string())
    }
}

/// Convert I/O errors to CacheError
impl From<std::io::Error> for CacheError {
    fn from(err: std::io::Error) -> Self {
        CacheError::Internal(format!("I/O error: {}", err))
    }
}

/// Convert bincode errors to CacheError
#[cfg(feature = "bincode")]
impl From<bincode::Error> for CacheError {
    fn from(err: bincode::Error) -> Self {
        CacheError::Serialization(err.to_string())
    }
}

/// Convert LZ4 compression errors to CacheError
#[cfg(feature = "lz4")]
impl From<lz4_flex::block::CompressError> for CacheError {
    fn from(err: lz4_flex::block::CompressError) -> Self {
        CacheError::Compression(format!("LZ4 compression error: {}", err))
    }
}

/// Convert LZ4 decompression errors to CacheError
#[cfg(feature = "lz4")]
impl From<lz4_flex::block::DecompressError> for CacheError {
    fn from(err: lz4_flex::block::DecompressError) -> Self {
        CacheError::Compression(format!("LZ4 decompression error: {}", err))
    }
}

// ============================================================================
// Helper Methods
// ============================================================================

impl CacheError {
    /// Determine if the error is retryable
    ///
    /// Returns `true` if the operation that caused this error can be safely retried.
    pub fn is_retryable(&self) -> bool {
        match self {
            CacheError::Memory(mem_err) => mem_err.is_retryable(),
            CacheError::Redis(redis_err) => redis_err.is_retryable(),
            CacheError::Distributed(dist_err) => dist_err.is_retryable(),
            CacheError::Serialization(_) => false,
            CacheError::Configuration(_) => false,
            CacheError::Invalidation(_) => true,
            CacheError::Compression(_) => false,
            CacheError::Internal(_) => false,
        }
    }

    /// Check if this is a capacity-related error
    pub fn is_capacity_error(&self) -> bool {
        match self {
            CacheError::Memory(MemoryError::CapacityExceeded { .. }) => true,
            CacheError::Memory(MemoryError::EntryTooLarge { .. }) => true,
            CacheError::Redis(RedisError::PoolExhausted) => true,
            _ => false,
        }
    }

    /// Check if this is a connection-related error
    pub fn is_connection_error(&self) -> bool {
        match self {
            CacheError::Redis(redis_err) => redis_err.is_connection_error(),
            CacheError::Distributed(DistributedError::NodeUnavailable { .. }) => true,
            CacheError::Distributed(DistributedError::NetworkPartition) => true,
            _ => false,
        }
    }

    /// Check if this is a memory cache error
    pub fn is_memory_error(&self) -> bool {
        matches!(self, CacheError::Memory(_))
    }

    /// Check if this is a Redis cache error
    pub fn is_redis_error(&self) -> bool {
        matches!(self, CacheError::Redis(_))
    }

    /// Check if this is a distributed cache error
    pub fn is_distributed_error(&self) -> bool {
        matches!(self, CacheError::Distributed(_))
    }

    /// Check if this is a serialization error
    pub fn is_serialization_error(&self) -> bool {
        matches!(self, CacheError::Serialization(_))
    }

    /// Check if this is a configuration error
    pub fn is_configuration_error(&self) -> bool {
        matches!(self, CacheError::Configuration(_))
    }
}

impl MemoryError {
    /// Determine if the memory error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            MemoryError::CapacityExceeded { .. } => false,
            MemoryError::EntryTooLarge { .. } => false,
            MemoryError::EvictionFailed(_) => true,
            MemoryError::EntryNotFound(_) => false,
            MemoryError::LockFailed(_) => true,
        }
    }

    /// Check if this is a capacity-related error
    pub fn is_capacity_error(&self) -> bool {
        matches!(
            self,
            MemoryError::CapacityExceeded { .. } | MemoryError::EntryTooLarge { .. }
        )
    }
}

impl RedisError {
    /// Determine if the Redis error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            RedisError::ConnectionFailed { .. } => true,
            RedisError::CommandFailed { .. } => false,
            RedisError::ClusterError(_) => true,
            RedisError::PubSubError(_) => true,
            RedisError::PoolExhausted => true,
            RedisError::Timeout { .. } => true,
            RedisError::AuthenticationFailed(_) => false,
            RedisError::InvalidUrl(_) => false,
        }
    }

    /// Check if this is a connection-related error
    pub fn is_connection_error(&self) -> bool {
        matches!(
            self,
            RedisError::ConnectionFailed { .. }
                | RedisError::PoolExhausted
                | RedisError::Timeout { .. }
                | RedisError::AuthenticationFailed(_)
        )
    }

    /// Check if this is a cluster-related error
    pub fn is_cluster_error(&self) -> bool {
        matches!(self, RedisError::ClusterError(_))
    }
}

impl DistributedError {
    /// Determine if the distributed error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            DistributedError::NodeUnavailable { .. } => true,
            DistributedError::ConsistencyViolation(_) => false,
            DistributedError::ReplicationFailed(_) => true,
            DistributedError::PartitionError(_) => true,
            DistributedError::QuorumNotReached { .. } => true,
            DistributedError::ConflictResolutionFailed(_) => false,
            DistributedError::GossipError(_) => true,
            DistributedError::NetworkPartition => true,
        }
    }

    /// Check if this is a consistency-related error
    pub fn is_consistency_error(&self) -> bool {
        matches!(
            self,
            DistributedError::ConsistencyViolation(_)
                | DistributedError::ConflictResolutionFailed(_)
        )
    }

    /// Check if this is a quorum-related error
    pub fn is_quorum_error(&self) -> bool {
        matches!(self, DistributedError::QuorumNotReached { .. })
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_error_display() {
        let err = CacheError::Configuration("Invalid pool size".to_string());
        assert_eq!(err.to_string(), "Configuration error: Invalid pool size");

        let err = CacheError::Serialization("Failed to serialize".to_string());
        assert_eq!(err.to_string(), "Serialization error: Failed to serialize");

        let err = CacheError::Invalidation("Pattern not found".to_string());
        assert_eq!(err.to_string(), "Invalidation error: Pattern not found");
    }

    #[test]
    fn test_memory_error_display() {
        let err = MemoryError::CapacityExceeded {
            current: 1000,
            max: 500,
        };
        assert_eq!(
            err.to_string(),
            "Capacity exceeded: current=1000, max=500"
        );

        let err = MemoryError::EntryTooLarge {
            size: 1024,
            max: 512,
        };
        assert_eq!(err.to_string(), "Entry too large: size=1024, max=512");

        let err = MemoryError::EvictionFailed("No victims found".to_string());
        assert_eq!(err.to_string(), "Eviction failed: No victims found");
    }

    #[test]
    fn test_redis_error_display() {
        let err = RedisError::ConnectionFailed {
            message: "Connection refused".to_string(),
        };
        assert_eq!(err.to_string(), "Connection failed: Connection refused");

        let err = RedisError::CommandFailed {
            command: "GET".to_string(),
            message: "Key not found".to_string(),
        };
        assert_eq!(err.to_string(), "Command 'GET' failed: Key not found");

        let err = RedisError::Timeout { timeout_ms: 5000 };
        assert_eq!(err.to_string(), "Connection timeout after 5000ms");
    }

    #[test]
    fn test_distributed_error_display() {
        let err = DistributedError::NodeUnavailable {
            node_id: "node-1".to_string(),
        };
        assert_eq!(err.to_string(), "Node unavailable: node-1");

        let err = DistributedError::QuorumNotReached {
            required: 3,
            available: 2,
        };
        assert_eq!(
            err.to_string(),
            "Quorum not reached: required=3, available=2"
        );

        let err = DistributedError::ConsistencyViolation("Version mismatch".to_string());
        assert_eq!(err.to_string(), "Consistency violation: Version mismatch");
    }

    #[test]
    fn test_is_retryable() {
        let err = CacheError::Memory(MemoryError::EvictionFailed("test".to_string()));
        assert!(err.is_retryable());

        let err = CacheError::Redis(RedisError::ConnectionFailed {
            message: "test".to_string(),
        });
        assert!(err.is_retryable());

        let err = CacheError::Distributed(DistributedError::NodeUnavailable {
            node_id: "node-1".to_string(),
        });
        assert!(err.is_retryable());

        let err = CacheError::Configuration("Invalid config".to_string());
        assert!(!err.is_retryable());

        let err = CacheError::Serialization("Invalid JSON".to_string());
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_is_capacity_error() {
        let err = CacheError::Memory(MemoryError::CapacityExceeded {
            current: 1000,
            max: 500,
        });
        assert!(err.is_capacity_error());

        let err = CacheError::Memory(MemoryError::EntryTooLarge {
            size: 1024,
            max: 512,
        });
        assert!(err.is_capacity_error());

        let err = CacheError::Redis(RedisError::PoolExhausted);
        assert!(err.is_capacity_error());

        let err = CacheError::Configuration("Invalid config".to_string());
        assert!(!err.is_capacity_error());
    }

    #[test]
    fn test_is_connection_error() {
        let err = CacheError::Redis(RedisError::ConnectionFailed {
            message: "test".to_string(),
        });
        assert!(err.is_connection_error());

        let err = CacheError::Redis(RedisError::PoolExhausted);
        assert!(err.is_connection_error());

        let err = CacheError::Distributed(DistributedError::NodeUnavailable {
            node_id: "node-1".to_string(),
        });
        assert!(err.is_connection_error());

        let err = CacheError::Distributed(DistributedError::NetworkPartition);
        assert!(err.is_connection_error());

        let err = CacheError::Configuration("Invalid config".to_string());
        assert!(!err.is_connection_error());
    }

    #[test]
    fn test_memory_error_is_retryable() {
        let err = MemoryError::EvictionFailed("test".to_string());
        assert!(err.is_retryable());

        let err = MemoryError::LockFailed("test".to_string());
        assert!(err.is_retryable());

        let err = MemoryError::CapacityExceeded {
            current: 1000,
            max: 500,
        };
        assert!(!err.is_retryable());

        let err = MemoryError::EntryNotFound("key".to_string());
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_memory_error_is_capacity_error() {
        let err = MemoryError::CapacityExceeded {
            current: 1000,
            max: 500,
        };
        assert!(err.is_capacity_error());

        let err = MemoryError::EntryTooLarge {
            size: 1024,
            max: 512,
        };
        assert!(err.is_capacity_error());

        let err = MemoryError::EvictionFailed("test".to_string());
        assert!(!err.is_capacity_error());
    }

    #[test]
    fn test_redis_error_is_retryable() {
        let err = RedisError::ConnectionFailed {
            message: "test".to_string(),
        };
        assert!(err.is_retryable());

        let err = RedisError::PoolExhausted;
        assert!(err.is_retryable());

        let err = RedisError::Timeout { timeout_ms: 5000 };
        assert!(err.is_retryable());

        let err = RedisError::AuthenticationFailed("test".to_string());
        assert!(!err.is_retryable());

        let err = RedisError::InvalidUrl("test".to_string());
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_redis_error_is_connection_error() {
        let err = RedisError::ConnectionFailed {
            message: "test".to_string(),
        };
        assert!(err.is_connection_error());

        let err = RedisError::PoolExhausted;
        assert!(err.is_connection_error());

        let err = RedisError::AuthenticationFailed("test".to_string());
        assert!(err.is_connection_error());

        let err = RedisError::ClusterError("test".to_string());
        assert!(!err.is_connection_error());
    }

    #[test]
    fn test_redis_error_is_cluster_error() {
        let err = RedisError::ClusterError("test".to_string());
        assert!(err.is_cluster_error());

        let err = RedisError::ConnectionFailed {
            message: "test".to_string(),
        };
        assert!(!err.is_cluster_error());
    }

    #[test]
    fn test_distributed_error_is_retryable() {
        let err = DistributedError::NodeUnavailable {
            node_id: "node-1".to_string(),
        };
        assert!(err.is_retryable());

        let err = DistributedError::ReplicationFailed("test".to_string());
        assert!(err.is_retryable());

        let err = DistributedError::QuorumNotReached {
            required: 3,
            available: 2,
        };
        assert!(err.is_retryable());

        let err = DistributedError::ConsistencyViolation("test".to_string());
        assert!(!err.is_retryable());

        let err = DistributedError::ConflictResolutionFailed("test".to_string());
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_distributed_error_is_consistency_error() {
        let err = DistributedError::ConsistencyViolation("test".to_string());
        assert!(err.is_consistency_error());

        let err = DistributedError::ConflictResolutionFailed("test".to_string());
        assert!(err.is_consistency_error());

        let err = DistributedError::NodeUnavailable {
            node_id: "node-1".to_string(),
        };
        assert!(!err.is_consistency_error());
    }

    #[test]
    fn test_distributed_error_is_quorum_error() {
        let err = DistributedError::QuorumNotReached {
            required: 3,
            available: 2,
        };
        assert!(err.is_quorum_error());

        let err = DistributedError::NodeUnavailable {
            node_id: "node-1".to_string(),
        };
        assert!(!err.is_quorum_error());
    }

    #[test]
    fn test_error_categorization() {
        let err = CacheError::Memory(MemoryError::CapacityExceeded {
            current: 1000,
            max: 500,
        });
        assert!(err.is_memory_error());
        assert!(!err.is_redis_error());
        assert!(!err.is_distributed_error());

        let err = CacheError::Redis(RedisError::PoolExhausted);
        assert!(!err.is_memory_error());
        assert!(err.is_redis_error());
        assert!(!err.is_distributed_error());

        let err = CacheError::Distributed(DistributedError::NetworkPartition);
        assert!(!err.is_memory_error());
        assert!(!err.is_redis_error());
        assert!(err.is_distributed_error());

        let err = CacheError::Serialization("test".to_string());
        assert!(err.is_serialization_error());

        let err = CacheError::Configuration("test".to_string());
        assert!(err.is_configuration_error());
    }

    #[test]
    fn test_io_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let cache_err: CacheError = io_err.into();
        assert!(matches!(cache_err, CacheError::Internal(_)));
    }

    #[test]
    fn test_serde_error_conversion() {
        let json_err = serde_json::from_str::<i32>("not a number").unwrap_err();
        let cache_err: CacheError = json_err.into();
        assert!(cache_err.is_serialization_error());
    }

    #[test]
    fn test_error_from_memory_error() {
        let mem_err = MemoryError::CapacityExceeded {
            current: 1000,
            max: 500,
        };
        let cache_err: CacheError = mem_err.into();
        assert!(cache_err.is_memory_error());
        assert!(cache_err.is_capacity_error());
    }

    #[test]
    fn test_error_from_redis_error() {
        let redis_err = RedisError::ConnectionFailed {
            message: "test".to_string(),
        };
        let cache_err: CacheError = redis_err.into();
        assert!(cache_err.is_redis_error());
        assert!(cache_err.is_connection_error());
    }

    #[test]
    fn test_error_from_distributed_error() {
        let dist_err = DistributedError::NodeUnavailable {
            node_id: "node-1".to_string(),
        };
        let cache_err: CacheError = dist_err.into();
        assert!(cache_err.is_distributed_error());
        assert!(cache_err.is_connection_error());
    }
}