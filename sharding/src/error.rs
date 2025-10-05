//! Error types for the sharding module
//!
//! This module provides comprehensive error handling with detailed error types
//! for different failure scenarios including sharding strategy errors, routing errors,
//! rebalancing errors, cross-shard transaction errors, and metadata management errors.

use thiserror::Error;

// ============================================================================
// Result Type Aliases
// ============================================================================

/// Main result type for sharding operations
pub type Result<T> = std::result::Result<T, ShardingError>;

/// Result type for strategy operations
pub type StrategyResult<T> = std::result::Result<T, StrategyError>;

/// Result type for routing operations
pub type RoutingResult<T> = std::result::Result<T, RoutingError>;

/// Result type for rebalancing operations
pub type RebalancingResult<T> = std::result::Result<T, RebalancingError>;

/// Result type for transaction operations
pub type TransactionResult<T> = std::result::Result<T, TransactionError>;

/// Result type for metadata operations
pub type MetadataResult<T> = std::result::Result<T, MetadataError>;

// ============================================================================
// Main Error Enum
// ============================================================================

/// Main error type for sharding operations
#[derive(Error, Debug)]
pub enum ShardingError {
    /// Sharding strategy errors
    #[error("Strategy error: {0}")]
    Strategy(#[from] StrategyError),

    /// Query routing errors
    #[error("Routing error: {0}")]
    Routing(#[from] RoutingError),

    /// Rebalancing errors
    #[error("Rebalancing error: {0}")]
    Rebalancing(#[from] RebalancingError),

    /// Cross-shard transaction errors
    #[error("Transaction error: {0}")]
    Transaction(#[from] TransactionError),

    /// Metadata management errors
    #[error("Metadata error: {0}")]
    Metadata(#[from] MetadataError),

    /// Configuration validation errors
    #[error("Configuration error: {0}")]
    Configuration(String),

    /// Internal library errors
    #[error("Internal error: {0}")]
    Internal(String),
}

// ============================================================================
// Strategy Error Enum
// ============================================================================

/// Errors related to sharding strategies
#[derive(Error, Debug, Clone)]
pub enum StrategyError {
    /// Invalid shard key provided
    #[error("Invalid shard key '{key}': {reason}")]
    InvalidShardKey {
        /// The invalid shard key
        key: String,
        /// Reason why the key is invalid
        reason: String,
    },

    /// Shard not found
    #[error("Shard not found: {shard_id}")]
    ShardNotFound {
        /// ID of the shard that was not found
        shard_id: String,
    },

    /// Shard already exists
    #[error("Shard already exists: {shard_id}")]
    ShardAlreadyExists {
        /// ID of the shard that already exists
        shard_id: String,
    },

    /// Invalid shard count
    #[error("Invalid shard count: current={current}, requested={requested}")]
    InvalidShardCount {
        /// Current number of shards
        current: usize,
        /// Requested number of shards
        requested: usize,
    },

    /// Range overlap detected
    #[error("Range overlap detected: {description}")]
    RangeOverlap {
        /// Description of the overlap
        description: String,
    },

    /// Invalid range definition
    #[error("Invalid range definition: {reason}")]
    InvalidRange {
        /// Reason why the range is invalid
        reason: String,
    },

    /// Hash function error
    #[error("Hash function error: {0}")]
    HashFunctionError(String),

    /// Strategy not initialized
    #[error("Strategy not initialized")]
    NotInitialized,
}

// ============================================================================
// Routing Error Enum
// ============================================================================

/// Errors related to query routing
#[derive(Error, Debug, Clone)]
pub enum RoutingError {
    /// Query parsing failed
    #[error("Query parsing failed for '{query}': {reason}")]
    QueryParsingFailed {
        /// The query that failed to parse
        query: String,
        /// Reason for the parsing failure
        reason: String,
    },

    /// No shard key found in query
    #[error("No shard key found in query: {query}")]
    NoShardKeyFound {
        /// The query missing a shard key
        query: String,
    },

    /// Multiple shard keys found in query
    #[error("Multiple shard keys found in query: {keys:?}")]
    MultipleShardKeysFound {
        /// The shard keys that were found
        keys: Vec<String>,
    },

    /// Shard unavailable
    #[error("Shard unavailable: {shard_id}")]
    ShardUnavailable {
        /// ID of the unavailable shard
        shard_id: String,
    },

    /// Cross-shard join not supported
    #[error("Cross-shard join not supported for query: {query}")]
    CrossShardJoinNotSupported {
        /// The query with unsupported cross-shard join
        query: String,
    },

    /// Query execution failed
    #[error("Query execution failed on shard {shard_id}: {reason}")]
    QueryExecutionFailed {
        /// ID of the shard where execution failed
        shard_id: String,
        /// Reason for the failure
        reason: String,
    },

    /// Result aggregation failed
    #[error("Result aggregation failed: {0}")]
    AggregationFailed(String),

    /// Routing plan creation failed
    #[error("Routing plan creation failed: {0}")]
    PlanCreationFailed(String),

    /// All shards unavailable
    #[error("All shards unavailable")]
    AllShardsUnavailable,
}

// ============================================================================
// Rebalancing Error Enum
// ============================================================================

/// Errors related to shard rebalancing
#[derive(Error, Debug, Clone)]
pub enum RebalancingError {
    /// Rebalance operation already in progress
    #[error("Rebalance operation already in progress")]
    RebalanceInProgress,

    /// Migration failed
    #[error("Migration failed for '{migration}': {reason}")]
    MigrationFailed {
        /// Description of the migration
        migration: String,
        /// Reason for the failure
        reason: String,
    },

    /// Data loss detected
    #[error("Data loss detected for keys: {keys:?}")]
    DataLoss {
        /// Keys that were lost
        keys: Vec<String>,
    },

    /// Inconsistent state detected
    #[error("Inconsistent state: {description}")]
    InconsistentState {
        /// Description of the inconsistency
        description: String,
    },

    /// Rebalance plan creation failed
    #[error("Rebalance plan creation failed: {0}")]
    PlanCreationFailed(String),

    /// Rebalance verification failed
    #[error("Rebalance verification failed: {0}")]
    VerificationFailed(String),

    /// Rebalance timeout
    #[error("Rebalance operation timed out")]
    RebalanceTimeout,

    /// Rebalance cancelled
    #[error("Rebalance operation cancelled")]
    RebalanceCancelled,

    /// Source shard unavailable
    #[error("Source shard unavailable: {shard_id}")]
    SourceShardUnavailable {
        /// ID of the unavailable source shard
        shard_id: String,
    },

    /// Target shard unavailable
    #[error("Target shard unavailable: {shard_id}")]
    TargetShardUnavailable {
        /// ID of the unavailable target shard
        shard_id: String,
    },
}

// ============================================================================
// Transaction Error Enum
// ============================================================================

/// Errors related to cross-shard transactions
#[derive(Error, Debug, Clone)]
pub enum TransactionError {
    /// Transaction coordinator unavailable
    #[error("Transaction coordinator unavailable")]
    CoordinatorUnavailable,

    /// Participant failed
    #[error("Participant failed: {shard_id}")]
    ParticipantFailed {
        /// ID of the failed participant shard
        shard_id: String,
    },

    /// Prepare phase timeout
    #[error("Prepare phase timeout for shard: {shard_id}")]
    PrepareTimeout {
        /// ID of the shard that timed out
        shard_id: String,
    },

    /// Commit failed
    #[error("Commit failed for shard: {shard_id}")]
    CommitFailed {
        /// ID of the shard where commit failed
        shard_id: String,
    },

    /// Distributed deadlock detected
    #[error("Distributed deadlock detected")]
    DistributedDeadlock,

    /// Transaction already committed
    #[error("Transaction already committed: {tx_id}")]
    AlreadyCommitted {
        /// Transaction ID
        tx_id: String,
    },

    /// Transaction already aborted
    #[error("Transaction already aborted: {tx_id}")]
    AlreadyAborted {
        /// Transaction ID
        tx_id: String,
    },

    /// Transaction not found
    #[error("Transaction not found: {tx_id}")]
    TransactionNotFound {
        /// Transaction ID
        tx_id: String,
    },

    /// Abort phase failed
    #[error("Abort phase failed for shard: {shard_id}")]
    AbortFailed {
        /// ID of the shard where abort failed
        shard_id: String,
    },

    /// Two-phase commit protocol violation
    #[error("Two-phase commit protocol violation: {0}")]
    ProtocolViolation(String),

    /// Transaction log error
    #[error("Transaction log error: {0}")]
    LogError(String),

    /// Participant vote mismatch
    #[error("Participant vote mismatch")]
    VoteMismatch,
}

// ============================================================================
// Metadata Error Enum
// ============================================================================

/// Errors related to metadata management
#[derive(Error, Debug, Clone)]
pub enum MetadataError {
    /// Metadata store unavailable
    #[error("Metadata store unavailable")]
    MetadataStoreUnavailable,

    /// Stale metadata detected
    #[error("Stale metadata detected: version {version}")]
    StaleMetadata {
        /// Version of the stale metadata
        version: u64,
    },

    /// Conflicting update detected
    #[error("Conflicting update detected")]
    ConflictingUpdate,

    /// Topology changed
    #[error("Topology changed")]
    TopologyChanged,

    /// Metadata not found
    #[error("Metadata not found for key: {key}")]
    MetadataNotFound {
        /// Key for which metadata was not found
        key: String,
    },

    /// Metadata serialization failed
    #[error("Metadata serialization failed: {0}")]
    SerializationFailed(String),

    /// Metadata deserialization failed
    #[error("Metadata deserialization failed: {0}")]
    DeserializationFailed(String),

    /// Health check failed
    #[error("Health check failed for shard: {shard_id}")]
    HealthCheckFailed {
        /// ID of the shard that failed health check
        shard_id: String,
    },

    /// Version conflict
    #[error("Version conflict: expected {expected}, got {actual}")]
    VersionConflict {
        /// Expected version
        expected: u64,
        /// Actual version
        actual: u64,
    },

    /// Cache error
    #[error("Cache error: {0}")]
    CacheError(String),
}

// ============================================================================
// Error Conversion Implementations
// ============================================================================

/// Convert sqlparser errors to ShardingError
#[cfg(feature = "sqlparser")]
impl From<sqlparser::parser::ParserError> for ShardingError {
    fn from(err: sqlparser::parser::ParserError) -> Self {
        ShardingError::Routing(RoutingError::QueryParsingFailed {
            query: String::new(),
            reason: err.to_string(),
        })
    }
}

/// Convert I/O errors to ShardingError
impl From<std::io::Error> for ShardingError {
    fn from(err: std::io::Error) -> Self {
        ShardingError::Internal(format!("I/O error: {}", err))
    }
}

/// Convert serde_json errors to ShardingError
impl From<serde_json::Error> for ShardingError {
    fn from(err: serde_json::Error) -> Self {
        ShardingError::Metadata(MetadataError::SerializationFailed(err.to_string()))
    }
}

/// Convert URL parsing errors to ShardingError
impl From<url::ParseError> for ShardingError {
    fn from(err: url::ParseError) -> Self {
        ShardingError::Configuration(format!("Invalid URL: {}", err))
    }
}

// ============================================================================
// Helper Methods
// ============================================================================

impl ShardingError {
    /// Determine if the error is retryable
    ///
    /// Returns `true` if the operation that caused this error can be safely retried.
    pub fn is_retryable(&self) -> bool {
        match self {
            ShardingError::Strategy(err) => err.is_retryable(),
            ShardingError::Routing(err) => err.is_retryable(),
            ShardingError::Rebalancing(err) => err.is_retryable(),
            ShardingError::Transaction(err) => err.is_retryable(),
            ShardingError::Metadata(err) => err.is_retryable(),
            ShardingError::Configuration(_) => false,
            ShardingError::Internal(_) => false,
        }
    }

    /// Check if this is a shard-related error
    pub fn is_shard_error(&self) -> bool {
        matches!(
            self,
            ShardingError::Strategy(StrategyError::ShardNotFound { .. })
                | ShardingError::Strategy(StrategyError::ShardAlreadyExists { .. })
                | ShardingError::Routing(RoutingError::ShardUnavailable { .. })
        )
    }

    /// Check if this is a rebalancing-related error
    pub fn is_rebalancing_error(&self) -> bool {
        matches!(self, ShardingError::Rebalancing(_))
    }

    /// Check if transaction rollback is required
    pub fn requires_rollback(&self) -> bool {
        match self {
            ShardingError::Transaction(err) => err.requires_rollback(),
            ShardingError::Routing(RoutingError::QueryExecutionFailed { .. }) => true,
            _ => false,
        }
    }

    /// Check if this is a strategy-related error
    pub fn is_strategy_error(&self) -> bool {
        matches!(self, ShardingError::Strategy(_))
    }

    /// Check if this is a routing-related error
    pub fn is_routing_error(&self) -> bool {
        matches!(self, ShardingError::Routing(_))
    }

    /// Check if this is a transaction-related error
    pub fn is_transaction_error(&self) -> bool {
        matches!(self, ShardingError::Transaction(_))
    }

    /// Check if this is a metadata-related error
    pub fn is_metadata_error(&self) -> bool {
        matches!(self, ShardingError::Metadata(_))
    }
}

impl StrategyError {
    /// Determine if the strategy error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            StrategyError::NotInitialized => true,
            StrategyError::HashFunctionError(_) => false,
            _ => false,
        }
    }

    /// Check if this is a shard-related error
    pub fn is_shard_error(&self) -> bool {
        matches!(
            self,
            StrategyError::ShardNotFound { .. } | StrategyError::ShardAlreadyExists { .. }
        )
    }
}

impl RoutingError {
    /// Determine if the routing error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            RoutingError::ShardUnavailable { .. } => true,
            RoutingError::QueryExecutionFailed { .. } => true,
            RoutingError::AllShardsUnavailable => true,
            RoutingError::AggregationFailed(_) => false,
            RoutingError::QueryParsingFailed { .. } => false,
            RoutingError::NoShardKeyFound { .. } => false,
            RoutingError::MultipleShardKeysFound { .. } => false,
            RoutingError::CrossShardJoinNotSupported { .. } => false,
            RoutingError::PlanCreationFailed(_) => false,
        }
    }

    /// Check if this is a shard availability error
    pub fn is_availability_error(&self) -> bool {
        matches!(
            self,
            RoutingError::ShardUnavailable { .. } | RoutingError::AllShardsUnavailable
        )
    }
}

impl RebalancingError {
    /// Determine if the rebalancing error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            RebalancingError::RebalanceInProgress => true,
            RebalancingError::RebalanceTimeout => true,
            RebalancingError::SourceShardUnavailable { .. } => true,
            RebalancingError::TargetShardUnavailable { .. } => true,
            RebalancingError::MigrationFailed { .. } => true,
            RebalancingError::DataLoss { .. } => false,
            RebalancingError::InconsistentState { .. } => false,
            RebalancingError::PlanCreationFailed(_) => false,
            RebalancingError::VerificationFailed(_) => false,
            RebalancingError::RebalanceCancelled => false,
        }
    }

    /// Check if this is a critical error requiring immediate attention
    pub fn is_critical(&self) -> bool {
        matches!(
            self,
            RebalancingError::DataLoss { .. } | RebalancingError::InconsistentState { .. }
        )
    }
}

impl TransactionError {
    /// Determine if the transaction error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            TransactionError::DistributedDeadlock => true,
            TransactionError::PrepareTimeout { .. } => true,
            TransactionError::ParticipantFailed { .. } => true,
            TransactionError::CoordinatorUnavailable => true,
            TransactionError::CommitFailed { .. } => false,
            TransactionError::AlreadyCommitted { .. } => false,
            TransactionError::AlreadyAborted { .. } => false,
            TransactionError::TransactionNotFound { .. } => false,
            TransactionError::AbortFailed { .. } => false,
            TransactionError::ProtocolViolation(_) => false,
            TransactionError::LogError(_) => false,
            TransactionError::VoteMismatch => false,
        }
    }

    /// Check if transaction rollback is required
    pub fn requires_rollback(&self) -> bool {
        match self {
            TransactionError::DistributedDeadlock => true,
            TransactionError::PrepareTimeout { .. } => true,
            TransactionError::ParticipantFailed { .. } => true,
            TransactionError::CommitFailed { .. } => true,
            TransactionError::VoteMismatch => true,
            TransactionError::AlreadyCommitted { .. } => false,
            TransactionError::AlreadyAborted { .. } => false,
            TransactionError::TransactionNotFound { .. } => false,
            TransactionError::CoordinatorUnavailable => true,
            TransactionError::AbortFailed { .. } => false,
            TransactionError::ProtocolViolation(_) => true,
            TransactionError::LogError(_) => false,
        }
    }

    /// Check if this is a coordinator-related error
    pub fn is_coordinator_error(&self) -> bool {
        matches!(self, TransactionError::CoordinatorUnavailable)
    }

    /// Check if this is a participant-related error
    pub fn is_participant_error(&self) -> bool {
        matches!(
            self,
            TransactionError::ParticipantFailed { .. }
                | TransactionError::PrepareTimeout { .. }
                | TransactionError::CommitFailed { .. }
                | TransactionError::AbortFailed { .. }
        )
    }
}

impl MetadataError {
    /// Determine if the metadata error is retryable
    pub fn is_retryable(&self) -> bool {
        match self {
            MetadataError::MetadataStoreUnavailable => true,
            MetadataError::StaleMetadata { .. } => true,
            MetadataError::ConflictingUpdate => true,
            MetadataError::TopologyChanged => true,
            MetadataError::HealthCheckFailed { .. } => true,
            MetadataError::VersionConflict { .. } => true,
            MetadataError::CacheError(_) => true,
            MetadataError::MetadataNotFound { .. } => false,
            MetadataError::SerializationFailed(_) => false,
            MetadataError::DeserializationFailed(_) => false,
        }
    }

    /// Check if this is a consistency-related error
    pub fn is_consistency_error(&self) -> bool {
        matches!(
            self,
            MetadataError::StaleMetadata { .. }
                | MetadataError::ConflictingUpdate
                | MetadataError::VersionConflict { .. }
        )
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = ShardingError::Configuration("Invalid shard count".to_string());
        assert_eq!(
            err.to_string(),
            "Configuration error: Invalid shard count"
        );

        let err = StrategyError::ShardNotFound {
            shard_id: "shard-1".to_string(),
        };
        assert_eq!(err.to_string(), "Shard not found: shard-1");

        let err = RoutingError::ShardUnavailable {
            shard_id: "shard-2".to_string(),
        };
        assert_eq!(err.to_string(), "Shard unavailable: shard-2");

        let err = TransactionError::DistributedDeadlock;
        assert_eq!(err.to_string(), "Distributed deadlock detected");
    }

    #[test]
    fn test_is_retryable() {
        let err = ShardingError::Transaction(TransactionError::DistributedDeadlock);
        assert!(err.is_retryable());

        let err = ShardingError::Routing(RoutingError::ShardUnavailable {
            shard_id: "shard-1".to_string(),
        });
        assert!(err.is_retryable());

        let err = ShardingError::Configuration("Invalid config".to_string());
        assert!(!err.is_retryable());

        let err = ShardingError::Rebalancing(RebalancingError::DataLoss {
            keys: vec!["key1".to_string()],
        });
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_is_shard_error() {
        let err = ShardingError::Strategy(StrategyError::ShardNotFound {
            shard_id: "shard-1".to_string(),
        });
        assert!(err.is_shard_error());

        let err = ShardingError::Routing(RoutingError::ShardUnavailable {
            shard_id: "shard-1".to_string(),
        });
        assert!(err.is_shard_error());

        let err = ShardingError::Configuration("Invalid config".to_string());
        assert!(!err.is_shard_error());
    }

    #[test]
    fn test_is_rebalancing_error() {
        let err = ShardingError::Rebalancing(RebalancingError::RebalanceInProgress);
        assert!(err.is_rebalancing_error());

        let err = ShardingError::Strategy(StrategyError::ShardNotFound {
            shard_id: "shard-1".to_string(),
        });
        assert!(!err.is_rebalancing_error());
    }

    #[test]
    fn test_requires_rollback() {
        let err = ShardingError::Transaction(TransactionError::DistributedDeadlock);
        assert!(err.requires_rollback());

        let err = ShardingError::Transaction(TransactionError::ParticipantFailed {
            shard_id: "shard-1".to_string(),
        });
        assert!(err.requires_rollback());

        let err = ShardingError::Transaction(TransactionError::AlreadyCommitted {
            tx_id: "tx-1".to_string(),
        });
        assert!(!err.requires_rollback());
    }

    #[test]
    fn test_strategy_error_retryable() {
        let err = StrategyError::NotInitialized;
        assert!(err.is_retryable());

        let err = StrategyError::InvalidShardKey {
            key: "invalid".to_string(),
            reason: "bad format".to_string(),
        };
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_routing_error_retryable() {
        let err = RoutingError::ShardUnavailable {
            shard_id: "shard-1".to_string(),
        };
        assert!(err.is_retryable());

        let err = RoutingError::QueryParsingFailed {
            query: "SELECT *".to_string(),
            reason: "syntax error".to_string(),
        };
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_rebalancing_error_critical() {
        let err = RebalancingError::DataLoss {
            keys: vec!["key1".to_string()],
        };
        assert!(err.is_critical());

        let err = RebalancingError::InconsistentState {
            description: "state mismatch".to_string(),
        };
        assert!(err.is_critical());

        let err = RebalancingError::RebalanceInProgress;
        assert!(!err.is_critical());
    }

    #[test]
    fn test_transaction_error_retryable() {
        let err = TransactionError::DistributedDeadlock;
        assert!(err.is_retryable());

        let err = TransactionError::PrepareTimeout {
            shard_id: "shard-1".to_string(),
        };
        assert!(err.is_retryable());

        let err = TransactionError::AlreadyCommitted {
            tx_id: "tx-1".to_string(),
        };
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_transaction_error_requires_rollback() {
        let err = TransactionError::DistributedDeadlock;
        assert!(err.requires_rollback());

        let err = TransactionError::CommitFailed {
            shard_id: "shard-1".to_string(),
        };
        assert!(err.requires_rollback());

        let err = TransactionError::AlreadyAborted {
            tx_id: "tx-1".to_string(),
        };
        assert!(!err.requires_rollback());
    }

    #[test]
    fn test_metadata_error_retryable() {
        let err = MetadataError::MetadataStoreUnavailable;
        assert!(err.is_retryable());

        let err = MetadataError::StaleMetadata { version: 1 };
        assert!(err.is_retryable());

        let err = MetadataError::SerializationFailed("error".to_string());
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_metadata_error_consistency() {
        let err = MetadataError::StaleMetadata { version: 1 };
        assert!(err.is_consistency_error());

        let err = MetadataError::ConflictingUpdate;
        assert!(err.is_consistency_error());

        let err = MetadataError::MetadataStoreUnavailable;
        assert!(!err.is_consistency_error());
    }

    #[test]
    fn test_error_categorization() {
        let err = ShardingError::Strategy(StrategyError::ShardNotFound {
            shard_id: "shard-1".to_string(),
        });
        assert!(err.is_strategy_error());
        assert!(!err.is_routing_error());
        assert!(!err.is_transaction_error());

        let err = ShardingError::Routing(RoutingError::QueryParsingFailed {
            query: "SELECT *".to_string(),
            reason: "error".to_string(),
        });
        assert!(!err.is_strategy_error());
        assert!(err.is_routing_error());
        assert!(!err.is_transaction_error());
    }

    #[test]
    fn test_io_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let sharding_err: ShardingError = io_err.into();
        assert!(matches!(sharding_err, ShardingError::Internal(_)));
    }

    #[test]
    fn test_serde_error_conversion() {
        let json_err = serde_json::from_str::<i32>("not a number").unwrap_err();
        let sharding_err: ShardingError = json_err.into();
        assert!(matches!(
            sharding_err,
            ShardingError::Metadata(MetadataError::SerializationFailed(_))
        ));
    }

    #[test]
    fn test_routing_error_availability() {
        let err = RoutingError::ShardUnavailable {
            shard_id: "shard-1".to_string(),
        };
        assert!(err.is_availability_error());

        let err = RoutingError::AllShardsUnavailable;
        assert!(err.is_availability_error());

        let err = RoutingError::QueryParsingFailed {
            query: "SELECT *".to_string(),
            reason: "error".to_string(),
        };
        assert!(!err.is_availability_error());
    }

    #[test]
    fn test_transaction_error_coordinator() {
        let err = TransactionError::CoordinatorUnavailable;
        assert!(err.is_coordinator_error());
        assert!(!err.is_participant_error());

        let err = TransactionError::ParticipantFailed {
            shard_id: "shard-1".to_string(),
        };
        assert!(!err.is_coordinator_error());
        assert!(err.is_participant_error());
    }

    #[test]
    fn test_strategy_error_shard() {
        let err = StrategyError::ShardNotFound {
            shard_id: "shard-1".to_string(),
        };
        assert!(err.is_shard_error());

        let err = StrategyError::InvalidShardKey {
            key: "key".to_string(),
            reason: "invalid".to_string(),
        };
        assert!(!err.is_shard_error());
    }

    #[test]
    fn test_clone_errors() {
        let err = StrategyError::ShardNotFound {
            shard_id: "shard-1".to_string(),
        };
        let cloned = err.clone();
        assert_eq!(err.to_string(), cloned.to_string());

        let err = RoutingError::ShardUnavailable {
            shard_id: "shard-1".to_string(),
        };
        let cloned = err.clone();
        assert_eq!(err.to_string(), cloned.to_string());
    }
}