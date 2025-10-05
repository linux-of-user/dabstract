//! Sharding configuration module
//!
//! This module provides comprehensive configuration structures for all sharding features
//! including strategy selection, rebalancing, cross-shard transactions, and metadata management.
//!
//! # Examples
//!
//! ## Using the builder pattern
//!
//! ```rust
//! use dabstract_sharding::config::{ShardingConfigBuilder, StrategyType, HashFunction};
//!
//! # fn example() -> dabstract_sharding::Result<()> {
//! let config = ShardingConfigBuilder::new()
//!     .enabled(true)
//!     .strategy_type(StrategyType::Hash)
//!     .shard_count(8)
//!     .hash_function(HashFunction::XXHash)
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Using presets
//!
//! ```rust
//! use dabstract_sharding::ShardingConfig;
//!
//! # fn example() -> dabstract_sharding::Result<()> {
//! let config = ShardingConfig::production()
//!     .shard_count(16)
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Loading from environment
//!
//! ```rust,no_run
//! use dabstract_sharding::ShardingConfig;
//!
//! # fn example() -> dabstract_sharding::Result<()> {
//! let config = ShardingConfig::from_env()?;
//! # Ok(())
//! # }
//! ```

use crate::{Result, ShardingError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

// ============================================================================
// Main Sharding Configuration
// ============================================================================

/// Comprehensive sharding configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardingConfig {
    /// Master sharding toggle
    pub enabled: bool,
    
    /// Sharding strategy configuration
    pub strategy: StrategyConfig,
    
    /// Number of shards
    pub shard_count: usize,
    
    /// Rebalancing settings
    pub rebalancing: RebalancingConfig,
    
    /// Cross-shard transaction settings
    pub transaction: TransactionConfig,
    
    /// Metadata management settings
    pub metadata: MetadataConfig,
}

// ============================================================================
// Strategy Configuration
// ============================================================================

/// Sharding strategy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyConfig {
    /// Strategy type
    pub strategy_type: StrategyType,
    
    /// Hash-based sharding configuration
    pub hash_config: Option<HashConfig>,
    
    /// Range-based sharding configuration
    pub range_config: Option<RangeConfig>,
    
    /// Geographic sharding configuration
    pub geo_config: Option<GeoConfig>,
    
    /// Consistent hashing configuration
    pub consistent_hash_config: Option<ConsistentHashConfig>,
    
    /// Composite sharding configuration
    pub composite_config: Option<CompositeConfig>,
}

/// Sharding strategy type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StrategyType {
    /// Hash-based sharding (modulo)
    Hash,
    
    /// Range-based sharding
    Range,
    
    /// Geographic sharding
    Geo,
    
    /// Consistent hashing
    ConsistentHash,
    
    /// Composite sharding (hierarchical)
    Composite,
}

/// Hash-based sharding configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashConfig {
    /// Hash function to use
    pub hash_function: HashFunction,
    
    /// Number of shards
    pub shard_count: usize,
}

/// Hash function
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashFunction {
    /// Murmur3 hash (fast, good distribution)
    Murmur3,
    
    /// XXHash (very fast, excellent distribution)
    XXHash,
    
    /// CityHash (fast for short keys)
    CityHash,
    
    /// FNV hash (simple, fast for small keys)
    FNV,
}

/// Range-based sharding configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RangeConfig {
    /// Range definitions
    pub ranges: Vec<RangeDefinition>,
}

/// Range definition for a shard
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RangeDefinition {
    /// Shard identifier
    pub shard_id: String,
    
    /// Minimum value (inclusive)
    pub min: RangeBound,
    
    /// Maximum value (exclusive)
    pub max: RangeBound,
}

/// Range boundary value
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RangeBound {
    /// Integer boundary
    Integer(i64),
    
    /// String boundary
    String(String),
    
    /// Timestamp boundary (Unix timestamp in seconds)
    Timestamp(i64),
    
    /// Unbounded (infinity)
    Unbounded,
}

/// Geographic sharding configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoConfig {
    /// Region definitions
    pub regions: Vec<RegionDefinition>,
    
    /// Default region for unknown locations
    pub default_region: String,
    
    /// Enable IP-based geolocation
    pub ip_geolocation_enabled: bool,
    
    /// Path to GeoIP database
    pub geoip_database_path: Option<PathBuf>,
}

/// Region definition for geographic sharding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionDefinition {
    /// Region name
    pub name: String,
    
    /// Shard identifier for this region
    pub shard_id: String,
    
    /// Country codes in this region (ISO 3166-1 alpha-2)
    pub countries: Vec<String>,
}

/// Consistent hashing configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsistentHashConfig {
    /// Number of virtual nodes per physical shard
    pub virtual_nodes: usize,
    
    /// Hash function to use
    pub hash_function: HashFunction,
}

/// Composite sharding configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeConfig {
    /// Primary sharding strategy
    pub primary_strategy: Box<StrategyConfig>,
    
    /// Secondary sharding strategy
    pub secondary_strategy: Box<StrategyConfig>,
    
    /// Key delimiter for parsing composite keys
    pub key_delimiter: String,
}

// ============================================================================
// Rebalancing Configuration
// ============================================================================

/// Rebalancing configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebalancingConfig {
    /// Master rebalancing toggle
    pub enabled: bool,
    
    /// Data imbalance threshold (0.0 to 1.0)
    /// Triggers rebalancing when shard size differs by this percentage
    pub data_imbalance_threshold: f64,
    
    /// Query imbalance threshold (0.0 to 1.0)
    /// Triggers rebalancing when query load differs by this percentage
    pub query_imbalance_threshold: f64,
    
    /// Interval between imbalance checks
    pub check_interval: Duration,
    
    /// Maximum migration rate (rows per second)
    pub migration_rate_limit: usize,
    
    /// Minimum delay between migrations
    pub min_migration_delay: Duration,
    
    /// Grace period before cleanup after migration
    pub grace_period: Duration,
    
    /// Enable automatic rebalancing
    pub auto_rebalance: bool,
}

// ============================================================================
// Transaction Configuration
// ============================================================================

/// Cross-shard transaction configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionConfig {
    /// Transaction coordinator type
    pub coordinator_type: CoordinatorType,
    
    /// Transaction timeout
    pub timeout: Duration,
    
    /// Number of retry attempts for failed transactions
    pub retry_attempts: u32,
    
    /// Isolation level
    pub isolation_level: IsolationLevel,
    
    /// Enable deadlock detection
    pub deadlock_detection_enabled: bool,
    
    /// Deadlock detection interval
    pub deadlock_detection_interval: Duration,
    
    /// Coordinator connection string (for external coordinators)
    pub coordinator_connection_string: Option<String>,
}

/// Transaction coordinator type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoordinatorType {
    /// Raft consensus-based coordinator
    Raft,
    
    /// Zookeeper-based coordinator
    Zookeeper,
    
    /// Etcd-based coordinator
    Etcd,
    
    /// In-memory coordinator (for testing)
    InMemory,
}

/// Transaction isolation level
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationLevel {
    /// Read uncommitted
    ReadUncommitted,
    
    /// Read committed
    ReadCommitted,
    
    /// Repeatable read
    RepeatableRead,
    
    /// Serializable
    Serializable,
}

// ============================================================================
// Metadata Configuration
// ============================================================================

/// Metadata management configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataConfig {
    /// Metadata storage backend
    pub storage_type: MetadataStorage,
    
    /// Connection string for metadata storage
    pub connection_string: Option<String>,
    
    /// Enable metadata caching
    pub cache_enabled: bool,
    
    /// Cache TTL
    pub cache_ttl: Duration,
    
    /// Cache size (number of entries)
    pub cache_size: usize,
    
    /// Health check interval
    pub health_check_interval: Duration,
    
    /// Health check timeout
    pub health_check_timeout: Duration,
}

/// Metadata storage backend
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetadataStorage {
    /// PostgreSQL storage
    Postgres,
    
    /// Redis storage
    Redis,
    
    /// Etcd storage
    Etcd,
    
    /// Consul storage
    Consul,
    
    /// In-memory storage (for testing)
    InMemory,
}

// ============================================================================
// Sharding Config Builder
// ============================================================================

/// Builder for constructing `ShardingConfig` instances
#[derive(Debug, Clone, Default)]
pub struct ShardingConfigBuilder {
    // Main settings
    enabled: Option<bool>,
    strategy_type: Option<StrategyType>,
    shard_count: Option<usize>,
    
    // Strategy-specific settings
    hash_function: Option<HashFunction>,
    virtual_nodes: Option<usize>,
    ranges: Option<Vec<RangeDefinition>>,
    regions: Option<Vec<RegionDefinition>>,
    default_region: Option<String>,
    ip_geolocation_enabled: Option<bool>,
    geoip_database_path: Option<PathBuf>,
    composite_primary: Option<Box<StrategyConfig>>,
    composite_secondary: Option<Box<StrategyConfig>>,
    key_delimiter: Option<String>,
    
    // Rebalancing settings
    rebalancing_enabled: Option<bool>,
    data_imbalance_threshold: Option<f64>,
    query_imbalance_threshold: Option<f64>,
    check_interval: Option<Duration>,
    migration_rate_limit: Option<usize>,
    min_migration_delay: Option<Duration>,
    grace_period: Option<Duration>,
    auto_rebalance: Option<bool>,
    
    // Transaction settings
    coordinator_type: Option<CoordinatorType>,
    transaction_timeout: Option<Duration>,
    retry_attempts: Option<u32>,
    isolation_level: Option<IsolationLevel>,
    deadlock_detection_enabled: Option<bool>,
    deadlock_detection_interval: Option<Duration>,
    coordinator_connection_string: Option<String>,
    
    // Metadata settings
    metadata_storage_type: Option<MetadataStorage>,
    metadata_connection_string: Option<String>,
    metadata_cache_enabled: Option<bool>,
    metadata_cache_ttl: Option<Duration>,
    metadata_cache_size: Option<usize>,
    health_check_interval: Option<Duration>,
    health_check_timeout: Option<Duration>,
}

impl ShardingConfigBuilder {
    /// Create a new configuration builder with defaults
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    
    // Main settings
    
    /// Enable or disable sharding
    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }
    
    /// Set the sharding strategy type
    #[must_use]
    pub fn strategy_type(mut self, strategy_type: StrategyType) -> Self {
        self.strategy_type = Some(strategy_type);
        self
    }
    
    /// Set the number of shards
    #[must_use]
    pub fn shard_count(mut self, count: usize) -> Self {
        self.shard_count = Some(count);
        self
    }
    
    // Strategy-specific settings
    
    /// Set the hash function
    #[must_use]
    pub fn hash_function(mut self, function: HashFunction) -> Self {
        self.hash_function = Some(function);
        self
    }
    
    /// Set the number of virtual nodes for consistent hashing
    #[must_use]
    pub fn virtual_nodes(mut self, nodes: usize) -> Self {
        self.virtual_nodes = Some(nodes);
        self
    }
    
    /// Set the range definitions for range-based sharding
    #[must_use]
    pub fn ranges(mut self, ranges: Vec<RangeDefinition>) -> Self {
        self.ranges = Some(ranges);
        self
    }
    
    /// Set the region definitions for geographic sharding
    #[must_use]
    pub fn regions(mut self, regions: Vec<RegionDefinition>) -> Self {
        self.regions = Some(regions);
        self
    }
    
    /// Set the default region for geographic sharding
    #[must_use]
    pub fn default_region(mut self, region: String) -> Self {
        self.default_region = Some(region);
        self
    }
    
    /// Enable or disable IP-based geolocation
    #[must_use]
    pub fn ip_geolocation_enabled(mut self, enabled: bool) -> Self {
        self.ip_geolocation_enabled = Some(enabled);
        self
    }
    
    /// Set the GeoIP database path
    #[must_use]
    pub fn geoip_database_path(mut self, path: PathBuf) -> Self {
        self.geoip_database_path = Some(path);
        self
    }
    
    /// Set the composite key delimiter
    #[must_use]
    pub fn key_delimiter(mut self, delimiter: String) -> Self {
        self.key_delimiter = Some(delimiter);
        self
    }
    
    // Rebalancing settings
    
    /// Enable or disable rebalancing
    #[must_use]
    pub fn rebalancing_enabled(mut self, enabled: bool) -> Self {
        self.rebalancing_enabled = Some(enabled);
        self
    }
    
    /// Set the data imbalance threshold
    #[must_use]
    pub fn data_imbalance_threshold(mut self, threshold: f64) -> Self {
        self.data_imbalance_threshold = Some(threshold);
        self
    }
    
    /// Set the query imbalance threshold
    #[must_use]
    pub fn query_imbalance_threshold(mut self, threshold: f64) -> Self {
        self.query_imbalance_threshold = Some(threshold);
        self
    }
    
    /// Set the rebalancing check interval
    #[must_use]
    pub fn check_interval(mut self, interval: Duration) -> Self {
        self.check_interval = Some(interval);
        self
    }
    
    /// Set the migration rate limit
    #[must_use]
    pub fn migration_rate_limit(mut self, limit: usize) -> Self {
        self.migration_rate_limit = Some(limit);
        self
    }
    
    /// Set the minimum migration delay
    #[must_use]
    pub fn min_migration_delay(mut self, delay: Duration) -> Self {
        self.min_migration_delay = Some(delay);
        self
    }
    
    /// Set the grace period after migration
    #[must_use]
    pub fn grace_period(mut self, period: Duration) -> Self {
        self.grace_period = Some(period);
        self
    }
    
    /// Enable or disable automatic rebalancing
    #[must_use]
    pub fn auto_rebalance(mut self, enabled: bool) -> Self {
        self.auto_rebalance = Some(enabled);
        self
    }
    
    /// Set the rebalancing configuration
    #[must_use]
    pub fn with_rebalancing(mut self, config: RebalancingConfig) -> Self {
        self.rebalancing_enabled = Some(config.enabled);
        self.data_imbalance_threshold = Some(config.data_imbalance_threshold);
        self.query_imbalance_threshold = Some(config.query_imbalance_threshold);
        self.check_interval = Some(config.check_interval);
        self.migration_rate_limit = Some(config.migration_rate_limit);
        self.min_migration_delay = Some(config.min_migration_delay);
        self.grace_period = Some(config.grace_period);
        self.auto_rebalance = Some(config.auto_rebalance);
        self
    }
    
    // Transaction settings
    
    /// Set the transaction coordinator type
    #[must_use]
    pub fn coordinator_type(mut self, coordinator_type: CoordinatorType) -> Self {
        self.coordinator_type = Some(coordinator_type);
        self
    }
    
    /// Set the transaction timeout
    #[must_use]
    pub fn transaction_timeout(mut self, timeout: Duration) -> Self {
        self.transaction_timeout = Some(timeout);
        self
    }
    
    /// Set the number of retry attempts
    #[must_use]
    pub fn retry_attempts(mut self, attempts: u32) -> Self {
        self.retry_attempts = Some(attempts);
        self
    }
    
    /// Set the isolation level
    #[must_use]
    pub fn isolation_level(mut self, level: IsolationLevel) -> Self {
        self.isolation_level = Some(level);
        self
    }
    
    /// Enable or disable deadlock detection
    #[must_use]
    pub fn deadlock_detection_enabled(mut self, enabled: bool) -> Self {
        self.deadlock_detection_enabled = Some(enabled);
        self
    }
    
    /// Set the deadlock detection interval
    #[must_use]
    pub fn deadlock_detection_interval(mut self, interval: Duration) -> Self {
        self.deadlock_detection_interval = Some(interval);
        self
    }
    
    /// Set the coordinator connection string
    #[must_use]
    pub fn coordinator_connection_string(mut self, connection_string: String) -> Self {
        self.coordinator_connection_string = Some(connection_string);
        self
    }
    
    /// Set the transaction configuration
    #[must_use]
    pub fn with_transaction(mut self, config: TransactionConfig) -> Self {
        self.coordinator_type = Some(config.coordinator_type);
        self.transaction_timeout = Some(config.timeout);
        self.retry_attempts = Some(config.retry_attempts);
        self.isolation_level = Some(config.isolation_level);
        self.deadlock_detection_enabled = Some(config.deadlock_detection_enabled);
        self.deadlock_detection_interval = Some(config.deadlock_detection_interval);
        self.coordinator_connection_string = config.coordinator_connection_string;
        self
    }
    
    // Metadata settings
    
    /// Set the metadata storage type
    #[must_use]
    pub fn metadata_storage_type(mut self, storage_type: MetadataStorage) -> Self {
        self.metadata_storage_type = Some(storage_type);
        self
    }
    
    /// Set the metadata connection string
    #[must_use]
    pub fn metadata_connection_string(mut self, connection_string: String) -> Self {
        self.metadata_connection_string = Some(connection_string);
        self
    }
    
    /// Enable or disable metadata caching
    #[must_use]
    pub fn metadata_cache_enabled(mut self, enabled: bool) -> Self {
        self.metadata_cache_enabled = Some(enabled);
        self
    }
    
    /// Set the metadata cache TTL
    #[must_use]
    pub fn metadata_cache_ttl(mut self, ttl: Duration) -> Self {
        self.metadata_cache_ttl = Some(ttl);
        self
    }
    
    /// Set the metadata cache size
    #[must_use]
    pub fn metadata_cache_size(mut self, size: usize) -> Self {
        self.metadata_cache_size = Some(size);
        self
    }
    
    /// Set the health check interval
    #[must_use]
    pub fn health_check_interval(mut self, interval: Duration) -> Self {
        self.health_check_interval = Some(interval);
        self
    }
    
    /// Set the health check timeout
    #[must_use]
    pub fn health_check_timeout(mut self, timeout: Duration) -> Self {
        self.health_check_timeout = Some(timeout);
        self
    }
    
    /// Set the metadata configuration
    #[must_use]
    pub fn with_metadata(mut self, config: MetadataConfig) -> Self {
        self.metadata_storage_type = Some(config.storage_type);
        self.metadata_connection_string = config.connection_string;
        self.metadata_cache_enabled = Some(config.cache_enabled);
        self.metadata_cache_ttl = Some(config.cache_ttl);
        self.metadata_cache_size = Some(config.cache_size);
        self.health_check_interval = Some(config.health_check_interval);
        self.health_check_timeout = Some(config.health_check_timeout);
        self
    }
    
    /// Set the strategy configuration
    #[must_use]
    pub fn with_strategy(mut self, config: StrategyConfig) -> Self {
        self.strategy_type = Some(config.strategy_type);
        
        match config.strategy_type {
            StrategyType::Hash => {
                if let Some(hash_config) = config.hash_config {
                    self.hash_function = Some(hash_config.hash_function);
                    self.shard_count = Some(hash_config.shard_count);
                }
            }
            StrategyType::Range => {
                if let Some(range_config) = config.range_config {
                    self.ranges = Some(range_config.ranges);
                }
            }
            StrategyType::Geo => {
                if let Some(geo_config) = config.geo_config {
                    self.regions = Some(geo_config.regions);
                    self.default_region = Some(geo_config.default_region);
                    self.ip_geolocation_enabled = Some(geo_config.ip_geolocation_enabled);
                    self.geoip_database_path = geo_config.geoip_database_path;
                }
            }
            StrategyType::ConsistentHash => {
                if let Some(ch_config) = config.consistent_hash_config {
                    self.virtual_nodes = Some(ch_config.virtual_nodes);
                    self.hash_function = Some(ch_config.hash_function);
                }
            }
            StrategyType::Composite => {
                if let Some(comp_config) = config.composite_config {
                    self.composite_primary = Some(comp_config.primary_strategy);
                    self.composite_secondary = Some(comp_config.secondary_strategy);
                    self.key_delimiter = Some(comp_config.key_delimiter);
                }
            }
        }
        
        self
    }
    
    /// Build the sharding configuration with validation
    pub fn build(self) -> Result<ShardingConfig> {
        let strategy_type = self.strategy_type.unwrap_or(StrategyType::Hash);
        let shard_count = self.shard_count.unwrap_or(4);
        
        // Validate shard count
        if shard_count == 0 {
            return Err(ShardingError::Configuration(
                "shard_count must be greater than 0".to_string()
            ));
        }
        
        if shard_count > 1024 {
            return Err(ShardingError::Configuration(
                format!("shard_count too large: {} (maximum is 1024)", shard_count)
            ));
        }
        
        // Validate thresholds
        let data_threshold = self.data_imbalance_threshold.unwrap_or(0.2);
        if !(0.0..=1.0).contains(&data_threshold) {
            return Err(ShardingError::Configuration(
                format!("data_imbalance_threshold must be between 0.0 and 1.0, got {}", data_threshold)
            ));
        }
        
        let query_threshold = self.query_imbalance_threshold.unwrap_or(0.3);
        if !(0.0..=1.0).contains(&query_threshold) {
            return Err(ShardingError::Configuration(
                format!("query_imbalance_threshold must be between 0.0 and 1.0, got {}", query_threshold)
            ));
        }
        
        // Validate virtual nodes for consistent hashing
        if strategy_type == StrategyType::ConsistentHash {
            let virtual_nodes = self.virtual_nodes.unwrap_or(150);
            if virtual_nodes == 0 {
                return Err(ShardingError::Configuration(
                    "virtual_nodes must be greater than 0 for consistent hashing".to_string()
                ));
            }
            if virtual_nodes > 1000 {
                return Err(ShardingError::Configuration(
                    format!("virtual_nodes too large: {} (maximum is 1000)", virtual_nodes)
                ));
            }
        }
        
        // Validate ranges for range-based sharding
        if strategy_type == StrategyType::Range {
            if let Some(ref ranges) = self.ranges {
                if ranges.is_empty() {
                    return Err(ShardingError::Configuration(
                        "ranges cannot be empty for range-based sharding".to_string()
                    ));
                }
                
                // Check for overlapping ranges
                for i in 0..ranges.len() {
                    for j in (i + 1)..ranges.len() {
                        if ranges_overlap(&ranges[i], &ranges[j]) {
                            return Err(ShardingError::Configuration(
                                format!("Overlapping ranges detected: {} and {}", 
                                    ranges[i].shard_id, ranges[j].shard_id)
                            ));
                        }
                    }
                }
            } else {
                return Err(ShardingError::Configuration(
                    "ranges must be specified for range-based sharding".to_string()
                ));
            }
        }
        
        // Validate regions for geographic sharding
        if strategy_type == StrategyType::Geo {
            if let Some(ref regions) = self.regions {
                if regions.is_empty() {
                    return Err(ShardingError::Configuration(
                        "regions cannot be empty for geographic sharding".to_string()
                    ));
                }
            } else {
                return Err(ShardingError::Configuration(
                    "regions must be specified for geographic sharding".to_string()
                ));
            }
            
            if self.default_region.is_none() {
                return Err(ShardingError::Configuration(
                    "default_region must be specified for geographic sharding".to_string()
                ));
            }
        }
        
        // Validate composite sharding
        if strategy_type == StrategyType::Composite {
            if self.composite_primary.is_none() || self.composite_secondary.is_none() {
                return Err(ShardingError::Configuration(
                    "Both primary and secondary strategies must be specified for composite sharding".to_string()
                ));
            }
        }
        
        // Validate coordinator connection string for external coordinators
        let coordinator_type = self.coordinator_type.unwrap_or(CoordinatorType::InMemory);
        if coordinator_type != CoordinatorType::InMemory && self.coordinator_connection_string.is_none() {
            return Err(ShardingError::Configuration(
                format!("coordinator_connection_string is required for {:?}", coordinator_type)
            ));
        }
        
        // Validate metadata connection string for external storage
        let metadata_storage = self.metadata_storage_type.unwrap_or(MetadataStorage::InMemory);
        if metadata_storage != MetadataStorage::InMemory && self.metadata_connection_string.is_none() {
            return Err(ShardingError::Configuration(
                format!("metadata_connection_string is required for {:?}", metadata_storage)
            ));
        }
        
        // Validate file paths
        if let Some(ref path) = self.geoip_database_path {
            if !path.exists() {
                return Err(ShardingError::Configuration(
                    format!("GeoIP database path does not exist: {}", path.display())
                ));
            }
        }
        
        // Build strategy configuration
        let strategy = match strategy_type {
            StrategyType::Hash => {
                StrategyConfig {
                    strategy_type,
                    hash_config: Some(HashConfig {
                        hash_function: self.hash_function.unwrap_or(HashFunction::XXHash),
                        shard_count,
                    }),
                    range_config: None,
                    geo_config: None,
                    consistent_hash_config: None,
                    composite_config: None,
                }
            }
            StrategyType::Range => {
                StrategyConfig {
                    strategy_type,
                    hash_config: None,
                    range_config: Some(RangeConfig {
                        ranges: self.ranges.unwrap(),
                    }),
                    geo_config: None,
                    consistent_hash_config: None,
                    composite_config: None,
                }
            }
            StrategyType::Geo => {
                StrategyConfig {
                    strategy_type,
                    hash_config: None,
                    range_config: None,
                    geo_config: Some(GeoConfig {
                        regions: self.regions.unwrap(),
                        default_region: self.default_region.unwrap(),
                        ip_geolocation_enabled: self.ip_geolocation_enabled.unwrap_or(false),
                        geoip_database_path: self.geoip_database_path,
                    }),
                    consistent_hash_config: None,
                    composite_config: None,
                }
            }
            StrategyType::ConsistentHash => {
                StrategyConfig {
                    strategy_type,
                    hash_config: None,
                    range_config: None,
                    geo_config: None,
                    consistent_hash_config: Some(ConsistentHashConfig {
                        virtual_nodes: self.virtual_nodes.unwrap_or(150),
                        hash_function: self.hash_function.unwrap_or(HashFunction::XXHash),
                    }),
                    composite_config: None,
                }
            }
            StrategyType::Composite => {
                StrategyConfig {
                    strategy_type,
                    hash_config: None,
                    range_config: None,
                    geo_config: None,
                    consistent_hash_config: None,
                    composite_config: Some(CompositeConfig {
                        primary_strategy: self.composite_primary.unwrap(),
                        secondary_strategy: self.composite_secondary.unwrap(),
                        key_delimiter: self.key_delimiter.unwrap_or_else(|| ":".to_string()),
                    }),
                }
            }
        };
        
        Ok(ShardingConfig {
            enabled: self.enabled.unwrap_or(true),
            strategy,
            shard_count,
            rebalancing: RebalancingConfig {
                enabled: self.rebalancing_enabled.unwrap_or(true),
                data_imbalance_threshold: data_threshold,
                query_imbalance_threshold: query_threshold,
                check_interval: self.check_interval.unwrap_or(Duration::from_secs(300)),
                migration_rate_limit: self.migration_rate_limit.unwrap_or(1000),
                min_migration_delay: self.min_migration_delay.unwrap_or(Duration::from_secs(60)),
                grace_period: self.grace_period.unwrap_or(Duration::from_secs(300)),
                auto_rebalance: self.auto_rebalance.unwrap_or(false),
            },
            transaction: TransactionConfig {
                coordinator_type,
                timeout: self.transaction_timeout.unwrap_or(Duration::from_secs(30)),
                retry_attempts: self.retry_attempts.unwrap_or(3),
                isolation_level: self.isolation_level.unwrap_or(IsolationLevel::ReadCommitted),
                deadlock_detection_enabled: self.deadlock_detection_enabled.unwrap_or(true),
                deadlock_detection_interval: self.deadlock_detection_interval
                    .unwrap_or(Duration::from_secs(10)),
                coordinator_connection_string: self.coordinator_connection_string,
            },
            metadata: MetadataConfig {
                storage_type: metadata_storage,
                connection_string: self.metadata_connection_string,
                cache_enabled: self.metadata_cache_enabled.unwrap_or(true),
                cache_ttl: self.metadata_cache_ttl.unwrap_or(Duration::from_secs(300)),
                cache_size: self.metadata_cache_size.unwrap_or(10000),
                health_check_interval: self.health_check_interval.unwrap_or(Duration::from_secs(30)),
                health_check_timeout: self.health_check_timeout.unwrap_or(Duration::from_secs(5)),
            },
        })
    }
}

// ============================================================================
// Preset Configurations
// ============================================================================

impl ShardingConfig {
    /// Create a development configuration with relaxed settings
    #[must_use]
    pub fn development() -> ShardingConfigBuilder {
        ShardingConfigBuilder::new()
            .enabled(true)
            .strategy_type(StrategyType::Hash)
            .shard_count(2)
            .hash_function(HashFunction::XXHash)
            .rebalancing_enabled(false)
            .auto_rebalance(false)
            .coordinator_type(CoordinatorType::InMemory)
            .metadata_storage_type(MetadataStorage::InMemory)
            .metadata_cache_enabled(false)
    }
    
    /// Create a production configuration with conservative settings
    #[must_use]
    pub fn production() -> ShardingConfigBuilder {
        ShardingConfigBuilder::new()
            .enabled(true)
            .strategy_type(StrategyType::ConsistentHash)
            .shard_count(16)
            .virtual_nodes(150)
            .hash_function(HashFunction::XXHash)
            .rebalancing_enabled(true)
            .auto_rebalance(false)
            .data_imbalance_threshold(0.2)
            .query_imbalance_threshold(0.3)
            .check_interval(Duration::from_secs(300))
            .migration_rate_limit(1000)
            .coordinator_type(CoordinatorType::Etcd)
            .transaction_timeout(Duration::from_secs(30))
            .retry_attempts(3)
            .isolation_level(IsolationLevel::ReadCommitted)
            .deadlock_detection_enabled(true)
            .metadata_storage_type(MetadataStorage::Etcd)
            .metadata_cache_enabled(true)
            .metadata_cache_ttl(Duration::from_secs(300))
            .health_check_interval(Duration::from_secs(30))
    }
    
    /// Create a testing configuration with in-memory backends
    #[must_use]
    pub fn testing() -> ShardingConfigBuilder {
        ShardingConfigBuilder::new()
            .enabled(true)
            .strategy_type(StrategyType::Hash)
            .shard_count(4)
            .hash_function(HashFunction::XXHash)
            .rebalancing_enabled(false)
            .auto_rebalance(false)
            .coordinator_type(CoordinatorType::InMemory)
            .transaction_timeout(Duration::from_secs(5))
            .metadata_storage_type(MetadataStorage::InMemory)
            .metadata_cache_enabled(false)
    }
    
    /// Create a high-performance configuration optimized for throughput
    #[must_use]
    pub fn high_performance() -> ShardingConfigBuilder {
        ShardingConfigBuilder::new()
            .enabled(true)
            .strategy_type(StrategyType::ConsistentHash)
            .shard_count(32)
            .virtual_nodes(200)
            .hash_function(HashFunction::XXHash)
            .rebalancing_enabled(true)
            .auto_rebalance(true)
            .data_imbalance_threshold(0.15)
            .query_imbalance_threshold(0.25)
            .check_interval(Duration::from_secs(180))
            .migration_rate_limit(5000)
            .coordinator_type(CoordinatorType::Raft)
            .transaction_timeout(Duration::from_secs(10))
            .metadata_storage_type(MetadataStorage::Redis)
            .metadata_cache_enabled(true)
            .metadata_cache_ttl(Duration::from_secs(60))
            .metadata_cache_size(50000)
    }
    
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self> {
        let mut builder = ShardingConfigBuilder::new();
        
        // Main settings
        if let Ok(val) = std::env::var("SHARDING_ENABLED") {
            builder = builder.enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("SHARDING_STRATEGY_TYPE") {
            builder = builder.strategy_type(parse_strategy_type(&val)?);
        }
        
        if let Ok(val) = std::env::var("SHARDING_SHARD_COUNT") {
            builder = builder.shard_count(parse_usize(&val)?);
        }
        
        if let Ok(val) = std::env::var("SHARDING_HASH_FUNCTION") {
            builder = builder.hash_function(parse_hash_function(&val)?);
        }
        
        if let Ok(val) = std::env::var("SHARDING_VIRTUAL_NODES") {
            builder = builder.virtual_nodes(parse_usize(&val)?);
        }
        
        // Rebalancing settings
        if let Ok(val) = std::env::var("SHARDING_REBALANCING_ENABLED") {
            builder = builder.rebalancing_enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("SHARDING_DATA_IMBALANCE_THRESHOLD") {
            builder = builder.data_imbalance_threshold(parse_f64(&val)?);
        }
        
        if let Ok(val) = std::env::var("SHARDING_AUTO_REBALANCE") {
            builder = builder.auto_rebalance(parse_bool(&val)?);
        }
        
        // Transaction settings
        if let Ok(val) = std::env::var("SHARDING_COORDINATOR_TYPE") {
            builder = builder.coordinator_type(parse_coordinator_type(&val)?);
        }
        
        if let Ok(val) = std::env::var("SHARDING_COORDINATOR_CONNECTION_STRING") {
            builder = builder.coordinator_connection_string(val);
        }
        
        if let Ok(val) = std::env::var("SHARDING_TRANSACTION_TIMEOUT_SECS") {
            builder = builder.transaction_timeout(Duration::from_secs(parse_u64(&val)?));
        }
        
        // Metadata settings
        if let Ok(val) = std::env::var("SHARDING_METADATA_STORAGE_TYPE") {
            builder = builder.metadata_storage_type(parse_metadata_storage(&val)?);
        }
        
        if let Ok(val) = std::env::var("SHARDING_METADATA_CONNECTION_STRING") {
            builder = builder.metadata_connection_string(val);
        }
        
        if let Ok(val) = std::env::var("SHARDING_METADATA_CACHE_ENABLED") {
            builder = builder.metadata_cache_enabled(parse_bool(&val)?);
        }
        
        builder.build()
    }
    
    /// Load configuration from a file
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ShardingError::Configuration(
                format!("Failed to read config file: {}", e)
            ))?;
        
        let extension = path.extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        
        match extension {
            "toml" => {
                toml::from_str(&content)
                    .map_err(|e| ShardingError::Configuration(
                        format!("Failed to parse TOML config: {}", e)
                    ))
            }
            "yaml" | "yml" => {
                serde_yaml::from_str(&content)
                    .map_err(|e| ShardingError::Configuration(
                        format!("Failed to parse YAML config: {}", e)
                    ))
            }
            "json" => {
                serde_json::from_str(&content)
                    .map_err(|e| ShardingError::Configuration(
                        format!("Failed to parse JSON config: {}", e)
                    ))
            }
            _ => Err(ShardingError::Configuration(
                format!("Unsupported config file format: {}", extension)
            ))
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

fn ranges_overlap(r1: &RangeDefinition, r2: &RangeDefinition) -> bool {
    // Simplified overlap check - in practice would need type-specific comparison
    r1.shard_id != r2.shard_id && 
    !matches!((&r1.max, &r2.min), (RangeBound::Unbounded, _) | (_, RangeBound::Unbounded))
}

fn parse_bool(s: &str) -> Result<bool> {
    match s.to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(ShardingError::Configuration(
            format!("Invalid boolean value: {}", s)
        )),
    }
}

fn parse_usize(s: &str) -> Result<usize> {
    s.parse::<usize>()
        .map_err(|_| ShardingError::Configuration(
            format!("Invalid usize value: {}", s)
        ))
}

fn parse_u64(s: &str) -> Result<u64> {
    s.parse::<u64>()
        .map_err(|_| ShardingError::Configuration(
            format!("Invalid u64 value: {}", s)
        ))
}

fn parse_f64(s: &str) -> Result<f64> {
    s.parse::<f64>()
        .map_err(|_| ShardingError::Configuration(
            format!("Invalid f64 value: {}", s)
        ))
}

fn parse_strategy_type(s: &str) -> Result<StrategyType> {
    match s.to_lowercase().as_str() {
        "hash" => Ok(StrategyType::Hash),
        "range" => Ok(StrategyType::Range),
        "geo" | "geographic" => Ok(StrategyType::Geo),
        "consistenthash" | "consistent-hash" | "consistent_hash" => Ok(StrategyType::ConsistentHash),
        "composite" => Ok(StrategyType::Composite),
        _ => Err(ShardingError::Configuration(
            format!("Unknown strategy type: {}", s)
        )),
    }
}

fn parse_hash_function(s: &str) -> Result<HashFunction> {
    match s.to_lowercase().as_str() {
        "murmur3" | "murmur" => Ok(HashFunction::Murmur3),
        "xxhash" | "xx" => Ok(HashFunction::XXHash),
        "cityhash" | "city" => Ok(HashFunction::CityHash),
        "fnv" => Ok(HashFunction::FNV),
        _ => Err(ShardingError::Configuration(
            format!("Unknown hash function: {}", s)
        )),
    }
}

fn parse_coordinator_type(s: &str) -> Result<CoordinatorType> {
    match s.to_lowercase().as_str() {
        "raft" => Ok(CoordinatorType::Raft),
        "zookeeper" | "zk" => Ok(CoordinatorType::Zookeeper),
        "etcd" => Ok(CoordinatorType::Etcd),
        "inmemory" | "in-memory" | "memory" => Ok(CoordinatorType::InMemory),
        _ => Err(ShardingError::Configuration(
            format!("Unknown coordinator type: {}", s)
        )),
    }
}

fn parse_metadata_storage(s: &str) -> Result<MetadataStorage> {
    match s.to_lowercase().as_str() {
        "postgres" | "postgresql" | "pg" => Ok(MetadataStorage::Postgres),
        "redis" => Ok(MetadataStorage::Redis),
        "etcd" => Ok(MetadataStorage::Etcd),
        "consul" => Ok(MetadataStorage::Consul),
        "inmemory" | "in-memory" | "memory" => Ok(MetadataStorage::InMemory),
        _ => Err(ShardingError::Configuration(
            format!("Unknown metadata storage: {}", s)
        )),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_builder_basic() {
        let config = ShardingConfigBuilder::new()
            .enabled(true)
            .strategy_type(StrategyType::Hash)
            .shard_count(8)
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.shard_count, 8);
        assert_eq!(config.strategy.strategy_type, StrategyType::Hash);
    }
    
    #[test]
    fn test_builder_zero_shard_count() {
        let result = ShardingConfigBuilder::new()
            .shard_count(0)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_excessive_shard_count() {
        let result = ShardingConfigBuilder::new()
            .shard_count(2000)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_invalid_threshold() {
        let result = ShardingConfigBuilder::new()
            .data_imbalance_threshold(1.5)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_consistent_hash() {
        let config = ShardingConfigBuilder::new()
            .strategy_type(StrategyType::ConsistentHash)
            .shard_count(16)
            .virtual_nodes(200)
            .build()
            .unwrap();
        
        assert_eq!(config.strategy.strategy_type, StrategyType::ConsistentHash);
        assert!(config.strategy.consistent_hash_config.is_some());
        assert_eq!(config.strategy.consistent_hash_config.unwrap().virtual_nodes, 200);
    }
    
    #[test]
    fn test_builder_range_validation() {
        let result = ShardingConfigBuilder::new()
            .strategy_type(StrategyType::Range)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_geo_validation() {
        let result = ShardingConfigBuilder::new()
            .strategy_type(StrategyType::Geo)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_composite_validation() {
        let result = ShardingConfigBuilder::new()
            .strategy_type(StrategyType::Composite)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_development_preset() {
        let config = ShardingConfig::development()
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.shard_count, 2);
        assert!(!config.rebalancing.enabled);
        assert_eq!(config.transaction.coordinator_type, CoordinatorType::InMemory);
        assert_eq!(config.metadata.storage_type, MetadataStorage::InMemory);
    }
    
    #[test]
    fn test_production_preset() {
        let config = ShardingConfig::production()
            .coordinator_connection_string("etcd://localhost:2379".to_string())
            .metadata_connection_string("etcd://localhost:2379".to_string())
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.shard_count, 16);
        assert!(config.rebalancing.enabled);
        assert_eq!(config.strategy.strategy_type, StrategyType::ConsistentHash);
        assert_eq!(config.transaction.coordinator_type, CoordinatorType::Etcd);
    }
    
    #[test]
    fn test_testing_preset() {
        let config = ShardingConfig::testing()
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.shard_count, 4);
        assert!(!config.rebalancing.enabled);
        assert_eq!(config.transaction.coordinator_type, CoordinatorType::InMemory);
    }
    
    #[test]
    fn test_high_performance_preset() {
        let config = ShardingConfig::high_performance()
            .coordinator_connection_string("raft://localhost:5000".to_string())
            .metadata_connection_string("redis://localhost:6379".to_string())
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.shard_count, 32);
        assert!(config.rebalancing.auto_rebalance);
        assert_eq!(config.metadata.storage_type, MetadataStorage::Redis);
    }
    
    #[test]
    fn test_coordinator_connection_validation() {
        let result = ShardingConfig::production()
            .metadata_connection_string("etcd://localhost:2379".to_string())
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_metadata_connection_validation() {
        let result = ShardingConfig::production()
            .coordinator_connection_string("etcd://localhost:2379".to_string())
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_parse_bool() {
        assert_eq!(parse_bool("true").unwrap(), true);
        assert_eq!(parse_bool("1").unwrap(), true);
        assert_eq!(parse_bool("yes").unwrap(), true);
        assert_eq!(parse_bool("false").unwrap(), false);
        assert_eq!(parse_bool("0").unwrap(), false);
        assert!(parse_bool("invalid").is_err());
    }
    
    #[test]
    fn test_parse_strategy_type() {
        assert_eq!(parse_strategy_type("hash").unwrap(), StrategyType::Hash);
        assert_eq!(parse_strategy_type("range").unwrap(), StrategyType::Range);
        assert_eq!(parse_strategy_type("geo").unwrap(), StrategyType::Geo);
        assert_eq!(parse_strategy_type("consistent-hash").unwrap(), StrategyType::ConsistentHash);
        assert!(parse_strategy_type("invalid").is_err());
    }
    
    #[test]
    fn test_parse_hash_function() {
        assert_eq!(parse_hash_function("murmur3").unwrap(), HashFunction::Murmur3);
        assert_eq!(parse_hash_function("xxhash").unwrap(), HashFunction::XXHash);
        assert_eq!(parse_hash_function("cityhash").unwrap(), HashFunction::CityHash);
        assert_eq!(parse_hash_function("fnv").unwrap(), HashFunction::FNV);
        assert!(parse_hash_function("invalid").is_err());
    }
    
    #[test]
    fn test_parse_coordinator_type() {
        assert_eq!(parse_coordinator_type("raft").unwrap(), CoordinatorType::Raft);
        assert_eq!(parse_coordinator_type("zookeeper").unwrap(), CoordinatorType::Zookeeper);
        assert_eq!(parse_coordinator_type("etcd").unwrap(), CoordinatorType::Etcd);
        assert_eq!(parse_coordinator_type("inmemory").unwrap(), CoordinatorType::InMemory);
        assert!(parse_coordinator_type("invalid").is_err());
    }
    
    #[test]
    fn test_parse_metadata_storage() {
        assert_eq!(parse_metadata_storage("postgres").unwrap(), MetadataStorage::Postgres);
        assert_eq!(parse_metadata_storage("redis").unwrap(), MetadataStorage::Redis);
        assert_eq!(parse_metadata_storage("etcd").unwrap(), MetadataStorage::Etcd);
        assert_eq!(parse_metadata_storage("consul").unwrap(), MetadataStorage::Consul);
        assert_eq!(parse_metadata_storage("inmemory").unwrap(), MetadataStorage::InMemory);
        assert!(parse_metadata_storage("invalid").is_err());
    }
    
    #[test]
    fn test_serialization() {
        let config = ShardingConfig::development()
            .build()
            .unwrap();
        
        let json = serde_json::to_string(&config).unwrap();
        let deserialized: ShardingConfig = serde_json::from_str(&json).unwrap();
        
        assert_eq!(config.enabled, deserialized.enabled);
        assert_eq!(config.shard_count, deserialized.shard_count);
    }
    
    #[test]
    fn test_with_rebalancing() {
        let rebalancing = RebalancingConfig {
            enabled: true,
            data_imbalance_threshold: 0.15,
            query_imbalance_threshold: 0.25,
            check_interval: Duration::from_secs(120),
            migration_rate_limit: 2000,
            min_migration_delay: Duration::from_secs(30),
            grace_period: Duration::from_secs(600),
            auto_rebalance: true,
        };
        
        let config = ShardingConfigBuilder::new()
            .with_rebalancing(rebalancing)
            .build()
            .unwrap();
        
        assert!(config.rebalancing.enabled);
        assert_eq!(config.rebalancing.data_imbalance_threshold, 0.15);
        assert!(config.rebalancing.auto_rebalance);
    }
    
    #[test]
    fn test_with_transaction() {
        let transaction = TransactionConfig {
            coordinator_type: CoordinatorType::Raft,
            timeout: Duration::from_secs(60),
            retry_attempts: 5,
            isolation_level: IsolationLevel::Serializable,
            deadlock_detection_enabled: true,
            deadlock_detection_interval: Duration::from_secs(5),
            coordinator_connection_string: Some("raft://localhost:5000".to_string()),
        };
        
        let config = ShardingConfigBuilder::new()
            .with_transaction(transaction)
            .build()
            .unwrap();
        
        assert_eq!(config.transaction.coordinator_type, CoordinatorType::Raft);
        assert_eq!(config.transaction.retry_attempts, 5);
        assert_eq!(config.transaction.isolation_level, IsolationLevel::Serializable);
    }
    
    #[test]
    fn test_with_metadata() {
        let metadata = MetadataConfig {
            storage_type: MetadataStorage::Redis,
            connection_string: Some("redis://localhost:6379".to_string()),
            cache_enabled: true,
            cache_ttl: Duration::from_secs(60),
            cache_size: 5000,
            health_check_interval: Duration::from_secs(15),
            health_check_timeout: Duration::from_secs(3),
        };
        
        let config = ShardingConfigBuilder::new()
            .with_metadata(metadata)
            .build()
            .unwrap();
        
        assert_eq!(config.metadata.storage_type, MetadataStorage::Redis);
        assert!(config.metadata.cache_enabled);
        assert_eq!(config.metadata.cache_size, 5000);
    }
}