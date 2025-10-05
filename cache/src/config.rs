//! Cache configuration module
//!
//! This module provides comprehensive configuration structures for all cache features
//! including in-memory caching, Redis, distributed caching, compression, and metrics.
//!
//! # Examples
//!
//! ## Using the builder pattern
//!
//! ```rust
//! use dabstract_cache::config::{CacheConfigBuilder, EvictionPolicy};
//! use std::time::Duration;
//!
//! # fn example() -> dabstract_cache::Result<()> {
//! let config = CacheConfigBuilder::new()
//!     .enabled(true)
//!     .default_ttl(Duration::from_secs(3600))
//!     .memory_max_capacity(10_000)
//!     .memory_eviction_policy(EvictionPolicy::LRU)
//!     .redis_connection_string("redis://localhost:6379")
//!     .compression_enabled(true)
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Using presets
//!
//! ```rust
//! use dabstract_cache::CacheConfig;
//!
//! # fn example() -> dabstract_cache::Result<()> {
//! let config = CacheConfig::production()
//!     .redis_connection_string("redis://localhost:6379")
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Loading from environment
//!
//! ```rust,no_run
//! use dabstract_cache::CacheConfig;
//!
//! # fn example() -> dabstract_cache::Result<()> {
//! let config = CacheConfig::from_env()?;
//! # Ok(())
//! # }
//! ```

use crate::{Result, CacheError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

// ============================================================================
// Main Cache Configuration
// ============================================================================

/// Comprehensive cache configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    /// Master cache toggle
    pub enabled: bool,
    
    /// Default time-to-live for cache entries
    pub default_ttl: Option<Duration>,
    
    /// In-memory cache settings
    pub memory_config: MemoryCacheConfig,
    
    /// Redis cache settings
    pub redis_config: Option<RedisCacheConfig>,
    
    /// Distributed cache settings
    pub distributed_config: Option<DistributedCacheConfig>,
    
    /// Compression settings
    pub compression_config: CompressionConfig,
    
    /// Metrics settings
    pub metrics_config: MetricsConfig,
}

// ============================================================================
// Memory Cache Configuration
// ============================================================================

/// In-memory cache configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryCacheConfig {
    /// Maximum number of entries
    pub max_capacity: usize,
    
    /// Maximum memory usage in megabytes
    pub max_memory_mb: usize,
    
    /// Eviction policy
    pub eviction_policy: EvictionPolicy,
    
    /// Default TTL for entries
    pub default_ttl: Option<Duration>,
    
    /// Enable statistics collection
    pub enable_statistics: bool,
    
    /// Entry weigher for size-based eviction
    pub weigher: WeigherType,
}

/// Eviction policy for cache entries
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvictionPolicy {
    /// Least Recently Used
    LRU,
    
    /// Least Frequently Used
    LFU,
    
    /// Time-To-Live based
    TTL,
    
    /// Adaptive strategy that switches based on workload
    Adaptive,
}

/// Entry weigher type for size-based eviction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WeigherType {
    /// Count each entry as weight 1
    UnitWeight,
    
    /// Use actual byte size of entry
    ByteSize,
}

// ============================================================================
// Redis Cache Configuration
// ============================================================================

/// Redis cache configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisCacheConfig {
    /// Redis connection string (e.g., "redis://localhost:6379")
    pub connection_string: String,
    
    /// Enable cluster mode
    pub cluster_mode: bool,
    
    /// Sentinel addresses for high availability
    pub sentinel_addresses: Vec<String>,
    
    /// Connection pool size
    pub pool_size: u32,
    
    /// Connection timeout
    #[serde(with = "humantime_serde")]
    pub connection_timeout: Duration,
    
    /// Default TTL for entries
    pub default_ttl: Option<Duration>,
    
    /// Enable compression for large values
    pub enable_compression: bool,
    
    /// Compression threshold in bytes
    pub compression_threshold: usize,
    
    /// Enable pub/sub for cache invalidation
    pub enable_pubsub_invalidation: bool,
    
    /// Database number (0-15)
    pub database: u8,
    
    /// Username for authentication (Redis 6+)
    pub username: Option<String>,
    
    /// Password for authentication
    pub password: Option<String>,
    
    /// Enable TLS/SSL
    pub tls_enabled: bool,
}

// ============================================================================
// Distributed Cache Configuration
// ============================================================================

/// Distributed cache configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributedCacheConfig {
    /// Node addresses in the cluster
    pub node_addresses: Vec<String>,
    
    /// Replication factor (number of copies)
    pub replication_factor: usize,
    
    /// Consistency level for operations
    pub consistency_level: ConsistencyLevel,
    
    /// Partition strategy
    pub partition_strategy: PartitionStrategy,
    
    /// Gossip protocol interval
    #[serde(with = "humantime_serde")]
    pub gossip_interval: Duration,
    
    /// Enable conflict resolution using vector clocks
    pub enable_conflict_resolution: bool,
    
    /// Read timeout
    #[serde(with = "humantime_serde")]
    pub read_timeout: Duration,
    
    /// Write timeout
    #[serde(with = "humantime_serde")]
    pub write_timeout: Duration,
    
    /// Number of virtual nodes for consistent hashing
    pub virtual_nodes: usize,
}

/// Consistency level for distributed operations
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsistencyLevel {
    /// Eventual consistency (fastest)
    Eventual,
    
    /// Quorum consistency (balanced)
    Quorum,
    
    /// Strong consistency (slowest)
    Strong,
}

/// Partition strategy for distributed cache
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartitionStrategy {
    /// Consistent hashing
    ConsistentHash,
    
    /// Rendezvous (highest random weight) hashing
    RendezvousHash,
    
    /// Simple modulo hashing
    ModuloHash,
}

// ============================================================================
// Compression Configuration
// ============================================================================

/// Compression configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionConfig {
    /// Enable compression
    pub enabled: bool,
    
    /// Compression algorithm
    pub algorithm: CompressionAlgorithm,
    
    /// Minimum size in bytes to trigger compression
    pub threshold_bytes: usize,
    
    /// Compression level (1-9 for most algorithms)
    pub level: u32,
}

/// Compression algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompressionAlgorithm {
    /// LZ4 - Fast compression with moderate ratio
    LZ4,
    
    /// Zstd - Excellent compression ratio with good speed
    Zstd,
    
    /// Snappy - Very fast compression with lower ratio
    Snappy,
}

// ============================================================================
// Metrics Configuration
// ============================================================================

/// Metrics configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    /// Enable metrics collection
    pub enabled: bool,
    
    /// Metrics export interval
    #[serde(with = "humantime_serde")]
    pub export_interval: Duration,
    
    /// Enable Prometheus metrics
    pub prometheus_enabled: bool,
    
    /// Prometheus endpoint path
    pub prometheus_endpoint: String,
    
    /// Enable OpenTelemetry metrics
    pub opentelemetry_enabled: bool,
    
    /// OpenTelemetry endpoint
    pub opentelemetry_endpoint: Option<String>,
    
    /// Histogram buckets for latency metrics
    pub histogram_buckets: Vec<f64>,
}

// ============================================================================
// Cache Config Builder
// ============================================================================

/// Builder for constructing `CacheConfig` instances
#[derive(Debug, Clone, Default)]
pub struct CacheConfigBuilder {
    // Main config
    enabled: Option<bool>,
    default_ttl: Option<Duration>,
    
    // Memory cache
    memory_max_capacity: Option<usize>,
    memory_max_memory_mb: Option<usize>,
    memory_eviction_policy: Option<EvictionPolicy>,
    memory_default_ttl: Option<Duration>,
    memory_enable_statistics: Option<bool>,
    memory_weigher: Option<WeigherType>,
    
    // Redis cache
    redis_connection_string: Option<String>,
    redis_cluster_mode: Option<bool>,
    redis_sentinel_addresses: Option<Vec<String>>,
    redis_pool_size: Option<u32>,
    redis_connection_timeout: Option<Duration>,
    redis_default_ttl: Option<Duration>,
    redis_enable_compression: Option<bool>,
    redis_compression_threshold: Option<usize>,
    redis_enable_pubsub_invalidation: Option<bool>,
    redis_database: Option<u8>,
    redis_username: Option<String>,
    redis_password: Option<String>,
    redis_tls_enabled: Option<bool>,
    
    // Distributed cache
    distributed_node_addresses: Option<Vec<String>>,
    distributed_replication_factor: Option<usize>,
    distributed_consistency_level: Option<ConsistencyLevel>,
    distributed_partition_strategy: Option<PartitionStrategy>,
    distributed_gossip_interval: Option<Duration>,
    distributed_enable_conflict_resolution: Option<bool>,
    distributed_read_timeout: Option<Duration>,
    distributed_write_timeout: Option<Duration>,
    distributed_virtual_nodes: Option<usize>,
    
    // Compression
    compression_enabled: Option<bool>,
    compression_algorithm: Option<CompressionAlgorithm>,
    compression_threshold_bytes: Option<usize>,
    compression_level: Option<u32>,
    
    // Metrics
    metrics_enabled: Option<bool>,
    metrics_export_interval: Option<Duration>,
    metrics_prometheus_enabled: Option<bool>,
    metrics_prometheus_endpoint: Option<String>,
    metrics_opentelemetry_enabled: Option<bool>,
    metrics_opentelemetry_endpoint: Option<String>,
    metrics_histogram_buckets: Option<Vec<f64>>,
}

impl CacheConfigBuilder {
    /// Create a new configuration builder with defaults
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    
    // Main config methods
    
    /// Enable or disable caching
    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }
    
    /// Set the default TTL for cache entries
    #[must_use]
    pub fn default_ttl(mut self, ttl: Duration) -> Self {
        self.default_ttl = Some(ttl);
        self
    }
    
    // Memory cache methods
    
    /// Set the maximum number of entries in memory cache
    #[must_use]
    pub fn memory_max_capacity(mut self, capacity: usize) -> Self {
        self.memory_max_capacity = Some(capacity);
        self
    }
    
    /// Set the maximum memory usage in megabytes
    #[must_use]
    pub fn memory_max_memory_mb(mut self, mb: usize) -> Self {
        self.memory_max_memory_mb = Some(mb);
        self
    }
    
    /// Set the eviction policy
    #[must_use]
    pub fn memory_eviction_policy(mut self, policy: EvictionPolicy) -> Self {
        self.memory_eviction_policy = Some(policy);
        self
    }
    
    /// Set the default TTL for memory cache entries
    #[must_use]
    pub fn memory_default_ttl(mut self, ttl: Duration) -> Self {
        self.memory_default_ttl = Some(ttl);
        self
    }
    
    /// Enable or disable statistics collection
    #[must_use]
    pub fn memory_enable_statistics(mut self, enabled: bool) -> Self {
        self.memory_enable_statistics = Some(enabled);
        self
    }
    
    /// Set the entry weigher type
    #[must_use]
    pub fn memory_weigher(mut self, weigher: WeigherType) -> Self {
        self.memory_weigher = Some(weigher);
        self
    }
    
    /// Set the memory cache configuration
    #[must_use]
    pub fn with_memory_cache(mut self, config: MemoryCacheConfig) -> Self {
        self.memory_max_capacity = Some(config.max_capacity);
        self.memory_max_memory_mb = Some(config.max_memory_mb);
        self.memory_eviction_policy = Some(config.eviction_policy);
        self.memory_default_ttl = config.default_ttl;
        self.memory_enable_statistics = Some(config.enable_statistics);
        self.memory_weigher = Some(config.weigher);
        self
    }
    
    // Redis cache methods
    
    /// Set the Redis connection string
    #[must_use]
    pub fn redis_connection_string(mut self, connection_string: impl Into<String>) -> Self {
        self.redis_connection_string = Some(connection_string.into());
        self
    }
    
    /// Enable or disable Redis cluster mode
    #[must_use]
    pub fn redis_cluster_mode(mut self, enabled: bool) -> Self {
        self.redis_cluster_mode = Some(enabled);
        self
    }
    
    /// Set the Redis sentinel addresses
    #[must_use]
    pub fn redis_sentinel_addresses(mut self, addresses: Vec<String>) -> Self {
        self.redis_sentinel_addresses = Some(addresses);
        self
    }
    
    /// Set the Redis connection pool size
    #[must_use]
    pub fn redis_pool_size(mut self, size: u32) -> Self {
        self.redis_pool_size = Some(size);
        self
    }
    
    /// Set the Redis connection timeout
    #[must_use]
    pub fn redis_connection_timeout(mut self, timeout: Duration) -> Self {
        self.redis_connection_timeout = Some(timeout);
        self
    }
    
    /// Set the default TTL for Redis cache entries
    #[must_use]
    pub fn redis_default_ttl(mut self, ttl: Duration) -> Self {
        self.redis_default_ttl = Some(ttl);
        self
    }
    
    /// Enable or disable Redis compression
    #[must_use]
    pub fn redis_enable_compression(mut self, enabled: bool) -> Self {
        self.redis_enable_compression = Some(enabled);
        self
    }
    
    /// Set the Redis compression threshold
    #[must_use]
    pub fn redis_compression_threshold(mut self, threshold: usize) -> Self {
        self.redis_compression_threshold = Some(threshold);
        self
    }
    
    /// Enable or disable Redis pub/sub invalidation
    #[must_use]
    pub fn redis_enable_pubsub_invalidation(mut self, enabled: bool) -> Self {
        self.redis_enable_pubsub_invalidation = Some(enabled);
        self
    }
    
    /// Set the Redis database number
    #[must_use]
    pub fn redis_database(mut self, database: u8) -> Self {
        self.redis_database = Some(database);
        self
    }
    
    /// Set the Redis username
    #[must_use]
    pub fn redis_username(mut self, username: String) -> Self {
        self.redis_username = Some(username);
        self
    }
    
    /// Set the Redis password
    #[must_use]
    pub fn redis_password(mut self, password: String) -> Self {
        self.redis_password = Some(password);
        self
    }
    
    /// Enable or disable Redis TLS
    #[must_use]
    pub fn redis_tls_enabled(mut self, enabled: bool) -> Self {
        self.redis_tls_enabled = Some(enabled);
        self
    }
    
    /// Set the Redis cache configuration
    #[must_use]
    pub fn with_redis_cache(mut self, config: RedisCacheConfig) -> Self {
        self.redis_connection_string = Some(config.connection_string);
        self.redis_cluster_mode = Some(config.cluster_mode);
        self.redis_sentinel_addresses = Some(config.sentinel_addresses);
        self.redis_pool_size = Some(config.pool_size);
        self.redis_connection_timeout = Some(config.connection_timeout);
        self.redis_default_ttl = config.default_ttl;
        self.redis_enable_compression = Some(config.enable_compression);
        self.redis_compression_threshold = Some(config.compression_threshold);
        self.redis_enable_pubsub_invalidation = Some(config.enable_pubsub_invalidation);
        self.redis_database = Some(config.database);
        self.redis_username = config.username;
        self.redis_password = config.password;
        self.redis_tls_enabled = Some(config.tls_enabled);
        self
    }
    
    // Distributed cache methods
    
    /// Set the distributed cache node addresses
    #[must_use]
    pub fn distributed_node_addresses(mut self, addresses: Vec<String>) -> Self {
        self.distributed_node_addresses = Some(addresses);
        self
    }
    
    /// Set the replication factor
    #[must_use]
    pub fn distributed_replication_factor(mut self, factor: usize) -> Self {
        self.distributed_replication_factor = Some(factor);
        self
    }
    
    /// Set the consistency level
    #[must_use]
    pub fn distributed_consistency_level(mut self, level: ConsistencyLevel) -> Self {
        self.distributed_consistency_level = Some(level);
        self
    }
    
    /// Set the partition strategy
    #[must_use]
    pub fn distributed_partition_strategy(mut self, strategy: PartitionStrategy) -> Self {
        self.distributed_partition_strategy = Some(strategy);
        self
    }
    
    /// Set the gossip interval
    #[must_use]
    pub fn distributed_gossip_interval(mut self, interval: Duration) -> Self {
        self.distributed_gossip_interval = Some(interval);
        self
    }
    
    /// Enable or disable conflict resolution
    #[must_use]
    pub fn distributed_enable_conflict_resolution(mut self, enabled: bool) -> Self {
        self.distributed_enable_conflict_resolution = Some(enabled);
        self
    }
    
    /// Set the read timeout
    #[must_use]
    pub fn distributed_read_timeout(mut self, timeout: Duration) -> Self {
        self.distributed_read_timeout = Some(timeout);
        self
    }
    
    /// Set the write timeout
    #[must_use]
    pub fn distributed_write_timeout(mut self, timeout: Duration) -> Self {
        self.distributed_write_timeout = Some(timeout);
        self
    }
    
    /// Set the number of virtual nodes
    #[must_use]
    pub fn distributed_virtual_nodes(mut self, nodes: usize) -> Self {
        self.distributed_virtual_nodes = Some(nodes);
        self
    }
    
    /// Set the distributed cache configuration
    #[must_use]
    pub fn with_distributed_cache(mut self, config: DistributedCacheConfig) -> Self {
        self.distributed_node_addresses = Some(config.node_addresses);
        self.distributed_replication_factor = Some(config.replication_factor);
        self.distributed_consistency_level = Some(config.consistency_level);
        self.distributed_partition_strategy = Some(config.partition_strategy);
        self.distributed_gossip_interval = Some(config.gossip_interval);
        self.distributed_enable_conflict_resolution = Some(config.enable_conflict_resolution);
        self.distributed_read_timeout = Some(config.read_timeout);
        self.distributed_write_timeout = Some(config.write_timeout);
        self.distributed_virtual_nodes = Some(config.virtual_nodes);
        self
    }
    
    // Compression methods
    
    /// Enable or disable compression
    #[must_use]
    pub fn compression_enabled(mut self, enabled: bool) -> Self {
        self.compression_enabled = Some(enabled);
        self
    }
    
    /// Set the compression algorithm
    #[must_use]
    pub fn compression_algorithm(mut self, algorithm: CompressionAlgorithm) -> Self {
        self.compression_algorithm = Some(algorithm);
        self
    }
    
    /// Set the compression threshold in bytes
    #[must_use]
    pub fn compression_threshold_bytes(mut self, threshold: usize) -> Self {
        self.compression_threshold_bytes = Some(threshold);
        self
    }
    
    /// Set the compression level
    #[must_use]
    pub fn compression_level(mut self, level: u32) -> Self {
        self.compression_level = Some(level);
        self
    }
    
    /// Set the compression configuration
    #[must_use]
    pub fn with_compression(mut self, config: CompressionConfig) -> Self {
        self.compression_enabled = Some(config.enabled);
        self.compression_algorithm = Some(config.algorithm);
        self.compression_threshold_bytes = Some(config.threshold_bytes);
        self.compression_level = Some(config.level);
        self
    }
    
    // Metrics methods
    
    /// Enable or disable metrics
    #[must_use]
    pub fn metrics_enabled(mut self, enabled: bool) -> Self {
        self.metrics_enabled = Some(enabled);
        self
    }
    
    /// Set the metrics export interval
    #[must_use]
    pub fn metrics_export_interval(mut self, interval: Duration) -> Self {
        self.metrics_export_interval = Some(interval);
        self
    }
    
    /// Enable or disable Prometheus metrics
    #[must_use]
    pub fn metrics_prometheus_enabled(mut self, enabled: bool) -> Self {
        self.metrics_prometheus_enabled = Some(enabled);
        self
    }
    
    /// Set the Prometheus endpoint
    #[must_use]
    pub fn metrics_prometheus_endpoint(mut self, endpoint: String) -> Self {
        self.metrics_prometheus_endpoint = Some(endpoint);
        self
    }
    
    /// Enable or disable OpenTelemetry metrics
    #[must_use]
    pub fn metrics_opentelemetry_enabled(mut self, enabled: bool) -> Self {
        self.metrics_opentelemetry_enabled = Some(enabled);
        self
    }
    
    /// Set the OpenTelemetry endpoint
    #[must_use]
    pub fn metrics_opentelemetry_endpoint(mut self, endpoint: String) -> Self {
        self.metrics_opentelemetry_endpoint = Some(endpoint);
        self
    }
    
    /// Set the histogram buckets
    #[must_use]
    pub fn metrics_histogram_buckets(mut self, buckets: Vec<f64>) -> Self {
        self.metrics_histogram_buckets = Some(buckets);
        self
    }
    
    /// Set the metrics configuration
    #[must_use]
    pub fn with_metrics(mut self, config: MetricsConfig) -> Self {
        self.metrics_enabled = Some(config.enabled);
        self.metrics_export_interval = Some(config.export_interval);
        self.metrics_prometheus_enabled = Some(config.prometheus_enabled);
        self.metrics_prometheus_endpoint = Some(config.prometheus_endpoint);
        self.metrics_opentelemetry_enabled = Some(config.opentelemetry_enabled);
        self.metrics_opentelemetry_endpoint = config.opentelemetry_endpoint;
        self.metrics_histogram_buckets = Some(config.histogram_buckets);
        self
    }
    
    /// Build the cache configuration with validation
    pub fn build(self) -> Result<CacheConfig> {
        // Validate memory cache configuration
        let max_capacity = self.memory_max_capacity.unwrap_or(10_000);
        if max_capacity == 0 {
            return Err(CacheError::Configuration(
                "memory_max_capacity must be greater than 0".to_string()
            ));
        }
        
        let max_memory_mb = self.memory_max_memory_mb.unwrap_or(512);
        if max_memory_mb == 0 {
            return Err(CacheError::Configuration(
                "memory_max_memory_mb must be greater than 0".to_string()
            ));
        }
        
        // Validate Redis configuration if provided
        let redis_config = if let Some(connection_string) = self.redis_connection_string {
            if connection_string.is_empty() {
                return Err(CacheError::Configuration(
                    "redis_connection_string cannot be empty".to_string()
                ));
            }
            
            let pool_size = self.redis_pool_size.unwrap_or(10);
            if pool_size == 0 {
                return Err(CacheError::Configuration(
                    "redis_pool_size must be greater than 0".to_string()
                ));
            }
            
            let database = self.redis_database.unwrap_or(0);
            if database > 15 {
                return Err(CacheError::Configuration(
                    format!("redis_database must be between 0 and 15, got {}", database)
                ));
            }
            
            Some(RedisCacheConfig {
                connection_string,
                cluster_mode: self.redis_cluster_mode.unwrap_or(false),
                sentinel_addresses: self.redis_sentinel_addresses.unwrap_or_default(),
                pool_size,
                connection_timeout: self.redis_connection_timeout.unwrap_or(Duration::from_secs(5)),
                default_ttl: self.redis_default_ttl,
                enable_compression: self.redis_enable_compression.unwrap_or(false),
                compression_threshold: self.redis_compression_threshold.unwrap_or(1024),
                enable_pubsub_invalidation: self.redis_enable_pubsub_invalidation.unwrap_or(false),
                database,
                username: self.redis_username,
                password: self.redis_password,
                tls_enabled: self.redis_tls_enabled.unwrap_or(false),
            })
        } else {
            None
        };
        
        // Validate distributed cache configuration if provided
        let distributed_config = if let Some(node_addresses) = self.distributed_node_addresses {
            if node_addresses.is_empty() {
                return Err(CacheError::Configuration(
                    "distributed_node_addresses cannot be empty".to_string()
                ));
            }
            
            let replication_factor = self.distributed_replication_factor.unwrap_or(3);
            if replication_factor == 0 {
                return Err(CacheError::Configuration(
                    "distributed_replication_factor must be greater than 0".to_string()
                ));
            }
            
            if replication_factor > node_addresses.len() {
                return Err(CacheError::Configuration(
                    format!(
                        "distributed_replication_factor ({}) cannot exceed number of nodes ({})",
                        replication_factor,
                        node_addresses.len()
                    )
                ));
            }
            
            let virtual_nodes = self.distributed_virtual_nodes.unwrap_or(150);
            if virtual_nodes == 0 {
                return Err(CacheError::Configuration(
                    "distributed_virtual_nodes must be greater than 0".to_string()
                ));
            }
            
            Some(DistributedCacheConfig {
                node_addresses,
                replication_factor,
                consistency_level: self.distributed_consistency_level.unwrap_or(ConsistencyLevel::Quorum),
                partition_strategy: self.distributed_partition_strategy.unwrap_or(PartitionStrategy::ConsistentHash),
                gossip_interval: self.distributed_gossip_interval.unwrap_or(Duration::from_secs(10)),
                enable_conflict_resolution: self.distributed_enable_conflict_resolution.unwrap_or(true),
                read_timeout: self.distributed_read_timeout.unwrap_or(Duration::from_secs(5)),
                write_timeout: self.distributed_write_timeout.unwrap_or(Duration::from_secs(5)),
                virtual_nodes,
            })
        } else {
            None
        };
        
        // Validate compression configuration
        let compression_level = self.compression_level.unwrap_or(3);
        let algorithm = self.compression_algorithm.unwrap_or(CompressionAlgorithm::LZ4);
        
        match algorithm {
            CompressionAlgorithm::LZ4 => {
                if compression_level > 16 {
                    return Err(CacheError::Configuration(
                        format!("LZ4 compression level must be between 1 and 16, got {}", compression_level)
                    ));
                }
            }
            CompressionAlgorithm::Zstd => {
                if compression_level > 22 {
                    return Err(CacheError::Configuration(
                        format!("Zstd compression level must be between 1 and 22, got {}", compression_level)
                    ));
                }
            }
            CompressionAlgorithm::Snappy => {
                // Snappy doesn't have compression levels
            }
        }
        
        let threshold_bytes = self.compression_threshold_bytes.unwrap_or(1024);
        if threshold_bytes == 0 {
            return Err(CacheError::Configuration(
                "compression_threshold_bytes must be greater than 0".to_string()
            ));
        }
        
        // Validate metrics configuration
        let histogram_buckets = self.metrics_histogram_buckets.unwrap_or_else(|| {
            vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]
        });
        
        if histogram_buckets.is_empty() {
            return Err(CacheError::Configuration(
                "metrics_histogram_buckets cannot be empty".to_string()
            ));
        }
        
        // Warn about potential issues
        if self.enabled.unwrap_or(true) && redis_config.is_none() && distributed_config.is_none() {
            eprintln!("WARNING: Cache is enabled but only in-memory cache is configured. Consider adding Redis or distributed cache for production.");
        }
        
        if self.compression_enabled.unwrap_or(false) && redis_config.is_none() && distributed_config.is_none() {
            eprintln!("WARNING: Compression is enabled but no remote cache is configured. Compression is only useful for Redis or distributed cache.");
        }
        
        // Build configuration
        Ok(CacheConfig {
            enabled: self.enabled.unwrap_or(true),
            default_ttl: self.default_ttl,
            memory_config: MemoryCacheConfig {
                max_capacity,
                max_memory_mb,
                eviction_policy: self.memory_eviction_policy.unwrap_or(EvictionPolicy::LRU),
                default_ttl: self.memory_default_ttl,
                enable_statistics: self.memory_enable_statistics.unwrap_or(true),
                weigher: self.memory_weigher.unwrap_or(WeigherType::ByteSize),
            },
            redis_config,
            distributed_config,
            compression_config: CompressionConfig {
                enabled: self.compression_enabled.unwrap_or(false),
                algorithm,
                threshold_bytes,
                level: compression_level,
            },
            metrics_config: MetricsConfig {
                enabled: self.metrics_enabled.unwrap_or(true),
                export_interval: self.metrics_export_interval.unwrap_or(Duration::from_secs(60)),
                prometheus_enabled: self.metrics_prometheus_enabled.unwrap_or(false),
                prometheus_endpoint: self.metrics_prometheus_endpoint.unwrap_or_else(|| "/metrics".to_string()),
                opentelemetry_enabled: self.metrics_opentelemetry_enabled.unwrap_or(false),
                opentelemetry_endpoint: self.metrics_opentelemetry_endpoint,
                histogram_buckets,
            },
        })
    }
}

// ============================================================================
// Preset Configurations
// ============================================================================

impl CacheConfig {
    /// Create a development configuration with relaxed settings
    #[must_use]
    pub fn development() -> CacheConfigBuilder {
        CacheConfigBuilder::new()
            .enabled(true)
            .memory_max_capacity(1_000)
            .memory_max_memory_mb(128)
            .memory_eviction_policy(EvictionPolicy::LRU)
            .memory_enable_statistics(false)
            .compression_enabled(false)
            .metrics_enabled(false)
    }
    
    /// Create a production configuration with optimized settings
    #[must_use]
    pub fn production() -> CacheConfigBuilder {
        CacheConfigBuilder::new()
            .enabled(true)
            .default_ttl(Duration::from_secs(3600))
            .memory_max_capacity(100_000)
            .memory_max_memory_mb(2048)
            .memory_eviction_policy(EvictionPolicy::Adaptive)
            .memory_enable_statistics(true)
            .memory_weigher(WeigherType::ByteSize)
            .compression_enabled(true)
            .compression_algorithm(CompressionAlgorithm::Zstd)
            .compression_threshold_bytes(1024)
            .compression_level(3)
            .metrics_enabled(true)
            .metrics_prometheus_enabled(true)
            .metrics_export_interval(Duration::from_secs(60))
    }
    
    /// Create a testing configuration with minimal settings
    #[must_use]
    pub fn testing() -> CacheConfigBuilder {
        CacheConfigBuilder::new()
            .enabled(true)
            .memory_max_capacity(100)
            .memory_max_memory_mb(16)
            .memory_eviction_policy(EvictionPolicy::LRU)
            .memory_enable_statistics(false)
            .compression_enabled(false)
            .metrics_enabled(false)
    }
    
    /// Create a high-performance configuration for maximum throughput
    #[must_use]
    pub fn high_performance() -> CacheConfigBuilder {
        CacheConfigBuilder::new()
            .enabled(true)
            .default_ttl(Duration::from_secs(1800))
            .memory_max_capacity(1_000_000)
            .memory_max_memory_mb(8192)
            .memory_eviction_policy(EvictionPolicy::LFU)
            .memory_enable_statistics(true)
            .memory_weigher(WeigherType::ByteSize)
            .compression_enabled(true)
            .compression_algorithm(CompressionAlgorithm::LZ4)
            .compression_threshold_bytes(2048)
            .compression_level(1)
            .metrics_enabled(true)
            .metrics_export_interval(Duration::from_secs(30))
    }
    
    /// Create a distributed configuration for multi-node deployment
    #[must_use]
    pub fn distributed() -> CacheConfigBuilder {
        CacheConfigBuilder::new()
            .enabled(true)
            .default_ttl(Duration::from_secs(3600))
            .memory_max_capacity(50_000)
            .memory_max_memory_mb(1024)
            .memory_eviction_policy(EvictionPolicy::Adaptive)
            .distributed_replication_factor(3)
            .distributed_consistency_level(ConsistencyLevel::Quorum)
            .distributed_partition_strategy(PartitionStrategy::ConsistentHash)
            .distributed_gossip_interval(Duration::from_secs(10))
            .distributed_enable_conflict_resolution(true)
            .distributed_virtual_nodes(150)
            .compression_enabled(true)
            .compression_algorithm(CompressionAlgorithm::Zstd)
            .metrics_enabled(true)
    }
    
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self> {
        let mut builder = CacheConfigBuilder::new();
        
        // Main config
        if let Ok(val) = std::env::var("CACHE_ENABLED") {
            builder = builder.enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_DEFAULT_TTL_SECS") {
            builder = builder.default_ttl(Duration::from_secs(parse_u64(&val)?));
        }
        
        // Memory cache
        if let Ok(val) = std::env::var("CACHE_MEMORY_MAX_CAPACITY") {
            builder = builder.memory_max_capacity(parse_usize(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_MEMORY_MAX_MEMORY_MB") {
            builder = builder.memory_max_memory_mb(parse_usize(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_MEMORY_EVICTION_POLICY") {
            builder = builder.memory_eviction_policy(parse_eviction_policy(&val)?);
        }
        
        // Redis cache
        if let Ok(val) = std::env::var("CACHE_REDIS_CONNECTION_STRING") {
            builder = builder.redis_connection_string(val);
        }
        
        if let Ok(val) = std::env::var("CACHE_REDIS_CLUSTER_MODE") {
            builder = builder.redis_cluster_mode(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_REDIS_POOL_SIZE") {
            builder = builder.redis_pool_size(parse_u32(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_REDIS_PASSWORD") {
            builder = builder.redis_password(val);
        }
        
        // Distributed cache
        if let Ok(val) = std::env::var("CACHE_DISTRIBUTED_NODE_ADDRESSES") {
            let addresses: Vec<String> = val.split(',').map(|s| s.trim().to_string()).collect();
            builder = builder.distributed_node_addresses(addresses);
        }
        
        if let Ok(val) = std::env::var("CACHE_DISTRIBUTED_REPLICATION_FACTOR") {
            builder = builder.distributed_replication_factor(parse_usize(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_DISTRIBUTED_CONSISTENCY_LEVEL") {
            builder = builder.distributed_consistency_level(parse_consistency_level(&val)?);
        }
        
        // Compression
        if let Ok(val) = std::env::var("CACHE_COMPRESSION_ENABLED") {
            builder = builder.compression_enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_COMPRESSION_ALGORITHM") {
            builder = builder.compression_algorithm(parse_compression_algorithm(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_COMPRESSION_THRESHOLD_BYTES") {
            builder = builder.compression_threshold_bytes(parse_usize(&val)?);
        }
        
        // Metrics
        if let Ok(val) = std::env::var("CACHE_METRICS_ENABLED") {
            builder = builder.metrics_enabled(parse_bool(&val)?);
        }
        
        if let Ok(val) = std::env::var("CACHE_METRICS_PROMETHEUS_ENABLED") {
            builder = builder.metrics_prometheus_enabled(parse_bool(&val)?);
        }
        
        builder.build()
    }
    
    /// Load configuration from a file
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| CacheError::Configuration(
                format!("Failed to read config file: {}", e)
            ))?;
        
        let extension = path.extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        
        match extension {
            "toml" => {
                toml::from_str(&content)
                    .map_err(|e| CacheError::Configuration(
                        format!("Failed to parse TOML config: {}", e)
                    ))
            }
            "yaml" | "yml" => {
                serde_yaml::from_str(&content)
                    .map_err(|e| CacheError::Configuration(
                        format!("Failed to parse YAML config: {}", e)
                    ))
            }
            "json" => {
                serde_json::from_str(&content)
                    .map_err(|e| CacheError::Configuration(
                        format!("Failed to parse JSON config: {}", e)
                    ))
            }
            _ => Err(CacheError::Configuration(
                format!("Unsupported config file format: {}", extension)
            ))
        }
    }
    
    /// Validate the configuration
    pub fn validate(&self) -> Result<()> {
        if self.memory_config.max_capacity == 0 {
            return Err(CacheError::Configuration(
                "memory_max_capacity must be greater than 0".to_string()
            ));
        }
        
        if self.memory_config.max_memory_mb == 0 {
            return Err(CacheError::Configuration(
                "memory_max_memory_mb must be greater than 0".to_string()
            ));
        }
        
        if let Some(ref redis_config) = self.redis_config {
            if redis_config.connection_string.is_empty() {
                return Err(CacheError::Configuration(
                    "redis_connection_string cannot be empty".to_string()
                ));
            }
            
            if redis_config.pool_size == 0 {
                return Err(CacheError::Configuration(
                    "redis_pool_size must be greater than 0".to_string()
                ));
            }
        }
        
        if let Some(ref distributed_config) = self.distributed_config {
            if distributed_config.node_addresses.is_empty() {
                return Err(CacheError::Configuration(
                    "distributed_node_addresses cannot be empty".to_string()
                ));
            }
            
            if distributed_config.replication_factor == 0 {
                return Err(CacheError::Configuration(
                    "distributed_replication_factor must be greater than 0".to_string()
                ));
            }
            
            if distributed_config.replication_factor > distributed_config.node_addresses.len() {
                return Err(CacheError::Configuration(
                    format!(
                        "distributed_replication_factor ({}) cannot exceed number of nodes ({})",
                        distributed_config.replication_factor,
                        distributed_config.node_addresses.len()
                    )
                ));
            }
        }
        
        Ok(())
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

fn parse_bool(s: &str) -> Result<bool> {
    match s.to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(CacheError::Configuration(
            format!("Invalid boolean value: {}", s)
        )),
    }
}

fn parse_u32(s: &str) -> Result<u32> {
    s.parse::<u32>()
        .map_err(|_| CacheError::Configuration(
            format!("Invalid u32 value: {}", s)
        ))
}

fn parse_u64(s: &str) -> Result<u64> {
    s.parse::<u64>()
        .map_err(|_| CacheError::Configuration(
            format!("Invalid u64 value: {}", s)
        ))
}

fn parse_usize(s: &str) -> Result<usize> {
    s.parse::<usize>()
        .map_err(|_| CacheError::Configuration(
            format!("Invalid usize value: {}", s)
        ))
}

fn parse_eviction_policy(s: &str) -> Result<EvictionPolicy> {
    match s.to_lowercase().as_str() {
        "lru" => Ok(EvictionPolicy::LRU),
        "lfu" => Ok(EvictionPolicy::LFU),
        "ttl" => Ok(EvictionPolicy::TTL),
        "adaptive" => Ok(EvictionPolicy::Adaptive),
        _ => Err(CacheError::Configuration(
            format!("Unknown eviction policy: {}", s)
        )),
    }
}

fn parse_consistency_level(s: &str) -> Result<ConsistencyLevel> {
    match s.to_lowercase().as_str() {
        "eventual" => Ok(ConsistencyLevel::Eventual),
        "quorum" => Ok(ConsistencyLevel::Quorum),
        "strong" => Ok(ConsistencyLevel::Strong),
        _ => Err(CacheError::Configuration(
            format!("Unknown consistency level: {}", s)
        )),
    }
}

fn parse_compression_algorithm(s: &str) -> Result<CompressionAlgorithm> {
    match s.to_lowercase().as_str() {
        "lz4" => Ok(CompressionAlgorithm::LZ4),
        "zstd" => Ok(CompressionAlgorithm::Zstd),
        "snappy" => Ok(CompressionAlgorithm::Snappy),
        _ => Err(CacheError::Configuration(
            format!("Unknown compression algorithm: {}", s)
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
        let config = CacheConfigBuilder::new()
            .enabled(true)
            .memory_max_capacity(5_000)
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.memory_config.max_capacity, 5_000);
    }
    
    #[test]
    fn test_builder_with_redis() {
        let config = CacheConfigBuilder::new()
            .redis_connection_string("redis://localhost:6379")
            .redis_pool_size(20)
            .build()
            .unwrap();
        
        assert!(config.redis_config.is_some());
        let redis = config.redis_config.unwrap();
        assert_eq!(redis.connection_string, "redis://localhost:6379");
        assert_eq!(redis.pool_size, 20);
    }
    
    #[test]
    fn test_builder_with_distributed() {
        let config = CacheConfigBuilder::new()
            .distributed_node_addresses(vec![
                "node1:8080".to_string(),
                "node2:8080".to_string(),
                "node3:8080".to_string(),
            ])
            .distributed_replication_factor(2)
            .build()
            .unwrap();
        
        assert!(config.distributed_config.is_some());
        let distributed = config.distributed_config.unwrap();
        assert_eq!(distributed.node_addresses.len(), 3);
        assert_eq!(distributed.replication_factor, 2);
    }
    
    #[test]
    fn test_builder_invalid_capacity() {
        let result = CacheConfigBuilder::new()
            .memory_max_capacity(0)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_invalid_redis_database() {
        let result = CacheConfigBuilder::new()
            .redis_connection_string("redis://localhost:6379")
            .redis_database(16)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_invalid_replication_factor() {
        let result = CacheConfigBuilder::new()
            .distributed_node_addresses(vec!["node1:8080".to_string()])
            .distributed_replication_factor(5)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_builder_invalid_compression_level() {
        let result = CacheConfigBuilder::new()
            .compression_algorithm(CompressionAlgorithm::LZ4)
            .compression_level(20)
            .build();
        
        assert!(result.is_err());
    }
    
    #[test]
    fn test_development_preset() {
        let config = CacheConfig::development()
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.memory_config.max_capacity, 1_000);
        assert!(!config.compression_config.enabled);
        assert!(!config.metrics_config.enabled);
    }
    
    #[test]
    fn test_production_preset() {
        let config = CacheConfig::production()
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.memory_config.max_capacity, 100_000);
        assert_eq!(config.memory_config.eviction_policy, EvictionPolicy::Adaptive);
        assert!(config.compression_config.enabled);
        assert!(config.metrics_config.enabled);
    }
    
    #[test]
    fn test_testing_preset() {
        let config = CacheConfig::testing()
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.memory_config.max_capacity, 100);
        assert!(!config.compression_config.enabled);
        assert!(!config.metrics_config.enabled);
    }
    
    #[test]
    fn test_high_performance_preset() {
        let config = CacheConfig::high_performance()
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert_eq!(config.memory_config.max_capacity, 1_000_000);
        assert_eq!(config.memory_config.eviction_policy, EvictionPolicy::LFU);
        assert_eq!(config.compression_config.algorithm, CompressionAlgorithm::LZ4);
    }
    
    #[test]
    fn test_distributed_preset() {
        let config = CacheConfig::distributed()
            .distributed_node_addresses(vec![
                "node1:8080".to_string(),
                "node2:8080".to_string(),
                "node3:8080".to_string(),
            ])
            .build()
            .unwrap();
        
        assert!(config.enabled);
        assert!(config.distributed_config.is_some());
        let distributed = config.distributed_config.unwrap();
        assert_eq!(distributed.replication_factor, 3);
        assert_eq!(distributed.consistency_level, ConsistencyLevel::Quorum);
    }
    
    #[test]
    fn test_validate() {
        let config = CacheConfig::production()
            .build()
            .unwrap();
        
        assert!(config.validate().is_ok());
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
    fn test_parse_eviction_policy() {
        assert_eq!(parse_eviction_policy("lru").unwrap(), EvictionPolicy::LRU);
        assert_eq!(parse_eviction_policy("lfu").unwrap(), EvictionPolicy::LFU);
        assert_eq!(parse_eviction_policy("ttl").unwrap(), EvictionPolicy::TTL);
        assert_eq!(parse_eviction_policy("adaptive").unwrap(), EvictionPolicy::Adaptive);
        assert!(parse_eviction_policy("invalid").is_err());
    }
    
    #[test]
    fn test_parse_consistency_level() {
        assert_eq!(parse_consistency_level("eventual").unwrap(), ConsistencyLevel::Eventual);
        assert_eq!(parse_consistency_level("quorum").unwrap(), ConsistencyLevel::Quorum);
        assert_eq!(parse_consistency_level("strong").unwrap(), ConsistencyLevel::Strong);
        assert!(parse_consistency_level("invalid").is_err());
    }
    
    #[test]
    fn test_parse_compression_algorithm() {
        assert_eq!(parse_compression_algorithm("lz4").unwrap(), CompressionAlgorithm::LZ4);
        assert_eq!(parse_compression_algorithm("zstd").unwrap(), CompressionAlgorithm::Zstd);
        assert_eq!(parse_compression_algorithm("snappy").unwrap(), CompressionAlgorithm::Snappy);
        assert!(parse_compression_algorithm("invalid").is_err());
    }
    
    #[test]
    fn test_serialization() {
        let config = CacheConfig::production()
            .build()
            .unwrap();
        
        let json = serde_json::to_string(&config).unwrap();
        let deserialized: CacheConfig = serde_json::from_str(&json).unwrap();
        
        assert_eq!(config.enabled, deserialized.enabled);
        assert_eq!(config.memory_config.max_capacity, deserialized.memory_config.max_capacity);
    }
    
    #[test]
    fn test_with_memory_cache() {
        let memory_config = MemoryCacheConfig {
            max_capacity: 5_000,
            max_memory_mb: 256,
            eviction_policy: EvictionPolicy::LFU,
            default_ttl: Some(Duration::from_secs(600)),
            enable_statistics: true,
            weigher: WeigherType::ByteSize,
        };
        
        let config = CacheConfigBuilder::new()
            .with_memory_cache(memory_config)
            .build()
            .unwrap();
        
        assert_eq!(config.memory_config.max_capacity, 5_000);
        assert_eq!(config.memory_config.eviction_policy, EvictionPolicy::LFU);
    }
    
    #[test]
    fn test_with_compression() {
        let compression_config = CompressionConfig {
            enabled: true,
            algorithm: CompressionAlgorithm::Zstd,
            threshold_bytes: 2048,
            level: 5,
        };
        
        let config = CacheConfigBuilder::new()
            .with_compression(compression_config)
            .build()
            .unwrap();
        
        assert!(config.compression_config.enabled);
        assert_eq!(config.compression_config.algorithm, CompressionAlgorithm::Zstd);
        assert_eq!(config.compression_config.level, 5);
    }
    
    #[test]
    fn test_default_histogram_buckets() {
        let config = CacheConfigBuilder::new()
            .build()
            .unwrap();
        
        assert!(!config.metrics_config.histogram_buckets.is_empty());
    }
}