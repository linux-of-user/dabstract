//! # Universal Database Abstraction Layer - Cache Module
//!
//! This module provides a comprehensive multi-tier intelligent caching system with support
//! for in-memory, Redis, and distributed caching. It includes multiple eviction strategies,
//! intelligent invalidation, cache warming, predictive prefetching, compression, and
//! comprehensive metrics.
//!
//! ## Features
//!
//! - **Multi-Tier Caching**: L1 (in-memory), L2 (Redis), L3 (distributed) with automatic promotion
//! - **Eviction Strategies**: LRU, LFU, TTL, and adaptive strategies
//! - **Intelligent Invalidation**: Write-through, write-behind, pattern-based, and dependency tracking
//! - **Cache Warming**: On-startup, scheduled, and predictive warming to eliminate cold starts
//! - **Predictive Prefetching**: Sequential, association-based, and ML-based prefetching
//! - **Compression**: Transparent compression with LZ4, Zstd, and Snappy algorithms
//! - **Batch Operations**: Efficient batch get, set, and delete operations
//! - **Comprehensive Metrics**: Prometheus and OpenTelemetry integration
//!
//! ## Architecture
//!
//! The cache module is organized into several submodules:
//!
//! - `error`: Comprehensive error types for cache operations
//! - `config`: Configuration structures with builder pattern and presets
//! - `memory_cache`: High-performance in-memory cache using Moka
//! - `redis_cache`: Redis-based distributed cache with cluster support
//! - `distributed_cache`: Multi-node distributed cache with consistency guarantees
//! - `cache_strategies`: Eviction strategies (LRU, LFU, TTL, Adaptive)
//! - `invalidation`: Intelligent cache invalidation mechanisms
//! - `warming`: Cache warming and preloading
//! - `prefetch`: Predictive prefetching
//! - `compression`: Transparent value compression
//! - `metrics`: Comprehensive metrics and monitoring
//! - `batch`: Batch operation support
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use universal_db_cache::{CacheContext, CacheConfig};
//!
//! # async fn example() -> universal_db_cache::Result<()> {
//! // Create cache configuration
//! let config = CacheConfig::production();
//!
//! // Initialize cache context
//! let cache = CacheContext::new(config).await?;
//!
//! // Store data in cache
//! cache.set("user:123", b"John Doe".to_vec(), None).await?;
//!
//! // Retrieve data from cache
//! if let Some(data) = cache.get("user:123").await? {
//!     println!("Cached data: {:?}", data);
//! }
//!
//! // Delete from cache
//! cache.delete("user:123").await?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Multi-Tier Caching Example
//!
//! ```rust,no_run
//! use universal_db_cache::{CacheContext, CacheConfig, CacheTier};
//!
//! # async fn example() -> universal_db_cache::Result<()> {
//! let config = CacheConfig::builder()
//!     .with_memory_cache(Default::default())
//!     .with_redis_cache(Default::default())
//!     .build()?;
//!
//! let cache = CacheContext::new(config).await?;
//!
//! // Get from specific tier
//! let data = cache.with_tier(CacheTier::L1).get("key").await?;
//!
//! // Set with TTL
//! cache.set("session:abc", b"data".to_vec(), Some(std::time::Duration::from_secs(3600))).await?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Eviction Strategy Example
//!
//! ```rust,no_run
//! use universal_db_cache::{
//!     MemoryCacheConfig, EvictionPolicy, CacheConfig
//! };
//!
//! # async fn example() -> universal_db_cache::Result<()> {
//! // Configure LRU eviction
//! let memory_config = MemoryCacheConfig::builder()
//!     .max_capacity(10_000)
//!     .eviction_policy(EvictionPolicy::LRU)
//!     .build()?;
//!
//! let config = CacheConfig::builder()
//!     .with_memory_cache(memory_config)
//!     .build()?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Cache Invalidation Example
//!
//! ```rust,no_run
//! use universal_db_cache::{CacheContext, CacheConfig};
//!
//! # async fn example() -> universal_db_cache::Result<()> {
//! let cache = CacheContext::new(CacheConfig::default()).await?;
//!
//! // Invalidate single key
//! cache.invalidate("user:123").await?;
//!
//! // Invalidate by pattern
//! let invalidated = cache.invalidate_pattern("user:*").await?;
//! println!("Invalidated {} keys", invalidated.len());
//!
//! // Invalidate with dependencies
//! cache.track_dependency("user:123", "profile:123").await?;
//! cache.invalidate_dependencies("user:123").await?;
//!
//! # Ok(())
//! # }
//! ```
//!
//! ## Compression Example
//!
//! ```rust,no_run
//! use universal_db_cache::{
//!     CacheConfig, CompressionConfig, CompressionAlgorithm
//! };
//!
//! # async fn example() -> universal_db_cache::Result<()> {
//! let compression = CompressionConfig::builder()
//!     .enabled(true)
//!     .algorithm(CompressionAlgorithm::LZ4)
//!     .threshold_bytes(1024)
//!     .build()?;
//!
//! let config = CacheConfig::builder()
//!     .with_compression(compression)
//!     .build()?;
//!
//! // Compression is transparent - large values are automatically compressed
//! # Ok(())
//! # }
//! ```

#![deny(unsafe_code)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::too_many_lines)]

// ============================================================================
// Module Declarations
// ============================================================================

pub mod error;
pub mod config;
pub mod memory_cache;
pub mod redis_cache;
pub mod distributed_cache;
pub mod cache_strategies;
pub mod invalidation;
pub mod warming;
pub mod prefetch;
pub mod compression;
pub mod metrics;
pub mod batch;

// ============================================================================
// External Crate Imports
// ============================================================================

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

// ============================================================================
// Re-exports
// ============================================================================

// Error types
pub use error::{CacheError, Result};
pub use error::{MemoryError, RedisError, DistributedError};

// Configuration types
pub use config::{CacheConfig, CacheConfigBuilder};
pub use config::{MemoryCacheConfig, RedisCacheConfig, DistributedCacheConfig};
pub use config::{CompressionConfig, MetricsConfig, EvictionPolicy};
pub use config::{CompressionAlgorithm, ConsistencyLevel, PartitionStrategy};

// Cache implementations
pub use memory_cache::MemoryCache;
pub use redis_cache::RedisCache;
pub use distributed_cache::DistributedCache;

// Strategy types
pub use cache_strategies::{EvictionStrategy, LruStrategy, LfuStrategy, TtlStrategy, AdaptiveStrategy};

// Invalidation types
pub use invalidation::{CacheInvalidator, InvalidationMode};

// Warming types
pub use warming::CacheWarmer;

// Prefetch types
pub use prefetch::Prefetcher;

// Compression types
pub use compression::Compressor;

// Metrics types
pub use metrics::{CacheMetrics, CacheMetricsSnapshot};

// Batch types
pub use batch::BatchOperations;

// ============================================================================
// Core Trait Definitions
// ============================================================================

/// Main caching interface for all cache implementations
///
/// This trait defines the core interface for cache operations. Implementations
/// provide tier-specific functionality while maintaining a consistent API.
///
/// # Example
///
/// ```rust,no_run
/// use universal_db_cache::{Cache, MemoryCache, MemoryCacheConfig};
///
/// # async fn example() -> universal_db_cache::Result<()> {
/// let cache = MemoryCache::new(MemoryCacheConfig::default())?;
///
/// // Store value
/// cache.set("key", b"value".to_vec(), None).await?;
///
/// // Retrieve value
/// if let Some(value) = cache.get("key").await? {
///     println!("Found: {:?}", value);
/// }
///
/// // Delete value
/// cache.delete("key").await?;
/// # Ok(())
/// # }
/// ```
#[async_trait]
pub trait Cache: Send + Sync {
    /// Retrieve a value from the cache
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key to retrieve
    ///
    /// # Returns
    ///
    /// Optional value if found, None if not found, or an error
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    
    /// Store a value in the cache
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key
    /// * `value` - Value to store
    /// * `ttl` - Optional time-to-live duration
    ///
    /// # Returns
    ///
    /// Ok if stored successfully, error otherwise
    async fn set(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<()>;
    
    /// Delete a value from the cache
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key to delete
    ///
    /// # Returns
    ///
    /// Ok if deleted successfully, error otherwise
    async fn delete(&self, key: &str) -> Result<()>;
    
    /// Check if a key exists in the cache
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key to check
    ///
    /// # Returns
    ///
    /// True if key exists, false otherwise, or an error
    async fn exists(&self, key: &str) -> Result<bool>;
    
    /// Clear all entries from the cache
    ///
    /// # Returns
    ///
    /// Ok if cleared successfully, error otherwise
    async fn clear(&self) -> Result<()>;
    
    /// Get the current number of entries in the cache
    ///
    /// # Returns
    ///
    /// Number of entries or an error
    async fn size(&self) -> Result<usize>;
}

/// Eviction strategy interface for cache implementations
///
/// This trait defines the interface for cache eviction policies. Implementations
/// determine which entries to evict when the cache reaches capacity.
pub trait CacheStrategy: Send + Sync {
    /// Determine if eviction is needed based on cache statistics
    ///
    /// # Arguments
    ///
    /// * `stats` - Current cache statistics
    ///
    /// # Returns
    ///
    /// True if eviction should occur, false otherwise
    fn should_evict(&self, stats: &CacheStats) -> bool;
    
    /// Select a victim entry for eviction
    ///
    /// # Arguments
    ///
    /// * `entries` - Available cache entries
    ///
    /// # Returns
    ///
    /// Optional key of entry to evict
    fn select_victim(&self, entries: &[CacheEntry]) -> Option<String>;
    
    /// Update strategy state when an entry is accessed
    ///
    /// # Arguments
    ///
    /// * `key` - Key that was accessed
    fn on_access(&mut self, key: &str);
    
    /// Update strategy state when an entry is inserted
    ///
    /// # Arguments
    ///
    /// * `key` - Key that was inserted
    /// * `size` - Size of the inserted entry
    fn on_insert(&mut self, key: &str, size: usize);
    
    /// Update strategy state when an entry is evicted
    ///
    /// # Arguments
    ///
    /// * `key` - Key that was evicted
    fn on_evict(&mut self, key: &str);
    
    /// Get the strategy name
    ///
    /// # Returns
    ///
    /// Strategy name as a string
    fn name(&self) -> &str;
}

/// Cache invalidation interface
///
/// This trait defines the interface for cache invalidation operations,
/// supporting various invalidation strategies.
#[async_trait]
pub trait CacheInvalidatorTrait: Send + Sync {
    /// Invalidate a single cache key
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key to invalidate
    ///
    /// # Returns
    ///
    /// Ok if invalidated successfully, error otherwise
    async fn invalidate(&self, key: &str) -> Result<()>;
    
    /// Invalidate all keys matching a pattern
    ///
    /// # Arguments
    ///
    /// * `pattern` - Pattern to match (supports wildcards)
    ///
    /// # Returns
    ///
    /// List of invalidated keys or an error
    async fn invalidate_pattern(&self, pattern: &str) -> Result<Vec<String>>;
    
    /// Invalidate all keys that depend on the given key
    ///
    /// # Arguments
    ///
    /// * `key` - Key whose dependencies should be invalidated
    ///
    /// # Returns
    ///
    /// List of invalidated keys or an error
    async fn invalidate_dependencies(&self, key: &str) -> Result<Vec<String>>;
}

// ============================================================================
// Core Type Definitions
// ============================================================================

/// Cache entry metadata
///
/// Contains metadata about a cached entry including access patterns,
/// size, and expiration information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    /// Cache key
    pub key: String,
    
    /// Value size in bytes
    pub size: usize,
    
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    
    /// Last access timestamp
    pub last_accessed: DateTime<Utc>,
    
    /// Number of times accessed
    pub access_count: u64,
    
    /// Time-to-live duration
    pub ttl: Option<Duration>,
    
    /// Expiration timestamp
    pub expires_at: Option<DateTime<Utc>>,
}

impl CacheEntry {
    /// Create a new cache entry
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key
    /// * `size` - Value size in bytes
    /// * `ttl` - Optional time-to-live
    ///
    /// # Returns
    ///
    /// A new cache entry
    pub fn new(key: String, size: usize, ttl: Option<Duration>) -> Self {
        let now = Utc::now();
        let expires_at = ttl.map(|d| now + chrono::Duration::from_std(d).unwrap());
        
        Self {
            key,
            size,
            created_at: now,
            last_accessed: now,
            access_count: 0,
            ttl,
            expires_at,
        }
    }
    
    /// Check if the entry has expired
    ///
    /// # Returns
    ///
    /// True if expired, false otherwise
    pub fn is_expired(&self) -> bool {
        if let Some(expires_at) = self.expires_at {
            Utc::now() > expires_at
        } else {
            false
        }
    }
    
    /// Get the age of the entry
    ///
    /// # Returns
    ///
    /// Duration since creation
    pub fn age(&self) -> Duration {
        let duration = Utc::now() - self.created_at;
        duration.to_std().unwrap_or(Duration::from_secs(0))
    }
    
    /// Get the time since last access
    ///
    /// # Returns
    ///
    /// Duration since last access
    pub fn time_since_access(&self) -> Duration {
        let duration = Utc::now() - self.last_accessed;
        duration.to_std().unwrap_or(Duration::from_secs(0))
    }
}

/// Cache statistics
///
/// Contains metrics about cache performance and utilization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    /// Total cache hits
    pub hits: u64,
    
    /// Total cache misses
    pub misses: u64,
    
    /// Total evictions
    pub evictions: u64,
    
    /// Current cache size in bytes
    pub size: usize,
    
    /// Maximum cache capacity in bytes
    pub capacity: usize,
    
    /// Current number of entries
    pub entry_count: usize,
    
    /// Maximum number of entries
    pub max_entries: usize,
}

impl CacheStats {
    /// Calculate the cache hit rate
    ///
    /// # Returns
    ///
    /// Hit rate as a percentage (0.0 to 100.0)
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            (self.hits as f64 / total as f64) * 100.0
        }
    }
    
    /// Check if the cache is full
    ///
    /// # Returns
    ///
    /// True if cache is at capacity, false otherwise
    pub fn is_full(&self) -> bool {
        self.size >= self.capacity || self.entry_count >= self.max_entries
    }
    
    /// Calculate cache utilization
    ///
    /// # Returns
    ///
    /// Utilization as a percentage (0.0 to 100.0)
    pub fn utilization(&self) -> f64 {
        if self.capacity == 0 {
            0.0
        } else {
            (self.size as f64 / self.capacity as f64) * 100.0
        }
    }
}

impl Default for CacheStats {
    fn default() -> Self {
        Self {
            hits: 0,
            misses: 0,
            evictions: 0,
            size: 0,
            capacity: usize::MAX,
            entry_count: 0,
            max_entries: usize::MAX,
        }
    }
}

/// Cache tier enumeration
///
/// Represents the different tiers in a multi-tier caching system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheTier {
    /// L1 cache - In-memory (fastest)
    L1,
    
    /// L2 cache - Redis (fast, distributed)
    L2,
    
    /// L3 cache - Distributed cache (scalable)
    L3,
}

impl CacheTier {
    /// Get the tier name
    ///
    /// # Returns
    ///
    /// Tier name as a string
    pub fn name(&self) -> &str {
        match self {
            CacheTier::L1 => "L1",
            CacheTier::L2 => "L2",
            CacheTier::L3 => "L3",
        }
    }
}

// ============================================================================
// Cache Context
// ============================================================================

/// Unified cache context aggregating all cache tiers
///
/// This structure provides a single entry point for all caching operations,
/// integrating in-memory, Redis, and distributed caching with automatic
/// tier promotion and intelligent invalidation.
///
/// # Example
///
/// ```rust,no_run
/// use universal_db_cache::{CacheContext, CacheConfig};
///
/// # async fn example() -> universal_db_cache::Result<()> {
/// let config = CacheConfig::production();
/// let cache = CacheContext::new(config).await?;
///
/// // Use cache context for operations
/// cache.set("key", b"value".to_vec(), None).await?;
/// let value = cache.get("key").await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct CacheContext {
    /// Cache configuration
    config: Arc<CacheConfig>,
    
    /// L1 in-memory cache
    memory_cache: Option<Arc<MemoryCache>>,
    
    /// L2 Redis cache
    redis_cache: Option<Arc<RedisCache>>,
    
    /// L3 distributed cache
    distributed_cache: Option<Arc<DistributedCache>>,
    
    /// Cache invalidator
    invalidator: Option<Arc<CacheInvalidator>>,
    
    /// Metrics collector
    metrics: Arc<CacheMetrics>,
    
    /// Current tier for operations
    current_tier: Option<CacheTier>,
}

impl CacheContext {
    /// Create a new cache context with the given configuration
    ///
    /// # Arguments
    ///
    /// * `config` - Cache configuration
    ///
    /// # Returns
    ///
    /// A new cache context or an error
    ///
    /// # Errors
    ///
    /// Returns an error if any cache component fails to initialize
    pub async fn new(config: CacheConfig) -> Result<Self> {
        let config = Arc::new(config);
        
        // Initialize L1 memory cache if enabled
        let memory_cache = if config.memory_config.is_some() {
            Some(Arc::new(MemoryCache::new(
                config.memory_config.as_ref().unwrap().clone()
            )?))
        } else {
            None
        };
        
        // Initialize L2 Redis cache if enabled
        let redis_cache = if config.redis_config.is_some() {
            Some(Arc::new(RedisCache::new(
                config.redis_config.as_ref().unwrap().clone()
            ).await?))
        } else {
            None
        };
        
        // Initialize L3 distributed cache if enabled
        let distributed_cache = if config.distributed_config.is_some() {
            Some(Arc::new(DistributedCache::new(
                config.distributed_config.as_ref().unwrap().clone()
            ).await?))
        } else {
            None
        };
        
        // Initialize invalidator
        let invalidator = Some(Arc::new(CacheInvalidator::new(
            memory_cache.clone(),
            redis_cache.clone(),
            distributed_cache.clone(),
        )?));
        
        // Initialize metrics
        let metrics = Arc::new(CacheMetrics::new(config.metrics_config.clone())?);
        
        Ok(Self {
            config,
            memory_cache,
            redis_cache,
            distributed_cache,
            invalidator,
            metrics,
            current_tier: None,
        })
    }
    
    /// Set the current tier for subsequent operations
    ///
    /// # Arguments
    ///
    /// * `tier` - Cache tier to use
    ///
    /// # Returns
    ///
    /// Self for method chaining
    pub fn with_tier(&self, tier: CacheTier) -> Self {
        let mut ctx = self.clone();
        ctx.current_tier = Some(tier);
        ctx
    }
    
    /// Get a value from the cache
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key
    ///
    /// # Returns
    ///
    /// Optional value if found, None if not found, or an error
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        // Try L1 first
        if let Some(cache) = &self.memory_cache {
            if let Some(value) = cache.get(key).await? {
                self.metrics.record_hit(CacheTier::L1).await;
                return Ok(Some(value));
            }
        }
        
        // Try L2 next
        if let Some(cache) = &self.redis_cache {
            if let Some(value) = cache.get(key).await? {
                self.metrics.record_hit(CacheTier::L2).await;
                // Promote to L1
                if let Some(l1) = &self.memory_cache {
                    let _ = l1.set(key, value.clone(), None).await;
                }
                return Ok(Some(value));
            }
        }
        
        // Try L3 last
        if let Some(cache) = &self.distributed_cache {
            if let Some(value) = cache.get(key).await? {
                self.metrics.record_hit(CacheTier::L3).await;
                // Promote to L2 and L1
                if let Some(l2) = &self.redis_cache {
                    let _ = l2.set(key, value.clone(), None).await;
                }
                if let Some(l1) = &self.memory_cache {
                    let _ = l1.set(key, value.clone(), None).await;
                }
                return Ok(Some(value));
            }
        }
        
        self.metrics.record_miss().await;
        Ok(None)
    }
    
    /// Set a value in the cache
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key
    /// * `value` - Value to store
    /// * `ttl` - Optional time-to-live
    ///
    /// # Returns
    ///
    /// Ok if stored successfully, error otherwise
    pub async fn set(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<()> {
        // Write to all tiers
        if let Some(cache) = &self.memory_cache {
            cache.set(key, value.clone(), ttl).await?;
        }
        
        if let Some(cache) = &self.redis_cache {
            cache.set(key, value.clone(), ttl).await?;
        }
        
        if let Some(cache) = &self.distributed_cache {
            cache.set(key, value, ttl).await?;
        }
        
        Ok(())
    }
    
    /// Delete a value from the cache
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key to delete
    ///
    /// # Returns
    ///
    /// Ok if deleted successfully, error otherwise
    pub async fn delete(&self, key: &str) -> Result<()> {
        if let Some(invalidator) = &self.invalidator {
            invalidator.invalidate(key).await?;
        }
        Ok(())
    }
    
    /// Invalidate a cache key
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key to invalidate
    ///
    /// # Returns
    ///
    /// Ok if invalidated successfully, error otherwise
    pub async fn invalidate(&self, key: &str) -> Result<()> {
        if let Some(invalidator) = &self.invalidator {
            invalidator.invalidate(key).await?;
        }
        Ok(())
    }
    
    /// Invalidate keys matching a pattern
    ///
    /// # Arguments
    ///
    /// * `pattern` - Pattern to match
    ///
    /// # Returns
    ///
    /// List of invalidated keys or an error
    pub async fn invalidate_pattern(&self, pattern: &str) -> Result<Vec<String>> {
        if let Some(invalidator) = &self.invalidator {
            invalidator.invalidate_pattern(pattern).await
        } else {
            Ok(Vec::new())
        }
    }
    
    /// Track a dependency between keys
    ///
    /// # Arguments
    ///
    /// * `source` - Source key
    /// * `dependent` - Dependent key
    ///
    /// # Returns
    ///
    /// Ok if tracked successfully, error otherwise
    pub async fn track_dependency(&self, source: &str, dependent: &str) -> Result<()> {
        if let Some(invalidator) = &self.invalidator {
            invalidator.track_dependency(source, dependent).await?;
        }
        Ok(())
    }
    
    /// Invalidate dependencies of a key
    ///
    /// # Arguments
    ///
    /// * `key` - Key whose dependencies should be invalidated
    ///
    /// # Returns
    ///
    /// List of invalidated keys or an error
    pub async fn invalidate_dependencies(&self, key: &str) -> Result<Vec<String>> {
        if let Some(invalidator) = &self.invalidator {
            invalidator.invalidate_dependencies(key).await
        } else {
            Ok(Vec::new())
        }
    }
    
    /// Get cache metrics
    ///
    /// # Returns
    ///
    /// Cache metrics snapshot
    pub async fn get_metrics(&self) -> CacheMetricsSnapshot {
        self.metrics.snapshot().await
    }
    
    /// Get the cache configuration
    ///
    /// # Returns
    ///
    /// Reference to the cache configuration
    pub fn config(&self) -> &CacheConfig {
        &self.config
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_entry_creation() {
        let entry = CacheEntry::new("test".to_string(), 100, None);
        assert_eq!(entry.key, "test");
        assert_eq!(entry.size, 100);
        assert_eq!(entry.access_count, 0);
        assert!(!entry.is_expired());
    }

    #[test]
    fn test_cache_entry_expiration() {
        let entry = CacheEntry::new(
            "test".to_string(),
            100,
            Some(Duration::from_secs(0))
        );
        std::thread::sleep(Duration::from_millis(10));
        assert!(entry.is_expired());
    }

    #[test]
    fn test_cache_stats_hit_rate() {
        let stats = CacheStats {
            hits: 80,
            misses: 20,
            evictions: 0,
            size: 1000,
            capacity: 10000,
            entry_count: 10,
            max_entries: 100,
        };
        assert_eq!(stats.hit_rate(), 80.0);
    }

    #[test]
    fn test_cache_stats_utilization() {
        let stats = CacheStats {
            hits: 0,
            misses: 0,
            evictions: 0,
            size: 5000,
            capacity: 10000,
            entry_count: 50,
            max_entries: 100,
        };
        assert_eq!(stats.utilization(), 50.0);
    }

    #[test]
    fn test_cache_stats_is_full() {
        let mut stats = CacheStats::default();
        assert!(!stats.is_full());
        
        stats.size = stats.capacity;
        assert!(stats.is_full());
    }

    #[test]
    fn test_cache_tier_name() {
        assert_eq!(CacheTier::L1.name(), "L1");
        assert_eq!(CacheTier::L2.name(), "L2");
        assert_eq!(CacheTier::L3.name(), "L3");
    }

    #[test]
    fn test_cache_tier_equality() {
        assert_eq!(CacheTier::L1, CacheTier::L1);
        assert_ne!(CacheTier::L1, CacheTier::L2);
    }
}