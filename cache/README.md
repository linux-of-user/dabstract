# Intelligent Caching Layer

A high-performance, multi-tier caching system with intelligent invalidation strategies, multiple backend support, and advanced features for optimizing database access patterns.

## Purpose

The `universal-db-cache` crate provides a sophisticated caching layer designed to dramatically reduce database load and improve query response times. It supports multiple caching backends (in-memory, Redis, distributed), intelligent eviction strategies, automatic cache warming, and predictive prefetching. The caching layer seamlessly integrates with the core database abstraction layer to provide transparent caching with strong consistency guarantees.

## Architecture Overview

### Multi-Tier Caching Strategy

The caching system implements a hierarchical, multi-tier architecture:

- **L1 Cache (In-Memory)**: Ultra-fast, lock-free concurrent cache using Moka for hot data with microsecond access times
- **L2 Cache (Redis)**: Distributed cache layer for shared data across application instances with millisecond access times
- **L3 Cache (Distributed)**: Multi-node cache coordination with consistency guarantees for large-scale deployments

### Key Architectural Principles

1. **Intelligent Cache Warming**: Proactively preload frequently accessed data based on historical access patterns
2. **Predictive Prefetching**: Anticipate future data needs and load data before it's requested
3. **Automatic Invalidation**: Smart invalidation strategies that maintain cache consistency without manual intervention
4. **Zero-Copy Operations**: Minimize memory allocations and copies for maximum performance
5. **Async-First Design**: Fully asynchronous API leveraging Tokio for non-blocking operations

## Planned Directory Structure

```
cache/
├── src/
│   ├── lib.rs                      # Cache module entry point with main Cache trait
│   ├── error.rs                    # Cache-specific error types
│   ├── config.rs                   # Cache configuration structures
│   ├── memory_cache.rs             # High-performance in-memory cache using Moka
│   ├── redis_cache.rs              # Redis-based distributed cache implementation
│   ├── distributed_cache.rs        # Multi-node distributed cache coordination
│   ├── cache_strategies/           # Eviction strategy implementations
│   │   ├── mod.rs                  # Strategy trait and common utilities
│   │   ├── lru.rs                  # Least Recently Used eviction
│   │   ├── lfu.rs                  # Least Frequently Used eviction
│   │   ├── ttl.rs                  # Time-To-Live expiration
│   │   └── adaptive.rs             # Adaptive strategy selection
│   ├── invalidation.rs             # Intelligent cache invalidation logic
│   ├── warming.rs                  # Cache warming and preloading
│   ├── prefetch.rs                 # Predictive prefetching engine
│   ├── compression.rs              # Transparent value compression
│   ├── metrics.rs                  # Cache metrics and monitoring
│   └── batch.rs                    # Batch operation support
├── tests/
│   ├── integration_tests.rs        # Integration tests with real backends
│   ├── consistency_tests.rs        # Cache consistency validation
│   ├── eviction_tests.rs           # Eviction policy tests
│   └── performance_tests.rs        # Performance benchmarks
├── benches/
│   ├── cache_operations.rs         # Benchmark cache operations
│   ├── eviction_strategies.rs      # Benchmark eviction algorithms
│   └── multi_tier.rs               # Multi-tier cache benchmarks
├── examples/
│   ├── basic_usage.rs              # Simple caching example
│   ├── redis_cache.rs              # Redis cache configuration
│   ├── multi_tier.rs               # Multi-tier cache setup
│   └── advanced_invalidation.rs   # Complex invalidation patterns
├── Cargo.toml
└── README.md
```

## Cache Backends

### In-Memory Cache

**Technology**: Moka - A high-performance, lock-free concurrent cache

**Features**:
- **Lock-Free Concurrency**: Thread-safe operations without traditional locks using atomic operations
- **Configurable Size**: Set maximum entry count or memory size limits
- **Multiple Eviction Policies**: LRU, LFU, TTL, or adaptive strategies
- **Expiration Support**: Per-entry TTL with automatic cleanup
- **Entry Weighing**: Custom weight calculation for size-based eviction
- **Statistics**: Built-in hit/miss rate tracking and performance metrics

**Use Cases**:
- Hot data that requires microsecond access times
- Single-instance applications
- Session data and temporary computations
- Frequently accessed configuration

**Configuration**:
```rust
MemoryCacheConfig {
    max_capacity: 10_000,           // Maximum number of entries
    max_memory_mb: 512,              // Maximum memory usage in MB
    eviction_policy: EvictionPolicy::LRU,
    default_ttl: Duration::from_secs(3600),
    enable_statistics: true,
}
```

### Redis Cache

**Technology**: Redis - High-performance distributed cache with advanced features

**Features**:
- **Distributed Caching**: Share cache across multiple application instances
- **Cluster Support**: Horizontal scaling with Redis Cluster
- **Sentinel Support**: High availability with automatic failover
- **Pub/Sub Invalidation**: Real-time cache invalidation across instances
- **Persistence Options**: RDB snapshots and AOF for durability
- **Data Structures**: Support for strings, hashes, lists, sets, sorted sets
- **Pipelining**: Batch multiple operations for reduced latency
- **Lua Scripts**: Atomic operations with server-side scripting

**Use Cases**:
- Multi-instance applications requiring shared cache
- Distributed systems with cache consistency requirements
- Session storage across load-balanced servers
- Rate limiting and distributed locks

**Configuration**:
```rust
RedisCacheConfig {
    connection_string: "redis://localhost:6379",
    cluster_mode: false,
    sentinel_addresses: vec![],
    pool_size: 10,
    connection_timeout: Duration::from_secs(5),
    default_ttl: Duration::from_secs(3600),
    enable_compression: true,
    compression_threshold: 1024,    // Compress values > 1KB
    enable_pubsub_invalidation: true,
}
```

### Distributed Cache

**Technology**: Custom distributed cache coordination layer

**Features**:
- **Multi-Node Coordination**: Coordinate cache across multiple nodes
- **Consistency Guarantees**: Configurable consistency levels (eventual, strong)
- **Partition Tolerance**: Continue operating during network partitions
- **Replication**: Replicate cache entries across nodes for availability
- **Gossip Protocol**: Efficient node discovery and state synchronization
- **Conflict Resolution**: Automatic conflict resolution using vector clocks

**Use Cases**:
- Large-scale distributed systems
- Multi-region deployments
- High-availability requirements
- Custom consistency requirements

**Configuration**:
```rust
DistributedCacheConfig {
    node_addresses: vec!["node1:8080", "node2:8080"],
    replication_factor: 3,
    consistency_level: ConsistencyLevel::Quorum,
    partition_strategy: PartitionStrategy::ConsistentHash,
    gossip_interval: Duration::from_secs(1),
    enable_conflict_resolution: true,
}
```

## Eviction Strategies

### LRU (Least Recently Used)

Evicts the least recently accessed items when the cache reaches capacity.

**Algorithm**: Maintains access order using a doubly-linked list; evicts from the tail

**Best For**:
- Workloads with temporal locality (recently accessed data likely to be accessed again)
- General-purpose caching
- Time-series data access patterns

**Characteristics**:
- O(1) access and eviction time complexity
- Low memory overhead
- Simple and predictable behavior

### LFU (Least Frequently Used)

Evicts items with the lowest access frequency.

**Algorithm**: Tracks access count for each entry; evicts entries with minimum count

**Best For**:
- Workloads with frequency-based access patterns
- Long-running caches where frequency matters more than recency
- Protecting popular items from eviction

**Characteristics**:
- O(log n) eviction time complexity
- Higher memory overhead for frequency tracking
- Better for skewed access distributions

**Enhancements**:
- **Window-TinyLFU**: Combines recency and frequency for improved hit rates
- **Decay**: Gradually reduce frequency counts to adapt to changing patterns

### TTL (Time To Live)

Automatically expires entries after a specified duration.

**Algorithm**: Associates each entry with an expiration timestamp; removes expired entries

**Best For**:
- Data with natural expiration (sessions, tokens, temporary computations)
- Compliance requirements (data retention policies)
- Preventing stale data

**Characteristics**:
- O(1) insertion and access
- Automatic cleanup with background tasks
- Configurable per-entry or global TTL

**Features**:
- **Sliding Expiration**: Reset TTL on each access
- **Absolute Expiration**: Fixed expiration time regardless of access
- **Lazy Deletion**: Remove expired entries on access
- **Active Deletion**: Background task to proactively remove expired entries

### Adaptive Strategy

Dynamically selects the best eviction strategy based on observed access patterns.

**Algorithm**: Monitors cache performance metrics and switches strategies to optimize hit rate

**Best For**:
- Workloads with changing access patterns
- Unknown or mixed access patterns
- Maximizing hit rate without manual tuning

**Characteristics**:
- Automatic strategy selection
- Continuous performance monitoring
- Adapts to workload changes

**Strategies Considered**:
- LRU for temporal locality
- LFU for frequency-based patterns
- Hybrid approaches for mixed workloads

**Metrics Used**:
- Hit rate trends
- Access pattern distribution
- Eviction effectiveness
- Memory pressure

## Invalidation Logic

### Write-Through Invalidation

Synchronously invalidate cache entries on write operations.

**Behavior**: When data is written to the database, immediately invalidate corresponding cache entries

**Guarantees**: Strong consistency - reads always see the latest data

**Use Cases**:
- Applications requiring strong consistency
- Critical data that must always be current
- Low write frequency workloads

**Trade-offs**:
- Higher write latency due to synchronous invalidation
- Reduced cache hit rate after writes
- Simpler consistency model

### Write-Behind Invalidation

Asynchronously invalidate cache entries after write operations.

**Behavior**: Write operations return immediately; invalidation happens in the background

**Guarantees**: Eventual consistency - brief window where stale data may be served

**Use Cases**:
- High write throughput requirements
- Applications tolerating eventual consistency
- Non-critical data with acceptable staleness

**Trade-offs**:
- Lower write latency
- Potential for serving stale data
- More complex consistency model

**Configuration**:
- Invalidation delay window
- Batch invalidation for efficiency
- Retry logic for failed invalidations

### Pattern-Based Invalidation

Invalidate multiple cache entries matching a pattern.

**Behavior**: Use key patterns (wildcards, prefixes) to invalidate related entries

**Examples**:
- `user:123:*` - Invalidate all data for user 123
- `product:*:price` - Invalidate all product prices
- `session:*` - Invalidate all sessions

**Use Cases**:
- Bulk invalidation operations
- Related data invalidation
- Namespace-based cache management

**Implementation**:
- Pattern matching using glob or regex
- Efficient scanning with Redis SCAN command
- Batch invalidation for performance

### Dependency Tracking

Automatically invalidate dependent cache entries.

**Behavior**: Track dependencies between cache entries; invalidate dependents when source changes

**Example**:
```
user:123 -> [user:123:profile, user:123:orders, user:123:preferences]
```
When `user:123` is invalidated, automatically invalidate all dependent entries.

**Use Cases**:
- Complex data relationships
- Derived or computed data
- Maintaining referential integrity in cache

**Implementation**:
- Dependency graph tracking
- Cascading invalidation
- Circular dependency detection

## Performance Features

### Cache Warming

Proactively preload frequently accessed data into the cache.

**Strategies**:
- **On Startup**: Load critical data when application starts
- **Scheduled**: Periodically refresh cache with popular data
- **Predictive**: Use historical access patterns to identify data to warm
- **Manual**: API for explicit cache warming

**Benefits**:
- Eliminate cold start latency
- Maintain high hit rates
- Reduce database load during peak times

**Configuration**:
```rust
CacheWarmingConfig {
    enabled: true,
    warmup_on_startup: true,
    warmup_queries: vec![
        "SELECT * FROM popular_products LIMIT 100",
        "SELECT * FROM active_users",
    ],
    scheduled_warmup: Some(Duration::from_hours(6)),
    max_warmup_time: Duration::from_secs(60),
}
```

### Prefetching

Predictively load data before it's requested.

**Strategies**:
- **Sequential Prefetching**: Load next items in a sequence (pagination, time-series)
- **Association-Based**: Load related data based on access patterns
- **ML-Based**: Use machine learning to predict future accesses
- **Explicit Hints**: Application provides prefetch hints

**Benefits**:
- Reduce perceived latency
- Improve user experience
- Optimize batch operations

**Example**:
```rust
// When user:123 is accessed, prefetch related data
cache.get("user:123").await?;
// Automatically prefetches:
// - user:123:profile
// - user:123:recent_orders
// - user:123:preferences
```

### Compression

Transparently compress large cache values to reduce memory usage.

**Algorithms**:
- **LZ4**: Fast compression/decompression, moderate compression ratio
- **Zstd**: Excellent compression ratio, good performance
- **Snappy**: Very fast, lower compression ratio

**Configuration**:
- Compression threshold (only compress values above size)
- Algorithm selection based on value characteristics
- Automatic compression/decompression

**Benefits**:
- Reduce memory usage by 50-80% for compressible data
- Store more entries in same memory footprint
- Reduce network bandwidth for distributed caches

### Batching

Batch multiple cache operations for improved efficiency.

**Operations**:
- **Batch Get**: Retrieve multiple keys in single operation
- **Batch Set**: Store multiple key-value pairs together
- **Batch Delete**: Remove multiple keys at once
- **Pipelining**: Send multiple commands without waiting for responses

**Benefits**:
- Reduce network round trips
- Improve throughput
- Lower latency for bulk operations

**Example**:
```rust
// Instead of multiple individual gets:
let value1 = cache.get("key1").await?;
let value2 = cache.get("key2").await?;
let value3 = cache.get("key3").await?;

// Use batch get:
let values = cache.batch_get(&["key1", "key2", "key3"]).await?;
```

## Monitoring and Observability

### Cache Metrics

**Hit/Miss Rates**:
- Overall hit rate percentage
- Hit rate by cache tier (L1, L2, L3)
- Hit rate trends over time
- Miss rate analysis

**Eviction Statistics**:
- Eviction count by strategy
- Eviction rate (evictions per second)
- Eviction reasons (size, TTL, manual)
- Average entry lifetime

**Memory Usage**:
- Current memory usage
- Memory usage by cache tier
- Entry count
- Average entry size
- Memory pressure indicators

**Latency Metrics**:
- P50, P95, P99 latency for cache operations
- Latency by operation type (get, set, delete)
- Latency by cache tier
- Slow operation tracking

**Throughput Metrics**:
- Operations per second
- Throughput by operation type
- Throughput by cache tier
- Peak throughput tracking

### Integration with Observability Tools

**Prometheus**:
- Export metrics in Prometheus format
- Custom metrics for application-specific tracking
- Alerting rules for cache health

**OpenTelemetry**:
- Distributed tracing for cache operations
- Span attributes for cache hits/misses
- Integration with APM tools

**Logging**:
- Structured logging with tracing crate
- Configurable log levels
- Cache operation audit trail

## Configuration

### Cache Size Limits

```rust
CacheSizeLimits {
    max_entries: 100_000,           // Maximum number of entries
    max_memory_mb: 1024,             // Maximum memory usage
    max_entry_size_kb: 1024,         // Maximum size per entry
    warn_threshold: 0.8,             // Warn at 80% capacity
}
```

### TTL Settings

```rust
TtlSettings {
    default_ttl: Duration::from_secs(3600),     // 1 hour default
    min_ttl: Duration::from_secs(60),           // Minimum 1 minute
    max_ttl: Duration::from_secs(86400),        // Maximum 24 hours
    sliding_expiration: false,                   // Reset TTL on access
}
```

### Eviction Policies

```rust
EvictionConfig {
    strategy: EvictionStrategy::Adaptive,
    lru_config: LruConfig { /* ... */ },
    lfu_config: LfuConfig { /* ... */ },
    adaptive_config: AdaptiveConfig {
        evaluation_interval: Duration::from_secs(60),
        min_samples: 1000,
        strategy_switch_threshold: 0.05,  // 5% hit rate improvement
    },
}
```

### Redis Connection Settings

```rust
RedisConnectionConfig {
    connection_string: "redis://localhost:6379",
    database: 0,
    username: None,
    password: None,
    pool_size: 10,
    min_idle: 2,
    max_lifetime: Duration::from_secs(1800),
    connection_timeout: Duration::from_secs(5),
    command_timeout: Duration::from_secs(1),
    retry_attempts: 3,
    retry_delay: Duration::from_millis(100),
    enable_tls: false,
    tls_config: None,
}
```

## Testing Strategy

### Performance Benchmarks

**Benchmark Scenarios**:
- Single-threaded cache operations (get, set, delete)
- Multi-threaded concurrent access
- Cache hit vs. miss performance
- Eviction strategy performance
- Compression overhead
- Batch operation efficiency
- Multi-tier cache latency

**Benchmark Tools**:
- Criterion.rs for microbenchmarks
- Custom load testing for realistic scenarios
- Comparison against raw Redis and other caching libraries

**Performance Targets**:
- In-memory cache: < 1μs per operation
- Redis cache: < 1ms per operation
- Hit rate: > 90% for typical workloads
- Throughput: > 100k ops/sec per core

### Cache Consistency Tests

**Test Scenarios**:
- Write-through invalidation correctness
- Write-behind eventual consistency
- Multi-tier cache coherency
- Concurrent access consistency
- Invalidation propagation
- Dependency tracking correctness

**Test Approaches**:
- Property-based testing with proptest
- Concurrent stress testing
- Chaos engineering (network partitions, node failures)
- Linearizability checking

### Eviction Policy Validation

**Test Scenarios**:
- LRU eviction order correctness
- LFU frequency tracking accuracy
- TTL expiration timing
- Adaptive strategy selection
- Memory limit enforcement
- Entry weighing accuracy

**Test Approaches**:
- Unit tests for each strategy
- Simulation with known access patterns
- Comparison against reference implementations
- Edge case testing (empty cache, full cache, single entry)

### Integration Tests

**Test Scenarios**:
- Integration with real Redis instance
- Multi-tier cache coordination
- Cache warming and prefetching
- Compression and decompression
- Batch operations
- Monitoring and metrics collection

**Test Infrastructure**:
- Testcontainers for Redis instances
- Mock backends for unit testing
- Test fixtures for common scenarios
- Automated test data generation

## Usage Examples

### Basic In-Memory Cache

```rust
use universal_db_cache::{MemoryCache, CacheConfig};

// Create in-memory cache with LRU eviction
let cache = MemoryCache::new(CacheConfig {
    max_capacity: 10_000,
    eviction_policy: EvictionPolicy::LRU,
    default_ttl: Duration::from_secs(3600),
    ..Default::default()
});

// Store value
cache.set("user:123", user_data).await?;

// Retrieve value
if let Some(user) = cache.get("user:123").await? {
    println!("Cache hit: {:?}", user);
} else {
    println!("Cache miss");
}
```

### Redis Distributed Cache

```rust
use universal_db_cache::{RedisCache, RedisCacheConfig};

// Create Redis cache with compression
let cache = RedisCache::new(RedisCacheConfig {
    connection_string: "redis://localhost:6379",
    enable_compression: true,
    compression_threshold: 1024,
    enable_pubsub_invalidation: true,
    ..Default::default()
}).await?;

// Cache operations work the same as in-memory
cache.set("session:abc", session_data).await?;
let session = cache.get("session:abc").await?;
```

### Multi-Tier Cache

```rust
use universal_db_cache::{MultiTierCache, CacheConfig};

// Create multi-tier cache (L1: memory, L2: Redis)
let cache = MultiTierCache::builder()
    .with_l1_memory(MemoryCacheConfig {
        max_capacity: 1_000,
        eviction_policy: EvictionPolicy::LRU,
        ..Default::default()
    })
    .with_l2_redis(RedisCacheConfig {
        connection_string: "redis://localhost:6379",
        ..Default::default()
    })
    .build()
    .await?;

// Automatically uses L1 for hot data, L2 for warm data
cache.set("product:456", product_data).await?;
```

## Future Enhancements

- **Adaptive Compression**: Automatically select compression algorithm based on data characteristics
- **Machine Learning Prefetching**: Use ML models to predict access patterns
- **Distributed Transactions**: Support for transactional cache operations across nodes
- **Query Result Caching**: Automatic caching of query results with intelligent invalidation
- **Tiered Storage**: Extend to L4 cache using SSD or persistent storage
- **Cache Partitioning**: Partition cache by tenant or namespace for multi-tenancy
- **Advanced Monitoring**: Real-time cache visualization and anomaly detection
- **Cost Optimization**: Automatic tier selection based on cost and performance trade-offs

## Dependencies

- **moka**: High-performance concurrent cache for in-memory caching
- **redis**: Redis client for distributed caching
- **tokio**: Async runtime for non-blocking operations
- **serde**: Serialization/deserialization for cache values
- **thiserror**: Error handling
- **tracing**: Structured logging and instrumentation
- **prometheus**: Metrics collection and export
- **lz4**: Fast compression algorithm
- **zstd**: High-ratio compression algorithm

## Contributing

Contributions are welcome! Please see the main project [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.

## License

This crate is part of the Universal Database Abstraction Layer project and is licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](../LICENSE-APACHE))
- MIT License ([LICENSE-MIT](../LICENSE-MIT))

at your option.