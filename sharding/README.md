# Database Sharding Module

A comprehensive horizontal database scaling solution providing intelligent sharding strategies, automatic rebalancing, and cross-shard transaction support for the Universal Database Abstraction Layer.

## Purpose

The sharding module enables horizontal database scaling by distributing data across multiple database instances (shards) while maintaining a unified interface for applications. It provides:

- **Transparent sharding**: Applications interact with a single logical database while data is distributed across multiple physical shards
- **Multiple sharding strategies**: Support for hash-based, range-based, geo-based, consistent hashing, and composite strategies
- **Intelligent query routing**: Automatic routing of queries to appropriate shards with optimization for single-shard and multi-shard operations
- **Automatic rebalancing**: Dynamic shard rebalancing with minimal disruption to maintain even data distribution
- **Cross-shard operations**: Support for distributed transactions, joins, and aggregations across shards
- **High availability**: Fault tolerance and automatic failover for shard failures

## Architecture Overview

The sharding module is built on four core pillars:

### 1. Shard-Aware Query Routing

The query router analyzes incoming queries to determine which shards need to be accessed:

- **Query analysis**: Parse queries to extract shard keys and determine routing strategy
- **Single-shard optimization**: Route queries that access a single shard directly without coordination overhead
- **Multi-shard coordination**: Fan-out queries to multiple shards and aggregate results efficiently
- **Query rewriting**: Automatically rewrite queries for optimal execution on sharded data

### 2. Automatic Shard Rebalancing

The rebalancer continuously monitors shard load and triggers rebalancing when needed:

- **Load monitoring**: Track query volume, data size, and resource utilization per shard
- **Threshold-based triggers**: Automatically initiate rebalancing when imbalance exceeds configured thresholds
- **Online migration**: Move data between shards without downtime using shadow writes and cutover
- **Consistency preservation**: Maintain data consistency during migration using versioning and conflict resolution

### 3. Cross-Shard Transaction Support

Distributed transaction coordination ensures ACID properties across shards:

- **Two-phase commit (2PC)**: Coordinate commits across multiple shards with rollback support
- **Saga pattern**: Long-running transactions with compensation for eventual consistency scenarios
- **Distributed locks**: Coordinate concurrent access to data across shards
- **Deadlock detection**: Detect and resolve distributed deadlocks

### 4. Shard Metadata Management

Centralized metadata tracking for shard topology and configuration:

- **Topology registry**: Maintain current shard locations, status, and capabilities
- **Key mapping**: Store and query shard key to shard mappings efficiently
- **Schema versioning**: Track schema versions across shards for migration coordination
- **Health monitoring**: Continuous health checks and automatic failover

## Planned Directory Structure

```
sharding/
├── src/
│   ├── lib.rs                    # Module entry point with Sharding trait
│   ├── strategies/               # Sharding strategy implementations
│   │   ├── mod.rs               # Strategy trait and common utilities
│   │   ├── hash.rs              # Hash-based sharding
│   │   ├── range.rs             # Range-based sharding
│   │   ├── geo.rs               # Geographic sharding
│   │   ├── consistent_hash.rs   # Consistent hashing
│   │   └── composite.rs         # Composite strategy
│   ├── router.rs                 # Query routing logic
│   ├── rebalancer.rs             # Automatic rebalancing
│   ├── metadata.rs               # Shard metadata management
│   ├── transaction.rs            # Cross-shard transaction coordinator
│   ├── aggregator.rs             # Result aggregation for multi-shard queries
│   ├── config.rs                 # Configuration structures
│   └── error.rs                  # Error types
├── tests/
│   ├── strategy_tests.rs         # Test each sharding strategy
│   ├── routing_tests.rs          # Query routing tests
│   ├── rebalancing_tests.rs      # Rebalancing simulation tests
│   ├── transaction_tests.rs      # Cross-shard transaction tests
│   └── integration_tests.rs      # End-to-end integration tests
├── benches/
│   ├── routing_bench.rs          # Query routing performance
│   ├── rebalancing_bench.rs      # Rebalancing performance
│   └── transaction_bench.rs      # Transaction coordination overhead
├── examples/
│   ├── basic_sharding.rs         # Simple sharding setup
│   ├── custom_strategy.rs        # Implementing custom strategies
│   └── rebalancing.rs            # Rebalancing operations
├── Cargo.toml
└── README.md
```

## Sharding Strategies

The module supports multiple sharding strategies, each optimized for different use cases:

### Hash-Based Sharding

Distributes data evenly across shards using a hash function on the shard key.

**Characteristics:**
- **Even distribution**: Hash functions ensure uniform data distribution
- **Simple routing**: O(1) shard lookup using modulo operation
- **No hotspots**: Prevents concentration of data on specific shards
- **Rebalancing cost**: Requires significant data movement when adding/removing shards

**Use Cases:**
- User data sharded by user ID
- Session data sharded by session ID
- Any scenario requiring even distribution without range queries

**Implementation:**
```
shard_id = hash(shard_key) % num_shards
```

### Range-Based Sharding

Partitions data by value ranges of the shard key.

**Characteristics:**
- **Range queries**: Efficient for queries on ranges of shard key values
- **Ordered data**: Maintains data ordering across shards
- **Potential hotspots**: Popular ranges may create hot shards
- **Easy rebalancing**: Can split/merge ranges without moving unrelated data

**Use Cases:**
- Time-series data sharded by timestamp
- Geographic data sharded by latitude/longitude ranges
- Sequential IDs where range queries are common

**Implementation:**
```
Ranges: [0-1000] -> Shard 1, [1001-2000] -> Shard 2, [2001-3000] -> Shard 3
```

### Geo-Based Sharding

Shards data by geographic location for data locality and compliance.

**Characteristics:**
- **Data locality**: Keep data close to users for low latency
- **Compliance**: Meet data residency requirements (GDPR, etc.)
- **Regional isolation**: Isolate failures to specific regions
- **Complex routing**: May require IP geolocation or explicit location tags

**Use Cases:**
- Multi-region applications with data residency requirements
- Content delivery with regional caching
- Applications requiring low-latency access to local data

**Implementation:**
```
Location: US-East -> Shard 1, EU-West -> Shard 2, Asia-Pacific -> Shard 3
```

### Consistent Hashing

Minimizes data movement during rebalancing using a hash ring.

**Characteristics:**
- **Minimal rebalancing**: Only K/N keys move when adding/removing shards (K=total keys, N=num shards)
- **Virtual nodes**: Use multiple virtual nodes per physical shard for better distribution
- **Gradual migration**: Can migrate data incrementally
- **Complex implementation**: More complex than simple hash-based sharding

**Use Cases:**
- Dynamic environments with frequent shard additions/removals
- Caching layers with volatile nodes
- Distributed systems requiring minimal disruption during scaling

**Implementation:**
```
Hash ring with virtual nodes, binary search for shard lookup
```

### Composite Sharding

Combines multiple strategies for complex scenarios.

**Characteristics:**
- **Hierarchical sharding**: First shard by one dimension, then by another
- **Flexible**: Adapt to complex data access patterns
- **Optimized routing**: Route queries using the most appropriate strategy
- **Increased complexity**: More complex configuration and management

**Use Cases:**
- Multi-tenant applications (shard by tenant, then by user)
- Time-series data with geographic distribution (shard by region, then by time)
- Complex applications with multiple access patterns

**Implementation:**
```
Primary: Geo-based (by region)
Secondary: Hash-based (by user ID within region)
```

## Query Router

The query router is responsible for analyzing queries and routing them to the appropriate shards.

### Single-Shard Queries

Queries that access data on a single shard are routed directly:

**Process:**
1. **Extract shard key**: Parse query to extract shard key value
2. **Determine shard**: Use sharding strategy to map key to shard
3. **Route query**: Send query to target shard
4. **Return results**: Return results directly to client

**Optimization:**
- No coordination overhead
- Direct connection to target shard
- Minimal latency

**Example:**
```sql
SELECT * FROM users WHERE user_id = 12345;
-- Shard key: user_id
-- Routes to: Shard 2 (hash(12345) % 10 = 2)
```

### Multi-Shard Queries

Queries that span multiple shards require coordination:

**Process:**
1. **Analyze query**: Determine which shards contain relevant data
2. **Fan-out**: Send query to all relevant shards in parallel
3. **Aggregate results**: Combine results from all shards
4. **Apply post-processing**: Apply LIMIT, ORDER BY, etc. on aggregated results
5. **Return results**: Return final results to client

**Optimization:**
- Parallel execution across shards
- Push-down predicates to reduce data transfer
- Streaming aggregation for large result sets

**Example:**
```sql
SELECT * FROM users WHERE age > 25 ORDER BY created_at LIMIT 100;
-- No shard key in WHERE clause
-- Routes to: All shards
-- Aggregation: Merge sorted results and apply LIMIT
```

### Cross-Shard Joins

Joins across sharded tables require special handling:

**Strategies:**
1. **Co-located joins**: If tables are sharded by the same key, join locally on each shard
2. **Broadcast joins**: Broadcast small table to all shards containing large table
3. **Shuffle joins**: Redistribute data to co-locate join keys (expensive)
4. **Application-level joins**: Fetch data from multiple shards and join in application

**Example:**
```sql
SELECT u.*, o.* FROM users u JOIN orders o ON u.user_id = o.user_id WHERE u.user_id = 12345;
-- If both tables sharded by user_id: Single-shard join on Shard 2
-- If different shard keys: Requires cross-shard coordination
```

### Transaction Routing

Transactions are routed based on the shards they access:

**Single-Shard Transactions:**
- Route to target shard
- Use local transaction support
- No coordination overhead

**Multi-Shard Transactions:**
- Use distributed transaction coordinator
- Two-phase commit protocol
- Coordinate locks across shards

## Rebalancing

Automatic rebalancing maintains even data distribution as the system scales.

### Automatic Detection

The rebalancer continuously monitors shard metrics:

**Monitored Metrics:**
- **Data size**: Total data stored on each shard
- **Query load**: Queries per second per shard
- **CPU/Memory**: Resource utilization per shard
- **Latency**: Query latency per shard

**Trigger Conditions:**
- Data size imbalance exceeds threshold (e.g., 20% difference)
- Query load imbalance exceeds threshold
- Resource utilization exceeds threshold
- Manual trigger via API

### Minimal Disruption

Rebalancing is performed online without downtime:

**Process:**
1. **Plan migration**: Determine which data to move and where
2. **Shadow writes**: Write new data to both old and new shards
3. **Background copy**: Copy existing data to new shard
4. **Verify consistency**: Ensure data is consistent on both shards
5. **Cutover**: Atomically switch routing to new shard
6. **Cleanup**: Remove data from old shard after grace period

**Features:**
- Zero downtime during rebalancing
- Rollback capability if issues detected
- Rate limiting to avoid overwhelming shards
- Progress monitoring and reporting

### Data Migration

Efficient data movement between shards:

**Techniques:**
- **Bulk transfer**: Transfer data in large batches for efficiency
- **Incremental sync**: Continuously sync changes during migration
- **Compression**: Compress data during transfer to reduce network usage
- **Parallel transfer**: Transfer multiple ranges in parallel
- **Checkpointing**: Resume from checkpoint on failure

**Consistency:**
- **Versioning**: Track data versions to detect conflicts
- **Conflict resolution**: Resolve conflicts using last-write-wins or custom logic
- **Validation**: Verify data integrity after migration

### Consistency Guarantees

Maintain data consistency during rebalancing:

**Guarantees:**
- **No data loss**: All data is preserved during migration
- **No duplicate data**: Ensure data exists on exactly one shard after migration
- **Consistent reads**: Reads always return consistent data
- **Transactional integrity**: In-flight transactions are not corrupted

**Mechanisms:**
- **Distributed locks**: Prevent concurrent modifications during migration
- **Version vectors**: Track data versions across shards
- **Quorum reads/writes**: Ensure consistency using quorum consensus

## Metadata Management

Centralized metadata tracking for shard topology and configuration.

### Shard Topology

Track the current state of all shards:

**Information Stored:**
- **Shard ID**: Unique identifier for each shard
- **Connection info**: Host, port, credentials for each shard
- **Status**: Online, offline, migrating, read-only
- **Capacity**: Storage capacity and current usage
- **Replicas**: Replica locations for high availability

**Operations:**
- **Add shard**: Register new shard and trigger rebalancing
- **Remove shard**: Migrate data and decommission shard
- **Update status**: Mark shard as offline, read-only, etc.
- **Query topology**: Retrieve current shard configuration

### Shard Key Mapping

Efficiently map shard keys to shards:

**Data Structures:**
- **Hash table**: For hash-based sharding (O(1) lookup)
- **Range tree**: For range-based sharding (O(log n) lookup)
- **Geo index**: For geo-based sharding (spatial index)
- **Hash ring**: For consistent hashing (binary search)

**Caching:**
- Cache frequently accessed mappings in memory
- Invalidate cache on topology changes
- Distributed cache for multi-node deployments

### Health Monitoring

Continuous monitoring of shard health:

**Health Checks:**
- **Connectivity**: Verify network connectivity to each shard
- **Query latency**: Monitor query response times
- **Error rates**: Track query error rates
- **Resource usage**: Monitor CPU, memory, disk usage
- **Replication lag**: Monitor replication lag for replicas

**Actions:**
- **Automatic failover**: Switch to replica on primary failure
- **Alert generation**: Notify operators of health issues
- **Load shedding**: Reduce load on unhealthy shards
- **Automatic recovery**: Attempt to recover failed shards

### Version Tracking

Track schema versions across shards:

**Features:**
- **Schema registry**: Central registry of schema versions
- **Version per shard**: Track which schema version each shard is running
- **Migration coordination**: Coordinate schema migrations across shards
- **Backward compatibility**: Ensure queries work across schema versions

**Use Cases:**
- Rolling schema upgrades without downtime
- Detect schema drift across shards
- Coordinate data migrations with schema changes

## Cross-Shard Operations

Support for operations that span multiple shards.

### Distributed Transactions

Two-phase commit protocol for ACID transactions across shards:

**Phase 1: Prepare**
1. Transaction coordinator sends PREPARE to all participating shards
2. Each shard validates transaction and locks resources
3. Each shard responds with VOTE_COMMIT or VOTE_ABORT
4. If any shard votes ABORT, coordinator aborts transaction

**Phase 2: Commit**
1. If all shards vote COMMIT, coordinator sends COMMIT to all shards
2. Each shard commits transaction and releases locks
3. Each shard acknowledges commit
4. Transaction coordinator marks transaction as complete

**Optimizations:**
- **Single-shard optimization**: Skip 2PC for single-shard transactions
- **Read-only optimization**: Skip prepare phase for read-only participants
- **Presumed abort**: Assume abort if coordinator fails during prepare

**Limitations:**
- **Blocking**: Shards are blocked during 2PC
- **Coordinator failure**: Requires coordinator recovery
- **Performance**: Higher latency than single-shard transactions

### Aggregations

Efficient aggregation of results from multiple shards:

**Supported Aggregations:**
- **COUNT**: Sum counts from all shards
- **SUM**: Sum values from all shards
- **AVG**: Weighted average using counts from each shard
- **MIN/MAX**: Take minimum/maximum across all shards
- **GROUP BY**: Merge groups from all shards

**Optimization:**
- **Push-down**: Push aggregations to shards when possible
- **Partial aggregation**: Compute partial aggregates on each shard
- **Streaming**: Stream results for large aggregations
- **Parallel execution**: Execute aggregations in parallel

**Example:**
```sql
SELECT country, COUNT(*) FROM users GROUP BY country;
-- Execute on all shards in parallel
-- Each shard returns partial counts per country
-- Coordinator merges counts and returns final result
```

### Scatter-Gather

Parallel query execution across shards:

**Process:**
1. **Scatter**: Send query to all relevant shards in parallel
2. **Execute**: Each shard executes query independently
3. **Gather**: Collect results from all shards
4. **Merge**: Merge results according to query requirements
5. **Return**: Return final results to client

**Optimizations:**
- **Connection pooling**: Reuse connections to shards
- **Timeout handling**: Handle slow shards gracefully
- **Partial results**: Return partial results if some shards fail
- **Result streaming**: Stream results as they arrive

**Error Handling:**
- **Retry logic**: Retry failed shard queries
- **Fallback**: Use replicas if primary shard fails
- **Partial failure**: Continue with available shards if configured

## Configuration

Comprehensive configuration options for sharding behavior.

### Shard Count

Configure the number of shards:

```yaml
sharding:
  initial_shard_count: 10
  max_shard_count: 100
  auto_scaling:
    enabled: true
    scale_up_threshold: 0.8  # Scale up at 80% capacity
    scale_down_threshold: 0.3  # Scale down at 30% capacity
```

### Rebalancing Thresholds

Configure when rebalancing is triggered:

```yaml
rebalancing:
  enabled: true
  data_imbalance_threshold: 0.2  # 20% difference triggers rebalancing
  query_imbalance_threshold: 0.3  # 30% difference in query load
  check_interval: 300  # Check every 5 minutes
  migration_rate_limit: 1000  # Max 1000 rows/sec during migration
```

### Routing Strategies

Configure query routing behavior:

```yaml
routing:
  strategy: "hash"  # hash, range, geo, consistent_hash, composite
  shard_key: "user_id"
  hash_function: "murmur3"
  
  # For range-based sharding
  ranges:
    - shard: 1
      min: 0
      max: 1000
    - shard: 2
      min: 1001
      max: 2000
  
  # For geo-based sharding
  regions:
    - name: "us-east"
      shard: 1
    - name: "eu-west"
      shard: 2
  
  # For consistent hashing
  virtual_nodes: 150
  
  # For composite sharding
  primary_strategy: "geo"
  secondary_strategy: "hash"
```

### Metadata Storage

Configure where shard metadata is stored:

```yaml
metadata:
  storage: "postgres"  # postgres, redis, etcd, consul
  connection_string: "postgresql://localhost/sharding_metadata"
  cache:
    enabled: true
    ttl: 300  # Cache for 5 minutes
    size: 10000  # Cache up to 10k mappings
```

### Transaction Configuration

Configure distributed transaction behavior:

```yaml
transactions:
  coordinator: "raft"  # raft, zookeeper, etcd
  timeout: 30  # Transaction timeout in seconds
  retry_attempts: 3
  isolation_level: "read_committed"
```

## Testing Strategy

Comprehensive testing to ensure correctness and performance.

### Sharding Strategy Tests

Test each sharding strategy implementation:

**Test Cases:**
- **Distribution uniformity**: Verify even data distribution
- **Lookup correctness**: Verify correct shard selection for keys
- **Edge cases**: Test boundary conditions, empty keys, null values
- **Collision handling**: Test hash collision scenarios
- **Range boundaries**: Test range boundary conditions

**Property-Based Testing:**
- Use QuickCheck/Proptest to generate random keys
- Verify invariants (e.g., same key always maps to same shard)
- Test with different shard counts

### Rebalancing Simulations

Simulate rebalancing scenarios:

**Scenarios:**
- **Add shard**: Add new shard and verify data redistribution
- **Remove shard**: Remove shard and verify data migration
- **Multiple operations**: Add and remove shards in sequence
- **Failure during rebalancing**: Simulate failures and verify recovery
- **Concurrent rebalancing**: Test multiple concurrent rebalancing operations

**Verification:**
- No data loss during rebalancing
- No duplicate data after rebalancing
- Even distribution after rebalancing
- Minimal query disruption during rebalancing

### Cross-Shard Transaction Tests

Test distributed transaction correctness:

**Test Cases:**
- **Two-phase commit**: Verify correct 2PC execution
- **Rollback**: Test transaction rollback across shards
- **Coordinator failure**: Simulate coordinator failure and recovery
- **Participant failure**: Simulate shard failure during transaction
- **Concurrent transactions**: Test concurrent cross-shard transactions
- **Deadlock detection**: Verify deadlock detection and resolution

**ACID Properties:**
- **Atomicity**: All or nothing across shards
- **Consistency**: Maintain invariants across shards
- **Isolation**: Transactions don't interfere with each other
- **Durability**: Committed transactions survive failures

### Performance Benchmarks

Measure performance characteristics:

**Benchmarks:**
- **Routing latency**: Time to determine target shard
- **Single-shard query**: Latency for single-shard queries
- **Multi-shard query**: Latency for multi-shard queries
- **Transaction overhead**: Overhead of distributed transactions
- **Rebalancing throughput**: Data migration rate during rebalancing
- **Metadata lookup**: Shard mapping lookup performance

**Metrics:**
- Throughput (queries/sec)
- Latency (p50, p95, p99)
- Resource usage (CPU, memory, network)
- Scalability (performance vs. shard count)

### Integration Tests

End-to-end integration tests:

**Scenarios:**
- **Full workflow**: Create shards, insert data, query, rebalance
- **Failure recovery**: Test recovery from various failure scenarios
- **Multi-database**: Test with different database backends
- **Real workloads**: Replay production-like workloads
- **Stress testing**: High load and concurrent operations

**Tools:**
- Testcontainers for database setup
- Mock services for external dependencies
- Chaos engineering for failure injection

## Performance Considerations

### Routing Performance

- **O(1) lookup** for hash-based sharding
- **O(log n) lookup** for range-based sharding
- **Caching** of frequently accessed mappings
- **Connection pooling** to avoid connection overhead

### Query Performance

- **Single-shard queries**: Near-native database performance
- **Multi-shard queries**: Parallel execution reduces latency
- **Result streaming**: Avoid memory overhead for large results
- **Push-down optimization**: Reduce data transfer

### Rebalancing Performance

- **Background operation**: Minimal impact on query performance
- **Rate limiting**: Prevent overwhelming shards
- **Incremental migration**: Spread load over time
- **Parallel transfer**: Utilize available bandwidth

## Future Enhancements

- **Machine learning-based sharding**: Learn optimal shard keys from access patterns
- **Automatic shard key selection**: Analyze queries to suggest optimal shard keys
- **Predictive rebalancing**: Predict load and rebalance proactively
- **Cross-datacenter sharding**: Shard across multiple datacenters
- **Shard splitting**: Split hot shards without full rebalancing
- **Query optimization**: Optimize multi-shard queries using statistics
- **Adaptive routing**: Dynamically adjust routing based on shard load

## Dependencies

Key dependencies used by the sharding module:

- **consistent-hash**: Consistent hashing implementation
- **rendezvous-hash**: Rendezvous (highest random weight) hashing
- **raft**: Distributed consensus for metadata coordination
- **tokio**: Async runtime for parallel query execution
- **serde**: Serialization for metadata storage
- **thiserror**: Error handling
- **tracing**: Observability and debugging

## Contributing

Contributions are welcome! Areas for contribution:

- New sharding strategies
- Performance optimizations
- Additional test cases
- Documentation improvements
- Bug fixes

Please see the main project CONTRIBUTING.md for guidelines.

## License

This module is part of the Universal Database Abstraction Layer and is licensed under MIT OR Apache-2.0.