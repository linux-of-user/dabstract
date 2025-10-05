# Performance Benchmarks

Comprehensive performance benchmarking suite for the Universal Database Abstraction Layer. This crate provides extensive benchmarks to measure and track performance across all components, ensuring optimal performance and detecting regressions early.

## Purpose

The benchmarks crate serves as the performance validation and monitoring system for the entire project. It provides:

- **Comprehensive Coverage**: Benchmarks for all major components (core, security, cache, sharding, SQL engine, NoSQL adapters)
- **Real-World Scenarios**: Tests using actual database connections and realistic workloads
- **Regression Detection**: Automated detection of performance regressions in CI/CD
- **Comparative Analysis**: Performance comparisons against raw database drivers and competing solutions
- **Continuous Monitoring**: Track performance trends over time to identify optimization opportunities

## Architecture Overview

### Criterion.rs-Based Benchmarks

The benchmark suite is built on [Criterion.rs](https://github.com/bheisler/criterion.rs), providing:

- **Statistical Analysis**: Rigorous statistical analysis of benchmark results with confidence intervals
- **Outlier Detection**: Automatic detection and handling of outliers
- **HTML Reports**: Rich, interactive HTML reports with charts and graphs
- **Baseline Comparison**: Compare current performance against saved baselines
- **Parameterized Benchmarks**: Test performance across different input sizes and configurations

### Real Database Integration

Benchmarks run against real database instances to ensure accurate performance measurements:

- **Testcontainers**: Automatic database container provisioning for consistent test environments
- **Multiple Databases**: Test against PostgreSQL, MySQL, MongoDB, Redis, and other supported databases
- **Realistic Data**: Use representative datasets and query patterns
- **Connection Pooling**: Measure performance with realistic connection pool configurations

### Comparative Benchmarks

Compare performance against alternative solutions:

- **Raw Drivers**: Measure overhead compared to direct database driver usage
- **Other ORMs**: Compare against Diesel, SeaORM, SQLx direct usage
- **Abstraction Layers**: Benchmark against other database abstraction solutions
- **Baseline Metrics**: Establish performance baselines for each database type

### Regression Detection

Automated performance regression detection integrated into CI/CD:

- **Threshold-Based Alerts**: Fail builds if performance degrades beyond acceptable thresholds
- **Historical Tracking**: Store benchmark results over time to identify trends
- **PR Comments**: Automatically comment on pull requests with performance impact analysis
- **Performance Budgets**: Define and enforce performance budgets for critical operations

## Planned Directory Structure

```
benchmarks/
├── Cargo.toml                          # Benchmark crate configuration
├── README.md                           # This file
├── src/
│   ├── main.rs                         # Benchmark runner entry point
│   ├── read_benchmarks.rs              # Read operation benchmarks
│   ├── write_benchmarks.rs             # Write operation benchmarks
│   ├── transaction_benchmarks.rs       # Transaction performance benchmarks
│   ├── security_benchmarks.rs          # Security feature performance benchmarks
│   ├── cache_benchmarks.rs             # Caching layer benchmarks
│   ├── sharding_benchmarks.rs          # Sharding performance benchmarks
│   ├── sql_engine_benchmarks.rs        # SQL parsing and optimization benchmarks
│   ├── nosql_benchmarks.rs             # NoSQL adapter benchmarks
│   ├── ffi_benchmarks.rs               # FFI overhead benchmarks
│   └── utils.rs                        # Shared benchmark utilities
├── benches/
│   ├── core_benchmarks.rs              # Core abstraction layer benchmarks
│   ├── end_to_end_benchmarks.rs        # Complete workflow benchmarks
│   ├── comparison_benchmarks.rs        # Comparative benchmarks
│   └── stress_benchmarks.rs            # High-load stress tests
├── fixtures/
│   ├── test_data.sql                   # SQL test data
│   ├── large_dataset.json              # Large dataset for stress testing
│   └── schemas/                        # Database schemas for testing
├── results/                            # Benchmark results (gitignored)
│   ├── baseline/                       # Baseline results for comparison
│   └── history/                        # Historical results
└── scripts/
    ├── run_all_benchmarks.sh           # Run complete benchmark suite
    ├── compare_results.sh              # Compare benchmark results
    └── generate_report.sh              # Generate comprehensive report
```

## Read Benchmarks

Comprehensive benchmarks for read operations across different query patterns and complexity levels.

### Simple Queries

**Single-row lookups by primary key**:
- Measure latency for `SELECT * FROM users WHERE id = ?`
- Test with different database backends (PostgreSQL, MySQL, SQLite)
- Compare cached vs. uncached performance
- Measure connection pool overhead
- Test with different isolation levels

**Metrics**:
- P50, P95, P99 latency
- Throughput (queries per second)
- Memory allocation per query
- CPU utilization

### Range Queries

**Queries returning multiple rows**:
- Small ranges (10-100 rows)
- Medium ranges (100-1,000 rows)
- Large ranges (1,000-10,000 rows)
- Pagination performance
- Cursor-based iteration

**Test scenarios**:
- `SELECT * FROM orders WHERE created_at BETWEEN ? AND ?`
- `SELECT * FROM products WHERE price > ? AND price < ?`
- `SELECT * FROM logs WHERE user_id = ? LIMIT 100 OFFSET ?`

### Complex Queries

**Joins, aggregations, and subqueries**:
- Two-table joins (INNER, LEFT, RIGHT)
- Multi-table joins (3+ tables)
- Aggregations (COUNT, SUM, AVG, GROUP BY)
- Subqueries (correlated and uncorrelated)
- Window functions
- Common Table Expressions (CTEs)

**Example queries**:
- `SELECT u.*, COUNT(o.id) FROM users u LEFT JOIN orders o ON u.id = o.user_id GROUP BY u.id`
- `SELECT * FROM products WHERE price > (SELECT AVG(price) FROM products)`
- `WITH ranked AS (SELECT *, ROW_NUMBER() OVER (PARTITION BY category ORDER BY price) FROM products) SELECT * FROM ranked WHERE row_number <= 10`

### Cache Hit/Miss Performance

**Performance with and without caching**:
- Cold cache (first query)
- Warm cache (repeated queries)
- Cache hit rate impact on latency
- Cache miss penalty
- Cache invalidation overhead

**Test scenarios**:
- 100% cache hit rate
- 50% cache hit rate
- 0% cache hit rate (cache disabled)
- Cache warming strategies

### Concurrent Reads

**Multi-threaded read performance**:
- 10, 50, 100, 500, 1000 concurrent readers
- Read contention on hot rows
- Connection pool saturation
- Lock contention measurement
- Throughput scaling with thread count

**Metrics**:
- Aggregate throughput
- Per-thread latency distribution
- Connection pool utilization
- Lock wait time

## Write Benchmarks

Comprehensive benchmarks for write operations including inserts, updates, and deletes.

### Single Inserts

**Individual row insertions**:
- Simple INSERT statements
- INSERT with RETURNING clause
- Auto-increment vs. UUID primary keys
- With and without indexes
- With and without triggers

**Metrics**:
- Insert latency (P50, P95, P99)
- Throughput (inserts per second)
- Index update overhead
- WAL write performance

### Batch Inserts

**Bulk insert performance**:
- Batch sizes: 10, 100, 1,000, 10,000 rows
- Multi-row INSERT statements
- COPY/LOAD DATA operations
- Transaction batching
- Prepared statement reuse

**Test scenarios**:
- `INSERT INTO users (name, email) VALUES (?, ?), (?, ?), ...`
- PostgreSQL COPY
- MySQL LOAD DATA INFILE
- Batch vs. individual inserts comparison

### Updates

**Update operation performance**:
- Single-row updates by primary key
- Multi-row updates with WHERE clause
- Full table updates
- Partial column updates
- Updates with complex WHERE conditions

**Test scenarios**:
- `UPDATE users SET last_login = ? WHERE id = ?`
- `UPDATE products SET price = price * 1.1 WHERE category = ?`
- `UPDATE orders SET status = 'shipped' WHERE created_at < ?`

### Deletes

**Delete operation performance**:
- Single-row deletes by primary key
- Multi-row deletes with WHERE clause
- Cascading deletes
- Soft deletes vs. hard deletes
- TRUNCATE vs. DELETE

**Test scenarios**:
- `DELETE FROM sessions WHERE expires_at < ?`
- `DELETE FROM users WHERE id = ?` (with cascading foreign keys)
- `TRUNCATE TABLE temp_data`

### Concurrent Writes

**Multi-threaded write performance**:
- 10, 50, 100, 500 concurrent writers
- Write contention and locking
- Deadlock frequency
- Transaction throughput
- Connection pool pressure

**Metrics**:
- Aggregate write throughput
- Deadlock rate
- Lock wait time
- Transaction commit latency

## Transaction Benchmarks

Comprehensive benchmarks for transaction management and ACID guarantees.

### Simple Transactions

**Single-operation transactions**:
- BEGIN → INSERT → COMMIT
- BEGIN → UPDATE → COMMIT
- BEGIN → DELETE → COMMIT
- Transaction overhead vs. auto-commit

**Metrics**:
- Transaction latency
- Commit overhead
- Lock acquisition time

### Complex Transactions

**Multi-operation transactions**:
- Multiple INSERTs in single transaction
- Mixed operations (INSERT, UPDATE, DELETE)
- Transactions with queries
- Long-running transactions

**Test scenarios**:
- Order processing (insert order, update inventory, insert order items)
- Account transfer (debit one account, credit another)
- Batch processing (process 100 records in single transaction)

### Nested Transactions

**Savepoint performance**:
- Single savepoint
- Multiple savepoints
- Rollback to savepoint
- Nested transaction overhead

**Test scenarios**:
- `BEGIN → SAVEPOINT sp1 → INSERT → ROLLBACK TO sp1 → INSERT → COMMIT`
- Partial rollback scenarios

### Isolation Levels

**Performance impact of different isolation levels**:
- READ UNCOMMITTED
- READ COMMITTED
- REPEATABLE READ
- SERIALIZABLE

**Measurements**:
- Latency overhead per isolation level
- Lock contention differences
- Phantom read prevention cost
- Serialization failure rate

### Rollback Performance

**Transaction rollback overhead**:
- Small transaction rollback (1-10 operations)
- Large transaction rollback (100-1,000 operations)
- Rollback after partial execution
- Savepoint rollback vs. full rollback

**Metrics**:
- Rollback latency
- Resource cleanup time
- Lock release time

## Security Benchmarks

Measure the performance impact of security features to ensure security doesn't compromise performance.

### Encryption Overhead

**Performance impact of encryption**:
- AES-256-GCM encryption/decryption
- ChaCha20-Poly1305 encryption/decryption
- Column-level encryption
- Full-row encryption
- TLS connection overhead

**Test scenarios**:
- Encrypt/decrypt 1KB, 10KB, 100KB, 1MB payloads
- Bulk encryption operations
- Key derivation performance (PBKDF2, Argon2)

**Metrics**:
- Encryption throughput (MB/s)
- Latency overhead per operation
- CPU utilization increase

### RBAC Checks

**Permission check latency**:
- Simple role check (user has role X)
- Permission check (user can perform action Y)
- Hierarchical role checks
- Attribute-based access control evaluation
- Policy engine evaluation (Casbin, Oso)

**Test scenarios**:
- Check permission for 1, 10, 100 roles
- Complex policy evaluation
- Cached vs. uncached permission checks

**Metrics**:
- Permission check latency (microseconds)
- Cache hit rate impact
- Policy complexity impact

### Audit Logging

**Audit log write performance**:
- Synchronous audit logging
- Asynchronous audit logging
- Structured log serialization
- Cryptographic signing overhead
- Log rotation performance

**Test scenarios**:
- Log every database operation
- Selective audit logging
- High-volume audit logging (1000+ logs/second)

**Metrics**:
- Logging overhead per operation
- Throughput with audit logging enabled
- Log write latency

### Authentication

**JWT/OAuth2 validation performance**:
- JWT signature verification (HS256, RS256, ES256)
- JWT parsing and validation
- OAuth2 token introspection
- Session lookup
- Multi-factor authentication validation

**Test scenarios**:
- Validate 1000 JWTs per second
- Token refresh operations
- Concurrent authentication requests

**Metrics**:
- Token validation latency
- Throughput (validations per second)
- CPU overhead

## Caching Benchmarks

Measure caching layer performance and effectiveness.

### Cache Hit Rate

**Measure cache effectiveness**:
- Zipfian distribution (realistic access patterns)
- Uniform distribution
- Sequential access patterns
- Random access patterns

**Metrics**:
- Cache hit rate percentage
- Latency reduction from caching
- Memory efficiency

### Eviction Performance

**Eviction algorithm overhead**:
- LRU eviction
- LFU eviction
- TTL-based eviction
- Adaptive eviction
- Eviction under memory pressure

**Test scenarios**:
- Cache at capacity (continuous eviction)
- Burst eviction scenarios
- Eviction with different cache sizes

**Metrics**:
- Eviction latency
- Throughput impact during eviction
- Memory reclamation time

### Invalidation Latency

**Cache invalidation performance**:
- Single key invalidation
- Pattern-based invalidation (wildcard)
- Bulk invalidation
- Distributed cache invalidation
- Invalidation propagation time

**Test scenarios**:
- Invalidate 1, 10, 100, 1000 keys
- Invalidate all keys matching pattern
- Cross-node invalidation in distributed cache

**Metrics**:
- Invalidation latency
- Propagation delay in distributed systems
- Consistency window

## Sharding Benchmarks

Measure sharding layer performance and scalability.

### Query Routing

**Routing decision latency**:
- Single-shard routing
- Multi-shard routing
- Routing with different shard key types
- Routing table lookup performance
- Consistent hashing performance

**Metrics**:
- Routing decision latency (microseconds)
- Routing accuracy
- Routing overhead percentage

### Single-Shard Queries

**Performance on single shard**:
- Query execution on specific shard
- Shard-local transactions
- Shard isolation overhead

**Comparison**:
- Sharded vs. non-sharded performance
- Routing overhead measurement

### Multi-Shard Queries

**Cross-shard query performance**:
- Fan-out to 2, 4, 8, 16 shards
- Result aggregation
- Cross-shard joins
- Distributed transactions
- Scatter-gather patterns

**Test scenarios**:
- `SELECT * FROM users WHERE created_at > ?` (spans all shards)
- `SELECT COUNT(*) FROM orders GROUP BY status` (aggregation across shards)

**Metrics**:
- Total query latency
- Per-shard latency
- Aggregation overhead
- Network overhead

### Rebalancing

**Rebalancing operation overhead**:
- Add new shard
- Remove shard
- Data migration performance
- Rebalancing with live traffic
- Consistency during rebalancing

**Metrics**:
- Rebalancing duration
- Data migration throughput
- Impact on query latency during rebalancing
- Downtime (if any)

## Comparison Benchmarks

Compare performance against alternative solutions to validate design decisions and identify optimization opportunities.

### Raw Database Drivers

**Measure abstraction overhead**:
- Direct sqlx usage vs. abstraction layer
- Direct diesel usage vs. abstraction layer
- Direct MongoDB driver vs. abstraction layer
- Direct Redis client vs. abstraction layer

**Metrics**:
- Overhead percentage
- Latency difference
- Throughput difference

### Other ORMs

**Compare against popular ORMs**:
- Diesel ORM
- SeaORM
- SQLx (as ORM)
- Prisma (via FFI)

**Test scenarios**:
- Simple CRUD operations
- Complex queries with joins
- Transaction performance
- Connection pooling efficiency

### Abstraction Layers

**Compare against other abstraction solutions**:
- Generic database abstraction libraries
- Multi-database ORMs
- Query builders

**Metrics**:
- Feature parity comparison
- Performance comparison
- Memory usage comparison

### Baseline Metrics

**Establish performance baselines**:
- PostgreSQL baseline (raw driver)
- MySQL baseline (raw driver)
- MongoDB baseline (raw driver)
- Redis baseline (raw driver)

**Use for**:
- Calculating overhead percentage
- Setting performance targets
- Regression detection

## Reporting

Comprehensive reporting and analysis of benchmark results.

### HTML Reports

**Criterion.rs HTML reports**:
- Interactive charts and graphs
- Statistical analysis with confidence intervals
- Comparison against baseline
- Outlier detection and visualization
- Performance trends over time

**Report contents**:
- Summary statistics (mean, median, std dev)
- Latency distribution histograms
- Throughput graphs
- Comparison charts
- Regression indicators

### Performance Tracking

**Track performance over time**:
- Store benchmark results in database or file system
- Generate trend graphs
- Identify performance improvements/regressions
- Correlate with code changes

**Metrics tracked**:
- Latency trends (P50, P95, P99)
- Throughput trends
- Memory usage trends
- CPU utilization trends

### Regression Detection

**Automated regression detection**:
- Compare against baseline (main branch)
- Define acceptable performance degradation thresholds
- Fail CI/CD builds on significant regressions
- Generate regression reports

**Thresholds**:
- Latency regression: >10% increase
- Throughput regression: >10% decrease
- Memory regression: >15% increase

### CI/CD Integration

**Automated benchmarking in CI/CD**:
- Run benchmarks on every PR
- Comment on PRs with performance impact
- Store results for historical tracking
- Generate comparison reports

**GitHub Actions workflow**:
- Trigger on PR with `benchmark` label
- Run on dedicated benchmark runner
- Upload results as artifacts
- Post summary comment on PR

### Performance Budgets

**Define and enforce performance budgets**:
- Maximum latency for critical operations
- Minimum throughput requirements
- Maximum memory usage
- Maximum CPU utilization

**Example budgets**:
- Simple query: P99 < 10ms
- Complex query: P99 < 100ms
- Transaction commit: P99 < 50ms
- Cache lookup: P99 < 1ms

## Running Benchmarks

### Prerequisites

```bash
# Install Rust and Cargo
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Install Docker for database containers
# Follow instructions at https://docs.docker.com/get-docker/

# Install Criterion.rs (included in dependencies)
```

### Run All Benchmarks

```bash
# Run complete benchmark suite
cargo bench --workspace

# Run specific benchmark
cargo bench --bench core_benchmarks

# Run benchmarks for specific component
cargo bench --package universal-db-benchmarks
```

### Run with Database Containers

```bash
# Start database containers
docker-compose -f docker/docker-compose.yml up -d

# Run benchmarks
cargo bench --workspace

# Stop containers
docker-compose -f docker/docker-compose.yml down
```

### Compare Against Baseline

```bash
# Save current results as baseline
cargo bench --workspace -- --save-baseline main

# Run benchmarks and compare against baseline
cargo bench --workspace -- --baseline main
```

### Generate Reports

```bash
# Criterion.rs automatically generates HTML reports in target/criterion/

# Open reports in browser
open target/criterion/report/index.html

# Generate custom report
./scripts/generate_report.sh
```

## Configuration

### Benchmark Configuration

Configure benchmark parameters in `Cargo.toml`:

```toml
[[bench]]
name = "core_benchmarks"
harness = false

[profile.bench]
inherits = "release"
lto = true
codegen-units = 1
```

### Environment Variables

```bash
# Database connection strings
export DATABASE_URL_POSTGRES="postgresql://user:pass@localhost/bench"
export DATABASE_URL_MYSQL="mysql://user:pass@localhost/bench"
export DATABASE_URL_MONGODB="mongodb://localhost:27017/bench"
export DATABASE_URL_REDIS="redis://localhost:6379"

# Benchmark configuration
export BENCH_SAMPLE_SIZE=100
export BENCH_MEASUREMENT_TIME=10
export BENCH_WARM_UP_TIME=3
```

## Best Practices

### Writing Benchmarks

1. **Use realistic data**: Test with representative datasets and query patterns
2. **Warm up**: Include warm-up iterations to stabilize performance
3. **Isolate variables**: Test one variable at a time
4. **Use sufficient samples**: Ensure statistical significance
5. **Avoid I/O in hot path**: Minimize non-benchmark I/O operations
6. **Clean up**: Reset state between benchmark iterations

### Interpreting Results

1. **Focus on trends**: Look for patterns over time, not absolute numbers
2. **Consider variance**: High variance indicates unstable performance
3. **Compare fairly**: Ensure fair comparisons (same hardware, same data)
4. **Investigate regressions**: Always investigate significant regressions
5. **Celebrate improvements**: Document and share performance improvements

### Performance Optimization

1. **Profile first**: Use profiling tools to identify bottlenecks
2. **Measure impact**: Benchmark before and after optimizations
3. **Optimize hot paths**: Focus on frequently executed code
4. **Consider trade-offs**: Balance performance with maintainability
5. **Document decisions**: Record optimization decisions and rationale

## Future Enhancements

- **Distributed benchmarking**: Run benchmarks across multiple nodes
- **Real-time monitoring**: Continuous performance monitoring in production
- **Machine learning**: Predict performance issues before they occur
- **Automated optimization**: Suggest optimizations based on benchmark results
- **Cloud benchmarking**: Run benchmarks on various cloud platforms
- **Performance regression bisection**: Automatically identify commits causing regressions
- **Benchmark visualization dashboard**: Real-time dashboard for benchmark results

## Contributing

When adding new benchmarks:

1. Follow existing benchmark structure and naming conventions
2. Include comprehensive documentation
3. Add baseline comparisons where applicable
4. Update this README with new benchmark descriptions
5. Ensure benchmarks are deterministic and reproducible
6. Add appropriate CI/CD integration

## License

This crate is part of the Universal Database Abstraction Layer project and is licensed under MIT OR Apache-2.0.