# Integration and End-to-End Tests

Comprehensive testing suite for the Universal Database Abstraction Layer, covering integration tests, end-to-end tests, and stress tests to ensure reliability, correctness, and performance across all components.

## Purpose

This test suite provides:

- **Integration Tests**: Verify interactions between components and ensure correct behavior when modules work together
- **End-to-End Tests**: Validate complete user workflows and real-world scenarios across the entire system
- **Stress Tests**: Assess system behavior under high load, identify performance bottlenecks, and detect resource leaks

## Directory Structure

```
tests/
├── README.md                    # This file
├── integration/                 # Integration tests
│   ├── core_integration.rs      # Core database abstraction tests
│   ├── security_integration.rs  # Security module integration tests
│   ├── cache_integration.rs     # Caching layer integration tests
│   ├── sharding_integration.rs  # Sharding module integration tests
│   ├── sql_engine_integration.rs # SQL engine integration tests
│   ├── nosql_integration.rs     # NoSQL adapter integration tests
│   ├── ffi_integration.rs       # FFI bindings integration tests
│   └── common/                  # Shared test utilities
│       ├── mod.rs
│       ├── fixtures.rs          # Test data fixtures
│       └── helpers.rs           # Test helper functions
├── e2e/                         # End-to-end tests
│   ├── basic_workflows.rs       # Basic CRUD workflows
│   ├── multi_database.rs        # Multi-database scenarios
│   ├── cross_shard.rs           # Cross-shard operations
│   ├── security_workflows.rs    # Security feature workflows
│   ├── transaction_workflows.rs # Complex transaction scenarios
│   ├── ffi_workflows.rs         # FFI binding workflows
│   └── scenarios/               # Complex test scenarios
│       ├── mod.rs
│       ├── e_commerce.rs        # E-commerce application scenario
│       ├── analytics.rs         # Analytics workload scenario
│       └── multi_tenant.rs      # Multi-tenant application scenario
├── stress/                      # Stress and load tests
│   ├── connection_pool.rs       # Connection pool stress tests
│   ├── concurrent_reads.rs      # Concurrent read operations
│   ├── concurrent_writes.rs     # Concurrent write operations
│   ├── cache_stress.rs          # Cache under load
│   ├── sharding_stress.rs       # Sharding under load
│   ├── memory_leak.rs           # Memory leak detection
│   └── load_profiles/           # Load testing profiles
│       ├── mod.rs
│       ├── steady_state.rs      # Steady-state load
│       ├── spike.rs             # Spike load testing
│       └── ramp_up.rs           # Gradual load increase
└── fixtures/                    # Test data and fixtures
    ├── sql/                     # SQL test data
    │   ├── schema.sql
    │   └── seed_data.sql
    ├── nosql/                   # NoSQL test data
    │   ├── documents.json
    │   └── key_values.json
    └── config/                  # Test configurations
        ├── postgres.toml
        ├── mysql.toml
        ├── mongodb.toml
        └── redis.toml
```

## Integration Tests

Integration tests verify that components work correctly together and interact properly with external systems.

### Core Integration Tests

**File**: `integration/core_integration.rs`

- **Database Connection Tests**: Test connection establishment, pooling, and lifecycle management
- **Transaction Tests**: Verify transaction begin, commit, rollback, and savepoint functionality
- **Query Execution Tests**: Test query execution across different database backends
- **Connection Pool Tests**: Verify pool behavior, connection reuse, and timeout handling
- **Error Handling Tests**: Ensure proper error propagation and handling across layers

### Database Adapter Tests with Testcontainers

**Files**: `integration/core_integration.rs`, `integration/nosql_integration.rs`

Uses [testcontainers](https://github.com/testcontainers/testcontainers-rs) to spin up real database instances for testing:

- **PostgreSQL Adapter**: Test PostgreSQL-specific features, data types, and operations
- **MySQL Adapter**: Test MySQL-specific features, storage engines, and operations
- **SQLite Adapter**: Test SQLite in-memory and file-based operations
- **MongoDB Adapter**: Test document operations, aggregations, and transactions
- **Redis Adapter**: Test key-value operations, data structures, and pub/sub
- **Cassandra Adapter**: Test wide-column operations and CQL queries
- **Elasticsearch Adapter**: Test search operations and aggregations

Each adapter test suite includes:
- Connection and authentication
- CRUD operations
- Transaction support (where applicable)
- Data type handling
- Error scenarios
- Performance characteristics

### Security Integration Tests

**File**: `integration/security_integration.rs`

- **Encryption Integration**: Test encryption/decryption with database operations
- **RBAC Integration**: Verify role-based access control with query execution
- **ABAC Integration**: Test attribute-based access control policies
- **Audit Logging Integration**: Ensure audit logs are created for all operations
- **Authentication Integration**: Test JWT, OAuth2, and SAML authentication flows
- **Key Management Integration**: Test KMS integration for key storage and rotation

### Caching Integration Tests

**File**: `integration/cache_integration.rs`

- **Cache Hit/Miss**: Verify cache behavior for read operations
- **Cache Invalidation**: Test automatic invalidation on write operations
- **Multi-Tier Caching**: Test L1 (in-memory) and L2 (Redis) cache coordination
- **Cache Warming**: Test cache preloading strategies
- **Eviction Policies**: Verify LRU, LFU, and TTL eviction behavior
- **Distributed Cache**: Test cache consistency across multiple nodes

### Sharding Integration Tests

**File**: `integration/sharding_integration.rs`

- **Query Routing**: Test routing to correct shards based on shard key
- **Cross-Shard Queries**: Verify fan-out and aggregation of results
- **Shard Rebalancing**: Test data migration during rebalancing
- **Shard Failure**: Test behavior when a shard becomes unavailable
- **Consistent Hashing**: Verify consistent hashing implementation
- **Metadata Management**: Test shard topology tracking and updates

### SQL Engine Integration Tests

**File**: `integration/sql_engine_integration.rs`

- **Parser Integration**: Test SQL parsing with different dialects
- **Query Planning**: Verify logical and physical plan generation
- **Optimizer Integration**: Test query optimization with real statistics
- **Execution Engine**: Test query execution with various operators
- **Catalog Integration**: Verify schema metadata access and updates

### FFI Integration Tests

**File**: `integration/ffi_integration.rs`

- **C API Integration**: Test C API with memory safety checks
- **Python Integration**: Test PyO3 bindings with Python code
- **Memory Management**: Verify proper resource cleanup across FFI boundary
- **Error Handling**: Test error propagation from Rust to foreign languages
- **Thread Safety**: Verify thread-safe usage from multiple threads

## End-to-End Tests

End-to-end tests validate complete user workflows and real-world scenarios.

### Basic Workflows

**File**: `e2e/basic_workflows.rs`

- **Simple CRUD Workflow**: Create, read, update, delete operations in sequence
- **Transaction Workflow**: Multi-operation transaction with commit/rollback
- **Query Workflow**: Complex query with joins, filters, and aggregations
- **Batch Operations**: Bulk insert, update, and delete operations
- **Connection Lifecycle**: Full connection lifecycle from creation to cleanup

### Multi-Database Scenarios

**File**: `e2e/multi_database.rs`

- **Cross-Database Queries**: Query data from multiple database types
- **Polyglot Persistence**: Use SQL and NoSQL databases together
- **Data Synchronization**: Sync data between different databases
- **Fallback Scenarios**: Failover from one database to another
- **Heterogeneous Transactions**: Transactions spanning multiple databases

### Cross-Shard Operations

**File**: `e2e/cross_shard.rs`

- **Distributed Queries**: Queries spanning multiple shards
- **Distributed Transactions**: Two-phase commit across shards
- **Shard Migration**: Live migration of data between shards
- **Aggregation Queries**: Aggregate data from all shards
- **Join Across Shards**: Join tables distributed across shards

### Security Workflows

**File**: `e2e/security_workflows.rs`

- **Authentication Flow**: Complete authentication from login to token refresh
- **Authorization Flow**: User attempts operations with various permissions
- **Encryption Workflow**: Data encrypted at rest and in transit
- **Audit Trail Workflow**: Generate and verify audit logs for operations
- **Compliance Workflow**: GDPR data export, deletion, and consent management

### Transaction Workflows

**File**: `e2e/transaction_workflows.rs`

- **Nested Transactions**: Transactions with savepoints and partial rollback
- **Long-Running Transactions**: Transactions with extended duration
- **Concurrent Transactions**: Multiple transactions with conflict resolution
- **Distributed Transactions**: Transactions across multiple databases/shards
- **Transaction Isolation**: Test different isolation levels and their effects

### FFI Workflows

**File**: `e2e/ffi_workflows.rs`

- **C Application Workflow**: Complete workflow using C API
- **Python Application Workflow**: Complete workflow using Python bindings
- **Multi-Language Workflow**: Same data accessed from multiple languages
- **Async Workflow**: Asynchronous operations from foreign languages
- **Error Recovery Workflow**: Error handling and recovery across FFI boundary

### Complex Scenarios

**Directory**: `e2e/scenarios/`

#### E-Commerce Scenario

**File**: `e2e/scenarios/e_commerce.rs`

Simulates an e-commerce application:
- User registration and authentication
- Product catalog browsing with caching
- Shopping cart management
- Order placement with inventory updates
- Payment processing with transactions
- Order history and analytics

#### Analytics Scenario

**File**: `e2e/scenarios/analytics.rs`

Simulates an analytics workload:
- High-volume data ingestion
- Real-time aggregations
- Complex analytical queries
- Time-series data handling
- Report generation
- Data export

#### Multi-Tenant Scenario

**File**: `e2e/scenarios/multi_tenant.rs`

Simulates a multi-tenant SaaS application:
- Tenant isolation with RBAC
- Per-tenant data sharding
- Tenant-specific configurations
- Cross-tenant analytics (admin)
- Tenant provisioning and deprovisioning
- Resource quotas and limits

## Stress Tests

Stress tests assess system behavior under high load and extreme conditions.

### Connection Pool Stress Tests

**File**: `stress/connection_pool.rs`

- **Pool Exhaustion**: Test behavior when all connections are in use
- **Connection Churn**: Rapidly acquire and release connections
- **Timeout Handling**: Test connection timeout under load
- **Connection Leaks**: Detect connections that are not properly returned
- **Recovery**: Test pool recovery after database restart

### Concurrent Read Tests

**File**: `stress/concurrent_reads.rs`

- **High Concurrency**: Thousands of concurrent read operations
- **Read Hotspots**: Many threads reading the same data
- **Cache Effectiveness**: Cache hit rates under concurrent load
- **Query Variety**: Mix of simple and complex queries
- **Sustained Load**: Continuous read load over extended period

### Concurrent Write Tests

**File**: `stress/concurrent_writes.rs`

- **High Write Throughput**: Maximum write operations per second
- **Write Conflicts**: Concurrent updates to the same records
- **Deadlock Detection**: Identify and handle deadlocks
- **Write Amplification**: Monitor write amplification with caching
- **Batch Write Performance**: Bulk insert performance under load

### Cache Stress Tests

**File**: `stress/cache_stress.rs`

- **Cache Thrashing**: Rapid cache eviction and refill
- **Cache Stampede**: Many requests for expired cache entries
- **Memory Pressure**: Cache behavior under memory constraints
- **Invalidation Storm**: Mass cache invalidation events
- **Distributed Cache Consistency**: Consistency under high load

### Sharding Stress Tests

**File**: `stress/sharding_stress.rs`

- **Uneven Distribution**: Behavior with skewed data distribution
- **Hot Shards**: Performance when one shard receives most traffic
- **Rebalancing Under Load**: Rebalancing while serving traffic
- **Shard Failure**: Behavior when shards fail under load
- **Cross-Shard Query Load**: Many concurrent cross-shard queries

### Memory Leak Detection

**File**: `stress/memory_leak.rs`

- **Long-Running Operations**: Monitor memory over extended operations
- **Connection Lifecycle**: Detect leaks in connection management
- **Cache Memory**: Monitor cache memory growth
- **FFI Memory**: Detect leaks across FFI boundary
- **Transaction Memory**: Monitor transaction-related memory

### Load Profiles

**Directory**: `stress/load_profiles/`

#### Steady-State Load

**File**: `stress/load_profiles/steady_state.rs`

- Constant load over extended period
- Monitor for performance degradation
- Detect memory leaks and resource exhaustion
- Verify system stability

#### Spike Load

**File**: `stress/load_profiles/spike.rs`

- Sudden increase in load
- Test autoscaling and resource allocation
- Verify graceful degradation
- Monitor recovery time

#### Ramp-Up Load

**File**: `stress/load_profiles/ramp_up.rs`

- Gradual increase in load
- Identify breaking points
- Monitor resource utilization
- Determine maximum capacity

## Test Infrastructure

### Testcontainers Setup

The test suite uses [testcontainers-rs](https://github.com/testcontainers/testcontainers-rs) to automatically provision database instances:

```rust
// Example usage (conceptual)
use testcontainers::{clients::Cli, images::postgres::Postgres};

let docker = Cli::default();
let postgres = docker.run(Postgres::default());
let connection_string = format!(
    "postgres://postgres:postgres@localhost:{}/postgres",
    postgres.get_host_port_ipv4(5432)
);
```

Supported containers:
- PostgreSQL
- MySQL
- MongoDB
- Redis
- Cassandra
- Elasticsearch

### Mock Services

**Directory**: `integration/common/`

- **Mock Authentication Service**: Simulate OAuth2/SAML providers
- **Mock KMS**: Simulate key management service
- **Mock Monitoring**: Simulate metrics collection
- **Mock Cache**: In-memory cache for testing without Redis

### Test Data Generators

**File**: `integration/common/fixtures.rs`

- **Fake Data Generation**: Use `fake` crate for realistic test data
- **Schema Generators**: Generate test schemas for various databases
- **Load Data Generators**: Generate large datasets for stress testing
- **Scenario Data**: Pre-defined datasets for specific scenarios

## Running Tests

### Prerequisites

1. **Docker**: Required for testcontainers
   ```bash
   docker --version  # Verify Docker is installed
   ```

2. **Rust Toolchain**: Stable Rust 1.70+
   ```bash
   rustc --version
   ```

3. **Environment Variables**: Optional configuration
   ```bash
   export TEST_LOG_LEVEL=debug
   export TEST_TIMEOUT=300
   export SKIP_SLOW_TESTS=false
   ```

### Running All Tests

```bash
# Run all tests in the workspace
cargo test --workspace

# Run with all features enabled
cargo test --workspace --all-features

# Run with verbose output
cargo test --workspace -- --nocapture
```

### Running Integration Tests

```bash
# Run all integration tests
cargo test --test '*' --features integration-tests

# Run specific integration test file
cargo test --test core_integration

# Run specific test within a file
cargo test --test core_integration -- test_connection_pool
```

### Running End-to-End Tests

```bash
# Run all e2e tests
cargo test --test '*' --features e2e-tests

# Run specific e2e scenario
cargo test --test e_commerce

# Run with real databases (requires Docker)
cargo test --test multi_database --features real-databases
```

### Running Stress Tests

```bash
# Run all stress tests
cargo test --test '*' --features stress-tests

# Run specific stress test
cargo test --test concurrent_reads

# Run with custom load parameters
STRESS_DURATION=300 STRESS_CONCURRENCY=1000 cargo test --test concurrent_reads
```

### Running Tests by Category

```bash
# Integration tests only
cargo test --tests integration

# E2E tests only
cargo test --tests e2e

# Stress tests only
cargo test --tests stress

# Exclude slow tests
cargo test --workspace -- --skip slow
```

### Parallel vs Sequential Execution

```bash
# Run tests in parallel (default)
cargo test --workspace

# Run tests sequentially (for resource-constrained environments)
cargo test --workspace -- --test-threads=1

# Run specific tests sequentially
cargo test --test database_tests -- --test-threads=1
```

### Test Output and Reporting

```bash
# Show test output
cargo test -- --nocapture

# Show test execution time
cargo test -- --show-output

# Generate test report
cargo test --workspace -- --format json > test-results.json

# Generate coverage report
cargo tarpaulin --workspace --out Html --output-dir coverage/
```

## Environment Setup

### Local Development

1. **Install Docker**:
   ```bash
   # Linux
   curl -fsSL https://get.docker.com -o get-docker.sh
   sh get-docker.sh
   
   # macOS
   brew install --cask docker
   
   # Windows
   # Download Docker Desktop from docker.com
   ```

2. **Start Docker Daemon**:
   ```bash
   sudo systemctl start docker  # Linux
   # Or start Docker Desktop on macOS/Windows
   ```

3. **Configure Test Environment**:
   ```bash
   cp .env.test.example .env.test
   # Edit .env.test with your configuration
   ```

4. **Run Tests**:
   ```bash
   cargo test --workspace
   ```

### CI/CD Environment

The test suite is designed to run in CI/CD pipelines with the following configuration:

#### GitHub Actions

```yaml
# .github/workflows/tests.yml
name: Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    
    services:
      postgres:
        image: postgres:15
        env:
          POSTGRES_PASSWORD: postgres
        options: >-
          --health-cmd pg_isready
          --health-interval 10s
          --health-timeout 5s
          --health-retries 5
      
      redis:
        image: redis:7
        options: >-
          --health-cmd "redis-cli ping"
          --health-interval 10s
          --health-timeout 5s
          --health-retries 5
    
    steps:
      - uses: actions/checkout@v3
      - uses: actions-rs/toolchain@v1
        with:
          toolchain: stable
      
      - name: Run integration tests
        run: cargo test --workspace --features integration-tests
      
      - name: Run e2e tests
        run: cargo test --workspace --features e2e-tests
      
      - name: Run stress tests
        run: cargo test --workspace --features stress-tests
        env:
          STRESS_DURATION: 60
          STRESS_CONCURRENCY: 100
```

#### GitLab CI

```yaml
# .gitlab-ci.yml
test:
  image: rust:latest
  services:
    - postgres:15
    - redis:7
    - mongo:6
  variables:
    POSTGRES_DB: testdb
    POSTGRES_USER: postgres
    POSTGRES_PASSWORD: postgres
  script:
    - cargo test --workspace --all-features
  artifacts:
    reports:
      junit: test-results.xml
```

### Docker Compose for Testing

```yaml
# docker-compose.test.yml
version: '3.8'

services:
  postgres:
    image: postgres:15
    environment:
      POSTGRES_PASSWORD: postgres
    ports:
      - "5432:5432"
  
  mysql:
    image: mysql:8
    environment:
      MYSQL_ROOT_PASSWORD: mysql
    ports:
      - "3306:3306"
  
  mongodb:
    image: mongo:6
    ports:
      - "27017:27017"
  
  redis:
    image: redis:7
    ports:
      - "6379:6379"
  
  cassandra:
    image: cassandra:4
    ports:
      - "9042:9042"
```

Run with:
```bash
docker-compose -f docker-compose.test.yml up -d
cargo test --workspace --all-features
docker-compose -f docker-compose.test.yml down
```

## Test Configuration

### Feature Flags

Tests can be conditionally compiled using feature flags:

```toml
# Cargo.toml
[features]
integration-tests = []
e2e-tests = []
stress-tests = []
real-databases = ["testcontainers"]
mock-databases = []
```

### Environment Variables

- `TEST_LOG_LEVEL`: Set logging level (trace, debug, info, warn, error)
- `TEST_TIMEOUT`: Test timeout in seconds (default: 60)
- `SKIP_SLOW_TESTS`: Skip tests marked as slow (default: false)
- `STRESS_DURATION`: Duration for stress tests in seconds (default: 60)
- `STRESS_CONCURRENCY`: Concurrency level for stress tests (default: 100)
- `DATABASE_URL_*`: Override database connection strings

### Test Attributes

```rust
// Mark test as slow
#[test]
#[ignore = "slow"]
fn slow_integration_test() { }

// Mark test as requiring specific feature
#[test]
#[cfg(feature = "real-databases")]
fn real_database_test() { }

// Mark test as serial (no parallel execution)
#[test]
#[serial]
fn serial_test() { }
```

## Best Practices

1. **Isolation**: Each test should be independent and not rely on other tests
2. **Cleanup**: Always clean up resources (connections, temporary files, etc.)
3. **Determinism**: Tests should produce consistent results
4. **Speed**: Keep tests fast; use mocks for external dependencies when possible
5. **Coverage**: Aim for high code coverage, especially for critical paths
6. **Documentation**: Document complex test scenarios and expected behavior
7. **Assertions**: Use descriptive assertion messages
8. **Error Handling**: Test both success and failure paths

## Troubleshooting

### Common Issues

1. **Docker not running**:
   ```
   Error: Cannot connect to Docker daemon
   Solution: Start Docker daemon or Docker Desktop
   ```

2. **Port conflicts**:
   ```
   Error: Port 5432 already in use
   Solution: Stop conflicting services or use different ports
   ```

3. **Test timeouts**:
   ```
   Error: Test timed out after 60s
   Solution: Increase TEST_TIMEOUT or optimize test
   ```

4. **Memory issues**:
   ```
   Error: Out of memory
   Solution: Reduce STRESS_CONCURRENCY or run tests sequentially
   ```

### Debug Mode

Run tests with debug logging:

```bash
RUST_LOG=debug cargo test --workspace -- --nocapture
```

### Selective Test Execution

```bash
# Run only fast tests
cargo test --workspace -- --skip slow

# Run only specific module
cargo test integration::core_integration

# Run tests matching pattern
cargo test connection
```

## Contributing

When adding new tests:

1. Place integration tests in `tests/integration/`
2. Place e2e tests in `tests/e2e/`
3. Place stress tests in `tests/stress/`
4. Use testcontainers for database dependencies
5. Add appropriate feature flags
6. Document test purpose and expected behavior
7. Ensure tests are deterministic and isolated
8. Add tests to CI/CD pipeline

## Resources

- [Rust Testing Documentation](https://doc.rust-lang.org/book/ch11-00-testing.html)
- [Testcontainers Rust](https://github.com/testcontainers/testcontainers-rs)
- [Criterion.rs Benchmarking](https://github.com/bheisler/criterion.rs)
- [Proptest Property Testing](https://github.com/proptest-rs/proptest)
- [Mockall Mocking Framework](https://github.com/asomers/mockall)

## License

This test suite is part of the Universal Database Abstraction Layer project and is licensed under MIT OR Apache-2.0.