# Usage Examples

This directory contains comprehensive examples demonstrating the features and capabilities of the Universal Database Abstraction Layer. These examples range from basic usage to advanced enterprise features, providing a practical guide for integrating the library into your projects.

## Purpose

The examples in this directory are designed to:

- **Demonstrate Core Features**: Show how to use fundamental database operations, connections, and queries
- **Illustrate Advanced Capabilities**: Showcase security features, caching strategies, sharding, and transaction management
- **Provide Multi-Language Support**: Include examples in Rust, Python, Java, Go, and JavaScript
- **Serve as Templates**: Offer starting points for common use cases and integration patterns
- **Validate Functionality**: Act as living documentation that is tested and maintained

## Example Projects

### Rust Examples

#### `basic_usage.rs`
**Simple database connection and query execution**

Demonstrates:
- Establishing database connections (PostgreSQL, MySQL, SQLite)
- Executing simple SELECT, INSERT, UPDATE, DELETE queries
- Connection pooling configuration
- Basic error handling
- Result set iteration and data extraction

**Key Concepts**: Connection management, basic CRUD operations, connection pooling

---

#### `advanced_security.rs`
**RBAC, encryption, and audit logging**

Demonstrates:
- Role-Based Access Control (RBAC) configuration
- Attribute-Based Access Control (ABAC) policies
- Data encryption at rest (AES-256, ChaCha20)
- TLS/SSL for data in transit
- JWT authentication and authorization
- Comprehensive audit logging
- Compliance features (GDPR, HIPAA, PCI-DSS)
- Multi-factor authentication (MFA) integration

**Key Concepts**: Security layers, access control, encryption, audit trails, compliance

---

#### `sharding_example.rs`
**Database sharding configuration and usage**

Demonstrates:
- Hash-based sharding strategy
- Range-based sharding strategy
- Consistent hashing for minimal rebalancing
- Geographic sharding for data locality
- Query routing to appropriate shards
- Cross-shard query execution and aggregation
- Automatic shard rebalancing
- Shard metadata management
- Handling shard failures and failover

**Key Concepts**: Horizontal scaling, shard strategies, distributed queries, rebalancing

---

#### `caching_example.rs`
**Intelligent caching strategies**

Demonstrates:
- In-memory caching with Moka
- Redis-based distributed caching
- Multi-tier caching (L1: memory, L2: Redis)
- Cache eviction policies (LRU, LFU, TTL)
- Cache warming and prefetching
- Intelligent cache invalidation
- Write-through and write-behind strategies
- Cache hit/miss monitoring
- Cache compression for large values

**Key Concepts**: Performance optimization, cache strategies, invalidation, monitoring

---

#### `transaction_example.rs`
**Transaction management**

Demonstrates:
- Beginning and committing transactions
- Transaction rollback on errors
- Nested transactions with savepoints
- Transaction isolation levels (Read Uncommitted, Read Committed, Repeatable Read, Serializable)
- Cross-shard distributed transactions
- Two-phase commit protocol
- Optimistic and pessimistic locking
- Deadlock detection and handling
- Long-running transaction management

**Key Concepts**: ACID properties, isolation levels, distributed transactions, concurrency control

---

#### `query_builder.rs`
**Type-safe query construction**

Demonstrates:
- Fluent query builder API
- Type-safe query construction
- Dynamic query building
- Parameterized queries for SQL injection prevention
- Complex joins and subqueries
- Aggregations and grouping
- Window functions
- Common Table Expressions (CTEs)

**Key Concepts**: Query building, type safety, SQL injection prevention

---

#### `nosql_operations.rs`
**NoSQL database operations**

Demonstrates:
- MongoDB document operations (CRUD)
- Redis key-value operations and data structures
- Cassandra wide-column operations
- Elasticsearch search and analytics
- SQL-to-NoSQL query translation
- Aggregation pipelines
- Graph database operations (Neo4j)
- Time-series data operations (InfluxDB)

**Key Concepts**: NoSQL patterns, document stores, key-value stores, search engines

---

#### `connection_pooling.rs`
**Advanced connection pool management**

Demonstrates:
- Connection pool configuration (size, timeout, idle timeout)
- Pool health monitoring
- Connection validation and recycling
- Pool statistics and metrics
- Dynamic pool sizing
- Connection retry strategies
- Pool exhaustion handling
- Multi-database connection pools

**Key Concepts**: Resource management, connection lifecycle, performance tuning

---

#### `migration_example.rs`
**Database schema migrations**

Demonstrates:
- Creating migration files
- Running migrations (up/down)
- Migration versioning
- Rollback strategies
- Schema validation
- Data migrations
- Zero-downtime migrations
- Multi-database migration coordination

**Key Concepts**: Schema evolution, version control, deployment strategies

---

#### `monitoring_observability.rs`
**Monitoring and observability**

Demonstrates:
- Metrics collection (Prometheus)
- Distributed tracing (OpenTelemetry)
- Structured logging with tracing
- Performance profiling
- Health check endpoints
- Custom metrics and dashboards
- Alerting configuration
- Query performance analysis

**Key Concepts**: Observability, metrics, tracing, logging, performance monitoring

---

### Multi-Language Examples

#### `multi_language/python/`
**Python integration examples**

Files:
- `basic_usage.py`: Simple database operations using PyO3 bindings
- `async_operations.py`: Async/await integration with Python asyncio
- `pandas_integration.py`: Integration with pandas DataFrames
- `flask_api.py`: Flask REST API using the database layer
- `django_integration.py`: Django ORM integration

**Requirements**: Python 3.8+, pip packages listed in `requirements.txt`

---

#### `multi_language/java/`
**Java integration examples**

Files:
- `BasicUsage.java`: Simple database operations using JNI bindings
- `SpringBootIntegration.java`: Spring Boot application integration
- `HibernateAdapter.java`: Hibernate ORM integration
- `ConnectionPooling.java`: Connection pool management in Java
- `TransactionManagement.java`: Java transaction handling

**Requirements**: Java 11+, Maven or Gradle, dependencies in `pom.xml` or `build.gradle`

---

#### `multi_language/go/`
**Go integration examples**

Files:
- `basic_usage.go`: Simple database operations using cgo bindings
- `goroutine_safety.go`: Concurrent access patterns with goroutines
- `gin_api.go`: Gin web framework integration
- `gorm_integration.go`: GORM ORM integration
- `context_management.go`: Context-based cancellation and timeouts

**Requirements**: Go 1.19+, dependencies in `go.mod`

---

#### `multi_language/javascript/`
**JavaScript/TypeScript integration examples**

Files:
- `basic_usage.js`: Node.js integration using FFI bindings
- `basic_usage.ts`: TypeScript with full type definitions
- `express_api.js`: Express.js REST API integration
- `wasm_browser.html`: Browser-based usage with WebAssembly
- `async_operations.js`: Promise-based async operations
- `sequelize_integration.js`: Sequelize ORM integration

**Requirements**: Node.js 16+, npm packages in `package.json`

---

#### `multi_language/c/`
**C integration examples**

Files:
- `basic_usage.c`: Simple database operations using C API
- `error_handling.c`: Comprehensive error handling patterns
- `memory_management.c`: Proper resource cleanup and memory management
- `multithreading.c`: Thread-safe usage patterns

**Requirements**: C11 compiler (GCC, Clang, MSVC), header files in `../../ffi-bindings/bindings/c/`

---

## Running Examples

### Prerequisites

1. **Install Rust**: Ensure you have Rust 1.70+ installed
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```

2. **Database Setup**: Start required databases using Docker Compose
   ```bash
   cd ../docker
   docker-compose up -d postgres mysql mongodb redis
   ```

3. **Environment Configuration**: Copy and configure environment variables
   ```bash
   cp .env.example .env
   # Edit .env with your database connection strings
   ```

### Running Rust Examples

Each Rust example can be run using `cargo run`:

```bash
# Basic usage example
cargo run --example basic_usage

# Advanced security example
cargo run --example advanced_security

# Sharding example
cargo run --example sharding_example

# Caching example
cargo run --example caching_example

# Transaction example
cargo run --example transaction_example

# Query builder example
cargo run --example query_builder

# NoSQL operations example
cargo run --example nosql_operations

# Connection pooling example
cargo run --example connection_pooling

# Migration example
cargo run --example migration_example

# Monitoring and observability example
cargo run --example monitoring_observability
```

### Running Python Examples

```bash
cd multi_language/python

# Install dependencies
pip install -r requirements.txt

# Run examples
python basic_usage.py
python async_operations.py
python pandas_integration.py
python flask_api.py
```

### Running Java Examples

```bash
cd multi_language/java

# Using Maven
mvn clean compile
mvn exec:java -Dexec.mainClass="com.example.BasicUsage"

# Using Gradle
gradle build
gradle run
```

### Running Go Examples

```bash
cd multi_language/go

# Initialize module
go mod download

# Run examples
go run basic_usage.go
go run goroutine_safety.go
go run gin_api.go
```

### Running JavaScript Examples

```bash
cd multi_language/javascript

# Install dependencies
npm install

# Run Node.js examples
node basic_usage.js
ts-node basic_usage.ts
node express_api.js

# Run browser example
# Open wasm_browser.html in a web browser
```

### Running C Examples

```bash
cd multi_language/c

# Compile and run
gcc -o basic_usage basic_usage.c -L../../target/release -luniversal_db_ffi
./basic_usage

# With proper library path
LD_LIBRARY_PATH=../../target/release ./basic_usage
```

## Required Configuration

### Environment Variables

Create a `.env` file in the examples directory with the following variables:

```env
# PostgreSQL
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_USER=postgres
POSTGRES_PASSWORD=postgres
POSTGRES_DB=testdb

# MySQL
MYSQL_HOST=localhost
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=mysql
MYSQL_DB=testdb

# MongoDB
MONGODB_URI=mongodb://localhost:27017
MONGODB_DB=testdb

# Redis
REDIS_URL=redis://localhost:6379

# Cassandra
CASSANDRA_HOSTS=localhost:9042
CASSANDRA_KEYSPACE=testdb

# Elasticsearch
ELASTICSEARCH_URL=http://localhost:9200

# Security
JWT_SECRET=your-secret-key-change-in-production
ENCRYPTION_KEY=your-encryption-key-32-bytes-long

# Caching
CACHE_ENABLED=true
CACHE_TTL_SECONDS=3600

# Sharding
SHARDING_ENABLED=false
SHARD_COUNT=4

# Logging
RUST_LOG=info
LOG_LEVEL=info
```

### Configuration Files

Some examples may require additional configuration files:

- `config.toml`: Application configuration
- `rbac_policies.json`: RBAC policy definitions
- `shard_config.yaml`: Sharding configuration
- `cache_config.yaml`: Caching strategy configuration

Example configuration files are provided with `.example` extensions. Copy and modify as needed:

```bash
cp config.toml.example config.toml
cp rbac_policies.json.example rbac_policies.json
```

## Expected Output

### Basic Usage Example

```
Connecting to PostgreSQL database...
Connection established successfully!

Executing query: SELECT * FROM users WHERE id = $1
Query executed in 2.3ms
Result: User { id: 1, name: "John Doe", email: "john@example.com" }

Inserting new user...
Insert successful! New user ID: 42

Closing connection...
Done!
```

### Advanced Security Example

```
Initializing security module...
Loading RBAC policies from rbac_policies.json...
Loaded 15 roles and 47 permissions

Authenticating user: admin@example.com
Authentication successful! JWT token generated.

Checking permission: users:read
Permission granted (role: admin)

Encrypting sensitive data...
Encryption completed using AES-256-GCM

Audit log entry created:
  User: admin@example.com
  Action: data_access
  Resource: users_table
  Timestamp: 2024-01-15T10:30:45Z
  Result: success

Security example completed successfully!
```

### Sharding Example

```
Initializing sharding module...
Shard strategy: Consistent Hashing
Number of shards: 4

Shard topology:
  Shard 0: postgres://localhost:5432/shard0 (healthy)
  Shard 1: postgres://localhost:5433/shard1 (healthy)
  Shard 2: postgres://localhost:5434/shard2 (healthy)
  Shard 3: postgres://localhost:5435/shard3 (healthy)

Executing query: SELECT * FROM users WHERE user_id = 12345
Routing to shard: 2
Query executed in 3.1ms

Executing cross-shard query: SELECT COUNT(*) FROM users
Fan-out to 4 shards...
Aggregating results...
Total users across all shards: 1,234,567
Query executed in 15.7ms

Sharding example completed successfully!
```

### Caching Example

```
Initializing caching layer...
L1 Cache: In-memory (Moka) - 1000 entries max
L2 Cache: Redis - localhost:6379

Cache statistics (initial):
  L1 hits: 0, misses: 0, hit rate: 0.00%
  L2 hits: 0, misses: 0, hit rate: 0.00%

Executing query with caching: SELECT * FROM products WHERE id = 100
Cache miss - fetching from database...
Query executed in 5.2ms
Result cached in L1 and L2

Executing same query again...
Cache hit (L1) - returning cached result
Query executed in 0.1ms (52x faster!)

Cache statistics (after 1000 queries):
  L1 hits: 847, misses: 153, hit rate: 84.70%
  L2 hits: 98, misses: 55, hit rate: 64.05%
  Overall hit rate: 94.50%

Caching example completed successfully!
```

### Transaction Example

```
Starting transaction example...

Beginning transaction (isolation level: Repeatable Read)...
Transaction started: tx_id=abc123

Executing operations within transaction:
  1. INSERT INTO accounts (user_id, balance) VALUES (1, 1000.00)
  2. UPDATE accounts SET balance = balance - 100 WHERE user_id = 1
  3. INSERT INTO transactions (from_user, amount) VALUES (1, 100.00)

Creating savepoint: before_final_update

Executing final operation:
  4. UPDATE accounts SET balance = balance + 100 WHERE user_id = 2

All operations successful!
Committing transaction...
Transaction committed successfully!

Transaction completed in 12.5ms

Testing rollback scenario...
Beginning new transaction...
Executing operation that will fail...
Error occurred: Constraint violation
Rolling back transaction...
Transaction rolled back successfully!

Transaction example completed!
```

## Learning Path

We recommend exploring the examples in the following order to build your understanding progressively:

### Beginner Level

1. **`basic_usage.rs`** - Start here to understand fundamental database operations
2. **`connection_pooling.rs`** - Learn about efficient connection management
3. **`query_builder.rs`** - Explore type-safe query construction
4. **`transaction_example.rs`** - Understand transaction management basics

### Intermediate Level

5. **`caching_example.rs`** - Learn performance optimization through caching
6. **`nosql_operations.rs`** - Explore NoSQL database integration
7. **`migration_example.rs`** - Understand schema evolution and migrations
8. **`monitoring_observability.rs`** - Learn about observability and monitoring

### Advanced Level

9. **`advanced_security.rs`** - Master security features and compliance
10. **`sharding_example.rs`** - Understand horizontal scaling and distributed systems
11. **Multi-language examples** - Integrate with your preferred programming language

### Enterprise Level

12. **Combine multiple examples** - Build production-ready applications using multiple features
13. **Review `../benchmarks/`** - Understand performance characteristics
14. **Study `../docs/`** - Deep dive into architecture and best practices

## Additional Resources

- **API Documentation**: Run `cargo doc --open` to view detailed API documentation
- **Architecture Guide**: See `../docs/architecture.md` for system design details
- **Security Guide**: See `../docs/security.md` for comprehensive security information
- **Performance Guide**: See `../docs/performance.md` for optimization strategies
- **Contributing**: See `../CONTRIBUTING.md` for guidelines on contributing examples

## Troubleshooting

### Common Issues

**Database Connection Errors**
- Ensure databases are running: `docker-compose ps`
- Verify connection strings in `.env` file
- Check firewall and network settings

**Compilation Errors**
- Update Rust: `rustup update`
- Clean build: `cargo clean && cargo build`
- Check dependency versions in `Cargo.toml`

**FFI Binding Issues**
- Ensure native library is built: `cargo build --release`
- Set library path: `export LD_LIBRARY_PATH=../target/release`
- Verify header files are generated: check `../ffi-bindings/bindings/`

**Permission Errors**
- Check RBAC policies are loaded correctly
- Verify user roles and permissions
- Review audit logs for access denials

### Getting Help

- **Issues**: Report bugs and issues on GitHub
- **Discussions**: Join community discussions for questions
- **Documentation**: Check comprehensive docs in `../docs/`
- **Examples**: Review similar examples for patterns

## Contributing Examples

We welcome contributions of new examples! Please:

1. Follow the existing example structure and style
2. Include comprehensive comments explaining the code
3. Add expected output documentation
4. Test thoroughly with multiple databases
5. Update this README with your example
6. Submit a pull request with a clear description

See `../CONTRIBUTING.md` for detailed contribution guidelines.

## License

All examples are licensed under MIT OR Apache-2.0, consistent with the main project license.