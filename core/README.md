# Core Database Abstraction Layer

[![Crates.io](https://img.shields.io/crates/v/universal-db-core.svg)](https://crates.io/crates/universal-db-core)
[![Documentation](https://docs.rs/universal-db-core/badge.svg)](https://docs.rs/universal-db-core)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](../LICENSE-MIT)

The `universal-db-core` crate provides the foundational traits, types, and abstractions for database operations across both SQL and NoSQL databases. It serves as the backbone of the Universal Database Abstraction Layer, offering a unified interface that enables seamless interaction with multiple database systems while maintaining type safety, performance, and security.

## Purpose

This crate establishes the core abstractions necessary for building a universal database layer that:

- **Unifies Database Access**: Provides consistent traits and interfaces for interacting with diverse database systems (PostgreSQL, MySQL, SQLite, MSSQL, MongoDB, Redis, etc.)
- **Ensures Type Safety**: Leverages Rust's type system to catch errors at compile time
- **Enables Async Operations**: Built on async/await for high-performance, non-blocking database operations
- **Supports Advanced Features**: Includes connection pooling, transaction management, query building, and result handling
- **Facilitates Extensibility**: Allows easy addition of new database adapters through well-defined trait boundaries

## Architecture Overview

The core architecture is built around several key abstractions that work together to provide a comprehensive database layer:

### Main Traits

- **`Database` Trait**: The primary trait defining database operations including connection management, transaction support, raw query execution, and health monitoring. This trait is async-first and provides the foundation for all database interactions.

- **`Connection` Trait**: Manages individual database connections with support for connection pooling, automatic reconnection, and connection health checks. Handles the lifecycle of database connections efficiently.

- **`Transaction` Trait**: Provides ACID transaction management with support for nested transactions, savepoints, and configurable isolation levels. Ensures data consistency and integrity across operations.

- **`QueryBuilder` Trait**: Enables type-safe query construction with compile-time validation. Supports building complex queries programmatically while preventing SQL injection and syntax errors.

- **`ResultSet` Abstraction**: Offers a unified interface for handling query results across different database types. Provides consistent iteration, deserialization, and type conversion regardless of the underlying database.

### Component Interaction

```
┌─────────────────────────────────────────────────────────────┐
│                      Application Layer                       │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    Database Trait (Core)                     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │ Connection   │  │ Transaction  │  │ QueryBuilder │      │
│  │ Management   │  │ Management   │  │              │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    Database Adapters                         │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐   │
│  │PostgreSQL│  │  MySQL   │  │  SQLite  │  │  MSSQL   │   │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘   │
└─────────────────────────────────────────────────────────────┘
```

## Planned Directory Structure

```
core/
├── src/
│   ├── lib.rs                      # Main library entry point with core traits
│   ├── error.rs                    # Comprehensive error types and result aliases
│   ├── abstraction/
│   │   ├── mod.rs                  # Abstraction module exports
│   │   ├── connection.rs           # Connection trait and pooling implementation
│   │   ├── transaction.rs          # Transaction management and isolation levels
│   │   ├── query_builder.rs        # Type-safe query construction
│   │   └── result_set.rs           # Unified result handling
│   ├── sql_parser/
│   │   ├── mod.rs                  # SQL parser module exports
│   │   ├── lexer.rs                # SQL tokenization
│   │   ├── parser.rs               # SQL parsing and AST generation
│   │   ├── optimizer.rs            # Query optimization rules
│   │   └── dialect.rs              # Database-specific SQL dialects
│   ├── adapters/
│   │   ├── mod.rs                  # Adapter module exports
│   │   ├── postgres.rs             # PostgreSQL adapter implementation
│   │   ├── mysql.rs                # MySQL adapter implementation
│   │   ├── sqlite.rs               # SQLite adapter implementation
│   │   └── mssql.rs                # Microsoft SQL Server adapter
│   └── config.rs                   # Configuration structures and builders
├── tests/
│   ├── integration/
│   │   ├── postgres_tests.rs       # PostgreSQL integration tests
│   │   ├── mysql_tests.rs          # MySQL integration tests
│   │   ├── sqlite_tests.rs         # SQLite integration tests
│   │   └── transaction_tests.rs    # Cross-database transaction tests
│   └── property_tests.rs           # Property-based tests for query builder
├── benches/
│   └── core_benchmarks.rs          # Performance benchmarks
├── Cargo.toml                      # Crate manifest
└── README.md                       # This file
```

## Key Components

### Database Trait

The `Database` trait is the cornerstone of the abstraction layer, providing:

- **Async Connection Management**: Establish and manage database connections asynchronously
- **Transaction Support**: Begin, commit, and rollback transactions with full ACID guarantees
- **Query Execution**: Execute raw SQL queries and parameterized statements
- **Health Checks**: Monitor database connectivity and performance
- **Metadata Access**: Retrieve schema information, table definitions, and database statistics

The trait is designed to be database-agnostic while allowing database-specific optimizations through adapter implementations.

### Connection Pooling

Built on proven connection pooling strategies with the following features:

- **R2D2-Based Pooling**: Leverages the battle-tested R2D2 connection pool library
- **Configurable Pool Size**: Set minimum and maximum connection limits based on workload
- **Connection Timeout**: Configurable timeout for acquiring connections from the pool
- **Retry Policies**: Automatic retry with exponential backoff for transient failures
- **Health Monitoring**: Periodic health checks to remove stale connections
- **Connection Lifecycle**: Proper initialization and cleanup of connections
- **Thread Safety**: Safe concurrent access from multiple threads/tasks

### Transaction Management

Comprehensive transaction support including:

- **ACID Guarantees**: Full atomicity, consistency, isolation, and durability
- **Nested Transactions**: Support for nested transactions using savepoints
- **Isolation Levels**: Configurable isolation levels (Read Uncommitted, Read Committed, Repeatable Read, Serializable)
- **Automatic Rollback**: Automatic rollback on error or panic
- **Distributed Transactions**: Foundation for two-phase commit across multiple databases
- **Transaction Hooks**: Pre-commit and post-commit hooks for custom logic

### Query Builder

Type-safe query construction with:

- **Compile-Time Validation**: Catch query errors at compile time, not runtime
- **SQL Injection Prevention**: Automatic parameterization prevents SQL injection attacks
- **Fluent API**: Intuitive, chainable API for building complex queries
- **Type Inference**: Automatic type inference for query parameters and results
- **Database-Agnostic**: Write queries once, run on any supported database
- **Raw SQL Escape Hatch**: Fall back to raw SQL when needed for database-specific features

### SQL Parser

Advanced SQL parsing capabilities:

- **Multi-Dialect Support**: Parse SQL from PostgreSQL, MySQL, SQLite, MSSQL, and Oracle
- **AST Generation**: Convert SQL strings into abstract syntax trees for analysis
- **Query Optimization**: Apply optimization rules to improve query performance
- **Semantic Validation**: Validate queries against schema definitions
- **Query Rewriting**: Transform queries for different database backends
- **Error Reporting**: Detailed error messages with line and column information

### Database Adapters

Adapter implementations for major databases:

- **PostgreSQL**: Full support for PostgreSQL-specific features (JSONB, arrays, custom types)
- **MySQL**: MySQL and MariaDB compatibility with dialect handling
- **SQLite**: Embedded database support with in-memory and file-based modes
- **Microsoft SQL Server**: MSSQL support with Windows authentication options

Each adapter implements the core traits while providing database-specific optimizations and features.

## Error Handling

The crate provides a comprehensive error handling system:

### Error Types

- **`ConnectionError`**: Errors related to establishing or maintaining database connections
  - Connection timeout
  - Authentication failure
  - Network errors
  - Connection pool exhaustion

- **`QueryError`**: Errors during query execution
  - Syntax errors
  - Constraint violations
  - Type mismatches
  - Execution timeout

- **`TransactionError`**: Transaction-specific errors
  - Deadlock detection
  - Serialization failures
  - Rollback errors
  - Isolation level conflicts

- **`DatabaseError`**: Database-specific errors
  - Unique constraint violations
  - Foreign key violations
  - Check constraint failures
  - Database-specific error codes

### Result Aliases

Convenient type aliases for common result patterns:

- `DbResult<T>`: Standard result type for database operations
- `ConnectionResult<T>`: Result type for connection operations
- `QueryResult<T>`: Result type for query execution
- `TransactionResult<T>`: Result type for transaction operations

All errors implement `std::error::Error` and provide detailed context for debugging and error recovery.

## Configuration

The `ConnectionConfig` structure provides comprehensive configuration options:

### Core Settings

- **Database Type**: Specify the database system (PostgreSQL, MySQL, SQLite, MSSQL)
- **Connection String**: Standard connection string or DSN
- **Credentials**: Username, password, and authentication method

### Pool Settings

- **Minimum Connections**: Minimum number of connections to maintain in the pool
- **Maximum Connections**: Maximum number of concurrent connections
- **Connection Timeout**: Maximum time to wait for an available connection
- **Idle Timeout**: Time before idle connections are closed
- **Max Lifetime**: Maximum lifetime of a connection before recycling

### Security Settings

- **Encryption**: Enable TLS/SSL for encrypted connections
- **Certificate Validation**: Configure certificate validation policies
- **RBAC Integration**: Enable role-based access control
- **Audit Logging**: Enable audit trail for all operations

### Performance Settings

- **Caching**: Enable query result caching
- **Prepared Statements**: Enable prepared statement caching
- **Connection Validation**: Configure connection health check frequency

### Sharding Settings

- **Sharding Strategy**: Configure sharding strategy (hash, range, geo)
- **Shard Key**: Specify the column used for sharding
- **Shard Mapping**: Define shard topology and routing rules

## Usage Example

The following conceptual example demonstrates how the core abstractions work together:

### Basic Connection and Query

1. Create a `ConnectionConfig` with database type, connection string, and pool settings
2. Initialize a `Database` instance using the configuration
3. Acquire a `Connection` from the pool
4. Execute queries using the `QueryBuilder` or raw SQL
5. Process results using the `ResultSet` abstraction
6. Connections are automatically returned to the pool when dropped

### Transaction Management

1. Begin a transaction using `database.begin_transaction()`
2. Execute multiple operations within the transaction context
3. Use savepoints for nested transaction support
4. Commit the transaction to persist changes, or rollback on error
5. Automatic rollback occurs if the transaction is dropped without explicit commit

### Type-Safe Query Building

1. Use the `QueryBuilder` to construct queries programmatically
2. Chain methods to add SELECT, FROM, WHERE, JOIN, and other clauses
3. Add parameters using typed methods that prevent SQL injection
4. Build the final query with compile-time validation
5. Execute the query and receive strongly-typed results

### Error Handling

1. All operations return `Result` types with detailed error information
2. Use pattern matching or the `?` operator for error propagation
3. Convert errors to application-specific error types as needed
4. Log errors with full context for debugging and monitoring

## Testing Strategy

### Unit Tests

- **Trait Implementation Tests**: Verify that all trait methods behave correctly
- **Error Handling Tests**: Ensure proper error propagation and conversion
- **Configuration Tests**: Validate configuration parsing and validation
- **Query Builder Tests**: Test query construction and parameterization
- **SQL Parser Tests**: Verify parsing of various SQL dialects

### Integration Tests

- **Real Database Tests**: Test against actual database instances using testcontainers
- **Connection Pool Tests**: Verify pool behavior under various load conditions
- **Transaction Tests**: Test ACID properties and isolation levels
- **Cross-Database Tests**: Ensure consistent behavior across different databases
- **Concurrent Access Tests**: Test thread safety and concurrent operations

### Property-Based Tests

- **Query Builder Properties**: Use proptest/quickcheck to verify query builder invariants
- **Parser Properties**: Verify that parsing and unparsing are inverse operations
- **Transaction Properties**: Test transaction isolation guarantees
- **Connection Pool Properties**: Verify pool invariants under random operations

### Performance Tests

- **Benchmark Suite**: Criterion-based benchmarks for all core operations
- **Connection Pool Benchmarks**: Measure pool overhead and contention
- **Query Execution Benchmarks**: Compare performance across databases
- **Transaction Benchmarks**: Measure transaction overhead

## Dependencies

### Core Dependencies

- **`tokio`**: Async runtime for non-blocking I/O operations
- **`async-trait`**: Enables async methods in traits
- **`serde`**: Serialization and deserialization for configuration and results
- **`thiserror`**: Ergonomic error type definitions
- **`tracing`**: Structured logging and diagnostics

### Database Drivers

- **`sqlx`**: Pure Rust SQL database driver with compile-time query checking
- **`diesel`**: Type-safe ORM and query builder (optional integration)
- **`sea-orm`**: Async ORM with support for multiple databases (optional integration)

### SQL Parsing

- **`sqlparser`**: SQL parser supporting multiple dialects
- **`nom`**: Parser combinator library for custom parsing needs

### Connection Pooling

- **`r2d2`**: Generic connection pool implementation
- **`deadpool`**: Alternative async connection pool (optional)

### Testing

- **`testcontainers`**: Spin up database containers for integration tests
- **`proptest`**: Property-based testing framework
- **`criterion`**: Benchmarking framework

## Future Enhancements

### Query Optimization

- **Cost-Based Optimization**: Implement cost-based query optimizer using database statistics
- **Query Plan Caching**: Cache query execution plans for repeated queries
- **Adaptive Optimization**: Learn from query execution patterns to improve plans over time
- **Index Recommendations**: Suggest indexes based on query patterns

### Prepared Statement Caching

- **Automatic Caching**: Automatically cache prepared statements for reuse
- **LRU Eviction**: Implement LRU eviction policy for statement cache
- **Statement Pooling**: Pool prepared statements across connections
- **Cache Statistics**: Track cache hit rates and effectiveness

### Connection Health Monitoring

- **Proactive Health Checks**: Periodically verify connection health before use
- **Automatic Failover**: Detect failed connections and failover to replicas
- **Circuit Breaker**: Implement circuit breaker pattern for failing databases
- **Health Metrics**: Expose connection health metrics for monitoring

### Advanced Features

- **Query Result Streaming**: Stream large result sets without loading into memory
- **Batch Operations**: Optimize batch inserts, updates, and deletes
- **Schema Migration**: Built-in schema migration and versioning support
- **Read Replicas**: Automatic routing of read queries to replica databases
- **Multi-Tenancy**: Support for multi-tenant database architectures

### Performance Improvements

- **Zero-Copy Deserialization**: Minimize allocations during result deserialization
- **SIMD Optimizations**: Use SIMD instructions for data processing where applicable
- **Connection Prewarming**: Prewarm connections with common queries
- **Adaptive Pooling**: Dynamically adjust pool size based on load

## Contributing

Contributions to the core crate are welcome! Please see the main project [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.

When contributing to the core crate, please ensure:

- All public APIs are documented with examples
- New features include comprehensive tests
- Changes maintain backward compatibility or are clearly marked as breaking
- Performance-sensitive code includes benchmarks
- Error messages are clear and actionable

## License

This crate is licensed under either of:

- MIT License ([LICENSE-MIT](../LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](../LICENSE-APACHE))

at your option.

## Related Crates

- [`universal-db-security`](../security/README.md): Security features including encryption and RBAC
- [`universal-db-cache`](../cache/README.md): Intelligent caching layer
- [`universal-db-sharding`](../sharding/README.md): Database sharding support
- [`universal-db-sql-engine`](../sql-engine/README.md): Advanced SQL query engine
- [`universal-db-nosql-adapters`](../nosql-adapters/README.md): NoSQL database adapters

---

For more information, see the [main project README](../README.md) and [architecture documentation](../docs/architecture.md).