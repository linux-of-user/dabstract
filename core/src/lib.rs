//! # Universal Database Abstraction Layer - Core Module
//!
//! This module provides the foundational abstractions for database operations across
//! multiple database systems including PostgreSQL, MySQL, SQLite, MSSQL, and various NoSQL databases.
//!
//! ## Features
//!
//! - **Database Abstraction**: Unified traits for database operations (`Database`, `Connection`, `Transaction`)
//! - **Query Building**: Type-safe query construction with the `QueryBuilder` trait
//! - **Connection Pooling**: Efficient connection management and pooling
//! - **SQL Parsing**: SQL parsing, optimization, and dialect support
//! - **Error Handling**: Comprehensive error types with detailed context
//! - **Multiple Adapters**: Support for PostgreSQL, MySQL, SQLite, and more
//!
//! ## Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType, Database};
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::PostgreSQL,
//!     connection_string: "postgresql://user:pass@localhost/db".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! // Create database adapter and execute queries
//! # Ok(())
//! # }
//! ```

#![deny(unsafe_code)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]

// Module declarations
pub mod error;
pub mod abstraction;
pub mod sql_parser;
pub mod adapters;
pub mod config;

// External crate imports
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// Re-exports for convenient access
pub use error::{DatabaseError, Result};
pub use abstraction::{Connection, QueryBuilder, Transaction};

// ============================================================================
// Core Type Definitions
// ============================================================================

/// Database type enumeration supporting both SQL and NoSQL databases
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DatabaseType {
    // SQL Databases
    PostgreSQL,
    MySQL,
    SQLite,
    MSSQL,
    Oracle,
    CockroachDB,
    
    // NoSQL Databases
    MongoDB,
    Redis,
    Cassandra,
    DynamoDB,
    ElasticSearch,
    CouchDB,
    Neo4j,
    InfluxDB,
    SurrealDB,
}

/// Configuration for database connections
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionConfig {
    /// Type of database to connect to
    pub database_type: DatabaseType,
    
    /// Database connection URL/string
    pub connection_string: String,
    
    /// Connection pool size (number of connections to maintain)
    pub pool_size: Option<u32>,
    
    /// Connection timeout in seconds
    pub timeout_seconds: Option<u64>,
    
    /// Retry policy for failed operations
    pub retry_policy: Option<RetryPolicy>,
    
    /// Encryption configuration (placeholder for security module)
    pub encryption: Option<EncryptionConfig>,
    
    /// Role-based access control configuration (placeholder for security module)
    pub rbac: Option<RbacConfig>,
    
    /// Caching configuration (placeholder for cache module)
    pub caching: Option<CacheConfig>,
    
    /// Sharding configuration (placeholder for sharding module)
    pub sharding: Option<ShardingConfig>,
}

/// Result of a query execution
#[derive(Debug, Serialize, Deserialize)]
pub struct ExecutionResult {
    /// Number of rows affected by the operation
    pub rows_affected: u64,
    
    /// Last inserted ID if applicable (for INSERT operations)
    pub last_insert_id: Option<i64>,
    
    /// Query execution time in milliseconds
    pub execution_time_ms: u64,
    
    /// Whether the result came from cache
    pub cache_hit: bool,
    
    /// Shard identifier if sharding is enabled
    pub shard_id: Option<String>,
}

/// Health status of a database connection
#[derive(Debug, Serialize, Deserialize)]
pub struct HealthStatus {
    /// Overall health status
    pub is_healthy: bool,
    
    /// Connection latency in milliseconds
    pub latency_ms: u64,
    
    /// Number of active connections
    pub connections_active: u32,
    
    /// Number of idle connections in pool
    pub connections_idle: u32,
    
    /// Cache hit rate as a percentage (0.0 to 100.0)
    pub cache_hit_rate: f64,
    
    /// Replication lag in milliseconds if applicable
    pub replication_lag_ms: Option<u64>,
}

/// Transaction isolation levels
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationLevel {
    /// Lowest isolation level - allows dirty reads
    ReadUncommitted,
    
    /// Prevents dirty reads but allows non-repeatable reads
    ReadCommitted,
    
    /// Prevents dirty and non-repeatable reads
    RepeatableRead,
    
    /// Highest isolation level - full transaction isolation
    Serializable,
}

/// Value types for query parameters and result sets
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// NULL value
    Null,
    
    /// Boolean value
    Bool(bool),
    
    /// 32-bit integer
    I32(i32),
    
    /// 64-bit integer
    I64(i64),
    
    /// 32-bit floating point
    F32(f32),
    
    /// 64-bit floating point
    F64(f64),
    
    /// String value
    String(String),
    
    /// Binary data
    Bytes(Vec<u8>),
    
    /// Timestamp with timezone
    Timestamp(DateTime<Utc>),
    
    /// UUID value
    Uuid(uuid::Uuid),
}

// ============================================================================
// Placeholder Types for Future Integration
// ============================================================================

/// Retry policy configuration (placeholder for future implementation)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RetryPolicy {
    /// Maximum number of retry attempts
    pub max_retries: u32,
    
    /// Initial delay before first retry in milliseconds
    pub initial_delay_ms: u64,
    
    /// Maximum delay between retries in milliseconds
    pub max_delay_ms: u64,
    
    /// Exponential backoff multiplier
    pub backoff_multiplier: f64,
}

/// Encryption configuration (placeholder for security module)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EncryptionConfig {
    /// Whether encryption is enabled
    pub enabled: bool,
    
    /// Encryption algorithm to use
    pub algorithm: String,
}

/// Role-based access control configuration (placeholder for security module)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RbacConfig {
    /// Whether RBAC is enabled
    pub enabled: bool,
}

/// Cache configuration (placeholder for cache module)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CacheConfig {
    /// Whether caching is enabled
    pub enabled: bool,
    
    /// Time-to-live for cached entries in seconds
    pub ttl_seconds: u64,
}

/// Sharding configuration (placeholder for sharding module)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ShardingConfig {
    /// Whether sharding is enabled
    pub enabled: bool,
    
    /// Number of shards
    pub shard_count: u32,
}

/// Prepared statement (placeholder type)
#[derive(Debug)]
pub struct PreparedStatement {
    /// SQL query string
    pub query: String,
}

/// Result set from a query (re-exported from abstraction module)
pub use abstraction::result_set::ResultSet;

// ============================================================================
// Core Trait Definitions
// ============================================================================

/// Primary database abstraction trait
///
/// This trait defines the core interface for database operations. Implementations
/// provide database-specific functionality while maintaining a consistent API.
#[async_trait]
pub trait Database: Send + Sync {
    /// Associated connection type
    type Connection: Connection;
    
    /// Associated transaction type
    type Transaction: Transaction;
    
    /// Establish a connection to the database
    ///
    /// # Arguments
    ///
    /// * `config` - Connection configuration
    ///
    /// # Returns
    ///
    /// A connection instance or an error
    async fn connect(&self, config: &ConnectionConfig) -> Result<Self::Connection>;
    
    /// Begin a new transaction
    ///
    /// # Returns
    ///
    /// A transaction instance or an error
    async fn begin_transaction(&self) -> Result<Self::Transaction>;
    
    /// Execute raw SQL without parameters
    ///
    /// # Arguments
    ///
    /// * `sql` - SQL query string
    ///
    /// # Returns
    ///
    /// Execution result or an error
    async fn execute_raw(&self, sql: &str) -> Result<ExecutionResult>;
    
    /// Check the health status of the database connection
    ///
    /// # Returns
    ///
    /// Health status information or an error
    async fn health_check(&self) -> Result<HealthStatus>;
}

/// Database connection trait
///
/// Represents an active connection to a database, providing methods for
/// executing queries and managing the connection lifecycle.
#[async_trait]
pub trait Connection: Send + Sync {
    /// Execute a query with parameters
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    /// * `params` - Query parameters
    ///
    /// # Returns
    ///
    /// Execution result or an error
    async fn execute(&self, query: &str, params: &[Value]) -> Result<ExecutionResult>;
    
    /// Execute a query and return results
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    /// * `params` - Query parameters
    ///
    /// # Returns
    ///
    /// Result set or an error
    async fn query(&self, query: &str, params: &[Value]) -> Result<ResultSet>;
    
    /// Prepare a statement for repeated execution
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    ///
    /// # Returns
    ///
    /// Prepared statement or an error
    async fn prepare(&self, query: &str) -> Result<PreparedStatement>;
    
    /// Ping the database to verify connectivity
    ///
    /// # Returns
    ///
    /// Ok if connection is alive, error otherwise
    async fn ping(&self) -> Result<()>;
    
    /// Close the connection
    ///
    /// # Returns
    ///
    /// Ok if closed successfully, error otherwise
    async fn close(self) -> Result<()>;
}

/// Database transaction trait
///
/// Represents an active database transaction with ACID guarantees.
#[async_trait]
pub trait Transaction: Send + Sync {
    /// Commit the transaction
    ///
    /// # Returns
    ///
    /// Ok if committed successfully, error otherwise
    async fn commit(self) -> Result<()>;
    
    /// Rollback the transaction
    ///
    /// # Returns
    ///
    /// Ok if rolled back successfully, error otherwise
    async fn rollback(self) -> Result<()>;
    
    /// Create a savepoint within the transaction
    ///
    /// # Arguments
    ///
    /// * `name` - Savepoint name
    ///
    /// # Returns
    ///
    /// Ok if savepoint created, error otherwise
    async fn savepoint(&self, name: &str) -> Result<()>;
    
    /// Rollback to a specific savepoint
    ///
    /// # Arguments
    ///
    /// * `name` - Savepoint name
    ///
    /// # Returns
    ///
    /// Ok if rolled back to savepoint, error otherwise
    async fn rollback_to(&self, name: &str) -> Result<()>;
    
    /// Set the transaction isolation level
    ///
    /// # Arguments
    ///
    /// * `level` - Desired isolation level
    ///
    /// # Returns
    ///
    /// Ok if isolation level set, error otherwise
    async fn set_isolation_level(&self, level: IsolationLevel) -> Result<()>;
}

/// Query builder trait for type-safe query construction
///
/// Provides a fluent API for building SQL queries programmatically.
#[async_trait]
pub trait QueryBuilder: Send + Sync {
    /// Start building a SELECT query
    fn select(columns: &[&str]) -> Self;
    
    /// Set the FROM clause
    fn from(self, table: &str) -> Self;
    
    /// Add a WHERE condition
    fn where_clause(self, condition: &str, params: &[Value]) -> Self;
    
    /// Add a JOIN clause
    fn join(self, table: &str, on: &str) -> Self;
    
    /// Add an ORDER BY clause
    fn order_by(self, column: &str, direction: &str) -> Self;
    
    /// Set the LIMIT
    fn limit(self, limit: u64) -> Self;
    
    /// Set the OFFSET
    fn offset(self, offset: u64) -> Self;
    
    /// Build the final SQL query and parameters
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    fn build(&self) -> Result<(String, Vec<Value>)>;
    
    /// Execute the query using the provided connection
    ///
    /// # Arguments
    ///
    /// * `conn` - Database connection
    ///
    /// # Returns
    ///
    /// Execution result or an error
    async fn execute(&self, conn: &impl Connection) -> Result<ExecutionResult>;
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_database_type_serialization() {
        let db_type = DatabaseType::PostgreSQL;
        let serialized = serde_json::to_string(&db_type).unwrap();
        let deserialized: DatabaseType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(db_type, deserialized);
    }

    #[test]
    fn test_value_equality() {
        assert_eq!(Value::Null, Value::Null);
        assert_eq!(Value::Bool(true), Value::Bool(true));
        assert_eq!(Value::I32(42), Value::I32(42));
        assert_ne!(Value::I32(42), Value::I64(42));
    }

    #[test]
    fn test_isolation_level() {
        let level = IsolationLevel::ReadCommitted;
        assert_eq!(level, IsolationLevel::ReadCommitted);
        assert_ne!(level, IsolationLevel::Serializable);
    }

    #[test]
    fn test_connection_config_creation() {
        let config = ConnectionConfig {
            database_type: DatabaseType::PostgreSQL,
            connection_string: "postgresql://localhost/test".to_string(),
            pool_size: Some(10),
            timeout_seconds: Some(30),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };
        
        assert_eq!(config.database_type, DatabaseType::PostgreSQL);
        assert_eq!(config.pool_size, Some(10));
    }
}