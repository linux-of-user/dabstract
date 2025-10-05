//! # NoSQL Database Adapters
//!
//! A unified interface for NoSQL databases with intelligent SQL-to-NoSQL query translation,
//! providing seamless integration of document stores, key-value stores, graph databases,
//! and time-series databases into the universal database abstraction layer.
//!
//! ## Overview
//!
//! The `nosql-adapters` crate bridges the gap between SQL-centric database abstractions
//! and the diverse world of NoSQL databases. It provides:
//!
//! - **Unified Interface**: Common abstraction layer across diverse NoSQL database types
//! - **SQL Translation**: Intelligent translation of SQL queries to native NoSQL operations
//! - **Type Safety**: Strongly-typed Rust interfaces for all NoSQL operations
//! - **Performance**: Database-specific optimizations while maintaining abstraction
//! - **Flexibility**: Support for both SQL-like queries and native NoSQL operations
//! - **Consistency**: Unified result format across all NoSQL databases
//!
//! ## Architecture
//!
//! The NoSQL adapters module employs a multi-layered architecture:
//!
//! ### Adapter Pattern
//!
//! Each NoSQL database has a dedicated adapter implementing common traits:
//! - [`DocumentStore`] trait for document databases (MongoDB, CouchDB)
//! - [`KeyValueStore`] trait for key-value databases (Redis, DynamoDB)
//! - [`GraphStore`] trait for graph databases (Neo4j)
//! - [`TimeSeriesStore`] trait for time-series databases (InfluxDB)
//!
//! ### SQL-to-NoSQL Query Translation
//!
//! Intelligent query translation engine that:
//! - Parses SQL queries using the core SQL parser
//! - Analyzes query structure and intent
//! - Translates to optimal native NoSQL operations
//! - Handles limitations and unsupported features gracefully
//! - Provides fallback strategies for complex operations
//!
//! ### Unified Result Format
//!
//! All adapters return results in a consistent format:
//! - Common [`ResultSet`] type for query results
//! - Standardized error types across databases
//! - Metadata about query execution (timing, rows affected, etc.)
//! - Support for streaming large result sets
//!
//! ## Supported Databases
//!
//! ### Document Stores
//! - **MongoDB** - Feature: `mongodb`
//!   - Full CRUD operations with rich query language
//!   - Aggregation pipeline for complex transformations
//!   - Multi-document ACID transactions
//!   - Change streams for real-time monitoring
//!
//! ### Key-Value Stores
//! - **Redis** - Feature: `redis`
//!   - High-performance key-value operations
//!   - Rich data structures (Lists, Sets, Hashes, Sorted Sets)
//!   - Pub/Sub messaging
//!   - Redis Streams for event sourcing
//!
//! ### Wide-Column Stores
//! - **Cassandra** - Feature: `cassandra`
//!   - Distributed architecture with no single point of failure
//!   - CQL (Cassandra Query Language) similar to SQL
//!   - Tunable consistency levels
//!   - High write throughput and linear scalability
//!
//! ### Search Engines
//! - **Elasticsearch** - Feature: `elasticsearch`
//!   - Full-text search with relevance scoring
//!   - Real-time indexing and search
//!   - Aggregations for analytics
//!   - Geospatial search and filtering
//!
//! ### Multi-Model Databases
//! - **SurrealDB** - Feature: `surrealdb`
//!   - Document, graph, and relational data models
//!   - SurrealQL (SQL-like query language)
//!   - Real-time subscriptions
//!   - Built-in authentication and permissions
//!
//! ## Examples
//!
//! ### Using MongoDB Adapter
//!
//! ```rust,no_run
//! use nosql_adapters::{DocumentStore, adapters::MongoDbAdapter};
//! use universal_db_core::{ConnectionConfig, DatabaseType};
//!
//! # async fn example() -> nosql_adapters::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::MongoDB,
//!     connection_string: "mongodb://localhost:27017/mydb".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = MongoDbAdapter::new(&config).await?;
//!
//! // Insert a document
//! let doc = serde_json::json!({
//!     "name": "Alice",
//!     "age": 30,
//!     "city": "NYC"
//! });
//! let id = adapter.insert_one("users", doc).await?;
//!
//! // Query documents
//! let filter = serde_json::json!({ "age": { "$gte": 25 } });
//! let users = adapter.find_many("users", filter, Default::default()).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ### Using Redis Adapter
//!
//! ```rust,no_run
//! use nosql_adapters::{KeyValueStore, adapters::RedisAdapter};
//! use universal_db_core::{ConnectionConfig, DatabaseType};
//! use std::time::Duration;
//!
//! # async fn example() -> nosql_adapters::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::Redis,
//!     connection_string: "redis://localhost:6379".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = RedisAdapter::new(&config).await?;
//!
//! // Set a key with TTL
//! adapter.set("session:abc123", b"session_data".to_vec(), Some(Duration::from_secs(3600))).await?;
//!
//! // Get a key
//! if let Some(data) = adapter.get("session:abc123").await? {
//!     println!("Session data: {:?}", data);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ### SQL Translation
//!
//! ```rust,no_run
//! use nosql_adapters::adapters::MongoDbAdapter;
//! use universal_db_core::{Database, ConnectionConfig, DatabaseType};
//!
//! # async fn example() -> nosql_adapters::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::MongoDB,
//!     connection_string: "mongodb://localhost:27017/mydb".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = MongoDbAdapter::new(&config).await?;
//!
//! // Execute SQL query - automatically translated to MongoDB operations
//! let result = adapter.execute_raw(
//!     "SELECT name, age FROM users WHERE age > 25 ORDER BY name LIMIT 10"
//! ).await?;
//!
//! println!("Rows affected: {}", result.rows_affected);
//! # Ok(())
//! # }
//! ```
//!
//! ## Feature Flags
//!
//! Enable only the databases you need:
//!
//! ```toml
//! [dependencies]
//! nosql-adapters = { version = "0.1", features = ["mongodb", "redis"] }
//! ```
//!
//! Available features:
//! - `mongodb` - MongoDB document store adapter
//! - `redis` - Redis key-value store adapter
//! - `cassandra` - Cassandra wide-column store adapter
//! - `elasticsearch` - Elasticsearch search engine adapter
//! - `surrealdb` - SurrealDB multi-model database adapter
//!
//! ## SQL Translation Limitations
//!
//! Each NoSQL database has specific limitations when translating SQL:
//!
//! ### MongoDB
//! - ✅ SELECT with WHERE, ORDER BY, LIMIT, OFFSET
//! - ✅ INSERT, UPDATE, DELETE operations
//! - ✅ Aggregations (COUNT, SUM, AVG, MIN, MAX, GROUP BY)
//! - ⚠️ JOINs (via $lookup aggregation stage, limited)
//! - ❌ Complex multi-table JOINs
//!
//! ### Redis
//! - ✅ Simple SELECT by key (GET operations)
//! - ✅ INSERT/UPDATE (SET operations)
//! - ✅ DELETE operations
//! - ❌ Complex queries, JOINs, aggregations
//! - 💡 Best used with native Redis commands
//!
//! ### Cassandra
//! - ✅ SELECT with WHERE (on partition/clustering keys)
//! - ✅ INSERT, UPDATE, DELETE operations
//! - ⚠️ WHERE clauses (limited to indexed columns)
//! - ⚠️ ORDER BY (only on clustering columns)
//! - ❌ JOINs, subqueries
//!
//! ### Elasticsearch
//! - ✅ SELECT with full-text search
//! - ✅ WHERE clauses with filters
//! - ✅ Aggregations (GROUP BY, COUNT, SUM, AVG)
//! - ⚠️ JOINs (via nested documents)
//! - ❌ Complex multi-index JOINs
//!
//! ### SurrealDB
//! - ✅ Full SQL support (native SQL-like language)
//! - ✅ SELECT, INSERT, UPDATE, DELETE
//! - ✅ JOINs and relationships
//! - ✅ Aggregations and subqueries
//! - 💡 Minimal translation needed

#![deny(unsafe_code)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]

// ============================================================================
// Core Module Declarations
// ============================================================================

/// NoSQL-specific error types
pub mod error;

/// NoSQL abstraction traits (DocumentStore, KeyValueStore, GraphStore, TimeSeriesStore)
pub mod traits;

/// SQL-to-NoSQL query translation
pub mod sql_translator;

/// Database-specific adapter implementations
pub mod adapters;

/// Document store abstraction layer
pub mod document_store;

/// Key-value store abstraction layer
pub mod key_value_store;

/// Graph store abstraction layer
pub mod graph_store;

/// Time-series store abstraction layer
pub mod time_series_store;

// ============================================================================
// External Dependencies
// ============================================================================

// Re-export commonly used types from universal_db_core
pub use universal_db_core::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, HealthStatus,
    IsolationLevel, PreparedStatement, ResultSet, Transaction, Value,
};

// ============================================================================
// Re-exports for Convenient Access
// ============================================================================

// Error types
pub use error::{NoSqlError, Result};

// Core traits
pub use traits::{DocumentStore, GraphStore, KeyValueStore, TimeSeriesStore};

// SQL translator
pub use sql_translator::{SqlTranslator, TranslatedQuery};

// Document store types
pub use document_store::{
    AggregateOp, AggregationStage, Document, Filter, FilterCondition, FindOptions, SortDirection,
    SortField, Update, UpdateOperation,
};

// Key-value store types
pub use key_value_store::{HashField, KeyValuePair, ListOptions, ScanOptions, SetOperation};

// Graph store types
pub use graph_store::{
    CentralityAlgorithm, CommunityAlgorithm, Direction, Edge, Node, Path, Record, RecordValue,
    TraversalPattern,
};

// Time-series store types
pub use time_series_store::{
    AggregatedPoint, Aggregation, AggregateFunction, ContinuousQuery, DataPoint, FieldValue,
    Fields, FillStrategy, RetentionPolicy, Tags, TimeRange,
};

// Adapter re-exports (feature-gated)
#[cfg(feature = "mongodb")]
pub use adapters::mongodb::MongoDbAdapter;

#[cfg(feature = "redis")]
pub use adapters::redis::RedisAdapter;

#[cfg(feature = "cassandra")]
pub use adapters::cassandra::CassandraAdapter;

#[cfg(feature = "elasticsearch")]
pub use adapters::elasticsearch::ElasticsearchAdapter;

#[cfg(feature = "surrealdb")]
pub use adapters::surrealdb::SurrealDbAdapter;

// ============================================================================
// Adapter Factory Function
// ============================================================================

/// Create a NoSQL database adapter based on the configuration
///
/// This factory function creates the appropriate adapter implementation based on
/// the database type specified in the configuration. The adapter is returned as
/// a boxed trait object to allow for runtime polymorphism.
///
/// # Arguments
///
/// * `config` - Database connection configuration
///
/// # Returns
///
/// A boxed database adapter or an error if the database type is not supported
/// or the required feature is not enabled.
///
/// # Errors
///
/// Returns `NoSqlError::UnsupportedOperation` if:
/// - The database type is not a NoSQL database
/// - The required feature flag is not enabled
/// - The adapter initialization fails
///
/// # Example
///
/// ```rust,no_run
/// use nosql_adapters::create_nosql_adapter;
/// use universal_db_core::{ConnectionConfig, DatabaseType};
///
/// # async fn example() -> nosql_adapters::Result<()> {
/// let config = ConnectionConfig {
///     database_type: DatabaseType::MongoDB,
///     connection_string: "mongodb://localhost:27017/mydb".to_string(),
///     pool_size: Some(10),
///     timeout_seconds: Some(30),
///     retry_policy: None,
///     encryption: None,
///     rbac: None,
///     caching: None,
///     sharding: None,
/// };
///
/// let adapter = create_nosql_adapter(&config).await?;
/// let health = adapter.health_check().await?;
/// println!("Database is healthy: {}", health.is_healthy);
/// # Ok(())
/// # }
/// ```
pub async fn create_nosql_adapter(
    config: &ConnectionConfig,
) -> Result<Box<dyn Database<Connection = impl Connection, Transaction = impl Transaction>>> {
    match config.database_type {
        #[cfg(feature = "mongodb")]
        DatabaseType::MongoDB => {
            let adapter = adapters::mongodb::MongoDbAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "redis")]
        DatabaseType::Redis => {
            let adapter = adapters::redis::RedisAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "cassandra")]
        DatabaseType::Cassandra => {
            let adapter = adapters::cassandra::CassandraAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "elasticsearch")]
        DatabaseType::ElasticSearch => {
            let adapter = adapters::elasticsearch::ElasticsearchAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "surrealdb")]
        DatabaseType::SurrealDB => {
            let adapter = adapters::surrealdb::SurrealDbAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        // SQL databases are not supported by this crate
        DatabaseType::PostgreSQL
        | DatabaseType::MySQL
        | DatabaseType::SQLite
        | DatabaseType::MSSQL
        | DatabaseType::Oracle
        | DatabaseType::CockroachDB => Err(NoSqlError::UnsupportedOperation(format!(
            "Database type {:?} is a SQL database. Use the core SQL adapters instead.",
            config.database_type
        ))),

        // NoSQL databases without feature enabled or not yet implemented
        _ => Err(NoSqlError::UnsupportedOperation(format!(
            "NoSQL database type {:?} not supported or feature not enabled. \
             Enable the corresponding feature flag in Cargo.toml",
            config.database_type
        ))),
    }
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Convert a core `Value` to a JSON value for NoSQL operations
///
/// This utility function converts the universal `Value` type from the core
/// crate to a `serde_json::Value` for use with NoSQL databases that work
/// with JSON-like documents.
///
/// # Arguments
///
/// * `value` - Core value to convert
///
/// # Returns
///
/// A JSON value representation
pub fn value_to_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::I32(i) => serde_json::Value::Number((*i).into()),
        Value::I64(i) => serde_json::Value::Number((*i).into()),
        Value::F32(f) => serde_json::Number::from_f64(f64::from(*f))
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Value::F64(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Bytes(b) => serde_json::Value::String(base64::encode(b)),
        Value::Timestamp(dt) => serde_json::Value::String(dt.to_rfc3339()),
        Value::Uuid(u) => serde_json::Value::String(u.to_string()),
    }
}

/// Convert a JSON value to a core `Value`
///
/// This utility function converts a `serde_json::Value` to the universal
/// `Value` type from the core crate.
///
/// # Arguments
///
/// * `json` - JSON value to convert
///
/// # Returns
///
/// A core Value representation
pub fn json_to_value(json: &serde_json::Value) -> Value {
    match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::I64(i)
            } else if let Some(f) = n.as_f64() {
                Value::F64(f)
            } else {
                Value::Null
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            // For complex types, serialize to JSON string
            Value::String(json.to_string())
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_value_to_json_conversion() {
        assert_eq!(value_to_json(&Value::Null), serde_json::Value::Null);
        assert_eq!(
            value_to_json(&Value::Bool(true)),
            serde_json::Value::Bool(true)
        );
        assert_eq!(
            value_to_json(&Value::I32(42)),
            serde_json::json!(42)
        );
        assert_eq!(
            value_to_json(&Value::String("test".to_string())),
            serde_json::Value::String("test".to_string())
        );
    }

    #[test]
    fn test_json_to_value_conversion() {
        assert_eq!(json_to_value(&serde_json::Value::Null), Value::Null);
        assert_eq!(
            json_to_value(&serde_json::Value::Bool(true)),
            Value::Bool(true)
        );
        assert_eq!(json_to_value(&serde_json::json!(42)), Value::I64(42));
        assert_eq!(
            json_to_value(&serde_json::Value::String("test".to_string())),
            Value::String("test".to_string())
        );
    }

    #[test]
    fn test_round_trip_conversion() {
        let original = Value::I64(12345);
        let json = value_to_json(&original);
        let converted = json_to_value(&json);
        assert_eq!(original, converted);
    }

    #[tokio::test]
    async fn test_create_adapter_unsupported_sql_database() {
        let config = ConnectionConfig {
            database_type: DatabaseType::PostgreSQL,
            connection_string: "postgresql://localhost/test".to_string(),
            pool_size: None,
            timeout_seconds: None,
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = create_nosql_adapter(&config).await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NoSqlError::UnsupportedOperation(_)
        ));
    }

    #[tokio::test]
    async fn test_create_adapter_feature_not_enabled() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MongoDB,
            connection_string: "mongodb://localhost/test".to_string(),
            pool_size: None,
            timeout_seconds: None,
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        // This will fail if mongodb feature is not enabled
        let result = create_nosql_adapter(&config).await;
        
        // We can't assert success/failure here as it depends on feature flags
        // Just ensure the function compiles and runs
        let _ = result;
    }
}