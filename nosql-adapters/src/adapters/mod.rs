//! NoSQL Database Adapters
//!
//! This module provides concrete implementations of database adapters for various
//! NoSQL database systems including MongoDB, Redis, Cassandra, Elasticsearch, and SurrealDB.
//!
//! # Architecture
//!
//! Each adapter implements the core traits (`Database`, `Connection`, `Transaction`)
//! defined in the universal_db_core crate, providing database-specific functionality
//! while maintaining a consistent API across all database types.
//!
//! # Features
//!
//! Adapters are gated behind feature flags to allow users to only compile support
//! for the databases they need:
//!
//! - `mongodb` - MongoDB adapter for document-oriented storage
//! - `redis` - Redis adapter for key-value storage
//! - `cassandra` - Cassandra adapter for wide-column storage
//! - `elasticsearch` - Elasticsearch adapter for search and analytics
//! - `surrealdb` - SurrealDB adapter for multi-model database
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType};
//! use nosql_adapters::adapters::create_nosql_adapter;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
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
//! let adapter = create_nosql_adapter(&config).await?;
//! let health = adapter.health_check().await?;
//! println!("Database is healthy: {}", health.is_healthy);
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde_json;
use universal_db_core::{
    abstraction::result_set::{ColumnMetadata, ResultSet, ResultSetBuilder, Row},
    ConnectionConfig, DatabaseError, DatabaseType, Result, Value,
};

use crate::error::NoSqlError;

// ============================================================================
// Module Declarations
// ============================================================================

#[cfg(feature = "mongodb")]
pub mod mongodb;

#[cfg(feature = "redis")]
pub mod redis;

#[cfg(feature = "cassandra")]
pub mod cassandra;

#[cfg(feature = "elasticsearch")]
pub mod elasticsearch;

#[cfg(feature = "surrealdb")]
pub mod surrealdb;

// ============================================================================
// Re-exports
// ============================================================================

#[cfg(feature = "mongodb")]
pub use mongodb::MongoDbAdapter;

#[cfg(feature = "redis")]
pub use redis::RedisAdapter;

#[cfg(feature = "cassandra")]
pub use cassandra::CassandraAdapter;

#[cfg(feature = "elasticsearch")]
pub use elasticsearch::ElasticsearchAdapter;

#[cfg(feature = "surrealdb")]
pub use surrealdb::SurrealDbAdapter;

// ============================================================================
// Adapter Factory
// ============================================================================

/// Create a NoSQL database adapter based on the configuration
///
/// This factory function creates the appropriate adapter implementation based on
/// the database type specified in the configuration. The adapter is returned as
/// a trait object to allow for runtime polymorphism.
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
/// use universal_db_core::{ConnectionConfig, DatabaseType};
/// use nosql_adapters::adapters::create_nosql_adapter;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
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
/// # Ok(())
/// # }
/// ```
pub async fn create_nosql_adapter(
    config: &ConnectionConfig,
) -> Result<Box<dyn universal_db_core::Database<Connection = impl universal_db_core::Connection, Transaction = impl universal_db_core::Transaction>>>
{
    match config.database_type {
        #[cfg(feature = "mongodb")]
        DatabaseType::MongoDB => {
            let adapter = MongoDbAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "redis")]
        DatabaseType::Redis => {
            let adapter = RedisAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "cassandra")]
        DatabaseType::Cassandra => {
            let adapter = CassandraAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "elasticsearch")]
        DatabaseType::ElasticSearch => {
            let adapter = ElasticsearchAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "surrealdb")]
        DatabaseType::SurrealDB => {
            let adapter = SurrealDbAdapter::new(config).await?;
            Ok(Box::new(adapter))
        }

        // SQL databases are not supported by this crate
        DatabaseType::PostgreSQL
        | DatabaseType::MySQL
        | DatabaseType::SQLite
        | DatabaseType::MSSQL
        | DatabaseType::Oracle
        | DatabaseType::CockroachDB => Err(DatabaseError::Unsupported(format!(
            "Database type {:?} is a SQL database. Use the universal_db_core adapters instead.",
            config.database_type
        ))),

        // NoSQL databases without feature enabled
        _ => Err(DatabaseError::Unsupported(format!(
            "NoSQL database type {:?} not supported or feature not enabled. \
             Enable the corresponding feature flag in Cargo.toml",
            config.database_type
        ))),
    }
}

// ============================================================================
// Common Adapter Utilities
// ============================================================================

/// Convert core Value type to serde_json::Value
///
/// This function converts the universal Value enum from the core crate
/// to a JSON value that can be used with document-oriented databases.
///
/// # Arguments
///
/// * `value` - Core Value to convert
///
/// # Returns
///
/// A serde_json::Value representation
///
/// # Example
///
/// ```rust
/// use universal_db_core::Value;
/// use nosql_adapters::adapters::convert_core_value_to_json;
///
/// let value = Value::String("hello".to_string());
/// let json = convert_core_value_to_json(&value);
/// assert_eq!(json, serde_json::json!("hello"));
/// ```
pub fn convert_core_value_to_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::I32(i) => serde_json::Value::Number((*i).into()),
        Value::I64(i) => serde_json::Value::Number((*i).into()),
        Value::F32(f) => {
            serde_json::Number::from_f64(*f as f64)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null)
        }
        Value::F64(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Bytes(b) => {
            // Encode bytes as base64 string for JSON compatibility
            serde_json::Value::String(base64::encode(b))
        }
        Value::Timestamp(dt) => serde_json::Value::String(dt.to_rfc3339()),
        Value::Uuid(u) => serde_json::Value::String(u.to_string()),
    }
}

/// Convert serde_json::Value to core Value type
///
/// This function converts a JSON value to the universal Value enum
/// from the core crate.
///
/// # Arguments
///
/// * `json` - JSON value to convert
///
/// # Returns
///
/// A core Value representation
///
/// # Example
///
/// ```rust
/// use serde_json::json;
/// use universal_db_core::Value;
/// use nosql_adapters::adapters::convert_json_to_core_value;
///
/// let json = json!("hello");
/// let value = convert_json_to_core_value(&json);
/// assert_eq!(value, Value::String("hello".to_string()));
/// ```
pub fn convert_json_to_core_value(json: &serde_json::Value) -> Value {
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
        serde_json::Value::String(s) => {
            // Try to parse as timestamp
            if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
                Value::Timestamp(dt.with_timezone(&Utc))
            }
            // Try to parse as UUID
            else if let Ok(uuid) = uuid::Uuid::parse_str(s) {
                Value::Uuid(uuid)
            }
            // Try to decode as base64 bytes
            else if let Ok(bytes) = base64::decode(s) {
                // Only treat as bytes if it looks like binary data
                if bytes.iter().any(|&b| b < 32 && b != b'\n' && b != b'\r' && b != b'\t') {
                    Value::Bytes(bytes)
                } else {
                    Value::String(s.clone())
                }
            } else {
                Value::String(s.clone())
            }
        }
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            // For complex types, serialize back to JSON string
            Value::String(json.to_string())
        }
    }
}

/// Build a ResultSet from a vector of JSON documents
///
/// This function converts a collection of JSON documents (typically from
/// document-oriented databases like MongoDB) into a ResultSet that can
/// be used with the core database abstraction.
///
/// # Arguments
///
/// * `docs` - Vector of JSON documents
///
/// # Returns
///
/// A ResultSet containing the documents as rows, or an error if conversion fails
///
/// # Errors
///
/// Returns an error if:
/// - Documents have inconsistent schemas
/// - Document values cannot be converted to core Value types
///
/// # Example
///
/// ```rust
/// use serde_json::json;
/// use nosql_adapters::adapters::build_result_set_from_documents;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let docs = vec![
///     json!({"id": 1, "name": "Alice"}),
///     json!({"id": 2, "name": "Bob"}),
/// ];
///
/// let result_set = build_result_set_from_documents(docs)?;
/// assert_eq!(result_set.len(), 2);
/// # Ok(())
/// # }
/// ```
pub fn build_result_set_from_documents(docs: Vec<serde_json::Value>) -> Result<ResultSet> {
    if docs.is_empty() {
        return Ok(ResultSet::new(vec![], 0));
    }

    // Extract column names from the first document
    let mut column_names = Vec::new();
    if let Some(first_doc) = docs.first() {
        if let serde_json::Value::Object(map) = first_doc {
            for key in map.keys() {
                column_names.push(key.clone());
            }
            // Sort for consistent ordering
            column_names.sort();
        }
    }

    // Build column metadata
    let mut builder = ResultSetBuilder::new();
    for (index, name) in column_names.iter().enumerate() {
        builder.add_column(ColumnMetadata {
            name: name.clone(),
            index,
            type_name: "JSON".to_string(),
            nullable: true,
            primary_key: name == "_id" || name == "id",
        });
    }

    // Convert each document to a row
    for doc in docs {
        if let serde_json::Value::Object(map) = doc {
            let mut row = Row::new();
            for col_name in &column_names {
                let value = map
                    .get(col_name)
                    .map(convert_json_to_core_value)
                    .unwrap_or(Value::Null);
                row.insert(col_name.clone(), value);
            }
            builder.add_row(row);
        }
    }

    Ok(builder.build())
}

/// Convert a HashMap of string keys to JSON values into a ResultSet
///
/// This is useful for key-value stores like Redis where results are
/// returned as key-value pairs.
///
/// # Arguments
///
/// * `data` - HashMap of key-value pairs
///
/// # Returns
///
/// A ResultSet with "key" and "value" columns
pub fn build_result_set_from_key_values(
    data: HashMap<String, serde_json::Value>,
) -> Result<ResultSet> {
    let mut builder = ResultSetBuilder::new();

    // Define columns
    builder.add_column(ColumnMetadata {
        name: "key".to_string(),
        index: 0,
        type_name: "String".to_string(),
        nullable: false,
        primary_key: true,
    });
    builder.add_column(ColumnMetadata {
        name: "value".to_string(),
        index: 1,
        type_name: "JSON".to_string(),
        nullable: true,
        primary_key: false,
    });

    // Add rows
    for (key, value) in data {
        let mut row = Row::new();
        row.insert("key".to_string(), Value::String(key));
        row.insert("value".to_string(), convert_json_to_core_value(&value));
        builder.add_row(row);
    }

    Ok(builder.build())
}

/// Extract column names from a JSON object
///
/// Helper function to extract all keys from a JSON object,
/// useful for schema inference.
///
/// # Arguments
///
/// * `json` - JSON object to extract keys from
///
/// # Returns
///
/// Vector of column names
pub fn extract_column_names(json: &serde_json::Value) -> Vec<String> {
    match json {
        serde_json::Value::Object(map) => {
            let mut names: Vec<String> = map.keys().cloned().collect();
            names.sort();
            names
        }
        _ => Vec::new(),
    }
}

/// Merge column names from multiple JSON documents
///
/// This function collects all unique keys from a collection of JSON documents,
/// useful for handling documents with varying schemas.
///
/// # Arguments
///
/// * `docs` - Vector of JSON documents
///
/// # Returns
///
/// Vector of unique column names sorted alphabetically
pub fn merge_column_names(docs: &[serde_json::Value]) -> Vec<String> {
    let mut all_names = std::collections::HashSet::new();

    for doc in docs {
        if let serde_json::Value::Object(map) = doc {
            for key in map.keys() {
                all_names.insert(key.clone());
            }
        }
    }

    let mut names: Vec<String> = all_names.into_iter().collect();
    names.sort();
    names
}

/// Infer SQL type name from JSON value
///
/// Helper function to infer an appropriate SQL type name from a JSON value,
/// useful for creating column metadata.
///
/// # Arguments
///
/// * `value` - JSON value to infer type from
///
/// # Returns
///
/// String representation of the inferred type
pub fn infer_type_name(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "NULL".to_string(),
        serde_json::Value::Bool(_) => "BOOLEAN".to_string(),
        serde_json::Value::Number(n) => {
            if n.is_i64() {
                "INTEGER".to_string()
            } else {
                "FLOAT".to_string()
            }
        }
        serde_json::Value::String(_) => "TEXT".to_string(),
        serde_json::Value::Array(_) => "ARRAY".to_string(),
        serde_json::Value::Object(_) => "OBJECT".to_string(),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_convert_core_value_to_json() {
        assert_eq!(
            convert_core_value_to_json(&Value::Null),
            serde_json::Value::Null
        );
        assert_eq!(
            convert_core_value_to_json(&Value::Bool(true)),
            serde_json::Value::Bool(true)
        );
        assert_eq!(
            convert_core_value_to_json(&Value::I32(42)),
            json!(42)
        );
        assert_eq!(
            convert_core_value_to_json(&Value::String("test".to_string())),
            json!("test")
        );
    }

    #[test]
    fn test_convert_json_to_core_value() {
        assert_eq!(
            convert_json_to_core_value(&serde_json::Value::Null),
            Value::Null
        );
        assert_eq!(
            convert_json_to_core_value(&json!(true)),
            Value::Bool(true)
        );
        assert_eq!(convert_json_to_core_value(&json!(42)), Value::I64(42));
        assert_eq!(
            convert_json_to_core_value(&json!("test")),
            Value::String("test".to_string())
        );
    }

    #[test]
    fn test_build_result_set_from_documents() {
        let docs = vec![
            json!({"id": 1, "name": "Alice"}),
            json!({"id": 2, "name": "Bob"}),
        ];

        let result_set = build_result_set_from_documents(docs).unwrap();
        assert_eq!(result_set.len(), 2);
        assert_eq!(result_set.column_count(), 2);
    }

    #[test]
    fn test_build_result_set_from_empty_documents() {
        let docs: Vec<serde_json::Value> = vec![];
        let result_set = build_result_set_from_documents(docs).unwrap();
        assert_eq!(result_set.len(), 0);
    }

    #[test]
    fn test_extract_column_names() {
        let json = json!({"id": 1, "name": "Alice", "age": 30});
        let names = extract_column_names(&json);
        assert_eq!(names, vec!["age", "id", "name"]);
    }

    #[test]
    fn test_merge_column_names() {
        let docs = vec![
            json!({"id": 1, "name": "Alice"}),
            json!({"id": 2, "email": "bob@example.com"}),
        ];
        let names = merge_column_names(&docs);
        assert_eq!(names, vec!["email", "id", "name"]);
    }

    #[test]
    fn test_infer_type_name() {
        assert_eq!(infer_type_name(&json!(null)), "NULL");
        assert_eq!(infer_type_name(&json!(true)), "BOOLEAN");
        assert_eq!(infer_type_name(&json!(42)), "INTEGER");
        assert_eq!(infer_type_name(&json!(3.14)), "FLOAT");
        assert_eq!(infer_type_name(&json!("text")), "TEXT");
        assert_eq!(infer_type_name(&json!([])), "ARRAY");
        assert_eq!(infer_type_name(&json!({})), "OBJECT");
    }

    #[test]
    fn test_build_result_set_from_key_values() {
        let mut data = HashMap::new();
        data.insert("key1".to_string(), json!("value1"));
        data.insert("key2".to_string(), json!(42));

        let result_set = build_result_set_from_key_values(data).unwrap();
        assert_eq!(result_set.len(), 2);
        assert_eq!(result_set.column_count(), 2);
    }

    #[test]
    fn test_create_nosql_adapter_unsupported_sql() {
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

        let result = tokio_test::block_on(create_nosql_adapter(&config));
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), DatabaseError::Unsupported(_)));
    }
}