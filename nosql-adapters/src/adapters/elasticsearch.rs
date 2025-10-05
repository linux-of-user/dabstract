//! Elasticsearch database adapter implementation
//!
//! This module provides an Elasticsearch-specific implementation of the database
//! abstraction traits. Elasticsearch is a distributed search and analytics engine
//! that excels at full-text search, real-time indexing, and complex aggregations.
//!
//! # Features
//!
//! - Full-text search with relevance scoring
//! - SQL-to-Query DSL translation
//! - Aggregations for analytics
//! - Real-time indexing and search
//! - Geospatial queries
//! - Distributed architecture support
//!
//! # Limitations
//!
//! - No traditional transaction support
//! - JOINs are limited (use nested documents or parent-child relationships)
//! - Updates are eventually consistent
//! - Best suited for read-heavy workloads
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType, Database};
//! use nosql_adapters::adapters::elasticsearch::ElasticsearchAdapter;
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::ElasticSearch,
//!     connection_string: "http://localhost:9200".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = ElasticsearchAdapter::new(&config).await?;
//! let health = adapter.health_check().await?;
//! println!("Elasticsearch is healthy: {}", health.is_healthy);
//! # Ok(())
//! # }
//! ```

use std::time::{Duration, Instant};

use async_trait::async_trait;
use elasticsearch::{
    Elasticsearch, 
    http::transport::{Transport, TransportBuilder},
    SearchParts, IndexParts, DeleteByQueryParts, UpdateByQueryParts,
    ClusterHealthParts,
};
use serde_json::{json, Value as JsonValue};
use url::Url;

use universal_db_core::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, HealthStatus,
    IsolationLevel, PreparedStatement, Result, ResultSet, Transaction, Value,
    error::{ConnectionError, DatabaseError, QueryError, TransactionError},
    abstraction::result_set::{ColumnMetadata, ResultSetBuilder, Row, SqlType},
};

use crate::error::NoSqlError;
use crate::sql_translator::elasticsearch_translator::{ElasticsearchTranslator, TranslatedQuery};

// ============================================================================
// ElasticsearchAdapter
// ============================================================================

/// Elasticsearch database adapter
///
/// Provides Elasticsearch-specific implementation of the `Database` trait using
/// the official Elasticsearch Rust client for search and analytics operations.
#[derive(Clone)]
pub struct ElasticsearchAdapter {
    /// Elasticsearch client
    client: Elasticsearch,
    
    /// Configuration used to create this adapter
    config: ConnectionConfig,
    
    /// SQL-to-Query DSL translator
    translator: ElasticsearchTranslator,
}

impl ElasticsearchAdapter {
    /// Create a new Elasticsearch adapter
    ///
    /// This method establishes a connection to the Elasticsearch cluster
    /// using the provided configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Database connection configuration
    ///
    /// # Returns
    ///
    /// A new Elasticsearch adapter instance or an error
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The connection string is invalid
    /// - The cluster cannot be reached
    /// - Authentication fails
    pub async fn new(config: &ConnectionConfig) -> Result<Self> {
        // Parse connection string
        let url = Url::parse(&config.connection_string)
            .map_err(|e| ConnectionError::InvalidConnectionString(e.to_string()))?;

        // Build transport with connection pooling
        let mut transport_builder = TransportBuilder::new(elasticsearch::http::transport::SingleNodeConnectionPool::new(url));

        // Set timeout if specified
        if let Some(timeout_seconds) = config.timeout_seconds {
            transport_builder = transport_builder.timeout(Duration::from_secs(timeout_seconds));
        }

        // Build transport
        let transport = transport_builder
            .build()
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to create Elasticsearch transport: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Create client
        let client = Elasticsearch::new(transport);

        // Test connection with cluster health check
        let health_response = client
            .cluster()
            .health(ClusterHealthParts::None)
            .send()
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to connect to Elasticsearch cluster: {}", e),
                source: Some(Box::new(e)),
            })?;

        if !health_response.status_code().is_success() {
            return Err(ConnectionError::ConnectionFailed {
                message: format!("Elasticsearch cluster health check failed with status: {}", health_response.status_code()),
                source: None,
            }.into());
        }

        // Initialize SQL translator
        let translator = ElasticsearchTranslator::new();

        Ok(Self {
            client,
            config: config.clone(),
            translator,
        })
    }

    /// Get a reference to the underlying Elasticsearch client
    pub fn client(&self) -> &Elasticsearch {
        &self.client
    }
}

#[async_trait]
impl Database for ElasticsearchAdapter {
    type Connection = ElasticsearchConnection;
    type Transaction = ElasticsearchTransaction;

    async fn connect(&self, _config: &ConnectionConfig) -> Result<Self::Connection> {
        // Return a connection wrapper around the client
        Ok(ElasticsearchConnection {
            client: self.client.clone(),
            translator: self.translator.clone(),
        })
    }

    async fn begin_transaction(&self) -> Result<Self::Transaction> {
        // Elasticsearch doesn't support traditional transactions
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Elasticsearch doesn't support traditional ACID transactions".to_string(),
        )))
    }

    async fn execute_raw(&self, sql: &str) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Translate SQL to Elasticsearch Query DSL
        let translated = self.translator.translate(sql)
            .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?;

        // Execute the translated query
        let rows_affected = match translated {
            TranslatedQuery::Search { index, query } => {
                execute_search(&self.client, &index, query).await?;
                0 // Search doesn't affect rows
            }
            TranslatedQuery::Index { index, id, document } => {
                execute_index(&self.client, &index, id, document).await?;
                1
            }
            TranslatedQuery::UpdateByQuery { index, query, script } => {
                execute_update_by_query(&self.client, &index, query, script).await?
            }
            TranslatedQuery::DeleteByQuery { index, query } => {
                execute_delete_by_query(&self.client, &index, query).await?
            }
            TranslatedQuery::Unsupported { reason } => {
                return Err(DatabaseError::Query(QueryError::InvalidSyntax(reason)));
            }
        };

        let execution_time_ms = start.elapsed().as_millis() as u64;

        Ok(ExecutionResult {
            rows_affected,
            last_insert_id: None,
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn health_check(&self) -> Result<HealthStatus> {
        let start = Instant::now();

        // Check cluster health
        let response = self.client
            .cluster()
            .health(ClusterHealthParts::None)
            .send()
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Health check failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        let latency_ms = start.elapsed().as_millis() as u64;

        // Parse health response
        let health_json: JsonValue = response
            .json()
            .await
            .map_err(|e| DatabaseError::Internal(format!("Failed to parse health response: {}", e)))?;

        let status = health_json["status"].as_str().unwrap_or("unknown");
        let is_healthy = status == "green" || status == "yellow";

        let active_shards = health_json["active_shards"].as_u64().unwrap_or(0) as u32;
        let number_of_nodes = health_json["number_of_nodes"].as_u64().unwrap_or(0) as u32;

        Ok(HealthStatus {
            is_healthy,
            latency_ms,
            connections_active: active_shards,
            connections_idle: number_of_nodes,
            cache_hit_rate: 0.0,
            replication_lag_ms: None,
        })
    }
}

// ============================================================================
// ElasticsearchConnection
// ============================================================================

/// Elasticsearch connection wrapper
///
/// Wraps an Elasticsearch client and implements the `Connection` trait.
pub struct ElasticsearchConnection {
    /// Elasticsearch client
    client: Elasticsearch,
    
    /// SQL translator
    translator: ElasticsearchTranslator,
}

#[async_trait]
impl Connection for ElasticsearchConnection {
    async fn execute(&self, query: &str, _params: &[Value]) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Translate SQL to Query DSL
        let translated = self.translator.translate(query)
            .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?;

        // Execute the translated query
        let rows_affected = match translated {
            TranslatedQuery::Search { index, query } => {
                execute_search(&self.client, &index, query).await?;
                0
            }
            TranslatedQuery::Index { index, id, document } => {
                execute_index(&self.client, &index, id, document).await?;
                1
            }
            TranslatedQuery::UpdateByQuery { index, query, script } => {
                execute_update_by_query(&self.client, &index, query, script).await?
            }
            TranslatedQuery::DeleteByQuery { index, query } => {
                execute_delete_by_query(&self.client, &index, query).await?
            }
            TranslatedQuery::Unsupported { reason } => {
                return Err(DatabaseError::Query(QueryError::InvalidSyntax(reason)));
            }
        };

        let execution_time_ms = start.elapsed().as_millis() as u64;

        Ok(ExecutionResult {
            rows_affected,
            last_insert_id: None,
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn query(&self, query: &str, _params: &[Value]) -> Result<ResultSet> {
        // Translate SQL SELECT to search query
        let translated = self.translator.translate(query)
            .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?;

        match translated {
            TranslatedQuery::Search { index, query } => {
                let response = execute_search(&self.client, &index, query).await?;
                convert_search_response_to_result_set(response).await
            }
            TranslatedQuery::Unsupported { reason } => {
                Err(DatabaseError::Query(QueryError::InvalidSyntax(reason)))
            }
            _ => {
                Err(DatabaseError::Query(QueryError::InvalidSyntax(
                    "Query operation does not return results".to_string()
                )))
            }
        }
    }

    async fn prepare(&self, query: &str) -> Result<PreparedStatement> {
        // Elasticsearch doesn't have prepared statements, just store the query
        Ok(PreparedStatement {
            query: query.to_string(),
        })
    }

    async fn ping(&self) -> Result<()> {
        self.client
            .ping()
            .send()
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Ping failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(())
    }

    async fn close(self) -> Result<()> {
        // Client is automatically cleaned up when dropped
        Ok(())
    }
}

// ============================================================================
// ElasticsearchTransaction
// ============================================================================

/// Elasticsearch transaction wrapper
///
/// Elasticsearch doesn't support traditional ACID transactions.
/// All methods return an error indicating transactions are not supported.
pub struct ElasticsearchTransaction;

#[async_trait]
impl Transaction for ElasticsearchTransaction {
    async fn commit(self) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Elasticsearch doesn't support transactions".to_string(),
        )))
    }

    async fn rollback(self) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Elasticsearch doesn't support transactions".to_string(),
        )))
    }

    async fn savepoint(&mut self, _name: &str) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Elasticsearch doesn't support savepoints".to_string(),
        )))
    }

    async fn rollback_to(&mut self, _name: &str) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Elasticsearch doesn't support savepoints".to_string(),
        )))
    }

    async fn set_isolation_level(&mut self, _level: IsolationLevel) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Elasticsearch doesn't support isolation levels".to_string(),
        )))
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Execute a search query on Elasticsearch
async fn execute_search(
    client: &Elasticsearch,
    index: &str,
    query: JsonValue,
) -> Result<elasticsearch::http::response::Response> {
    let response = client
        .search(SearchParts::Index(&[index]))
        .body(query)
        .send()
        .await
        .map_err(|e| DatabaseError::Query(QueryError::ExecutionFailed {
            message: format!("Search query failed: {}", e),
            source: Some(Box::new(e)),
        }))?;

    if !response.status_code().is_success() {
        let error_text = response.text().await.unwrap_or_else(|_| "Unknown error".to_string());
        return Err(DatabaseError::Query(QueryError::ExecutionFailed {
            message: format!("Search failed with status {}: {}", response.status_code(), error_text),
            source: None,
        }));
    }

    Ok(response)
}

/// Index a document in Elasticsearch
async fn execute_index(
    client: &Elasticsearch,
    index: &str,
    id: Option<String>,
    document: JsonValue,
) -> Result<()> {
    let response = if let Some(doc_id) = id {
        client
            .index(IndexParts::IndexId(index, &doc_id))
            .body(document)
            .send()
            .await
    } else {
        client
            .index(IndexParts::Index(index))
            .body(document)
            .send()
            .await
    };

    let response = response.map_err(|e| DatabaseError::Query(QueryError::ExecutionFailed {
        message: format!("Index operation failed: {}", e),
        source: Some(Box::new(e)),
    }))?;

    if !response.status_code().is_success() {
        let error_text = response.text().await.unwrap_or_else(|_| "Unknown error".to_string());
        return Err(DatabaseError::Query(QueryError::ExecutionFailed {
            message: format!("Index failed with status {}: {}", response.status_code(), error_text),
            source: None,
        }));
    }

    Ok(())
}

/// Execute an update by query operation
async fn execute_update_by_query(
    client: &Elasticsearch,
    index: &str,
    query: JsonValue,
    script: JsonValue,
) -> Result<u64> {
    let body = json!({
        "query": query,
        "script": script
    });

    let response = client
        .update_by_query(UpdateByQueryParts::Index(&[index]))
        .body(body)
        .send()
        .await
        .map_err(|e| DatabaseError::Query(QueryError::ExecutionFailed {
            message: format!("Update by query failed: {}", e),
            source: Some(Box::new(e)),
        }))?;

    if !response.status_code().is_success() {
        let error_text = response.text().await.unwrap_or_else(|_| "Unknown error".to_string());
        return Err(DatabaseError::Query(QueryError::ExecutionFailed {
            message: format!("Update by query failed with status {}: {}", response.status_code(), error_text),
            source: None,
        }));
    }

    let result: JsonValue = response
        .json()
        .await
        .map_err(|e| DatabaseError::Internal(format!("Failed to parse update response: {}", e)))?;

    let updated = result["updated"].as_u64().unwrap_or(0);
    Ok(updated)
}

/// Execute a delete by query operation
async fn execute_delete_by_query(
    client: &Elasticsearch,
    index: &str,
    query: JsonValue,
) -> Result<u64> {
    let body = json!({
        "query": query
    });

    let response = client
        .delete_by_query(DeleteByQueryParts::Index(&[index]))
        .body(body)
        .send()
        .await
        .map_err(|e| DatabaseError::Query(QueryError::ExecutionFailed {
            message: format!("Delete by query failed: {}", e),
            source: Some(Box::new(e)),
        }))?;

    if !response.status_code().is_success() {
        let error_text = response.text().await.unwrap_or_else(|_| "Unknown error".to_string());
        return Err(DatabaseError::Query(QueryError::ExecutionFailed {
            message: format!("Delete by query failed with status {}: {}", response.status_code(), error_text),
            source: None,
        }));
    }

    let result: JsonValue = response
        .json()
        .await
        .map_err(|e| DatabaseError::Internal(format!("Failed to parse delete response: {}", e)))?;

    let deleted = result["deleted"].as_u64().unwrap_or(0);
    Ok(deleted)
}

/// Convert Elasticsearch search response to ResultSet
async fn convert_search_response_to_result_set(
    response: elasticsearch::http::response::Response,
) -> Result<ResultSet> {
    // Parse response JSON
    let response_json: JsonValue = response
        .json()
        .await
        .map_err(|e| DatabaseError::Internal(format!("Failed to parse search response: {}", e)))?;

    // Extract hits
    let hits = response_json["hits"]["hits"]
        .as_array()
        .ok_or_else(|| DatabaseError::Internal("Invalid search response format".to_string()))?;

    if hits.is_empty() {
        return Ok(ResultSet::new(Vec::new(), 0));
    }

    // Build column metadata from first hit
    let first_hit = &hits[0];
    let mut columns = vec![
        ColumnMetadata::new("_id".to_string(), SqlType::Text, true, 0),
        ColumnMetadata::new("_score".to_string(), SqlType::Double, true, 1),
    ];

    // Extract fields from _source
    if let Some(source) = first_hit["_source"].as_object() {
        let mut idx = 2;
        for (key, value) in source {
            let sql_type = infer_sql_type_from_json(value);
            columns.push(ColumnMetadata::new(key.clone(), sql_type, true, idx));
            idx += 1;
        }
    }

    // Convert hits to rows
    let mut rows = Vec::new();
    for hit in hits {
        let mut row = Row::new();

        // Add _id
        if let Some(id) = hit["_id"].as_str() {
            row.insert("_id".to_string(), Value::String(id.to_string()), 0);
        } else {
            row.insert("_id".to_string(), Value::Null, 0);
        }

        // Add _score
        if let Some(score) = hit["_score"].as_f64() {
            row.insert("_score".to_string(), Value::F64(score), 1);
        } else {
            row.insert("_score".to_string(), Value::Null, 1);
        }

        // Add fields from _source
        if let Some(source) = hit["_source"].as_object() {
            let mut idx = 2;
            for (key, value) in source {
                let db_value = convert_json_to_value(value);
                row.insert(key.clone(), db_value, idx);
                idx += 1;
            }
        }

        rows.push(row);
    }

    let row_count = rows.len() as u64;
    Ok(ResultSet::with_rows(columns, rows, row_count))
}

/// Infer SQL type from JSON value
fn infer_sql_type_from_json(value: &JsonValue) -> SqlType {
    match value {
        JsonValue::Null => SqlType::Text,
        JsonValue::Bool(_) => SqlType::Boolean,
        JsonValue::Number(n) => {
            if n.is_i64() {
                SqlType::BigInt
            } else if n.is_f64() {
                SqlType::Double
            } else {
                SqlType::Decimal
            }
        }
        JsonValue::String(_) => SqlType::Text,
        JsonValue::Array(_) => SqlType::Array,
        JsonValue::Object(_) => SqlType::Json,
    }
}

/// Convert JSON value to database Value
fn convert_json_to_value(json: &JsonValue) -> Value {
    match json {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(b) => Value::Bool(*b),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::I64(i)
            } else if let Some(f) = n.as_f64() {
                Value::F64(f)
            } else {
                Value::String(n.to_string())
            }
        }
        JsonValue::String(s) => Value::String(s.clone()),
        JsonValue::Array(_) | JsonValue::Object(_) => {
            Value::String(json.to_string())
        }
    }
}

/// Convert database Value to JSON value
#[allow(dead_code)]
fn convert_value_to_json(value: &Value) -> JsonValue {
    match value {
        Value::Null => JsonValue::Null,
        Value::Bool(b) => JsonValue::Bool(*b),
        Value::I32(i) => JsonValue::Number((*i).into()),
        Value::I64(i) => JsonValue::Number((*i).into()),
        Value::F32(f) => {
            serde_json::Number::from_f64(*f as f64)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null)
        }
        Value::F64(f) => {
            serde_json::Number::from_f64(*f)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null)
        }
        Value::String(s) => JsonValue::String(s.clone()),
        Value::Bytes(b) => {
            // Encode bytes as base64 string
            JsonValue::String(base64::encode(b))
        }
        Value::Timestamp(dt) => JsonValue::String(dt.to_rfc3339()),
        Value::Uuid(u) => JsonValue::String(u.to_string()),
    }
}

// ============================================================================
// Error Conversion
// ============================================================================

impl From<NoSqlError> for DatabaseError {
    fn from(err: NoSqlError) -> Self {
        match err {
            NoSqlError::TranslationError(msg) => {
                DatabaseError::Query(QueryError::InvalidSyntax(msg))
            }
            NoSqlError::UnsupportedOperation(msg) => {
                DatabaseError::Query(QueryError::InvalidSyntax(format!("Unsupported: {}", msg)))
            }
            NoSqlError::DocumentNotFound(msg) => {
                DatabaseError::Query(QueryError::ExecutionFailed {
                    message: format!("Document not found: {}", msg),
                    source: None,
                })
            }
            NoSqlError::InvalidQuery(msg) => {
                DatabaseError::Query(QueryError::InvalidSyntax(msg))
            }
            NoSqlError::ConnectionError(msg) => {
                DatabaseError::Connection(ConnectionError::ConnectionFailed {
                    message: msg,
                    source: None,
                })
            }
            NoSqlError::SerializationError(msg) => {
                DatabaseError::Internal(format!("Serialization error: {}", msg))
            }
        }
    }
}

// Add base64 encoding support (simple implementation)
mod base64 {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(data: &[u8]) -> String {
        let mut result = String::new();
        let mut i = 0;

        while i + 2 < data.len() {
            let b1 = data[i];
            let b2 = data[i + 1];
            let b3 = data[i + 2];

            result.push(ALPHABET[(b1 >> 2) as usize] as char);
            result.push(ALPHABET[(((b1 & 0x03) << 4) | (b2 >> 4)) as usize] as char);
            result.push(ALPHABET[(((b2 & 0x0F) << 2) | (b3 >> 6)) as usize] as char);
            result.push(ALPHABET[(b3 & 0x3F) as usize] as char);

            i += 3;
        }

        // Handle remaining bytes
        if i < data.len() {
            let b1 = data[i];
            result.push(ALPHABET[(b1 >> 2) as usize] as char);

            if i + 1 < data.len() {
                let b2 = data[i + 1];
                result.push(ALPHABET[(((b1 & 0x03) << 4) | (b2 >> 4)) as usize] as char);
                result.push(ALPHABET[((b2 & 0x0F) << 2) as usize] as char);
                result.push('=');
            } else {
                result.push(ALPHABET[((b1 & 0x03) << 4) as usize] as char);
                result.push_str("==");
            }
        }

        result
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_infer_sql_type_from_json() {
        assert_eq!(infer_sql_type_from_json(&JsonValue::Null), SqlType::Text);
        assert_eq!(infer_sql_type_from_json(&JsonValue::Bool(true)), SqlType::Boolean);
        assert_eq!(infer_sql_type_from_json(&json!(42)), SqlType::BigInt);
        assert_eq!(infer_sql_type_from_json(&json!(3.14)), SqlType::Double);
        assert_eq!(infer_sql_type_from_json(&json!("test")), SqlType::Text);
        assert_eq!(infer_sql_type_from_json(&json!([])), SqlType::Array);
        assert_eq!(infer_sql_type_from_json(&json!({})), SqlType::Json);
    }

    #[test]
    fn test_convert_json_to_value() {
        assert_eq!(convert_json_to_value(&JsonValue::Null), Value::Null);
        assert_eq!(convert_json_to_value(&JsonValue::Bool(true)), Value::Bool(true));
        assert_eq!(convert_json_to_value(&json!(42)), Value::I64(42));
        assert_eq!(convert_json_to_value(&json!(3.14)), Value::F64(3.14));
        assert_eq!(convert_json_to_value(&json!("test")), Value::String("test".to_string()));
    }

    #[test]
    fn test_base64_encode() {
        assert_eq!(base64::encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64::encode(b"hello world"), "aGVsbG8gd29ybGQ=");
        assert_eq!(base64::encode(b""), "");
    }

    #[tokio::test]
    #[ignore] // Requires Elasticsearch instance
    async fn test_elasticsearch_adapter_creation() {
        let config = ConnectionConfig {
            database_type: DatabaseType::ElasticSearch,
            connection_string: "http://localhost:9200".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = ElasticsearchAdapter::new(&config).await;
        // This will fail without a running Elasticsearch instance, which is expected
        // In a real test environment, you would use testcontainers
    }

    #[tokio::test]
    #[ignore] // Requires Elasticsearch instance
    async fn test_elasticsearch_health_check() {
        let config = ConnectionConfig {
            database_type: DatabaseType::ElasticSearch,
            connection_string: "http://localhost:9200".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = ElasticsearchAdapter::new(&config).await {
            let health = adapter.health_check().await.unwrap();
            assert!(health.is_healthy);
            assert!(health.latency_ms < 1000);
        }
    }

    #[tokio::test]
    #[ignore] // Requires Elasticsearch instance
    async fn test_elasticsearch_transaction_not_supported() {
        let config = ConnectionConfig {
            database_type: DatabaseType::ElasticSearch,
            connection_string: "http://localhost:9200".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = ElasticsearchAdapter::new(&config).await {
            let result = adapter.begin_transaction().await;
            assert!(result.is_err());
            if let Err(DatabaseError::Transaction(TransactionError::NotSupported(_))) = result {
                // Expected error
            } else {
                panic!("Expected NotSupported error");
            }
        }
    }
}