//! SurrealDB database adapter implementation
//!
//! This module provides a SurrealDB-specific implementation of the database
//! abstraction traits. SurrealDB is a multi-model database that natively supports
//! SQL (SurrealQL), making this adapter simpler than other NoSQL adapters as no
//! SQL translation is required.
//!
//! # Features
//!
//! - Native SurrealQL support (no translation needed)
//! - Multi-model: document, graph, and relational queries
//! - Connection support for multiple protocols (ws://, wss://, http://, https://, mem://, file://)
//! - Transaction support with commit and rollback
//! - Parameterized queries for SQL injection prevention
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType, Database};
//! use nosql_adapters::adapters::surrealdb::SurrealDbAdapter;
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::SurrealDB,
//!     connection_string: "ws://localhost:8000".to_string(),
//!     pool_size: None,
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = SurrealDbAdapter::new(&config).await?;
//! let health = adapter.health_check().await?;
//! println!("SurrealDB is healthy: {}", health.is_healthy);
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use surrealdb::engine::any::Any;
use surrealdb::opt::auth::Root;
use surrealdb::sql;
use surrealdb::{Response, Surreal};

use universal_db_core::{
    Connection, ConnectionConfig, Database, ExecutionResult, HealthStatus, IsolationLevel,
    PreparedStatement, Result, ResultSet, Transaction, Value,
    error::{ConnectionError, DatabaseError, QueryError, TransactionError},
    abstraction::result_set::{ColumnMetadata, ResultSetBuilder, Row, SqlType},
};

// ============================================================================
// SurrealDbAdapter
// ============================================================================

/// SurrealDB database adapter
///
/// Provides SurrealDB-specific implementation of the `Database` trait.
/// SurrealDB natively supports SQL (SurrealQL), so queries can be passed
/// through without translation.
#[derive(Clone)]
pub struct SurrealDbAdapter {
    /// SurrealDB client instance
    client: Surreal<Any>,

    /// Configuration used to create this adapter
    config: ConnectionConfig,

    /// Namespace being used
    namespace: String,

    /// Database name being used
    database: String,
}

impl SurrealDbAdapter {
    /// Create a new SurrealDB adapter
    ///
    /// This method establishes a connection to the SurrealDB database
    /// using the provided configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Database connection configuration
    ///
    /// # Returns
    ///
    /// A new SurrealDB adapter instance or an error
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The connection string is invalid
    /// - The database cannot be reached
    /// - Authentication fails
    /// - Namespace or database selection fails
    ///
    /// # Connection String Format
    ///
    /// The connection string should be in one of the following formats:
    /// - `ws://host:port` - WebSocket connection
    /// - `wss://host:port` - Secure WebSocket connection
    /// - `http://host:port` - HTTP connection
    /// - `https://host:port` - Secure HTTP connection
    /// - `mem://` - In-memory database
    /// - `file://path/to/db` - File-based database
    ///
    /// Additional parameters can be appended as query parameters:
    /// - `?namespace=ns&database=db` - Specify namespace and database
    /// - `?user=root&pass=root` - Specify credentials
    pub async fn new(config: &ConnectionConfig) -> Result<Self> {
        // Parse connection string to extract endpoint and parameters
        let (endpoint, params) = parse_connection_string(&config.connection_string)?;

        // Connect to SurrealDB
        let client = Surreal::new::<Any>(endpoint)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to connect to SurrealDB: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Sign in with credentials if provided
        if let (Some(username), Some(password)) = (params.get("user"), params.get("pass")) {
            client
                .signin(Root {
                    username,
                    password,
                })
                .await
                .map_err(|e| ConnectionError::AuthenticationFailed {
                    message: format!("Failed to authenticate with SurrealDB: {}", e),
                    source: Some(Box::new(e)),
                })?;
        }

        // Extract namespace and database from parameters or use defaults
        let namespace = params
            .get("namespace")
            .or_else(|| params.get("ns"))
            .cloned()
            .unwrap_or_else(|| "default".to_string());

        let database = params
            .get("database")
            .or_else(|| params.get("db"))
            .cloned()
            .unwrap_or_else(|| "default".to_string());

        // Select namespace and database
        client
            .use_ns(&namespace)
            .use_db(&database)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!(
                    "Failed to select namespace '{}' and database '{}': {}",
                    namespace, database, e
                ),
                source: Some(Box::new(e)),
            })?;

        // Test connection with a simple query
        client
            .query("SELECT 1")
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to test SurrealDB connection: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(Self {
            client,
            config: config.clone(),
            namespace,
            database,
        })
    }

    /// Get a reference to the underlying SurrealDB client
    pub fn client(&self) -> &Surreal<Any> {
        &self.client
    }

    /// Get the namespace being used
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Get the database name being used
    pub fn database(&self) -> &str {
        &self.database
    }
}

#[async_trait]
impl Database for SurrealDbAdapter {
    type Connection = SurrealDbConnection;
    type Transaction = SurrealDbTransaction;

    async fn connect(&self, _config: &ConnectionConfig) -> Result<Self::Connection> {
        // Return a connection wrapper around the client
        Ok(SurrealDbConnection {
            client: self.client.clone(),
            namespace: self.namespace.clone(),
            database: self.database.clone(),
        })
    }

    async fn begin_transaction(&self) -> Result<Self::Transaction> {
        // SurrealDB transactions are started with BEGIN TRANSACTION
        let client = self.client.clone();

        // Execute BEGIN TRANSACTION
        client
            .query("BEGIN TRANSACTION")
            .await
            .map_err(|e| DatabaseError::Transaction(TransactionError::BeginFailed {
                message: format!("Failed to begin SurrealDB transaction: {}", e),
                source: Some(Box::new(e)),
            }))?;

        Ok(SurrealDbTransaction {
            client,
            state: TransactionState::Active,
            started_at: Instant::now(),
        })
    }

    async fn execute_raw(&self, sql: &str) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Execute the query
        let mut response = self
            .client
            .query(sql)
            .await
            .map_err(|e| DatabaseError::Query(QueryError::ExecutionFailed {
                query: sql.to_string(),
                message: format!("Failed to execute query: {}", e),
                source: Some(Box::new(e)),
            }))?;

        // Check for errors in the response
        response.check().map_err(|e| {
            DatabaseError::Query(QueryError::ExecutionFailed {
                query: sql.to_string(),
                message: format!("Query execution error: {}", e),
                source: Some(Box::new(e)),
            })
        })?;

        let execution_time_ms = start.elapsed().as_millis() as u64;

        // Try to extract rows affected (this is approximate for SurrealDB)
        let rows_affected = extract_rows_affected(&mut response).unwrap_or(0);

        Ok(ExecutionResult {
            rows_affected,
            last_insert_id: None, // SurrealDB uses record IDs, not auto-increment
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn health_check(&self) -> Result<HealthStatus> {
        let start = Instant::now();

        // Execute a simple query to test connectivity
        self.client
            .query("SELECT 1")
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Health check failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        let latency_ms = start.elapsed().as_millis() as u64;

        Ok(HealthStatus {
            is_healthy: true,
            latency_ms,
            connections_active: 1, // SurrealDB client manages connections internally
            connections_idle: 0,
            cache_hit_rate: 0.0,
            replication_lag_ms: None,
        })
    }
}

// ============================================================================
// SurrealDbConnection
// ============================================================================

/// SurrealDB connection wrapper
///
/// Wraps a SurrealDB client and implements the `Connection` trait.
pub struct SurrealDbConnection {
    /// SurrealDB client instance
    client: Surreal<Any>,

    /// Namespace being used
    namespace: String,

    /// Database name being used
    database: String,
}

#[async_trait]
impl Connection for SurrealDbConnection {
    async fn execute(&self, query: &str, params: &[Value]) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Build query with parameters
        let mut query_builder = self.client.query(query);

        // Bind parameters
        if !params.is_empty() {
            let bindings = convert_params_to_bindings(params)?;
            query_builder = query_builder.bind(bindings);
        }

        // Execute the query
        let mut response = query_builder
            .await
            .map_err(|e| DatabaseError::Query(QueryError::ExecutionFailed {
                query: query.to_string(),
                message: format!("Failed to execute query: {}", e),
                source: Some(Box::new(e)),
            }))?;

        // Check for errors
        response.check().map_err(|e| {
            DatabaseError::Query(QueryError::ExecutionFailed {
                query: query.to_string(),
                message: format!("Query execution error: {}", e),
                source: Some(Box::new(e)),
            })
        })?;

        let execution_time_ms = start.elapsed().as_millis() as u64;
        let rows_affected = extract_rows_affected(&mut response).unwrap_or(0);

        Ok(ExecutionResult {
            rows_affected,
            last_insert_id: None,
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn query(&self, query: &str, params: &[Value]) -> Result<ResultSet> {
        // Build query with parameters
        let mut query_builder = self.client.query(query);

        // Bind parameters
        if !params.is_empty() {
            let bindings = convert_params_to_bindings(params)?;
            query_builder = query_builder.bind(bindings);
        }

        // Execute the query
        let mut response = query_builder
            .await
            .map_err(|e| DatabaseError::Query(QueryError::ExecutionFailed {
                query: query.to_string(),
                message: format!("Failed to execute query: {}", e),
                source: Some(Box::new(e)),
            }))?;

        // Check for errors
        response.check().map_err(|e| {
            DatabaseError::Query(QueryError::ExecutionFailed {
                query: query.to_string(),
                message: format!("Query execution error: {}", e),
                source: Some(Box::new(e)),
            })
        })?;

        // Convert response to ResultSet
        convert_surreal_response_to_result_set(response)
    }

    async fn prepare(&self, query: &str) -> Result<PreparedStatement> {
        // SurrealDB doesn't have explicit prepared statements
        // We just store the query string for later execution
        Ok(PreparedStatement {
            query: query.to_string(),
        })
    }

    async fn ping(&self) -> Result<()> {
        self.client
            .query("SELECT 1")
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Ping failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(())
    }

    async fn close(self) -> Result<()> {
        // SurrealDB client handles cleanup automatically
        Ok(())
    }
}

// ============================================================================
// SurrealDbTransaction
// ============================================================================

/// Transaction state tracking
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransactionState {
    Active,
    Committed,
    RolledBack,
}

/// SurrealDB transaction wrapper
///
/// Wraps a SurrealDB client in transaction mode and implements the `Transaction` trait.
pub struct SurrealDbTransaction {
    /// SurrealDB client instance
    client: Surreal<Any>,

    /// Transaction state
    state: TransactionState,

    /// Transaction start time
    started_at: Instant,
}

#[async_trait]
impl Transaction for SurrealDbTransaction {
    async fn commit(mut self) -> Result<()> {
        // Check state
        if self.state != TransactionState::Active {
            return Err(DatabaseError::Transaction(
                TransactionError::AlreadyCommitted,
            ));
        }

        // Execute COMMIT TRANSACTION
        self.client
            .query("COMMIT TRANSACTION")
            .await
            .map_err(|e| DatabaseError::Transaction(TransactionError::CommitFailed {
                message: format!("Failed to commit SurrealDB transaction: {}", e),
                source: Some(Box::new(e)),
            }))?;

        // Update state
        self.state = TransactionState::Committed;

        Ok(())
    }

    async fn rollback(mut self) -> Result<()> {
        // Allow rollback even if already rolled back (idempotent)
        if self.state == TransactionState::RolledBack {
            return Ok(());
        }

        // Check if committed
        if self.state == TransactionState::Committed {
            return Err(DatabaseError::Transaction(
                TransactionError::AlreadyCommitted,
            ));
        }

        // Execute CANCEL TRANSACTION (SurrealDB uses CANCEL instead of ROLLBACK)
        self.client
            .query("CANCEL TRANSACTION")
            .await
            .map_err(|e| DatabaseError::Transaction(TransactionError::RollbackFailed {
                message: format!("Failed to rollback SurrealDB transaction: {}", e),
                source: Some(Box::new(e)),
            }))?;

        // Update state
        self.state = TransactionState::RolledBack;

        Ok(())
    }

    async fn savepoint(&self, _name: &str) -> Result<()> {
        // SurrealDB doesn't support savepoints
        Err(DatabaseError::Query(QueryError::UnsupportedOperation(
            "SurrealDB does not support savepoints".to_string(),
        )))
    }

    async fn rollback_to(&self, _name: &str) -> Result<()> {
        // SurrealDB doesn't support savepoints
        Err(DatabaseError::Query(QueryError::UnsupportedOperation(
            "SurrealDB does not support savepoints".to_string(),
        )))
    }

    async fn set_isolation_level(&self, _level: IsolationLevel) -> Result<()> {
        // SurrealDB uses a fixed isolation level (serializable)
        // Setting isolation level is not supported
        Err(DatabaseError::Query(QueryError::UnsupportedOperation(
            "SurrealDB uses a fixed serializable isolation level".to_string(),
        )))
    }
}

impl Drop for SurrealDbTransaction {
    fn drop(&mut self) {
        if self.state == TransactionState::Active {
            eprintln!(
                "WARNING: SurrealDB transaction dropped without explicit commit or rollback. \
                 Transaction will be automatically rolled back by the database."
            );
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Parse SurrealDB connection string
///
/// Extracts the endpoint and query parameters from the connection string.
fn parse_connection_string(conn_str: &str) -> Result<(String, HashMap<String, String>)> {
    // Check if the connection string contains query parameters
    if let Some(pos) = conn_str.find('?') {
        let endpoint = conn_str[..pos].to_string();
        let query_string = &conn_str[pos + 1..];

        // Parse query parameters
        let mut params = HashMap::new();
        for pair in query_string.split('&') {
            if let Some(eq_pos) = pair.find('=') {
                let key = pair[..eq_pos].to_string();
                let value = pair[eq_pos + 1..].to_string();
                params.insert(key, value);
            }
        }

        Ok((endpoint, params))
    } else {
        Ok((conn_str.to_string(), HashMap::new()))
    }
}

/// Convert parameter array to SurrealDB bindings
fn convert_params_to_bindings(params: &[Value]) -> Result<HashMap<String, sql::Value>> {
    let mut bindings = HashMap::new();

    for (idx, param) in params.iter().enumerate() {
        let key = format!("p{}", idx);
        let value = convert_value_to_surreal(param)?;
        bindings.insert(key, value);
    }

    Ok(bindings)
}

/// Convert core Value to SurrealDB sql::Value
fn convert_value_to_surreal(value: &Value) -> Result<sql::Value> {
    let surreal_value = match value {
        Value::Null => sql::Value::None,
        Value::Bool(b) => sql::Value::Bool(*b),
        Value::I32(i) => sql::Value::Number(sql::Number::Int(*i as i64)),
        Value::I64(i) => sql::Value::Number(sql::Number::Int(*i)),
        Value::F32(f) => sql::Value::Number(sql::Number::Float(*f as f64)),
        Value::F64(f) => sql::Value::Number(sql::Number::Float(*f)),
        Value::String(s) => sql::Value::Strand(sql::Strand(s.clone())),
        Value::Bytes(b) => sql::Value::Bytes(sql::Bytes(b.clone())),
        Value::Timestamp(dt) => sql::Value::Datetime(sql::Datetime(*dt)),
        Value::Uuid(u) => sql::Value::Uuid(sql::Uuid(*u)),
    };

    Ok(surreal_value)
}

/// Convert SurrealDB sql::Value to core Value
fn convert_surreal_to_value(value: &sql::Value) -> Value {
    match value {
        sql::Value::None | sql::Value::Null => Value::Null,
        sql::Value::Bool(b) => Value::Bool(*b),
        sql::Value::Number(n) => match n {
            sql::Number::Int(i) => Value::I64(*i),
            sql::Number::Float(f) => Value::F64(*f),
            sql::Number::Decimal(d) => Value::F64(d.to_string().parse().unwrap_or(0.0)),
        },
        sql::Value::Strand(s) => Value::String(s.0.clone()),
        sql::Value::Bytes(b) => Value::Bytes(b.0.clone()),
        sql::Value::Datetime(dt) => Value::Timestamp(dt.0),
        sql::Value::Uuid(u) => Value::Uuid(u.0),
        // For complex types, convert to JSON string
        sql::Value::Array(_) | sql::Value::Object(_) | sql::Value::Geometry(_) => {
            Value::String(value.to_string())
        }
        // For other types, convert to string representation
        _ => Value::String(value.to_string()),
    }
}

/// Convert SurrealDB Response to ResultSet
fn convert_surreal_response_to_result_set(mut response: Response) -> Result<ResultSet> {
    // Try to extract the first result as a vector of objects
    let result: std::result::Result<Vec<serde_json::Value>, _> = response.take(0);

    match result {
        Ok(rows) if !rows.is_empty() => {
            // Extract column metadata from the first row
            let first_row = &rows[0];
            let columns = if let Some(obj) = first_row.as_object() {
                obj.keys()
                    .enumerate()
                    .map(|(idx, key)| {
                        ColumnMetadata::new(key.clone(), SqlType::Custom("Any".to_string()), true, idx)
                    })
                    .collect::<Vec<_>>()
            } else {
                // Single value result
                vec![ColumnMetadata::new(
                    "result".to_string(),
                    SqlType::Custom("Any".to_string()),
                    true,
                    0,
                )]
            };

            // Convert rows
            let mut result_rows = Vec::new();
            for json_row in rows {
                let row = json_to_row(&json_row)?;
                result_rows.push(row);
            }

            Ok(ResultSet::with_rows(
                columns,
                result_rows.clone(),
                result_rows.len() as u64,
            ))
        }
        Ok(_) => {
            // Empty result set
            Ok(ResultSet::new(Vec::new(), 0))
        }
        Err(e) => Err(DatabaseError::Query(QueryError::ExecutionFailed {
            query: "".to_string(),
            message: format!("Failed to extract results from response: {}", e),
            source: Some(Box::new(e)),
        })),
    }
}

/// Convert JSON value to Row
fn json_to_row(json: &serde_json::Value) -> Result<Row> {
    let mut row = Row::new();

    match json {
        serde_json::Value::Object(obj) => {
            for (idx, (key, value)) in obj.iter().enumerate() {
                let core_value = json_value_to_core_value(value);
                row.insert(key.clone(), core_value, idx);
            }
        }
        _ => {
            // Single value
            let core_value = json_value_to_core_value(json);
            row.insert("result".to_string(), core_value, 0);
        }
    }

    Ok(row)
}

/// Convert serde_json::Value to core Value
fn json_value_to_core_value(json: &serde_json::Value) -> Value {
    match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::I64(i)
            } else if let Some(f) = n.as_f64() {
                Value::F64(f)
            } else {
                Value::String(n.to_string())
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            Value::String(json.to_string())
        }
    }
}

/// Extract rows affected from response (approximate)
fn extract_rows_affected(response: &mut Response) -> Option<u64> {
    // Try to get the number of results from the first statement
    let result: std::result::Result<Vec<serde_json::Value>, _> = response.take(0);

    match result {
        Ok(rows) => Some(rows.len() as u64),
        Err(_) => None,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_connection_string() {
        let (endpoint, params) = parse_connection_string("ws://localhost:8000").unwrap();
        assert_eq!(endpoint, "ws://localhost:8000");
        assert!(params.is_empty());

        let (endpoint, params) =
            parse_connection_string("ws://localhost:8000?namespace=test&database=mydb").unwrap();
        assert_eq!(endpoint, "ws://localhost:8000");
        assert_eq!(params.get("namespace"), Some(&"test".to_string()));
        assert_eq!(params.get("database"), Some(&"mydb".to_string()));

        let (endpoint, params) =
            parse_connection_string("ws://localhost:8000?user=root&pass=root").unwrap();
        assert_eq!(endpoint, "ws://localhost:8000");
        assert_eq!(params.get("user"), Some(&"root".to_string()));
        assert_eq!(params.get("pass"), Some(&"root".to_string()));
    }

    #[test]
    fn test_convert_value_to_surreal() {
        let value = Value::Bool(true);
        let surreal_value = convert_value_to_surreal(&value).unwrap();
        assert!(matches!(surreal_value, sql::Value::Bool(true)));

        let value = Value::I64(42);
        let surreal_value = convert_value_to_surreal(&value).unwrap();
        assert!(matches!(
            surreal_value,
            sql::Value::Number(sql::Number::Int(42))
        ));

        let value = Value::String("test".to_string());
        let surreal_value = convert_value_to_surreal(&value).unwrap();
        assert!(matches!(surreal_value, sql::Value::Strand(_)));

        let value = Value::Null;
        let surreal_value = convert_value_to_surreal(&value).unwrap();
        assert!(matches!(surreal_value, sql::Value::None));
    }

    #[test]
    fn test_convert_surreal_to_value() {
        let surreal_value = sql::Value::Bool(true);
        let value = convert_surreal_to_value(&surreal_value);
        assert_eq!(value, Value::Bool(true));

        let surreal_value = sql::Value::Number(sql::Number::Int(42));
        let value = convert_surreal_to_value(&surreal_value);
        assert_eq!(value, Value::I64(42));

        let surreal_value = sql::Value::Strand(sql::Strand("test".to_string()));
        let value = convert_surreal_to_value(&surreal_value);
        assert_eq!(value, Value::String("test".to_string()));

        let surreal_value = sql::Value::None;
        let value = convert_surreal_to_value(&surreal_value);
        assert_eq!(value, Value::Null);
    }

    #[test]
    fn test_json_value_to_core_value() {
        let json = serde_json::json!(null);
        let value = json_value_to_core_value(&json);
        assert_eq!(value, Value::Null);

        let json = serde_json::json!(true);
        let value = json_value_to_core_value(&json);
        assert_eq!(value, Value::Bool(true));

        let json = serde_json::json!(42);
        let value = json_value_to_core_value(&json);
        assert_eq!(value, Value::I64(42));

        let json = serde_json::json!(3.14);
        let value = json_value_to_core_value(&json);
        assert_eq!(value, Value::F64(3.14));

        let json = serde_json::json!("test");
        let value = json_value_to_core_value(&json);
        assert_eq!(value, Value::String("test".to_string()));
    }

    #[tokio::test]
    #[ignore] // Requires SurrealDB instance
    async fn test_surrealdb_adapter_creation() {
        let config = ConnectionConfig {
            database_type: universal_db_core::DatabaseType::SurrealDB,
            connection_string: "ws://localhost:8000?namespace=test&database=test".to_string(),
            pool_size: None,
            timeout_seconds: Some(30),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = SurrealDbAdapter::new(&config).await;
        // This will fail without a running SurrealDB instance, which is expected
        // In a real test environment, you would use testcontainers
    }

    #[tokio::test]
    #[ignore] // Requires SurrealDB instance
    async fn test_surrealdb_health_check() {
        let config = ConnectionConfig {
            database_type: universal_db_core::DatabaseType::SurrealDB,
            connection_string: "ws://localhost:8000?namespace=test&database=test".to_string(),
            pool_size: None,
            timeout_seconds: Some(30),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = SurrealDbAdapter::new(&config).await {
            let health = adapter.health_check().await.unwrap();
            assert!(health.is_healthy);
            assert!(health.latency_ms < 1000);
        }
    }

    #[tokio::test]
    #[ignore] // Requires SurrealDB instance
    async fn test_surrealdb_execute_raw() {
        let config = ConnectionConfig {
            database_type: universal_db_core::DatabaseType::SurrealDB,
            connection_string: "ws://localhost:8000?namespace=test&database=test".to_string(),
            pool_size: None,
            timeout_seconds: Some(30),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = SurrealDbAdapter::new(&config).await {
            let result = adapter.execute_raw("SELECT 1").await.unwrap();
            assert!(result.execution_time_ms > 0);
        }
    }

    #[tokio::test]
    #[ignore] // Requires SurrealDB instance
    async fn test_surrealdb_transaction() {
        let config = ConnectionConfig {
            database_type: universal_db_core::DatabaseType::SurrealDB,
            connection_string: "ws://localhost:8000?namespace=test&database=test".to_string(),
            pool_size: None,
            timeout_seconds: Some(30),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = SurrealDbAdapter::new(&config).await {
            let tx = adapter.begin_transaction().await.unwrap();
            tx.commit().await.unwrap();
        }
    }
}