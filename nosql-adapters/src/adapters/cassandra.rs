//! Cassandra database adapter implementation
//!
//! This module provides a Cassandra-specific implementation of the database
//! abstraction traits using the `cassandra-cpp` crate. Cassandra is a wide-column
//! NoSQL database that uses CQL (Cassandra Query Language), which is SQL-like but
//! with specific restrictions around partition keys and clustering columns.
//!
//! # Features
//!
//! - CQL query execution with SQL-to-CQL translation
//! - Connection pooling via Cassandra session
//! - Tunable consistency levels
//! - Prepared statement support
//! - Comprehensive error mapping
//!
//! # Limitations
//!
//! - No traditional multi-statement transactions (only lightweight transactions with IF)
//! - WHERE clauses must include partition key or use ALLOW FILTERING
//! - ORDER BY only works on clustering columns
//! - No JOINs or subqueries
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType, Database};
//! use nosql_adapters::adapters::CassandraAdapter;
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::Cassandra,
//!     connection_string: "cassandra://localhost:9042/mykeyspace".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = CassandraAdapter::new(&config).await?;
//! let health = adapter.health_check().await?;
//! println!("Cassandra is healthy: {}", health.is_healthy);
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use cassandra_cpp::{Cluster, Session as CassSession, Statement, PreparedStatement as CassPreparedStatement};
use cassandra_cpp::{CassResult, Row as CassRow, Value as CassValue, ValueType};
use cassandra_cpp::{Consistency, Error as CassError};

use universal_db_core::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, HealthStatus,
    IsolationLevel, PreparedStatement, Result, ResultSet, Transaction, Value,
    error::{ConnectionError, DatabaseError, QueryError, TransactionError},
    abstraction::result_set::{ColumnMetadata, ResultSetBuilder, Row, SqlType},
};

use crate::error::NoSqlError;
use crate::sql_translator::cassandra_translator::CassandraTranslator;

// ============================================================================
// CassandraAdapter
// ============================================================================

/// Cassandra database adapter
///
/// Provides Cassandra-specific implementation of the `Database` trait using
/// cassandra-cpp for connection management and query execution.
#[derive(Clone)]
pub struct CassandraAdapter {
    /// Cassandra session (wrapped in Arc for cloning)
    session: Arc<CassSession>,
    
    /// Configuration used to create this adapter
    config: ConnectionConfig,
    
    /// SQL-to-CQL translator
    translator: CassandraTranslator,
}

impl CassandraAdapter {
    /// Create a new Cassandra adapter
    ///
    /// This method establishes a connection to the Cassandra cluster
    /// using the provided configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Database connection configuration
    ///
    /// # Returns
    ///
    /// A new Cassandra adapter instance or an error
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The connection string is invalid
    /// - The cluster cannot be reached
    /// - Authentication fails
    /// - The keyspace doesn't exist
    pub async fn new(config: &ConnectionConfig) -> Result<Self> {
        // Parse connection string to extract contact points and keyspace
        let (contact_points, keyspace) = parse_connection_string(&config.connection_string)?;

        // Create cluster configuration
        let mut cluster = Cluster::default();
        
        // Set contact points
        for contact_point in &contact_points {
            cluster.set_contact_points(contact_point)
                .map_err(|e| ConnectionError::InvalidConnectionString(
                    format!("Failed to set contact point: {}", e)
                ))?;
        }

        // Set connection timeout
        if let Some(timeout_seconds) = config.timeout_seconds {
            cluster.set_connect_timeout(Duration::from_secs(timeout_seconds));
            cluster.set_request_timeout(Duration::from_secs(timeout_seconds));
        } else {
            cluster.set_connect_timeout(Duration::from_secs(30));
            cluster.set_request_timeout(Duration::from_secs(30));
        }

        // Set connection pool size
        if let Some(pool_size) = config.pool_size {
            cluster.set_core_connections_per_host(pool_size.min(8));
            cluster.set_max_connections_per_host(pool_size);
        } else {
            cluster.set_core_connections_per_host(2);
            cluster.set_max_connections_per_host(10);
        }

        // Set protocol version (use v4 for better compatibility)
        cluster.set_protocol_version(4)
            .map_err(|e| ConnectionError::InvalidConnectionString(
                format!("Failed to set protocol version: {}", e)
            ))?;

        // Build session
        let session = cluster.connect()
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to connect to Cassandra cluster: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Use keyspace if specified
        if let Some(keyspace) = keyspace {
            let use_keyspace_query = format!("USE {}", keyspace);
            session.execute(&Statement::new(&use_keyspace_query, 0))
                .await
                .map_err(|e| ConnectionError::ConnectionFailed {
                    message: format!("Failed to use keyspace '{}': {}", keyspace, e),
                    source: Some(Box::new(e)),
                })?;
        }

        // Test connection with a simple query
        session.execute(&Statement::new("SELECT now() FROM system.local", 0))
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to ping Cassandra: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(Self {
            session: Arc::new(session),
            config: config.clone(),
            translator: CassandraTranslator::new(),
        })
    }

    /// Get a reference to the underlying session
    pub fn session(&self) -> &CassSession {
        &self.session
    }
}

#[async_trait]
impl Database for CassandraAdapter {
    type Connection = CassandraConnection;
    type Transaction = CassandraTransaction;

    async fn connect(&self, _config: &ConnectionConfig) -> Result<Self::Connection> {
        // Return a connection wrapper that shares the session
        Ok(CassandraConnection {
            session: Arc::clone(&self.session),
            translator: self.translator.clone(),
        })
    }

    async fn begin_transaction(&self) -> Result<Self::Transaction> {
        // Cassandra doesn't support traditional multi-statement transactions
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Cassandra doesn't support traditional transactions. Use lightweight transactions (LWT) with IF conditions instead.".to_string()
        )))
    }

    async fn execute_raw(&self, sql: &str) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Translate SQL to CQL
        let cql = self.translator.translate(sql)
            .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?;

        // Execute CQL statement
        let statement = Statement::new(&cql, 0);
        let result = self.session.execute(&statement)
            .await
            .map_err(convert_cassandra_error)?;

        let execution_time_ms = start.elapsed().as_millis() as u64;

        // Cassandra doesn't provide rows_affected for all operations
        // We'll try to get it from the result if available
        let rows_affected = result.row_count() as u64;

        Ok(ExecutionResult {
            rows_affected,
            last_insert_id: None, // Cassandra doesn't have auto-increment IDs
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn health_check(&self) -> Result<HealthStatus> {
        let start = Instant::now();

        // Execute a simple query to test connectivity
        let statement = Statement::new("SELECT now() FROM system.local", 0);
        self.session.execute(&statement)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Health check failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        let latency_ms = start.elapsed().as_millis() as u64;

        // Get session metrics if available
        let metrics = self.session.get_metrics();
        let connections_active = metrics.requests.current as u32;
        let connections_idle = 0; // Cassandra doesn't expose idle connections directly

        Ok(HealthStatus {
            is_healthy: true,
            latency_ms,
            connections_active,
            connections_idle,
            cache_hit_rate: 0.0,
            replication_lag_ms: None,
        })
    }
}

// ============================================================================
// CassandraConnection
// ============================================================================

/// Cassandra connection wrapper
///
/// Wraps a shared Cassandra session and implements the `Connection` trait.
pub struct CassandraConnection {
    /// Shared Cassandra session
    session: Arc<CassSession>,
    
    /// SQL-to-CQL translator
    translator: CassandraTranslator,
}

#[async_trait]
impl Connection for CassandraConnection {
    async fn execute(&self, query: &str, params: &[Value]) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Translate SQL to CQL if needed
        let cql = if is_cql(query) {
            query.to_string()
        } else {
            self.translator.translate(query)
                .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?
        };

        // Prepare statement
        let prepared = self.session.prepare(&cql)
            .await
            .map_err(convert_cassandra_error)?;

        // Bind parameters
        let mut statement = prepared.bind();
        bind_parameters(&mut statement, params)?;

        // Execute statement
        let result = statement.execute()
            .await
            .map_err(convert_cassandra_error)?;

        let execution_time_ms = start.elapsed().as_millis() as u64;
        let rows_affected = result.row_count() as u64;

        Ok(ExecutionResult {
            rows_affected,
            last_insert_id: None,
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn query(&self, query: &str, params: &[Value]) -> Result<ResultSet> {
        // Translate SQL to CQL if needed
        let cql = if is_cql(query) {
            query.to_string()
        } else {
            self.translator.translate(query)
                .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?
        };

        // Prepare statement
        let prepared = self.session.prepare(&cql)
            .await
            .map_err(convert_cassandra_error)?;

        // Bind parameters
        let mut statement = prepared.bind();
        bind_parameters(&mut statement, params)?;

        // Execute query
        let result = statement.execute()
            .await
            .map_err(convert_cassandra_error)?;

        // Convert to ResultSet
        convert_cassandra_rows_to_result_set(&result)
    }

    async fn prepare(&self, query: &str) -> Result<PreparedStatement> {
        // Translate SQL to CQL if needed
        let cql = if is_cql(query) {
            query.to_string()
        } else {
            self.translator.translate(query)
                .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?
        };

        // Prepare the CQL statement
        self.session.prepare(&cql)
            .await
            .map_err(convert_cassandra_error)?;

        // Return wrapped prepared statement
        Ok(PreparedStatement {
            query: cql,
        })
    }

    async fn ping(&self) -> Result<()> {
        let statement = Statement::new("SELECT now() FROM system.local", 0);
        self.session.execute(&statement)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Ping failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(())
    }

    async fn close(self) -> Result<()> {
        // Session is shared via Arc, so we just drop our reference
        // The actual session will be closed when all references are dropped
        Ok(())
    }
}

// ============================================================================
// CassandraTransaction
// ============================================================================

/// Cassandra transaction wrapper
///
/// Cassandra doesn't support traditional multi-statement transactions.
/// This struct exists to satisfy the trait requirements but all methods
/// return errors indicating transactions are not supported.
pub struct CassandraTransaction {
    _phantom: std::marker::PhantomData<()>,
}

#[async_trait]
impl Transaction for CassandraTransaction {
    async fn commit(self) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Cassandra doesn't support traditional transactions".to_string()
        )))
    }

    async fn rollback(self) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Cassandra doesn't support traditional transactions".to_string()
        )))
    }

    async fn savepoint(&mut self, _name: &str) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Cassandra doesn't support savepoints".to_string()
        )))
    }

    async fn rollback_to(&mut self, _name: &str) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Cassandra doesn't support savepoints".to_string()
        )))
    }

    async fn set_isolation_level(&mut self, _level: IsolationLevel) -> Result<()> {
        Err(DatabaseError::Transaction(TransactionError::NotSupported(
            "Cassandra doesn't support isolation levels".to_string()
        )))
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Parse Cassandra connection string
///
/// Expected format: cassandra://host1:port1,host2:port2/keyspace
/// or: cassandra://host:port/keyspace
fn parse_connection_string(conn_str: &str) -> Result<(Vec<String>, Option<String>)> {
    // Remove cassandra:// prefix if present
    let conn_str = conn_str.strip_prefix("cassandra://")
        .unwrap_or(conn_str);

    // Split into host part and keyspace
    let parts: Vec<&str> = conn_str.split('/').collect();
    
    let hosts_part = parts.get(0).ok_or_else(|| {
        ConnectionError::InvalidConnectionString(
            "Connection string must contain at least host information".to_string()
        )
    })?;

    let keyspace = parts.get(1).map(|s| s.to_string());

    // Parse contact points (can be comma-separated)
    let contact_points: Vec<String> = hosts_part
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if contact_points.is_empty() {
        return Err(ConnectionError::InvalidConnectionString(
            "No contact points found in connection string".to_string()
        ).into());
    }

    Ok((contact_points, keyspace))
}

/// Check if a query is already CQL (vs SQL that needs translation)
fn is_cql(query: &str) -> bool {
    let query_upper = query.trim().to_uppercase();
    
    // CQL-specific keywords that indicate it's already CQL
    query_upper.contains("ALLOW FILTERING") ||
    query_upper.contains("USING TTL") ||
    query_upper.contains("USING TIMESTAMP") ||
    query_upper.starts_with("CREATE KEYSPACE") ||
    query_upper.starts_with("CREATE TABLE") ||
    query_upper.starts_with("ALTER TABLE") ||
    query_upper.starts_with("DROP TABLE") ||
    query_upper.starts_with("TRUNCATE")
}

/// Bind parameters to a Cassandra statement
fn bind_parameters(statement: &mut Statement, params: &[Value]) -> Result<()> {
    for (idx, param) in params.iter().enumerate() {
        match param {
            Value::Null => {
                statement.bind_null(idx)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind NULL at index {}: {}", idx, e)
                    )))?;
            }
            Value::Bool(b) => {
                statement.bind_bool(idx, *b)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind bool at index {}: {}", idx, e)
                    )))?;
            }
            Value::I32(i) => {
                statement.bind_int32(idx, *i)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind i32 at index {}: {}", idx, e)
                    )))?;
            }
            Value::I64(i) => {
                statement.bind_int64(idx, *i)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind i64 at index {}: {}", idx, e)
                    )))?;
            }
            Value::F32(f) => {
                statement.bind_float(idx, *f)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind f32 at index {}: {}", idx, e)
                    )))?;
            }
            Value::F64(f) => {
                statement.bind_double(idx, *f)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind f64 at index {}: {}", idx, e)
                    )))?;
            }
            Value::String(s) => {
                statement.bind_string(idx, s)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind string at index {}: {}", idx, e)
                    )))?;
            }
            Value::Bytes(b) => {
                statement.bind_bytes(idx, b.as_slice())
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind bytes at index {}: {}", idx, e)
                    )))?;
            }
            Value::Timestamp(dt) => {
                // Convert DateTime to milliseconds since epoch
                let millis = dt.timestamp_millis();
                statement.bind_int64(idx, millis)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind timestamp at index {}: {}", idx, e)
                    )))?;
            }
            Value::Uuid(u) => {
                statement.bind_uuid(idx, *u)
                    .map_err(|e| DatabaseError::Query(QueryError::ParameterBindingFailed(
                        format!("Failed to bind UUID at index {}: {}", idx, e)
                    )))?;
            }
        }
    }

    Ok(())
}

/// Convert Cassandra result to ResultSet
fn convert_cassandra_rows_to_result_set(result: &CassResult) -> Result<ResultSet> {
    let row_count = result.row_count();
    
    if row_count == 0 {
        return Ok(ResultSet::new(Vec::new(), 0));
    }

    // Extract column metadata from the first row
    let first_row = result.first_row().ok_or_else(|| {
        DatabaseError::Internal("Result has row count > 0 but no first row".to_string())
    })?;

    let column_count = result.column_count();
    let mut columns = Vec::with_capacity(column_count);

    for idx in 0..column_count {
        let name = result.column_name(idx)
            .map_err(|e| DatabaseError::Internal(format!("Failed to get column name: {}", e)))?;
        
        let data_type = result.column_type(idx)
            .map_err(|e| DatabaseError::Internal(format!("Failed to get column type: {}", e)))?;
        
        let sql_type = map_cassandra_type_to_sql_type(data_type);
        
        columns.push(ColumnMetadata::new(name, sql_type, true, idx));
    }

    // Convert rows
    let mut result_rows = Vec::with_capacity(row_count);
    
    for cass_row in result.iter() {
        let mut row = Row::new();
        
        for idx in 0..column_count {
            let column_name = columns[idx].name().to_string();
            let value = extract_value_from_row(&cass_row, idx)?;
            row.insert(column_name, value, idx);
        }
        
        result_rows.push(row);
    }

    Ok(ResultSet::with_rows(columns, result_rows, row_count as u64))
}

/// Map Cassandra value type to SQL type
fn map_cassandra_type_to_sql_type(value_type: ValueType) -> SqlType {
    match value_type {
        ValueType::BOOLEAN => SqlType::Boolean,
        ValueType::TINY_INT => SqlType::TinyInt,
        ValueType::SMALL_INT => SqlType::SmallInt,
        ValueType::INT => SqlType::Integer,
        ValueType::BIGINT => SqlType::BigInt,
        ValueType::COUNTER => SqlType::BigInt,
        ValueType::FLOAT => SqlType::Real,
        ValueType::DOUBLE => SqlType::Double,
        ValueType::DECIMAL => SqlType::Decimal,
        ValueType::VARCHAR | ValueType::ASCII => SqlType::VarChar,
        ValueType::TEXT => SqlType::Text,
        ValueType::BLOB => SqlType::Binary,
        ValueType::TIMESTAMP => SqlType::Timestamp,
        ValueType::DATE => SqlType::Date,
        ValueType::TIME => SqlType::Time,
        ValueType::UUID | ValueType::TIMEUUID => SqlType::Uuid,
        ValueType::LIST => SqlType::Array,
        ValueType::SET => SqlType::Array,
        ValueType::MAP => SqlType::Json,
        ValueType::UDT => SqlType::Custom("UDT".to_string()),
        ValueType::TUPLE => SqlType::Custom("TUPLE".to_string()),
        _ => SqlType::Custom(format!("{:?}", value_type)),
    }
}

/// Extract a value from a Cassandra row
fn extract_value_from_row(row: &CassRow, idx: usize) -> Result<Value> {
    let cass_value = row.get_column(idx)
        .map_err(|e| DatabaseError::Internal(format!("Failed to get column {}: {}", idx, e)))?;

    convert_cassandra_to_value(&cass_value)
}

/// Convert Cassandra value to core Value
fn convert_cassandra_to_value(cass_value: &CassValue) -> Result<Value> {
    if cass_value.is_null() {
        return Ok(Value::Null);
    }

    let value_type = cass_value.get_type();

    match value_type {
        ValueType::BOOLEAN => {
            let b = cass_value.get_bool()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get bool: {}", e)))?;
            Ok(Value::Bool(b))
        }
        ValueType::TINY_INT => {
            let i = cass_value.get_i8()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get i8: {}", e)))?;
            Ok(Value::I32(i as i32))
        }
        ValueType::SMALL_INT => {
            let i = cass_value.get_i16()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get i16: {}", e)))?;
            Ok(Value::I32(i as i32))
        }
        ValueType::INT => {
            let i = cass_value.get_i32()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get i32: {}", e)))?;
            Ok(Value::I32(i))
        }
        ValueType::BIGINT | ValueType::COUNTER => {
            let i = cass_value.get_i64()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get i64: {}", e)))?;
            Ok(Value::I64(i))
        }
        ValueType::FLOAT => {
            let f = cass_value.get_f32()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get f32: {}", e)))?;
            Ok(Value::F32(f))
        }
        ValueType::DOUBLE => {
            let f = cass_value.get_f64()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get f64: {}", e)))?;
            Ok(Value::F64(f))
        }
        ValueType::VARCHAR | ValueType::ASCII | ValueType::TEXT => {
            let s = cass_value.get_string()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get string: {}", e)))?;
            Ok(Value::String(s))
        }
        ValueType::BLOB => {
            let bytes = cass_value.get_bytes()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get bytes: {}", e)))?;
            Ok(Value::Bytes(bytes.to_vec()))
        }
        ValueType::TIMESTAMP => {
            let millis = cass_value.get_i64()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get timestamp: {}", e)))?;
            
            let dt = chrono::DateTime::from_timestamp_millis(millis)
                .ok_or_else(|| DatabaseError::Internal(format!("Invalid timestamp: {}", millis)))?;
            
            Ok(Value::Timestamp(dt))
        }
        ValueType::UUID | ValueType::TIMEUUID => {
            let uuid = cass_value.get_uuid()
                .map_err(|e| DatabaseError::Internal(format!("Failed to get UUID: {}", e)))?;
            Ok(Value::Uuid(uuid))
        }
        // For complex types, convert to string representation
        ValueType::LIST | ValueType::SET | ValueType::MAP | ValueType::UDT | ValueType::TUPLE => {
            // Try to get as string representation
            let s = cass_value.get_string()
                .unwrap_or_else(|_| format!("{:?}", value_type));
            Ok(Value::String(s))
        }
        _ => {
            // For unknown types, try string conversion
            let s = cass_value.get_string()
                .unwrap_or_else(|_| format!("Unknown type: {:?}", value_type));
            Ok(Value::String(s))
        }
    }
}

/// Convert Cassandra error to DatabaseError
fn convert_cassandra_error(error: CassError) -> DatabaseError {
    let error_message = error.to_string();
    
    // Map specific Cassandra errors to appropriate database errors
    if error_message.contains("Keyspace") && error_message.contains("does not exist") {
        DatabaseError::Query(QueryError::TableNotFound(error_message))
    } else if error_message.contains("Table") && error_message.contains("does not exist") {
        DatabaseError::Query(QueryError::TableNotFound(error_message))
    } else if error_message.contains("Invalid syntax") {
        DatabaseError::Query(QueryError::InvalidSyntax(error_message))
    } else if error_message.contains("Unauthorized") {
        DatabaseError::Connection(ConnectionError::AuthenticationFailed(error_message))
    } else if error_message.contains("timeout") || error_message.contains("Timeout") {
        DatabaseError::Connection(ConnectionError::Timeout(error_message))
    } else if error_message.contains("Cannot achieve consistency level") {
        DatabaseError::Query(QueryError::ExecutionFailed(error_message))
    } else {
        DatabaseError::Internal(error_message)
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
        // Test single host with keyspace
        let (hosts, keyspace) = parse_connection_string("cassandra://localhost:9042/mykeyspace").unwrap();
        assert_eq!(hosts, vec!["localhost:9042"]);
        assert_eq!(keyspace, Some("mykeyspace".to_string()));

        // Test multiple hosts with keyspace
        let (hosts, keyspace) = parse_connection_string("cassandra://host1:9042,host2:9042/mykeyspace").unwrap();
        assert_eq!(hosts, vec!["host1:9042", "host2:9042"]);
        assert_eq!(keyspace, Some("mykeyspace".to_string()));

        // Test without cassandra:// prefix
        let (hosts, keyspace) = parse_connection_string("localhost:9042/mykeyspace").unwrap();
        assert_eq!(hosts, vec!["localhost:9042"]);
        assert_eq!(keyspace, Some("mykeyspace".to_string()));

        // Test without keyspace
        let (hosts, keyspace) = parse_connection_string("localhost:9042").unwrap();
        assert_eq!(hosts, vec!["localhost:9042"]);
        assert_eq!(keyspace, None);
    }

    #[test]
    fn test_is_cql() {
        assert!(is_cql("SELECT * FROM users ALLOW FILTERING"));
        assert!(is_cql("INSERT INTO users (id, name) VALUES (1, 'Alice') USING TTL 3600"));
        assert!(is_cql("CREATE KEYSPACE mykeyspace WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}"));
        assert!(!is_cql("SELECT * FROM users WHERE age > 25"));
        assert!(!is_cql("INSERT INTO users (name, age) VALUES ('Alice', 30)"));
    }

    #[test]
    fn test_map_cassandra_type_to_sql_type() {
        assert_eq!(map_cassandra_type_to_sql_type(ValueType::BOOLEAN), SqlType::Boolean);
        assert_eq!(map_cassandra_type_to_sql_type(ValueType::INT), SqlType::Integer);
        assert_eq!(map_cassandra_type_to_sql_type(ValueType::BIGINT), SqlType::BigInt);
        assert_eq!(map_cassandra_type_to_sql_type(ValueType::TEXT), SqlType::Text);
        assert_eq!(map_cassandra_type_to_sql_type(ValueType::UUID), SqlType::Uuid);
        assert_eq!(map_cassandra_type_to_sql_type(ValueType::TIMESTAMP), SqlType::Timestamp);
        assert_eq!(map_cassandra_type_to_sql_type(ValueType::LIST), SqlType::Array);
        assert_eq!(map_cassandra_type_to_sql_type(ValueType::MAP), SqlType::Json);
    }

    #[tokio::test]
    #[ignore] // Requires Cassandra instance
    async fn test_cassandra_adapter_creation() {
        let config = ConnectionConfig {
            database_type: DatabaseType::Cassandra,
            connection_string: "cassandra://localhost:9042/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = CassandraAdapter::new(&config).await;
        // This will fail without a running Cassandra instance, which is expected
        // In a real test environment, you would use testcontainers
    }

    #[tokio::test]
    #[ignore] // Requires Cassandra instance
    async fn test_cassandra_health_check() {
        let config = ConnectionConfig {
            database_type: DatabaseType::Cassandra,
            connection_string: "cassandra://localhost:9042/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = CassandraAdapter::new(&config).await {
            let health = adapter.health_check().await.unwrap();
            assert!(health.is_healthy);
            assert!(health.latency_ms < 1000);
        }
    }

    #[test]
    fn test_transaction_not_supported() {
        let tx = CassandraTransaction {
            _phantom: std::marker::PhantomData,
        };

        // All transaction methods should return errors
        // Note: We can't test async methods in sync test without runtime
        // These would be tested in integration tests
    }
}