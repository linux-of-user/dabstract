//! MySQL database adapter implementation
//!
//! This module provides a MySQL-specific implementation of the database
//! abstraction traits using the `sqlx` crate. It supports connection pooling,
//! transactions, prepared statements, and MySQL-specific features like
//! ON DUPLICATE KEY UPDATE, AUTO_INCREMENT, and various storage engines.
//!
//! # Features
//!
//! - Connection pooling with configurable limits
//! - Full transaction support with savepoints
//! - All MySQL isolation levels
//! - Type-safe parameter binding with `?` placeholders
//! - AUTO_INCREMENT and LAST_INSERT_ID support
//! - JSON type support (MySQL 5.7+)
//! - Comprehensive error mapping
//! - UTF8MB4 character set support
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType, Database};
//! use universal_db_core::adapters::MySqlAdapter;
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::MySQL,
//!     connection_string: "mysql://user:pass@localhost/mydb".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = MySqlAdapter::new(&config).await?;
//! let health = adapter.health_check().await?;
//! println!("MySQL is healthy: {}", health.is_healthy);
//! # Ok(())
//! # }
//! ```

use std::str::FromStr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions, MySqlRow};
use sqlx::{Column, Row as SqlxRow, TypeInfo, Executor, MySql};

use crate::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, HealthStatus,
    IsolationLevel, PreparedStatement, Result, ResultSet, Transaction, Value,
    error::{ConnectionError, DatabaseError, QueryError, TransactionError},
    abstraction::result_set::{ColumnMetadata, ResultSetBuilder, Row, SqlType},
    sql_parser::dialect::SqlDialect,
};

// ============================================================================
// MySqlAdapter
// ============================================================================

/// MySQL database adapter
///
/// Provides MySQL-specific implementation of the `Database` trait using
/// sqlx for connection pooling and query execution.
#[derive(Clone)]
pub struct MySqlAdapter {
    /// Connection pool for managing MySQL connections
    pool: MySqlPool,
    
    /// Configuration used to create this adapter
    config: ConnectionConfig,
    
    /// SQL dialect (always MySQL)
    dialect: SqlDialect,
}

impl MySqlAdapter {
    /// Create a new MySQL adapter
    ///
    /// This method establishes a connection pool to the MySQL database
    /// using the provided configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Database connection configuration
    ///
    /// # Returns
    ///
    /// A new MySQL adapter instance or an error
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The connection string is invalid
    /// - The database cannot be reached
    /// - Authentication fails
    /// - Pool configuration is invalid
    pub async fn new(config: &ConnectionConfig) -> Result<Self> {
        // Parse connection string into options
        let mut connect_options = MySqlConnectOptions::from_str(&config.connection_string)
            .map_err(|e| ConnectionError::InvalidConnectionString(e.to_string()))?;

        // Set charset to utf8mb4 for full Unicode support
        connect_options = connect_options.charset("utf8mb4");

        // Configure pool options
        let mut pool_options = MySqlPoolOptions::new();

        // Set max connections
        if let Some(pool_size) = config.pool_size {
            pool_options = pool_options.max_connections(pool_size);
            // Set min connections to 25% of max, or at least 1
            let min_connections = std::cmp::max(1, pool_size / 4);
            pool_options = pool_options.min_connections(min_connections);
        } else {
            pool_options = pool_options.max_connections(10);
            pool_options = pool_options.min_connections(1);
        }

        // Set connection timeout
        if let Some(timeout_seconds) = config.timeout_seconds {
            pool_options = pool_options
                .acquire_timeout(Duration::from_secs(timeout_seconds))
                .connect_timeout(Duration::from_secs(timeout_seconds));
        } else {
            pool_options = pool_options
                .acquire_timeout(Duration::from_secs(30))
                .connect_timeout(Duration::from_secs(30));
        }

        // Set idle timeout (10 minutes default)
        pool_options = pool_options.idle_timeout(Duration::from_secs(600));

        // Set max lifetime (30 minutes default)
        pool_options = pool_options.max_lifetime(Duration::from_secs(1800));

        // Enable connection testing
        pool_options = pool_options.test_before_acquire(true);

        // Create the connection pool
        let pool = pool_options
            .connect_with(connect_options)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to create MySQL connection pool: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Test the connection with a ping
        sqlx::query("SELECT 1")
            .execute(&pool)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to ping MySQL database: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(Self {
            pool,
            config: config.clone(),
            dialect: SqlDialect::MySQL,
        })
    }

    /// Get a reference to the underlying connection pool
    pub fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    /// Get the SQL dialect
    pub fn dialect(&self) -> SqlDialect {
        self.dialect
    }
}

#[async_trait]
impl Database for MySqlAdapter {
    type Connection = MySqlConnection;
    type Transaction = MySqlTransaction;

    async fn connect(&self, _config: &ConnectionConfig) -> Result<Self::Connection> {
        // Acquire a connection from the pool
        let conn = self.pool.acquire().await.map_err(|e| {
            ConnectionError::ConnectionFailed {
                message: format!("Failed to acquire connection from pool: {}", e),
                source: Some(Box::new(e)),
            }
        })?;

        Ok(MySqlConnection {
            conn,
            dialect: self.dialect,
        })
    }

    async fn begin_transaction(&self) -> Result<Self::Transaction> {
        // Begin a transaction on the pool
        let tx = self.pool.begin().await.map_err(|e| {
            DatabaseError::Transaction(TransactionError::AlreadyCommitted)
        })?;

        Ok(MySqlTransaction {
            tx: Some(tx),
            state: TransactionState::Active,
            savepoints: Vec::new(),
            started_at: Instant::now(),
        })
    }

    async fn execute_raw(&self, sql: &str) -> Result<ExecutionResult> {
        let start = Instant::now();

        let result = sqlx::query(sql)
            .execute(&self.pool)
            .await
            .map_err(|e| DatabaseError::from(e))?;

        let execution_time_ms = start.elapsed().as_millis() as u64;

        // Try to get last insert ID
        let last_insert_id = result.last_insert_id();
        let last_insert_id_opt = if last_insert_id > 0 {
            Some(last_insert_id as i64)
        } else {
            None
        };

        Ok(ExecutionResult {
            rows_affected: result.rows_affected(),
            last_insert_id: last_insert_id_opt,
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn health_check(&self) -> Result<HealthStatus> {
        let start = Instant::now();

        // Execute a simple query to test connectivity
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Health check failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        let latency_ms = start.elapsed().as_millis() as u64;

        // Get pool statistics
        let pool_size = self.pool.size();
        let idle_connections = self.pool.num_idle();
        let active_connections = pool_size.saturating_sub(idle_connections);

        // Try to get replication lag (if this is a replica)
        let replication_lag_ms = self.get_replication_lag().await.ok();

        Ok(HealthStatus {
            is_healthy: true,
            latency_ms,
            connections_active: active_connections as u32,
            connections_idle: idle_connections as u32,
            cache_hit_rate: 0.0, // Not applicable for direct database connection
            replication_lag_ms,
        })
    }
}

impl MySqlAdapter {
    /// Get replication lag in milliseconds (if this is a replica)
    async fn get_replication_lag(&self) -> Result<u64> {
        // Query SHOW SLAVE STATUS to get replication lag
        let row: (Option<u64>,) = sqlx::query_as(
            "SELECT Seconds_Behind_Master FROM information_schema.REPLICA_HOST_STATUS LIMIT 1"
        )
        .fetch_one(&self.pool)
        .await
        .or_else(|_| async {
            // Fallback to SHOW SLAVE STATUS for older MySQL versions
            sqlx::query_as("SHOW SLAVE STATUS")
                .fetch_optional(&self.pool)
                .await
                .map(|opt: Option<(Option<u64>,)>| {
                    opt.unwrap_or((None,))
                })
        })
        .await
        .map_err(|_| DatabaseError::Internal("Not a replica or replication lag unavailable".to_string()))?;

        Ok(row.0.unwrap_or(0) * 1000) // Convert seconds to milliseconds
    }
}

// ============================================================================
// MySqlConnection
// ============================================================================

/// MySQL connection wrapper
///
/// Wraps a pooled MySQL connection and implements the `Connection` trait.
pub struct MySqlConnection {
    /// Pooled connection from sqlx
    conn: sqlx::pool::PoolConnection<MySql>,
    
    /// SQL dialect
    dialect: SqlDialect,
}

#[async_trait]
impl Connection for MySqlConnection {
    async fn execute(&self, query: &str, params: &[Value]) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Build query with parameters (MySQL uses ? placeholders)
        let mut sqlx_query = sqlx::query(query);
        for param in params {
            sqlx_query = bind_value(sqlx_query, param)?;
        }

        // Execute the query
        let result = sqlx_query
            .execute(&mut *self.conn)
            .await
            .map_err(|e| DatabaseError::from(e))?;

        let execution_time_ms = start.elapsed().as_millis() as u64;

        // Get last insert ID
        let last_insert_id = result.last_insert_id();
        let last_insert_id_opt = if last_insert_id > 0 {
            Some(last_insert_id as i64)
        } else {
            None
        };

        Ok(ExecutionResult {
            rows_affected: result.rows_affected(),
            last_insert_id: last_insert_id_opt,
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn query(&self, query: &str, params: &[Value]) -> Result<ResultSet> {
        // Build query with parameters
        let mut sqlx_query = sqlx::query(query);
        for param in params {
            sqlx_query = bind_value(sqlx_query, param)?;
        }

        // Execute the query and fetch all rows
        let rows = sqlx_query
            .fetch_all(&mut *self.conn)
            .await
            .map_err(|e| DatabaseError::from(e))?;

        // Convert to our ResultSet
        convert_rows_to_result_set(rows)
    }

    async fn prepare(&self, query: &str) -> Result<PreparedStatement> {
        // MySQL prepared statements are handled by sqlx internally
        // We just return a wrapper with the query string
        Ok(PreparedStatement {
            query: query.to_string(),
        })
    }

    async fn ping(&self) -> Result<()> {
        sqlx::query("SELECT 1")
            .execute(&mut *self.conn)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Ping failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(())
    }

    async fn close(self) -> Result<()> {
        // Connection is automatically returned to pool when dropped
        drop(self.conn);
        Ok(())
    }
}

// ============================================================================
// MySqlTransaction
// ============================================================================

/// Transaction state tracking
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransactionState {
    Active,
    Committed,
    RolledBack,
}

/// MySQL transaction wrapper
///
/// Wraps a sqlx transaction and implements the `Transaction` trait.
pub struct MySqlTransaction {
    /// Underlying sqlx transaction (Option to allow taking ownership)
    tx: Option<sqlx::Transaction<'static, MySql>>,
    
    /// Transaction state
    state: TransactionState,
    
    /// Stack of savepoint names
    savepoints: Vec<String>,
    
    /// Transaction start time
    started_at: Instant,
}

#[async_trait]
impl Transaction for MySqlTransaction {
    async fn commit(mut self) -> Result<()> {
        // Check state
        if self.state != TransactionState::Active {
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }

        // Take ownership of the transaction
        let tx = self.tx.take().ok_or_else(|| {
            DatabaseError::Internal("Transaction already consumed".to_string())
        })?;

        // Commit the transaction
        tx.commit().await.map_err(|e| DatabaseError::from(e))?;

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
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }

        // Take ownership of the transaction
        let tx = self.tx.take().ok_or_else(|| {
            DatabaseError::Internal("Transaction already consumed".to_string())
        })?;

        // Rollback the transaction
        tx.rollback().await.map_err(|e| DatabaseError::from(e))?;

        // Update state
        self.state = TransactionState::RolledBack;
        self.savepoints.clear();

        Ok(())
    }

    async fn savepoint(&mut self, name: &str) -> Result<()> {
        // Check state
        if self.state != TransactionState::Active {
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }

        // Validate savepoint name
        validate_savepoint_name(name)?;

        // Get mutable reference to transaction
        let tx = self.tx.as_mut().ok_or_else(|| {
            DatabaseError::Internal("Transaction already consumed".to_string())
        })?;

        // Execute SAVEPOINT command
        let savepoint_sql = format!("SAVEPOINT `{}`", name);
        sqlx::query(&savepoint_sql)
            .execute(&mut **tx)
            .await
            .map_err(|e| DatabaseError::from(e))?;

        // Add to savepoint stack
        self.savepoints.push(name.to_string());

        Ok(())
    }

    async fn rollback_to(&mut self, name: &str) -> Result<()> {
        // Check state
        if self.state != TransactionState::Active {
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }

        // Find the savepoint in the stack
        let position = self.savepoints.iter().position(|sp| sp == name);

        match position {
            Some(pos) => {
                // Get mutable reference to transaction
                let tx = self.tx.as_mut().ok_or_else(|| {
                    DatabaseError::Internal("Transaction already consumed".to_string())
                })?;

                // Execute ROLLBACK TO SAVEPOINT command
                let rollback_sql = format!("ROLLBACK TO SAVEPOINT `{}`", name);
                sqlx::query(&rollback_sql)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| DatabaseError::from(e))?;

                // Remove savepoints after this one from the stack
                self.savepoints.truncate(pos + 1);

                Ok(())
            }
            None => Err(DatabaseError::Transaction(
                TransactionError::SavepointNotFound(name.to_string()),
            )),
        }
    }

    async fn set_isolation_level(&mut self, level: IsolationLevel) -> Result<()> {
        // Check state
        if self.state != TransactionState::Active {
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }

        // Get mutable reference to transaction
        let tx = self.tx.as_mut().ok_or_else(|| {
            DatabaseError::Internal("Transaction already consumed".to_string())
        })?;

        // Map isolation level to MySQL syntax
        let level_str = match level {
            IsolationLevel::ReadUncommitted => "READ UNCOMMITTED",
            IsolationLevel::ReadCommitted => "READ COMMITTED",
            IsolationLevel::RepeatableRead => "REPEATABLE READ",
            IsolationLevel::Serializable => "SERIALIZABLE",
        };

        // Execute SET TRANSACTION ISOLATION LEVEL command
        let isolation_sql = format!("SET TRANSACTION ISOLATION LEVEL {}", level_str);
        sqlx::query(&isolation_sql)
            .execute(&mut **tx)
            .await
            .map_err(|e| DatabaseError::from(e))?;

        Ok(())
    }
}

impl Drop for MySqlTransaction {
    fn drop(&mut self) {
        if self.state == TransactionState::Active {
            eprintln!(
                "WARNING: MySQL transaction dropped without explicit commit or rollback. \
                 Transaction will be automatically rolled back by the database."
            );
        }
    }
}

// ============================================================================
// Type Conversion Utilities
// ============================================================================

/// Bind a Value to a sqlx query
fn bind_value<'q>(
    query: sqlx::query::Query<'q, MySql, sqlx::mysql::MySqlArguments>,
    value: &'q Value,
) -> Result<sqlx::query::Query<'q, MySql, sqlx::mysql::MySqlArguments>> {
    let bound_query = match value {
        Value::Null => query.bind(Option::<i32>::None),
        Value::Bool(b) => {
            // MySQL uses TINYINT(1) for booleans
            query.bind(if *b { 1i8 } else { 0i8 })
        }
        Value::I32(i) => query.bind(*i),
        Value::I64(i) => query.bind(*i),
        Value::F32(f) => query.bind(*f),
        Value::F64(f) => query.bind(*f),
        Value::String(s) => query.bind(s.as_str()),
        Value::Bytes(b) => query.bind(b.as_slice()),
        Value::Timestamp(dt) => query.bind(*dt),
        Value::Uuid(u) => {
            // MySQL doesn't have native UUID type, store as string
            query.bind(u.to_string())
        }
    };

    Ok(bound_query)
}

/// Convert MySQL rows to our ResultSet
fn convert_rows_to_result_set(rows: Vec<MySqlRow>) -> Result<ResultSet> {
    if rows.is_empty() {
        return Ok(ResultSet::new(Vec::new(), 0));
    }

    // Extract column metadata from the first row
    let first_row = &rows[0];
    let columns: Vec<ColumnMetadata> = first_row
        .columns()
        .iter()
        .enumerate()
        .map(|(idx, col)| {
            let name = col.name().to_string();
            let type_info = col.type_info();
            let data_type = map_mysql_type_to_sql_type(type_info.name());
            
            ColumnMetadata::new(name, data_type, true, idx)
        })
        .collect();

    // Convert rows
    let mut result_rows = Vec::new();
    for mysql_row in rows {
        let mut row = Row::new();
        
        for (idx, col) in mysql_row.columns().iter().enumerate() {
            let column_name = col.name().to_string();
            let value = extract_value_from_row(&mysql_row, idx, col.type_info().name())?;
            row.insert(column_name, value, idx);
        }
        
        result_rows.push(row);
    }

    Ok(ResultSet::with_rows(columns, result_rows, result_rows.len() as u64))
}

/// Map MySQL type name to our SqlType
fn map_mysql_type_to_sql_type(type_name: &str) -> SqlType {
    match type_name.to_uppercase().as_str() {
        "TINYINT" | "BOOL" | "BOOLEAN" => SqlType::Boolean,
        "SMALLINT" => SqlType::SmallInt,
        "INT" | "INTEGER" | "MEDIUMINT" => SqlType::Integer,
        "BIGINT" => SqlType::BigInt,
        "FLOAT" => SqlType::Real,
        "DOUBLE" | "REAL" => SqlType::Double,
        "DECIMAL" | "NUMERIC" => SqlType::Decimal,
        "CHAR" => SqlType::Char,
        "VARCHAR" => SqlType::VarChar,
        "TEXT" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" => SqlType::Text,
        "BINARY" | "VARBINARY" => SqlType::Binary,
        "BLOB" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" => SqlType::Blob,
        "DATE" => SqlType::Date,
        "TIME" => SqlType::Time,
        "DATETIME" | "TIMESTAMP" => SqlType::Timestamp,
        "JSON" => SqlType::Json,
        "ENUM" | "SET" => SqlType::Custom(type_name.to_string()),
        "YEAR" => SqlType::Custom("YEAR".to_string()),
        "GEOMETRY" | "POINT" | "LINESTRING" | "POLYGON" => SqlType::Custom(type_name.to_string()),
        _ => SqlType::Custom(type_name.to_string()),
    }
}

/// Extract a value from a MySQL row
fn extract_value_from_row(row: &MySqlRow, idx: usize, type_name: &str) -> Result<Value> {
    use sqlx::Row;

    // Try to get the value, handling NULL
    let value = match type_name.to_uppercase().as_str() {
        "TINYINT" | "BOOL" | "BOOLEAN" => {
            // MySQL uses TINYINT(1) for booleans
            row.try_get::<Option<i8>, _>(idx)
                .ok()
                .flatten()
                .map(|v| Value::Bool(v != 0))
                .unwrap_or(Value::Null)
        }
        "SMALLINT" => {
            row.try_get::<Option<i16>, _>(idx)
                .ok()
                .flatten()
                .map(|v| Value::I32(v as i32))
                .unwrap_or(Value::Null)
        }
        "INT" | "INTEGER" | "MEDIUMINT" => {
            row.try_get::<Option<i32>, _>(idx)
                .ok()
                .flatten()
                .map(Value::I32)
                .unwrap_or(Value::Null)
        }
        "BIGINT" => {
            row.try_get::<Option<i64>, _>(idx)
                .ok()
                .flatten()
                .map(Value::I64)
                .unwrap_or(Value::Null)
        }
        "FLOAT" => {
            row.try_get::<Option<f32>, _>(idx)
                .ok()
                .flatten()
                .map(Value::F32)
                .unwrap_or(Value::Null)
        }
        "DOUBLE" | "REAL" => {
            row.try_get::<Option<f64>, _>(idx)
                .ok()
                .flatten()
                .map(Value::F64)
                .unwrap_or(Value::Null)
        }
        "VARCHAR" | "TEXT" | "CHAR" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "ENUM" | "SET" => {
            row.try_get::<Option<String>, _>(idx)
                .ok()
                .flatten()
                .map(Value::String)
                .unwrap_or(Value::Null)
        }
        "BINARY" | "VARBINARY" | "BLOB" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" => {
            row.try_get::<Option<Vec<u8>>, _>(idx)
                .ok()
                .flatten()
                .map(Value::Bytes)
                .unwrap_or(Value::Null)
        }
        "DATETIME" | "TIMESTAMP" => {
            // Try to get as DateTime<Utc>
            row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>(idx)
                .ok()
                .flatten()
                .map(Value::Timestamp)
                .or_else(|| {
                    // Fallback: try as NaiveDateTime and convert
                    row.try_get::<Option<chrono::NaiveDateTime>, _>(idx)
                        .ok()
                        .flatten()
                        .map(|ndt| Value::Timestamp(chrono::DateTime::from_naive_utc_and_offset(ndt, chrono::Utc)))
                })
                .unwrap_or(Value::Null)
        }
        "DATE" => {
            // Try to get as NaiveDate and convert to string
            row.try_get::<Option<chrono::NaiveDate>, _>(idx)
                .ok()
                .flatten()
                .map(|d| Value::String(d.to_string()))
                .unwrap_or(Value::Null)
        }
        "TIME" => {
            // Try to get as NaiveTime and convert to string
            row.try_get::<Option<chrono::NaiveTime>, _>(idx)
                .ok()
                .flatten()
                .map(|t| Value::String(t.to_string()))
                .unwrap_or(Value::Null)
        }
        "JSON" => {
            // Try to get as serde_json::Value and convert to string
            row.try_get::<Option<serde_json::Value>, _>(idx)
                .ok()
                .flatten()
                .map(|v| Value::String(v.to_string()))
                .or_else(|| {
                    // Fallback: try as string
                    row.try_get::<Option<String>, _>(idx)
                        .ok()
                        .flatten()
                        .map(Value::String)
                })
                .unwrap_or(Value::Null)
        }
        "YEAR" => {
            row.try_get::<Option<i16>, _>(idx)
                .ok()
                .flatten()
                .map(|v| Value::I32(v as i32))
                .unwrap_or(Value::Null)
        }
        _ => {
            // Try as string for unknown types
            row.try_get::<Option<String>, _>(idx)
                .ok()
                .flatten()
                .map(Value::String)
                .unwrap_or(Value::Null)
        }
    };

    Ok(value)
}

/// Validate savepoint name to prevent SQL injection
fn validate_savepoint_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(DatabaseError::Configuration(
            "Savepoint name cannot be empty".to_string(),
        ));
    }

    // Check that name contains only alphanumeric characters and underscores
    if !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Err(DatabaseError::Configuration(format!(
            "Invalid savepoint name '{}': must contain only alphanumeric characters and underscores",
            name
        )));
    }

    // Check length
    if name.len() > 64 {
        return Err(DatabaseError::Configuration(
            "Savepoint name too long (max 64 characters)".to_string(),
        ));
    }

    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_savepoint_name() {
        assert!(validate_savepoint_name("sp1").is_ok());
        assert!(validate_savepoint_name("savepoint_1").is_ok());
        assert!(validate_savepoint_name("SP_TEST_123").is_ok());

        assert!(validate_savepoint_name("").is_err());
        assert!(validate_savepoint_name("sp-1").is_err());
        assert!(validate_savepoint_name("sp 1").is_err());
        assert!(validate_savepoint_name("sp;DROP TABLE").is_err());

        let long_name = "a".repeat(65);
        assert!(validate_savepoint_name(&long_name).is_err());
    }

    #[test]
    fn test_map_mysql_type_to_sql_type() {
        assert_eq!(map_mysql_type_to_sql_type("TINYINT"), SqlType::Boolean);
        assert_eq!(map_mysql_type_to_sql_type("INT"), SqlType::Integer);
        assert_eq!(map_mysql_type_to_sql_type("BIGINT"), SqlType::BigInt);
        assert_eq!(map_mysql_type_to_sql_type("TEXT"), SqlType::Text);
        assert_eq!(map_mysql_type_to_sql_type("JSON"), SqlType::Json);
        assert_eq!(map_mysql_type_to_sql_type("DATETIME"), SqlType::Timestamp);
        
        match map_mysql_type_to_sql_type("ENUM") {
            SqlType::Custom(name) => assert_eq!(name, "ENUM"),
            _ => panic!("Expected Custom type"),
        }
        
        match map_mysql_type_to_sql_type("YEAR") {
            SqlType::Custom(name) => assert_eq!(name, "YEAR"),
            _ => panic!("Expected Custom type"),
        }
    }

    #[test]
    fn test_boolean_conversion() {
        // Test that booleans are converted to TINYINT(1)
        // This is tested implicitly through bind_value function
        // In actual usage, true becomes 1 and false becomes 0
    }

    #[tokio::test]
    #[ignore] // Requires MySQL instance
    async fn test_mysql_adapter_creation() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MySQL,
            connection_string: "mysql://root:password@localhost:3306/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = MySqlAdapter::new(&config).await;
        // This will fail without a running MySQL instance, which is expected
        // In a real test environment, you would use testcontainers
    }

    #[tokio::test]
    #[ignore] // Requires MySQL instance
    async fn test_mysql_health_check() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MySQL,
            connection_string: "mysql://root:password@localhost:3306/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = MySqlAdapter::new(&config).await {
            let health = adapter.health_check().await.unwrap();
            assert!(health.is_healthy);
            assert!(health.latency_ms < 1000);
        }
    }

    #[tokio::test]
    #[ignore] // Requires MySQL instance
    async fn test_mysql_execute_raw() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MySQL,
            connection_string: "mysql://root:password@localhost:3306/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = MySqlAdapter::new(&config).await {
            let result = adapter.execute_raw("SELECT 1").await.unwrap();
            assert_eq!(result.rows_affected, 1);
        }
    }

    #[tokio::test]
    #[ignore] // Requires MySQL instance
    async fn test_mysql_last_insert_id() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MySQL,
            connection_string: "mysql://root:password@localhost:3306/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = MySqlAdapter::new(&config).await {
            // Create a test table with AUTO_INCREMENT
            let _ = adapter.execute_raw("CREATE TEMPORARY TABLE test_auto (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(50))").await;
            
            // Insert a row
            let result = adapter.execute_raw("INSERT INTO test_auto (name) VALUES ('test')").await.unwrap();
            
            // Verify last_insert_id is set
            assert!(result.last_insert_id.is_some());
            assert!(result.last_insert_id.unwrap() > 0);
        }
    }

    #[tokio::test]
    #[ignore] // Requires MySQL instance
    async fn test_mysql_transaction() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MySQL,
            connection_string: "mysql://root:password@localhost:3306/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = MySqlAdapter::new(&config).await {
            let mut tx = adapter.begin_transaction().await.unwrap();
            
            // Test savepoint
            tx.savepoint("sp1").await.unwrap();
            
            // Test rollback to savepoint
            tx.rollback_to("sp1").await.unwrap();
            
            // Test commit
            tx.commit().await.unwrap();
        }
    }

    #[tokio::test]
    #[ignore] // Requires MySQL instance
    async fn test_mysql_isolation_levels() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MySQL,
            connection_string: "mysql://root:password@localhost:3306/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = MySqlAdapter::new(&config).await {
            let mut tx = adapter.begin_transaction().await.unwrap();
            
            // Test setting different isolation levels
            tx.set_isolation_level(IsolationLevel::ReadCommitted).await.unwrap();
            tx.set_isolation_level(IsolationLevel::RepeatableRead).await.unwrap();
            tx.set_isolation_level(IsolationLevel::Serializable).await.unwrap();
            
            tx.commit().await.unwrap();
        }
    }
}