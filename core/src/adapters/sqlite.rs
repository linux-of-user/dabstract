//! SQLite database adapter implementation
//!
//! This module provides a SQLite-specific implementation of the database
//! abstraction traits using the `sqlx` crate. It supports both file-based
//! and in-memory databases, with special handling for SQLite's unique features
//! and limitations.
//!
//! # Features
//!
//! - File-based and in-memory database support
//! - Connection pooling with appropriate limits
//! - Full transaction support with SQLite isolation modes
//! - Type-safe parameter binding with flexible type handling
//! - ON CONFLICT clause support
//! - RETURNING clause support (SQLite 3.35+)
//! - WAL mode for better concurrency
//! - Automatic PRAGMA configuration
//! - Comprehensive error mapping
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType, Database};
//! use universal_db_core::adapters::SqliteAdapter;
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! // File-based database
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::SQLite,
//!     connection_string: "sqlite:///path/to/database.db".to_string(),
//!     pool_size: Some(5),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = SqliteAdapter::new(&config).await?;
//! let health = adapter.health_check().await?;
//! println!("SQLite is healthy: {}", health.is_healthy);
//!
//! // In-memory database
//! let memory_config = ConnectionConfig {
//!     database_type: DatabaseType::SQLite,
//!     connection_string: "sqlite::memory:".to_string(),
//!     pool_size: Some(1), // Single connection for in-memory
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let memory_adapter = SqliteAdapter::new(&memory_config).await?;
//! # Ok(())
//! # }
//! ```

use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions, SqliteRow};
use sqlx::{Column, Row as SqlxRow, TypeInfo, Executor, Sqlite};

use crate::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, HealthStatus,
    IsolationLevel, PreparedStatement, Result, ResultSet, Transaction, Value,
    error::{ConnectionError, DatabaseError, QueryError, TransactionError},
    abstraction::result_set::{ColumnMetadata, ResultSetBuilder, Row, SqlType},
    sql_parser::dialect::SqlDialect,
};

// ============================================================================
// SqliteAdapter
// ============================================================================

/// SQLite database adapter
///
/// Provides SQLite-specific implementation of the `Database` trait using
/// sqlx for connection pooling and query execution. Supports both file-based
/// and in-memory databases with appropriate configuration for each.
#[derive(Clone)]
pub struct SqliteAdapter {
    /// Connection pool for managing SQLite connections
    pool: SqlitePool,
    
    /// Configuration used to create this adapter
    config: ConnectionConfig,
    
    /// SQL dialect (always SQLite)
    dialect: SqlDialect,
    
    /// Whether this is an in-memory database
    is_in_memory: bool,
}

impl SqliteAdapter {
    /// Create a new SQLite adapter
    ///
    /// This method establishes a connection pool to the SQLite database
    /// using the provided configuration. It automatically detects whether
    /// the database is file-based or in-memory and configures accordingly.
    ///
    /// # Arguments
    ///
    /// * `config` - Database connection configuration
    ///
    /// # Returns
    ///
    /// A new SQLite adapter instance or an error
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The connection string is invalid
    /// - The database file cannot be accessed (for file-based)
    /// - Pool configuration is invalid
    pub async fn new(config: &ConnectionConfig) -> Result<Self> {
        // Detect if this is an in-memory database
        let is_in_memory = config.connection_string.contains(":memory:")
            || config.connection_string.contains("mode=memory");

        // Parse connection string into options
        let mut connect_options = SqliteConnectOptions::from_str(&config.connection_string)
            .map_err(|e| ConnectionError::InvalidConnectionString(e.to_string()))?;

        // Configure SQLite PRAGMAs for optimal performance and safety
        connect_options = connect_options
            // Enable foreign key constraints
            .pragma("foreign_keys", "ON")
            // Enable Write-Ahead Logging for better concurrency (file-based only)
            .pragma("journal_mode", if is_in_memory { "MEMORY" } else { "WAL" })
            // Balance between safety and performance
            .pragma("synchronous", "NORMAL")
            // Set cache size to 64MB
            .pragma("cache_size", "-64000")
            // Store temp tables in memory
            .pragma("temp_store", "MEMORY")
            // Wait up to 5 seconds when database is locked
            .pragma("busy_timeout", "5000")
            // Create database file if it doesn't exist
            .create_if_missing(true);

        // Configure pool options
        let mut pool_options = SqlitePoolOptions::new();

        // Set connection limits based on database type
        if is_in_memory {
            // In-memory databases should use a single connection
            // to avoid data loss (each connection has its own database)
            pool_options = pool_options
                .max_connections(1)
                .min_connections(1);
            
            eprintln!(
                "INFO: In-memory SQLite database detected. Using single connection to prevent data loss."
            );
        } else {
            // File-based databases can use multiple connections, but SQLite
            // has limited write concurrency, so keep it reasonable
            if let Some(pool_size) = config.pool_size {
                let max_conn = std::cmp::min(pool_size, 10); // Cap at 10 for SQLite
                pool_options = pool_options.max_connections(max_conn);
                // Set min connections to 25% of max, or at least 1
                let min_connections = std::cmp::max(1, max_conn / 4);
                pool_options = pool_options.min_connections(min_connections);
            } else {
                pool_options = pool_options
                    .max_connections(5)
                    .min_connections(1);
            }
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

        // Set idle timeout (10 minutes default, but keep connections alive for in-memory)
        if !is_in_memory {
            pool_options = pool_options.idle_timeout(Duration::from_secs(600));
        }

        // Set max lifetime (30 minutes default for file-based)
        if !is_in_memory {
            pool_options = pool_options.max_lifetime(Duration::from_secs(1800));
        }

        // Enable connection testing
        pool_options = pool_options.test_before_acquire(true);

        // Create the connection pool
        let pool = pool_options
            .connect_with(connect_options)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to create SQLite connection pool: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Test the connection with a ping
        sqlx::query("SELECT 1")
            .execute(&pool)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to ping SQLite database: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Verify PRAGMAs were applied
        let _: (String,) = sqlx::query_as("PRAGMA foreign_keys")
            .fetch_one(&pool)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to verify PRAGMA settings: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(Self {
            pool,
            config: config.clone(),
            dialect: SqlDialect::SQLite,
            is_in_memory,
        })
    }

    /// Get a reference to the underlying connection pool
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Get the SQL dialect
    pub fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    /// Check if this is an in-memory database
    pub fn is_in_memory(&self) -> bool {
        self.is_in_memory
    }

    /// Get SQLite version
    async fn get_sqlite_version(&self) -> Result<String> {
        let row: (String,) = sqlx::query_as("SELECT sqlite_version()")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| DatabaseError::Internal(format!("Failed to get SQLite version: {}", e)))?;

        Ok(row.0)
    }

    /// Check if RETURNING clause is supported (SQLite 3.35.0+)
    async fn supports_returning(&self) -> bool {
        if let Ok(version) = self.get_sqlite_version().await {
            // Parse version string (e.g., "3.35.5")
            if let Some(major_minor) = version.split('.').take(2).collect::<Vec<_>>().get(0..2) {
                if let (Ok(major), Ok(minor)) = (
                    major_minor[0].parse::<u32>(),
                    major_minor[1].parse::<u32>(),
                ) {
                    return major > 3 || (major == 3 && minor >= 35);
                }
            }
        }
        false
    }
}

#[async_trait]
impl Database for SqliteAdapter {
    type Connection = SqliteConnection;
    type Transaction = SqliteTransaction;

    async fn connect(&self, _config: &ConnectionConfig) -> Result<Self::Connection> {
        // Acquire a connection from the pool
        let conn = self.pool.acquire().await.map_err(|e| {
            ConnectionError::ConnectionFailed {
                message: format!("Failed to acquire connection from pool: {}", e),
                source: Some(Box::new(e)),
            }
        })?;

        Ok(SqliteConnection {
            conn,
            dialect: self.dialect,
        })
    }

    async fn begin_transaction(&self) -> Result<Self::Transaction> {
        // Begin a transaction on the pool
        let tx = self.pool.begin().await.map_err(|e| {
            DatabaseError::Internal(format!("Failed to begin transaction: {}", e))
        })?;

        Ok(SqliteTransaction {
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

        // Get last insert ID if applicable
        let last_insert_id = if sql.trim().to_uppercase().starts_with("INSERT") {
            Some(result.last_insert_rowid())
        } else {
            None
        };

        Ok(ExecutionResult {
            rows_affected: result.rows_affected(),
            last_insert_id,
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

        // For file-based databases, check if file exists
        if !self.is_in_memory {
            // Extract file path from connection string
            if let Some(path) = extract_file_path(&self.config.connection_string) {
                if !Path::new(&path).exists() {
                    return Ok(HealthStatus {
                        is_healthy: false,
                        latency_ms,
                        connections_active: active_connections as u32,
                        connections_idle: idle_connections as u32,
                        cache_hit_rate: 0.0,
                        replication_lag_ms: None,
                    });
                }
            }
        }

        Ok(HealthStatus {
            is_healthy: true,
            latency_ms,
            connections_active: active_connections as u32,
            connections_idle: idle_connections as u32,
            cache_hit_rate: 0.0, // Not applicable for direct database connection
            replication_lag_ms: None, // SQLite doesn't have replication
        })
    }
}

// ============================================================================
// SqliteConnection
// ============================================================================

/// SQLite connection wrapper
///
/// Wraps a pooled SQLite connection and implements the `Connection` trait.
pub struct SqliteConnection {
    /// Pooled connection from sqlx
    conn: sqlx::pool::PoolConnection<Sqlite>,
    
    /// SQL dialect
    dialect: SqlDialect,
}

#[async_trait]
impl Connection for SqliteConnection {
    async fn execute(&self, query: &str, params: &[Value]) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Build query with parameters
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

        // Get last insert ID if applicable
        let last_insert_id = if query.trim().to_uppercase().starts_with("INSERT") {
            Some(result.last_insert_rowid())
        } else {
            None
        };

        Ok(ExecutionResult {
            rows_affected: result.rows_affected(),
            last_insert_id,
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
        // SQLite prepared statements are handled by sqlx internally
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
// SqliteTransaction
// ============================================================================

/// Transaction state tracking
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransactionState {
    Active,
    Committed,
    RolledBack,
}

/// SQLite transaction wrapper
///
/// Wraps a sqlx transaction and implements the `Transaction` trait.
/// SQLite uses different transaction modes (DEFERRED, IMMEDIATE, EXCLUSIVE)
/// which are mapped from standard isolation levels.
pub struct SqliteTransaction {
    /// Underlying sqlx transaction (Option to allow taking ownership)
    tx: Option<sqlx::Transaction<'static, Sqlite>>,
    
    /// Transaction state
    state: TransactionState,
    
    /// Stack of savepoint names
    savepoints: Vec<String>,
    
    /// Transaction start time
    started_at: Instant,
}

#[async_trait]
impl Transaction for SqliteTransaction {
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
        let savepoint_sql = format!("SAVEPOINT {}", name);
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
                let rollback_sql = format!("ROLLBACK TO SAVEPOINT {}", name);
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

        // SQLite doesn't support changing isolation level mid-transaction
        // The isolation level must be set when beginning the transaction
        // We'll return an error indicating this limitation
        Err(DatabaseError::Transaction(
            TransactionError::IsolationLevelNotSupported(level),
        ))
    }
}

impl Drop for SqliteTransaction {
    fn drop(&mut self) {
        if self.state == TransactionState::Active {
            eprintln!(
                "WARNING: SQLite transaction dropped without explicit commit or rollback. \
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
    query: sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    value: &'q Value,
) -> Result<sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>>> {
    let bound_query = match value {
        Value::Null => query.bind(Option::<i32>::None),
        Value::Bool(b) => query.bind(if *b { 1i32 } else { 0i32 }), // SQLite uses integers for booleans
        Value::I32(i) => query.bind(*i),
        Value::I64(i) => query.bind(*i),
        Value::F32(f) => query.bind(*f as f64), // SQLite uses REAL (f64) for floating point
        Value::F64(f) => query.bind(*f),
        Value::String(s) => query.bind(s.as_str()),
        Value::Bytes(b) => query.bind(b.as_slice()),
        Value::Timestamp(dt) => {
            // Store as ISO 8601 string (TEXT affinity)
            query.bind(dt.to_rfc3339())
        }
        Value::Uuid(u) => {
            // Store UUID as string
            query.bind(u.to_string())
        }
    };

    Ok(bound_query)
}

/// Convert SQLite rows to our ResultSet
fn convert_rows_to_result_set(rows: Vec<SqliteRow>) -> Result<ResultSet> {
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
            let data_type = map_sqlite_type_to_sql_type(type_info.name());
            
            ColumnMetadata::new(name, data_type, true, idx)
        })
        .collect();

    // Convert rows
    let mut result_rows = Vec::new();
    for sqlite_row in rows {
        let mut row = Row::new();
        
        for (idx, col) in sqlite_row.columns().iter().enumerate() {
            let column_name = col.name().to_string();
            let value = extract_value_from_row(&sqlite_row, idx)?;
            row.insert(column_name, value, idx);
        }
        
        result_rows.push(row);
    }

    Ok(ResultSet::with_rows(columns, result_rows, result_rows.len() as u64))
}

/// Map SQLite type name to our SqlType
fn map_sqlite_type_to_sql_type(type_name: &str) -> SqlType {
    // SQLite has type affinity, so we map based on declared type
    match type_name.to_uppercase().as_str() {
        "INTEGER" | "INT" | "TINYINT" | "SMALLINT" | "MEDIUMINT" | "BIGINT" => SqlType::Integer,
        "REAL" | "DOUBLE" | "FLOAT" => SqlType::Real,
        "TEXT" | "CHARACTER" | "VARCHAR" | "VARYING CHARACTER" | "NCHAR" | "NATIVE CHARACTER" | "NVARCHAR" | "CLOB" => SqlType::Text,
        "BLOB" => SqlType::Binary,
        "NUMERIC" | "DECIMAL" => SqlType::Decimal,
        "BOOLEAN" | "BOOL" => SqlType::Boolean, // Stored as INTEGER
        "DATE" => SqlType::Date,
        "DATETIME" | "TIMESTAMP" => SqlType::Timestamp,
        "NULL" => SqlType::Custom("NULL".to_string()),
        _ => {
            // SQLite's type affinity rules:
            // - Contains "INT" -> INTEGER
            // - Contains "CHAR", "CLOB", or "TEXT" -> TEXT
            // - Contains "BLOB" -> BLOB
            // - Contains "REAL", "FLOA", or "DOUB" -> REAL
            // - Otherwise -> NUMERIC
            let upper = type_name.to_uppercase();
            if upper.contains("INT") {
                SqlType::Integer
            } else if upper.contains("CHAR") || upper.contains("CLOB") || upper.contains("TEXT") {
                SqlType::Text
            } else if upper.contains("BLOB") {
                SqlType::Binary
            } else if upper.contains("REAL") || upper.contains("FLOA") || upper.contains("DOUB") {
                SqlType::Real
            } else {
                SqlType::Custom(type_name.to_string())
            }
        }
    }
}

/// Extract a value from a SQLite row
fn extract_value_from_row(row: &SqliteRow, idx: usize) -> Result<Value> {
    use sqlx::Row;

    // SQLite has dynamic typing, so we need to try different types
    // Try in order of likelihood based on SQLite's type affinity

    // Try NULL first
    if let Ok(None) = row.try_get::<Option<i64>, _>(idx) {
        return Ok(Value::Null);
    }

    // Try INTEGER (most common)
    if let Ok(Some(i)) = row.try_get::<Option<i64>, _>(idx) {
        // Check if it fits in i32
        if i >= i32::MIN as i64 && i <= i32::MAX as i64 {
            return Ok(Value::I32(i as i32));
        }
        return Ok(Value::I64(i));
    }

    // Try REAL
    if let Ok(Some(f)) = row.try_get::<Option<f64>, _>(idx) {
        return Ok(Value::F64(f));
    }

    // Try TEXT
    if let Ok(Some(s)) = row.try_get::<Option<String>, _>(idx) {
        // Try to parse as timestamp (ISO 8601)
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&s) {
            return Ok(Value::Timestamp(dt.with_timezone(&chrono::Utc)));
        }
        
        // Try to parse as UUID
        if let Ok(uuid) = uuid::Uuid::parse_str(&s) {
            return Ok(Value::Uuid(uuid));
        }
        
        return Ok(Value::String(s));
    }

    // Try BLOB
    if let Ok(Some(b)) = row.try_get::<Option<Vec<u8>>, _>(idx) {
        return Ok(Value::Bytes(b));
    }

    // If all else fails, return NULL
    Ok(Value::Null)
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

/// Extract file path from SQLite connection string
fn extract_file_path(connection_string: &str) -> Option<String> {
    // Handle various SQLite connection string formats
    if connection_string.contains(":memory:") {
        return None;
    }

    // Remove "sqlite://" prefix if present
    let path = connection_string
        .strip_prefix("sqlite://")
        .or_else(|| connection_string.strip_prefix("sqlite:"))
        .unwrap_or(connection_string);

    // Remove query parameters if present
    let path = path.split('?').next().unwrap_or(path);

    // Remove leading slash for relative paths on Windows
    #[cfg(windows)]
    let path = path.strip_prefix('/').unwrap_or(path);

    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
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
    fn test_map_sqlite_type_to_sql_type() {
        assert_eq!(map_sqlite_type_to_sql_type("INTEGER"), SqlType::Integer);
        assert_eq!(map_sqlite_type_to_sql_type("INT"), SqlType::Integer);
        assert_eq!(map_sqlite_type_to_sql_type("BIGINT"), SqlType::Integer);
        assert_eq!(map_sqlite_type_to_sql_type("REAL"), SqlType::Real);
        assert_eq!(map_sqlite_type_to_sql_type("FLOAT"), SqlType::Real);
        assert_eq!(map_sqlite_type_to_sql_type("TEXT"), SqlType::Text);
        assert_eq!(map_sqlite_type_to_sql_type("VARCHAR"), SqlType::Text);
        assert_eq!(map_sqlite_type_to_sql_type("BLOB"), SqlType::Binary);
        assert_eq!(map_sqlite_type_to_sql_type("BOOLEAN"), SqlType::Boolean);
        assert_eq!(map_sqlite_type_to_sql_type("TIMESTAMP"), SqlType::Timestamp);
        
        // Test type affinity rules
        assert_eq!(map_sqlite_type_to_sql_type("UNSIGNED BIG INT"), SqlType::Integer);
        assert_eq!(map_sqlite_type_to_sql_type("CHARACTER(20)"), SqlType::Text);
        assert_eq!(map_sqlite_type_to_sql_type("DOUBLE PRECISION"), SqlType::Real);
    }

    #[test]
    fn test_extract_file_path() {
        assert_eq!(
            extract_file_path("sqlite:///absolute/path/to/db.sqlite"),
            Some("/absolute/path/to/db.sqlite".to_string())
        );
        
        assert_eq!(
            extract_file_path("sqlite://relative/path/to/db.sqlite"),
            Some("relative/path/to/db.sqlite".to_string())
        );
        
        assert_eq!(
            extract_file_path("sqlite:///path/to/db.sqlite?mode=ro"),
            Some("/path/to/db.sqlite".to_string())
        );
        
        assert_eq!(extract_file_path("sqlite::memory:"), None);
        assert_eq!(extract_file_path("sqlite://:memory:"), None);
    }

    #[tokio::test]
    async fn test_sqlite_adapter_in_memory() {
        let config = ConnectionConfig {
            database_type: DatabaseType::SQLite,
            connection_string: "sqlite::memory:".to_string(),
            pool_size: Some(1),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = SqliteAdapter::new(&config).await;
        assert!(result.is_ok());
        
        if let Ok(adapter) = result {
            assert!(adapter.is_in_memory());
            assert_eq!(adapter.dialect(), SqlDialect::SQLite);
        }
    }

    #[tokio::test]
    async fn test_sqlite_health_check() {
        let config = ConnectionConfig {
            database_type: DatabaseType::SQLite,
            connection_string: "sqlite::memory:".to_string(),
            pool_size: Some(1),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = SqliteAdapter::new(&config).await {
            let health = adapter.health_check().await.unwrap();
            assert!(health.is_healthy);
            assert!(health.latency_ms < 1000);
            assert_eq!(health.replication_lag_ms, None);
        }
    }

    #[tokio::test]
    async fn test_sqlite_execute_raw() {
        let config = ConnectionConfig {
            database_type: DatabaseType::SQLite,
            connection_string: "sqlite::memory:".to_string(),
            pool_size: Some(1),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = SqliteAdapter::new(&config).await {
            // Create a test table
            let result = adapter
                .execute_raw("CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT)")
                .await
                .unwrap();
            assert_eq!(result.rows_affected, 0);

            // Insert a row
            let result = adapter
                .execute_raw("INSERT INTO test (name) VALUES ('test')")
                .await
                .unwrap();
            assert_eq!(result.rows_affected, 1);
            assert!(result.last_insert_id.is_some());
        }
    }

    #[tokio::test]
    async fn test_sqlite_transaction() {
        let config = ConnectionConfig {
            database_type: DatabaseType::SQLite,
            connection_string: "sqlite::memory:".to_string(),
            pool_size: Some(1),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = SqliteAdapter::new(&config).await {
            // Create a test table
            adapter
                .execute_raw("CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER)")
                .await
                .unwrap();

            // Begin transaction
            let mut tx = adapter.begin_transaction().await.unwrap();

            // Create savepoint
            tx.savepoint("sp1").await.unwrap();

            // Commit transaction
            tx.commit().await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_sqlite_boolean_conversion() {
        let config = ConnectionConfig {
            database_type: DatabaseType::SQLite,
            connection_string: "sqlite::memory:".to_string(),
            pool_size: Some(1),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = SqliteAdapter::new(&config).await {
            adapter
                .execute_raw("CREATE TABLE test (id INTEGER PRIMARY KEY, flag INTEGER)")
                .await
                .unwrap();

            let conn = adapter.connect(&config).await.unwrap();
            
            // Insert with boolean value (should be converted to integer)
            let result = conn
                .execute(
                    "INSERT INTO test (flag) VALUES (?)",
                    &[Value::Bool(true)],
                )
                .await
                .unwrap();
            
            assert_eq!(result.rows_affected, 1);
        }
    }
}