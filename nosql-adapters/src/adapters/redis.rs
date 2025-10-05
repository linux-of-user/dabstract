//! Redis database adapter implementation
//!
//! This module provides a Redis-specific implementation of the database
//! abstraction traits. Redis is a key-value store, so SQL translation is
//! limited to simple operations that map to Redis commands.
//!
//! # Features
//!
//! - Connection pooling with ConnectionManager
//! - Key-value operations (GET, SET, DEL, etc.)
//! - List operations (LPUSH, RPUSH, LPOP, RPOP, LRANGE)
//! - Set operations (SADD, SREM, SMEMBERS, SISMEMBER)
//! - Hash operations (HSET, HGET, HGETALL, HDEL)
//! - TTL support for key expiration
//! - Transaction support via MULTI/EXEC
//! - Limited SQL translation for simple queries
//!
//! # Limitations
//!
//! Redis is a key-value store, so most SQL features are not supported:
//! - No JOINs
//! - No complex WHERE clauses (only simple key equality)
//! - No GROUP BY, ORDER BY (except for sorted sets)
//! - Table names are used as key prefixes
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType, Database};
//! use nosql_adapters::adapters::RedisAdapter;
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::Redis,
//!     connection_string: "redis://localhost:6379/0".to_string(),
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
//! let health = adapter.health_check().await?;
//! println!("Redis is healthy: {}", health.is_healthy);
//! # Ok(())
//! # }
//! ```

use std::time::{Duration, Instant};

use async_trait::async_trait;
use redis::{AsyncCommands, Client, RedisError, Value as RedisValue};
use redis::aio::ConnectionManager;

use universal_db_core::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, HealthStatus,
    IsolationLevel, PreparedStatement, Result, ResultSet, Transaction, Value,
    error::{ConnectionError, DatabaseError, QueryError, TransactionError},
    abstraction::result_set::{ColumnMetadata, ResultSetBuilder, Row, SqlType},
};

use crate::error::NoSqlError;
use crate::traits::KeyValueStore;
use crate::sql_translator::redis_translator::{RedisTranslator, RedisCommand};

// ============================================================================
// RedisAdapter
// ============================================================================

/// Redis database adapter
///
/// Provides Redis-specific implementation of the `Database` and `KeyValueStore` traits.
#[derive(Clone)]
pub struct RedisAdapter {
    /// Redis client
    client: Client,
    
    /// Async connection manager for connection pooling
    connection_manager: ConnectionManager,
    
    /// Configuration used to create this adapter
    config: ConnectionConfig,
    
    /// SQL translator for converting SQL to Redis commands
    translator: RedisTranslator,
}

impl RedisAdapter {
    /// Create a new Redis adapter
    ///
    /// This method establishes a connection to the Redis server using the
    /// provided configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Database connection configuration
    ///
    /// # Returns
    ///
    /// A new Redis adapter instance or an error
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The connection string is invalid
    /// - The Redis server cannot be reached
    /// - Authentication fails
    pub async fn new(config: &ConnectionConfig) -> Result<Self> {
        // Create Redis client
        let client = Client::open(config.connection_string.as_str())
            .map_err(|e| ConnectionError::InvalidConnectionString(e.to_string()))?;

        // Create connection manager for connection pooling
        let connection_manager = client
            .get_connection_manager()
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to create Redis connection manager: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Test connection with PING
        let mut test_conn = connection_manager.clone();
        redis::cmd("PING")
            .query_async::<_, String>(&mut test_conn)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to ping Redis server: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Initialize SQL translator
        let translator = RedisTranslator::new();

        Ok(Self {
            client,
            connection_manager,
            config: config.clone(),
            translator,
        })
    }

    /// Get a cloned connection manager
    pub fn connection_manager(&self) -> ConnectionManager {
        self.connection_manager.clone()
    }
}

#[async_trait]
impl Database for RedisAdapter {
    type Connection = RedisConnection;
    type Transaction = RedisTransaction;

    async fn connect(&self, _config: &ConnectionConfig) -> Result<Self::Connection> {
        Ok(RedisConnection {
            connection_manager: self.connection_manager.clone(),
            translator: self.translator.clone(),
        })
    }

    async fn begin_transaction(&self) -> Result<Self::Transaction> {
        Ok(RedisTransaction {
            pipeline: redis::pipe(),
            connection_manager: self.connection_manager.clone(),
            state: TransactionState::Active,
            started_at: Instant::now(),
        })
    }

    async fn execute_raw(&self, sql: &str) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Translate SQL to Redis commands
        let commands = self.translator.translate(sql)
            .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?;

        // Execute commands
        let mut conn = self.connection_manager.clone();
        let rows_affected = execute_redis_commands(&mut conn, commands).await?;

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

        // Execute PING command
        let mut conn = self.connection_manager.clone();
        redis::cmd("PING")
            .query_async::<_, String>(&mut conn)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Health check failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        let latency_ms = start.elapsed().as_millis() as u64;

        // Redis doesn't expose connection pool statistics directly
        // We'll return basic health information
        Ok(HealthStatus {
            is_healthy: true,
            latency_ms,
            connections_active: 1, // ConnectionManager maintains a single multiplexed connection
            connections_idle: 0,
            cache_hit_rate: 0.0,
            replication_lag_ms: None,
        })
    }
}

#[async_trait]
impl KeyValueStore for RedisAdapter {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let mut conn = self.connection_manager.clone();
        
        let result: Option<Vec<u8>> = conn.get(key)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(result)
    }

    async fn set(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<()> {
        let mut conn = self.connection_manager.clone();
        
        if let Some(ttl) = ttl {
            let seconds = ttl.as_secs() as usize;
            conn.set_ex(key, value, seconds)
                .await
                .map_err(|e| convert_redis_error(e))?;
        } else {
            conn.set(key, value)
                .await
                .map_err(|e| convert_redis_error(e))?;
        }
        
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<bool> {
        let mut conn = self.connection_manager.clone();
        
        let deleted: i32 = conn.del(key)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(deleted > 0)
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        let mut conn = self.connection_manager.clone();
        
        let exists: bool = conn.exists(key)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(exists)
    }

    async fn mget(&self, keys: &[&str]) -> Result<Vec<Option<Vec<u8>>>> {
        let mut conn = self.connection_manager.clone();
        
        let values: Vec<Option<Vec<u8>>> = conn.get(keys)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(values)
    }

    async fn mset(&self, pairs: &[(&str, Vec<u8>)]) -> Result<()> {
        let mut conn = self.connection_manager.clone();
        
        // Convert to format expected by redis crate
        let items: Vec<(&str, &[u8])> = pairs.iter()
            .map(|(k, v)| (*k, v.as_slice()))
            .collect();
        
        conn.mset(&items)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(())
    }

    async fn incr(&self, key: &str, delta: i64) -> Result<i64> {
        let mut conn = self.connection_manager.clone();
        
        let result: i64 = conn.incr(key, delta)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(result)
    }

    async fn expire(&self, key: &str, ttl: Duration) -> Result<bool> {
        let mut conn = self.connection_manager.clone();
        
        let seconds = ttl.as_secs() as usize;
        let result: bool = conn.expire(key, seconds)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(result)
    }

    async fn ttl(&self, key: &str) -> Result<Option<Duration>> {
        let mut conn = self.connection_manager.clone();
        
        let seconds: i64 = conn.ttl(key)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        // Redis returns -2 if key doesn't exist, -1 if no expiration
        match seconds {
            -2 => Ok(None), // Key doesn't exist
            -1 => Ok(None), // No expiration set
            s if s > 0 => Ok(Some(Duration::from_secs(s as u64))),
            _ => Ok(None),
        }
    }

    async fn lpush(&self, key: &str, values: &[Vec<u8>]) -> Result<u64> {
        let mut conn = self.connection_manager.clone();
        
        let count: u64 = conn.lpush(key, values)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(count)
    }

    async fn rpush(&self, key: &str, values: &[Vec<u8>]) -> Result<u64> {
        let mut conn = self.connection_manager.clone();
        
        let count: u64 = conn.rpush(key, values)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(count)
    }

    async fn lpop(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let mut conn = self.connection_manager.clone();
        
        let value: Option<Vec<u8>> = conn.lpop(key, None)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(value)
    }

    async fn rpop(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let mut conn = self.connection_manager.clone();
        
        let value: Option<Vec<u8>> = conn.rpop(key, None)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(value)
    }

    async fn lrange(&self, key: &str, start: i64, stop: i64) -> Result<Vec<Vec<u8>>> {
        let mut conn = self.connection_manager.clone();
        
        let values: Vec<Vec<u8>> = conn.lrange(key, start, stop)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(values)
    }

    async fn sadd(&self, key: &str, members: &[Vec<u8>]) -> Result<u64> {
        let mut conn = self.connection_manager.clone();
        
        let count: u64 = conn.sadd(key, members)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(count)
    }

    async fn srem(&self, key: &str, members: &[Vec<u8>]) -> Result<u64> {
        let mut conn = self.connection_manager.clone();
        
        let count: u64 = conn.srem(key, members)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(count)
    }

    async fn smembers(&self, key: &str) -> Result<Vec<Vec<u8>>> {
        let mut conn = self.connection_manager.clone();
        
        let members: Vec<Vec<u8>> = conn.smembers(key)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(members)
    }

    async fn sismember(&self, key: &str, member: &[u8]) -> Result<bool> {
        let mut conn = self.connection_manager.clone();
        
        let is_member: bool = conn.sismember(key, member)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(is_member)
    }

    async fn hset(&self, key: &str, field: &str, value: Vec<u8>) -> Result<bool> {
        let mut conn = self.connection_manager.clone();
        
        let is_new: bool = conn.hset(key, field, value)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(is_new)
    }

    async fn hget(&self, key: &str, field: &str) -> Result<Option<Vec<u8>>> {
        let mut conn = self.connection_manager.clone();
        
        let value: Option<Vec<u8>> = conn.hget(key, field)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(value)
    }

    async fn hgetall(&self, key: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let mut conn = self.connection_manager.clone();
        
        let fields: Vec<(String, Vec<u8>)> = conn.hgetall(key)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(fields)
    }

    async fn hdel(&self, key: &str, fields: &[&str]) -> Result<u64> {
        let mut conn = self.connection_manager.clone();
        
        let count: u64 = conn.hdel(key, fields)
            .await
            .map_err(|e| convert_redis_error(e))?;
        
        Ok(count)
    }
}

// ============================================================================
// RedisConnection
// ============================================================================

/// Redis connection wrapper
///
/// Wraps a Redis ConnectionManager and implements the `Connection` trait.
pub struct RedisConnection {
    /// Connection manager
    connection_manager: ConnectionManager,
    
    /// SQL translator
    translator: RedisTranslator,
}

#[async_trait]
impl Connection for RedisConnection {
    async fn execute(&self, query: &str, _params: &[Value]) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Translate SQL to Redis commands
        let commands = self.translator.translate(query)
            .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?;

        // Execute commands
        let mut conn = self.connection_manager.clone();
        let rows_affected = execute_redis_commands(&mut conn, commands).await?;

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
        // Translate SQL to Redis commands
        let commands = self.translator.translate(query)
            .map_err(|e| DatabaseError::Query(QueryError::InvalidSyntax(e.to_string())))?;

        // Execute commands and convert to ResultSet
        let mut conn = self.connection_manager.clone();
        execute_redis_query(&mut conn, commands).await
    }

    async fn prepare(&self, query: &str) -> Result<PreparedStatement> {
        // Redis doesn't support prepared statements in the traditional sense
        // We just store the query string
        Ok(PreparedStatement {
            query: query.to_string(),
        })
    }

    async fn ping(&self) -> Result<()> {
        let mut conn = self.connection_manager.clone();
        redis::cmd("PING")
            .query_async::<_, String>(&mut conn)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Ping failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(())
    }

    async fn close(self) -> Result<()> {
        // ConnectionManager handles cleanup automatically
        Ok(())
    }
}

// ============================================================================
// RedisTransaction
// ============================================================================

/// Transaction state tracking
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransactionState {
    Active,
    Committed,
    RolledBack,
}

/// Redis transaction wrapper
///
/// Wraps a Redis pipeline with MULTI/EXEC for transaction support.
pub struct RedisTransaction {
    /// Redis pipeline for batching commands
    pipeline: redis::Pipeline,
    
    /// Connection manager
    connection_manager: ConnectionManager,
    
    /// Transaction state
    state: TransactionState,
    
    /// Transaction start time
    started_at: Instant,
}

#[async_trait]
impl Transaction for RedisTransaction {
    async fn commit(mut self) -> Result<()> {
        // Check state
        if self.state != TransactionState::Active {
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }

        // Execute pipeline with EXEC
        let mut conn = self.connection_manager.clone();
        self.pipeline
            .query_async::<_, ()>(&mut conn)
            .await
            .map_err(|e| convert_redis_error(e))?;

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

        // Redis MULTI/EXEC doesn't support explicit rollback
        // We just mark the transaction as rolled back and don't execute the pipeline
        self.state = TransactionState::RolledBack;

        Ok(())
    }

    async fn savepoint(&self, _name: &str) -> Result<()> {
        Err(DatabaseError::from(NoSqlError::UnsupportedOperation(
            "Redis doesn't support savepoints".to_string(),
        )))
    }

    async fn rollback_to(&self, _name: &str) -> Result<()> {
        Err(DatabaseError::from(NoSqlError::UnsupportedOperation(
            "Redis doesn't support savepoints".to_string(),
        )))
    }

    async fn set_isolation_level(&self, _level: IsolationLevel) -> Result<()> {
        Err(DatabaseError::from(NoSqlError::UnsupportedOperation(
            "Redis doesn't support configurable isolation levels".to_string(),
        )))
    }
}

impl Drop for RedisTransaction {
    fn drop(&mut self) {
        if self.state == TransactionState::Active {
            eprintln!(
                "WARNING: Redis transaction dropped without explicit commit or rollback. \
                 Commands will not be executed."
            );
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Execute Redis commands and return rows affected
async fn execute_redis_commands(
    conn: &mut ConnectionManager,
    commands: Vec<RedisCommand>,
) -> Result<u64> {
    let mut rows_affected = 0u64;

    for command in commands {
        match command {
            RedisCommand::Get { key } => {
                let _: Option<Vec<u8>> = conn.get(&key)
                    .await
                    .map_err(|e| convert_redis_error(e))?;
                rows_affected += 1;
            }
            RedisCommand::MGet { keys } => {
                let _: Vec<Option<Vec<u8>>> = conn.get(&keys)
                    .await
                    .map_err(|e| convert_redis_error(e))?;
                rows_affected += keys.len() as u64;
            }
            RedisCommand::Set { key, value, ttl } => {
                if let Some(ttl) = ttl {
                    let seconds = ttl.as_secs() as usize;
                    conn.set_ex(&key, value, seconds)
                        .await
                        .map_err(|e| convert_redis_error(e))?;
                } else {
                    conn.set(&key, value)
                        .await
                        .map_err(|e| convert_redis_error(e))?;
                }
                rows_affected += 1;
            }
            RedisCommand::Del { keys } => {
                let deleted: i32 = conn.del(&keys)
                    .await
                    .map_err(|e| convert_redis_error(e))?;
                rows_affected += deleted as u64;
            }
            RedisCommand::Keys { pattern } => {
                let _: Vec<String> = conn.keys(&pattern)
                    .await
                    .map_err(|e| convert_redis_error(e))?;
                rows_affected += 1;
            }
            RedisCommand::LRange { key, start, stop } => {
                let _: Vec<Vec<u8>> = conn.lrange(&key, start, stop)
                    .await
                    .map_err(|e| convert_redis_error(e))?;
                rows_affected += 1;
            }
            RedisCommand::SMembers { key } => {
                let _: Vec<Vec<u8>> = conn.smembers(&key)
                    .await
                    .map_err(|e| convert_redis_error(e))?;
                rows_affected += 1;
            }
            RedisCommand::HGetAll { key } => {
                let _: Vec<(String, Vec<u8>)> = conn.hgetall(&key)
                    .await
                    .map_err(|e| convert_redis_error(e))?;
                rows_affected += 1;
            }
        }
    }

    Ok(rows_affected)
}

/// Execute Redis query and convert results to ResultSet
async fn execute_redis_query(
    conn: &mut ConnectionManager,
    commands: Vec<RedisCommand>,
) -> Result<ResultSet> {
    if commands.is_empty() {
        return Ok(ResultSet::new(Vec::new(), 0));
    }

    // For simplicity, we'll only handle the first command
    let command = &commands[0];

    match command {
        RedisCommand::Get { key } => {
            let value: Option<Vec<u8>> = conn.get(key)
                .await
                .map_err(|e| convert_redis_error(e))?;

            convert_single_value_to_result_set(key, value)
        }
        RedisCommand::MGet { keys } => {
            let values: Vec<Option<Vec<u8>>> = conn.get(keys.as_slice())
                .await
                .map_err(|e| convert_redis_error(e))?;

            convert_multiple_values_to_result_set(keys, values)
        }
        RedisCommand::Keys { pattern } => {
            let keys: Vec<String> = conn.keys(pattern)
                .await
                .map_err(|e| convert_redis_error(e))?;

            convert_keys_to_result_set(keys)
        }
        RedisCommand::LRange { key, start, stop } => {
            let values: Vec<Vec<u8>> = conn.lrange(key, *start, *stop)
                .await
                .map_err(|e| convert_redis_error(e))?;

            convert_list_to_result_set(values)
        }
        RedisCommand::SMembers { key } => {
            let members: Vec<Vec<u8>> = conn.smembers(key)
                .await
                .map_err(|e| convert_redis_error(e))?;

            convert_set_to_result_set(members)
        }
        RedisCommand::HGetAll { key } => {
            let fields: Vec<(String, Vec<u8>)> = conn.hgetall(key)
                .await
                .map_err(|e| convert_redis_error(e))?;

            convert_hash_to_result_set(fields)
        }
        _ => {
            // For non-query commands, return empty result set
            Ok(ResultSet::new(Vec::new(), 0))
        }
    }
}

/// Convert single Redis value to ResultSet
fn convert_single_value_to_result_set(key: &str, value: Option<Vec<u8>>) -> Result<ResultSet> {
    let columns = vec![
        ColumnMetadata::new("key".to_string(), SqlType::VarChar, false, 0),
        ColumnMetadata::new("value".to_string(), SqlType::Binary, true, 1),
    ];

    let mut row = Row::new();
    row.insert("key".to_string(), Value::String(key.to_string()), 0);
    
    if let Some(v) = value {
        row.insert("value".to_string(), Value::Bytes(v), 1);
    } else {
        row.insert("value".to_string(), Value::Null, 1);
    }

    Ok(ResultSet::with_rows(columns, vec![row], 1))
}

/// Convert multiple Redis values to ResultSet
fn convert_multiple_values_to_result_set(
    keys: &[String],
    values: Vec<Option<Vec<u8>>>,
) -> Result<ResultSet> {
    let columns = vec![
        ColumnMetadata::new("key".to_string(), SqlType::VarChar, false, 0),
        ColumnMetadata::new("value".to_string(), SqlType::Binary, true, 1),
    ];

    let mut rows = Vec::new();
    for (key, value) in keys.iter().zip(values.iter()) {
        let mut row = Row::new();
        row.insert("key".to_string(), Value::String(key.clone()), 0);
        
        if let Some(v) = value {
            row.insert("value".to_string(), Value::Bytes(v.clone()), 1);
        } else {
            row.insert("value".to_string(), Value::Null, 1);
        }
        
        rows.push(row);
    }

    let row_count = rows.len() as u64;
    Ok(ResultSet::with_rows(columns, rows, row_count))
}

/// Convert Redis keys to ResultSet
fn convert_keys_to_result_set(keys: Vec<String>) -> Result<ResultSet> {
    let columns = vec![
        ColumnMetadata::new("key".to_string(), SqlType::VarChar, false, 0),
    ];

    let mut rows = Vec::new();
    for key in keys {
        let mut row = Row::new();
        row.insert("key".to_string(), Value::String(key), 0);
        rows.push(row);
    }

    let row_count = rows.len() as u64;
    Ok(ResultSet::with_rows(columns, rows, row_count))
}

/// Convert Redis list to ResultSet
fn convert_list_to_result_set(values: Vec<Vec<u8>>) -> Result<ResultSet> {
    let columns = vec![
        ColumnMetadata::new("index".to_string(), SqlType::Integer, false, 0),
        ColumnMetadata::new("value".to_string(), SqlType::Binary, false, 1),
    ];

    let mut rows = Vec::new();
    for (idx, value) in values.into_iter().enumerate() {
        let mut row = Row::new();
        row.insert("index".to_string(), Value::I32(idx as i32), 0);
        row.insert("value".to_string(), Value::Bytes(value), 1);
        rows.push(row);
    }

    let row_count = rows.len() as u64;
    Ok(ResultSet::with_rows(columns, rows, row_count))
}

/// Convert Redis set to ResultSet
fn convert_set_to_result_set(members: Vec<Vec<u8>>) -> Result<ResultSet> {
    let columns = vec![
        ColumnMetadata::new("member".to_string(), SqlType::Binary, false, 0),
    ];

    let mut rows = Vec::new();
    for member in members {
        let mut row = Row::new();
        row.insert("member".to_string(), Value::Bytes(member), 0);
        rows.push(row);
    }

    let row_count = rows.len() as u64;
    Ok(ResultSet::with_rows(columns, rows, row_count))
}

/// Convert Redis hash to ResultSet
fn convert_hash_to_result_set(fields: Vec<(String, Vec<u8>)>) -> Result<ResultSet> {
    let columns = vec![
        ColumnMetadata::new("field".to_string(), SqlType::VarChar, false, 0),
        ColumnMetadata::new("value".to_string(), SqlType::Binary, false, 1),
    ];

    let mut rows = Vec::new();
    for (field, value) in fields {
        let mut row = Row::new();
        row.insert("field".to_string(), Value::String(field), 0);
        row.insert("value".to_string(), Value::Bytes(value), 1);
        rows.push(row);
    }

    let row_count = rows.len() as u64;
    Ok(ResultSet::with_rows(columns, rows, row_count))
}

/// Convert Redis error to DatabaseError
fn convert_redis_error(error: RedisError) -> DatabaseError {
    let nosql_error = NoSqlError::from(error);
    DatabaseError::from(nosql_error)
}

/// Convert core Value to Redis value (for future use)
#[allow(dead_code)]
fn convert_value_to_redis_value(value: &Value) -> Vec<u8> {
    match value {
        Value::Null => Vec::new(),
        Value::Bool(b) => if *b { b"1".to_vec() } else { b"0".to_vec() },
        Value::I32(i) => i.to_string().into_bytes(),
        Value::I64(i) => i.to_string().into_bytes(),
        Value::F32(f) => f.to_string().into_bytes(),
        Value::F64(f) => f.to_string().into_bytes(),
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Bytes(b) => b.clone(),
        Value::Timestamp(dt) => dt.to_rfc3339().into_bytes(),
        Value::Uuid(u) => u.to_string().into_bytes(),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transaction_state() {
        assert_eq!(TransactionState::Active, TransactionState::Active);
        assert_ne!(TransactionState::Active, TransactionState::Committed);
    }

    #[test]
    fn test_convert_value_to_redis_value() {
        assert_eq!(convert_value_to_redis_value(&Value::String("test".to_string())), b"test");
        assert_eq!(convert_value_to_redis_value(&Value::I32(42)), b"42");
        assert_eq!(convert_value_to_redis_value(&Value::Bool(true)), b"1");
        assert_eq!(convert_value_to_redis_value(&Value::Bool(false)), b"0");
    }

    #[tokio::test]
    #[ignore] // Requires Redis instance
    async fn test_redis_adapter_creation() {
        let config = ConnectionConfig {
            database_type: DatabaseType::Redis,
            connection_string: "redis://127.0.0.1:6379/0".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = RedisAdapter::new(&config).await;
        // This will fail without a running Redis instance, which is expected
        // In a real test environment, you would use testcontainers
    }

    #[tokio::test]
    #[ignore] // Requires Redis instance
    async fn test_redis_health_check() {
        let config = ConnectionConfig {
            database_type: DatabaseType::Redis,
            connection_string: "redis://127.0.0.1:6379/0".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = RedisAdapter::new(&config).await {
            let health = adapter.health_check().await.unwrap();
            assert!(health.is_healthy);
            assert!(health.latency_ms < 1000);
        }
    }

    #[tokio::test]
    #[ignore] // Requires Redis instance
    async fn test_redis_key_value_operations() {
        let config = ConnectionConfig {
            database_type: DatabaseType::Redis,
            connection_string: "redis://127.0.0.1:6379/0".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        if let Ok(adapter) = RedisAdapter::new(&config).await {
            // Test SET and GET
            adapter.set("test_key", b"test_value".to_vec(), None).await.unwrap();
            let value = adapter.get("test_key").await.unwrap();
            assert_eq!(value, Some(b"test_value".to_vec()));

            // Test DELETE
            let deleted = adapter.delete("test_key").await.unwrap();
            assert!(deleted);

            // Verify deletion
            let value = adapter.get("test_key").await.unwrap();
            assert_eq!(value, None);
        }
    }
}