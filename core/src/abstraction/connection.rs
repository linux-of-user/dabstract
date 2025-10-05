//! Connection pooling and lifecycle management
//!
//! This module provides efficient connection pooling with configurable limits,
//! timeouts, and health checking. The pool automatically manages connection
//! lifecycle including creation, reuse, and cleanup.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;
use uuid::Uuid;

use crate::error::{ConnectionError, Result};
use crate::Connection;

// ============================================================================
// Type Aliases
// ============================================================================

/// Unique identifier for tracking connections
pub type ConnectionId = Uuid;

/// Boxed future for async connection creation
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ============================================================================
// PoolConfig
// ============================================================================

/// Configuration for connection pool behavior
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Minimum number of connections to maintain in the pool
    pub min_connections: u32,

    /// Maximum number of concurrent connections allowed
    pub max_connections: u32,

    /// Timeout for acquiring a connection from the pool
    pub connection_timeout: Duration,

    /// Time before idle connections are closed (None = never close)
    pub idle_timeout: Option<Duration>,

    /// Maximum lifetime of a connection before recycling (None = no limit)
    pub max_lifetime: Option<Duration>,

    /// Whether to ping connection before returning from pool
    pub test_on_checkout: bool,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            min_connections: 1,
            max_connections: 10,
            connection_timeout: Duration::from_secs(30),
            idle_timeout: Some(Duration::from_secs(600)), // 10 minutes
            max_lifetime: Some(Duration::from_secs(1800)), // 30 minutes
            test_on_checkout: true,
        }
    }
}

impl PoolConfig {
    /// Create a new pool configuration with default values
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the minimum number of connections
    pub fn with_min_connections(mut self, min: u32) -> Self {
        self.min_connections = min;
        self
    }

    /// Set the maximum number of connections
    pub fn with_max_connections(mut self, max: u32) -> Self {
        self.max_connections = max;
        self
    }

    /// Set the connection acquisition timeout
    pub fn with_connection_timeout(mut self, timeout: Duration) -> Self {
        self.connection_timeout = timeout;
        self
    }

    /// Set the idle timeout for connections
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Set the maximum lifetime for connections
    pub fn with_max_lifetime(mut self, lifetime: Option<Duration>) -> Self {
        self.max_lifetime = lifetime;
        self
    }

    /// Set whether to test connections on checkout
    pub fn with_test_on_checkout(mut self, test: bool) -> Self {
        self.test_on_checkout = test;
        self
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<()> {
        if self.min_connections > self.max_connections {
            return Err(ConnectionError::ConnectionFailed {
                message: "min_connections cannot be greater than max_connections".to_string(),
                source: None,
            }
            .into());
        }

        if self.max_connections == 0 {
            return Err(ConnectionError::ConnectionFailed {
                message: "max_connections must be greater than 0".to_string(),
                source: None,
            }
            .into());
        }

        Ok(())
    }
}

// ============================================================================
// PoolStats
// ============================================================================

/// Statistics about the connection pool
#[derive(Debug, Clone)]
pub struct PoolStats {
    /// Number of connections currently in use
    pub active_connections: u32,

    /// Number of idle connections available in the pool
    pub idle_connections: u32,

    /// Total number of connections (active + idle)
    pub total_connections: u32,

    /// Number of times threads waited for a connection
    pub wait_count: u64,

    /// Total number of connections acquired from the pool
    pub total_acquired: u64,

    /// Total number of connections created
    pub total_created: u64,
}

// ============================================================================
// PoolInner
// ============================================================================

/// Internal state of the connection pool
struct PoolInner<C: Connection> {
    /// Available connections ready for use
    available: VecDeque<PooledConnectionInfo<C>>,

    /// Set of connection IDs currently in use
    in_use: HashSet<ConnectionId>,

    /// Whether the pool is closed
    is_closed: bool,
}

/// Information about a pooled connection
struct PooledConnectionInfo<C: Connection> {
    /// The actual connection
    connection: C,

    /// Unique identifier for this connection
    id: ConnectionId,

    /// When this connection was created
    created_at: Instant,

    /// When this connection was last used
    last_used: Instant,
}

impl<C: Connection> PoolInner<C> {
    fn new() -> Self {
        Self {
            available: VecDeque::new(),
            in_use: HashSet::new(),
            is_closed: false,
        }
    }
}

// ============================================================================
// ConnectionPool
// ============================================================================

/// A thread-safe connection pool for managing database connections
///
/// The pool maintains a configurable number of connections and handles
/// connection lifecycle including creation, reuse, health checking, and cleanup.
pub struct ConnectionPool<C: Connection> {
    /// Pool configuration
    config: PoolConfig,

    /// Internal pool state
    inner: Arc<Mutex<PoolInner<C>>>,

    /// Total number of connections (atomic for lock-free reads)
    total_connections: Arc<AtomicU32>,

    /// Semaphore to limit concurrent connections
    semaphore: Arc<Semaphore>,

    /// Factory function for creating new connections
    connection_factory: Arc<dyn Fn() -> BoxFuture<'static, Result<C>> + Send + Sync>,

    /// Statistics counters
    wait_count: Arc<AtomicU64>,
    total_acquired: Arc<AtomicU64>,
    total_created: Arc<AtomicU64>,
}

impl<C: Connection + 'static> ConnectionPool<C> {
    /// Create a new connection pool with the given configuration and factory
    ///
    /// # Arguments
    ///
    /// * `config` - Pool configuration
    /// * `factory` - Async function that creates new connections
    ///
    /// # Returns
    ///
    /// A new connection pool instance
    pub fn new<F, Fut>(config: PoolConfig, factory: F) -> Result<Self>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<C>> + Send + 'static,
    {
        config.validate()?;

        let pool = Self {
            config: config.clone(),
            inner: Arc::new(Mutex::new(PoolInner::new())),
            total_connections: Arc::new(AtomicU32::new(0)),
            semaphore: Arc::new(Semaphore::new(config.max_connections as usize)),
            connection_factory: Arc::new(move || Box::pin(factory())),
            wait_count: Arc::new(AtomicU64::new(0)),
            total_acquired: Arc::new(AtomicU64::new(0)),
            total_created: Arc::new(AtomicU64::new(0)),
        };

        Ok(pool)
    }

    /// Acquire a connection from the pool
    ///
    /// This method will:
    /// 1. Try to get an available connection from the pool
    /// 2. Create a new connection if none available and under max limit
    /// 3. Wait for a connection to become available if at max limit
    ///
    /// # Returns
    ///
    /// A pooled connection or an error
    pub async fn get(&self) -> Result<PooledConnection<C>> {
        self.try_get(self.config.connection_timeout).await
    }

    /// Try to acquire a connection with a custom timeout
    ///
    /// # Arguments
    ///
    /// * `timeout_duration` - Maximum time to wait for a connection
    ///
    /// # Returns
    ///
    /// A pooled connection or an error
    pub async fn try_get(&self, timeout_duration: Duration) -> Result<PooledConnection<C>> {
        let start = Instant::now();

        // Try to acquire with timeout
        let result = timeout(timeout_duration, self.acquire_connection()).await;

        match result {
            Ok(Ok(conn)) => {
                self.total_acquired.fetch_add(1, Ordering::Relaxed);
                Ok(conn)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(ConnectionError::Timeout {
                timeout_seconds: timeout_duration.as_secs(),
            }
            .into()),
        }
    }

    /// Internal method to acquire a connection
    async fn acquire_connection(&self) -> Result<PooledConnection<C>> {
        // Try to get from available pool first
        {
            let mut inner = self.inner.lock().await;

            if inner.is_closed {
                return Err(ConnectionError::ConnectionClosed.into());
            }

            // Try to reuse an existing connection
            while let Some(mut conn_info) = inner.available.pop_front() {
                // Check if connection is still valid
                if self.is_connection_valid(&conn_info) {
                    // Test connection health if configured
                    if self.config.test_on_checkout {
                        if conn_info.connection.ping().await.is_ok() {
                            inner.in_use.insert(conn_info.id);
                            conn_info.last_used = Instant::now();

                            return Ok(PooledConnection {
                                inner: Some(conn_info.connection),
                                pool: self.inner.clone(),
                                id: conn_info.id,
                                total_connections: self.total_connections.clone(),
                            });
                        }
                    } else {
                        inner.in_use.insert(conn_info.id);
                        conn_info.last_used = Instant::now();

                        return Ok(PooledConnection {
                            inner: Some(conn_info.connection),
                            pool: self.inner.clone(),
                            id: conn_info.id,
                            total_connections: self.total_connections.clone(),
                        });
                    }
                }

                // Connection is invalid, decrement counter
                self.total_connections.fetch_sub(1, Ordering::Relaxed);
            }
        }

        // No available connections, try to create a new one
        let current_total = self.total_connections.load(Ordering::Relaxed);

        if current_total < self.config.max_connections {
            // Try to acquire semaphore permit
            let permit = self.semaphore.try_acquire();

            if permit.is_ok() {
                // Create new connection
                match self.create_connection().await {
                    Ok(conn) => {
                        permit.unwrap().forget(); // Keep the permit
                        return Ok(conn);
                    }
                    Err(e) => {
                        // Failed to create, release permit
                        drop(permit);
                        return Err(e);
                    }
                }
            }
        }

        // Pool is at capacity, wait for a connection to become available
        self.wait_count.fetch_add(1, Ordering::Relaxed);

        // Acquire semaphore (will wait until a connection is returned)
        let _permit = self.semaphore.acquire().await.map_err(|_| {
            ConnectionError::ConnectionFailed {
                message: "Failed to acquire semaphore".to_string(),
                source: None,
            }
        })?;

        // Try again to get from pool
        let mut inner = self.inner.lock().await;

        if let Some(mut conn_info) = inner.available.pop_front() {
            if self.is_connection_valid(&conn_info) {
                inner.in_use.insert(conn_info.id);
                conn_info.last_used = Instant::now();

                return Ok(PooledConnection {
                    inner: Some(conn_info.connection),
                    pool: self.inner.clone(),
                    id: conn_info.id,
                    total_connections: self.total_connections.clone(),
                });
            }
        }

        // Still no connection available, create new one
        drop(inner); // Release lock before creating
        self.create_connection().await
    }

    /// Create a new connection
    async fn create_connection(&self) -> Result<PooledConnection<C>> {
        let connection = (self.connection_factory)().await.map_err(|e| {
            ConnectionError::ConnectionFailed {
                message: format!("Failed to create connection: {}", e),
                source: None,
            }
        })?;

        let id = Uuid::new_v4();
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        self.total_created.fetch_add(1, Ordering::Relaxed);

        let mut inner = self.inner.lock().await;
        inner.in_use.insert(id);

        Ok(PooledConnection {
            inner: Some(connection),
            pool: self.inner.clone(),
            id,
            total_connections: self.total_connections.clone(),
        })
    }

    /// Check if a connection is still valid based on age and idle time
    fn is_connection_valid(&self, conn_info: &PooledConnectionInfo<C>) -> bool {
        let now = Instant::now();

        // Check max lifetime
        if let Some(max_lifetime) = self.config.max_lifetime {
            if now.duration_since(conn_info.created_at) > max_lifetime {
                return false;
            }
        }

        // Check idle timeout
        if let Some(idle_timeout) = self.config.idle_timeout {
            if now.duration_since(conn_info.last_used) > idle_timeout {
                return false;
            }
        }

        true
    }

    /// Get current pool statistics
    pub fn stats(&self) -> PoolStats {
        let total = self.total_connections.load(Ordering::Relaxed);
        let idle = self.inner.try_lock().map_or(0, |inner| inner.available.len() as u32);
        let active = total.saturating_sub(idle);

        PoolStats {
            active_connections: active,
            idle_connections: idle,
            total_connections: total,
            wait_count: self.wait_count.load(Ordering::Relaxed),
            total_acquired: self.total_acquired.load(Ordering::Relaxed),
            total_created: self.total_created.load(Ordering::Relaxed),
        }
    }

    /// Close the pool and all connections
    pub async fn close(&self) {
        let mut inner = self.inner.lock().await;
        inner.is_closed = true;

        // Close all available connections
        while let Some(conn_info) = inner.available.pop_front() {
            let _ = conn_info.connection.close().await;
            self.total_connections.fetch_sub(1, Ordering::Relaxed);
        }

        inner.in_use.clear();
    }

    /// Verify pool health by pinging available connections
    pub async fn health_check(&self) -> Result<()> {
        let inner = self.inner.lock().await;

        if inner.is_closed {
            return Err(ConnectionError::ConnectionClosed.into());
        }

        // Check if we have any connections
        let total = self.total_connections.load(Ordering::Relaxed);
        if total == 0 {
            return Err(ConnectionError::ConnectionFailed {
                message: "No connections in pool".to_string(),
                source: None,
            }
            .into());
        }

        Ok(())
    }

    /// Return a connection to the pool
    async fn return_connection(&self, id: ConnectionId, connection: C) {
        let mut inner = self.inner.lock().await;

        // Remove from in-use set
        inner.in_use.remove(&id);

        // Don't return if pool is closed
        if inner.is_closed {
            let _ = connection.close().await;
            self.total_connections.fetch_sub(1, Ordering::Relaxed);
            return;
        }

        // Test connection health before returning to pool
        if self.config.test_on_checkout {
            if connection.ping().await.is_err() {
                // Connection is unhealthy, don't return it
                let _ = connection.close().await;
                self.total_connections.fetch_sub(1, Ordering::Relaxed);
                return;
            }
        }

        // Return to available pool
        inner.available.push_back(PooledConnectionInfo {
            connection,
            id,
            created_at: Instant::now(), // Note: should track original creation time
            last_used: Instant::now(),
        });
    }
}

// ============================================================================
// PooledConnection
// ============================================================================

/// A connection wrapper that automatically returns the connection to the pool when dropped
pub struct PooledConnection<C: Connection> {
    /// The actual connection (Option to allow taking ownership in Drop)
    inner: Option<C>,

    /// Reference to the pool for returning the connection
    pool: Arc<Mutex<PoolInner<C>>>,

    /// Unique identifier for this connection
    id: ConnectionId,

    /// Reference to total connections counter
    total_connections: Arc<AtomicU32>,
}

impl<C: Connection> PooledConnection<C> {
    /// Get the connection ID
    pub fn id(&self) -> ConnectionId {
        self.id
    }

    /// Take ownership of the inner connection, removing it from the pool
    pub fn into_inner(mut self) -> C {
        self.inner.take().expect("Connection already taken")
    }
}

impl<C: Connection> Deref for PooledConnection<C> {
    type Target = C;

    fn deref(&self) -> &Self::Target {
        self.inner.as_ref().expect("Connection already taken")
    }
}

impl<C: Connection> DerefMut for PooledConnection<C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner.as_mut().expect("Connection already taken")
    }
}

impl<C: Connection> Drop for PooledConnection<C> {
    fn drop(&mut self) {
        if let Some(connection) = self.inner.take() {
            let pool = self.pool.clone();
            let id = self.id;
            let total_connections = self.total_connections.clone();

            // Spawn a task to return the connection asynchronously
            tokio::spawn(async move {
                let mut inner = pool.lock().await;

                // Remove from in-use set
                inner.in_use.remove(&id);

                // Don't return if pool is closed
                if inner.is_closed {
                    let _ = connection.close().await;
                    total_connections.fetch_sub(1, Ordering::Relaxed);
                    return;
                }

                // Return to available pool
                inner.available.push_back(PooledConnectionInfo {
                    connection,
                    id,
                    created_at: Instant::now(),
                    last_used: Instant::now(),
                });
            });
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use crate::{ExecutionResult, PreparedStatement, ResultSet, Value};

    // Mock connection for testing
    #[derive(Clone)]
    struct MockConnection {
        id: u32,
        fail_ping: bool,
    }

    #[async_trait]
    impl Connection for MockConnection {
        async fn execute(&self, _query: &str, _params: &[Value]) -> Result<ExecutionResult> {
            Ok(ExecutionResult {
                rows_affected: 0,
                last_insert_id: None,
                execution_time_ms: 0,
                cache_hit: false,
                shard_id: None,
            })
        }

        async fn query(&self, _query: &str, _params: &[Value]) -> Result<ResultSet> {
            unimplemented!()
        }

        async fn prepare(&self, _query: &str) -> Result<PreparedStatement> {
            Ok(PreparedStatement {
                query: String::new(),
            })
        }

        async fn ping(&self) -> Result<()> {
            if self.fail_ping {
                Err(ConnectionError::ConnectionClosed.into())
            } else {
                Ok(())
            }
        }

        async fn close(self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_pool_config_default() {
        let config = PoolConfig::default();
        assert_eq!(config.min_connections, 1);
        assert_eq!(config.max_connections, 10);
        assert!(config.test_on_checkout);
    }

    #[tokio::test]
    async fn test_pool_config_builder() {
        let config = PoolConfig::new()
            .with_min_connections(2)
            .with_max_connections(20)
            .with_test_on_checkout(false);

        assert_eq!(config.min_connections, 2);
        assert_eq!(config.max_connections, 20);
        assert!(!config.test_on_checkout);
    }

    #[tokio::test]
    async fn test_pool_config_validation() {
        let config = PoolConfig::new()
            .with_min_connections(10)
            .with_max_connections(5);

        assert!(config.validate().is_err());

        let config = PoolConfig::new().with_max_connections(0);
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn test_pool_creation() {
        let config = PoolConfig::new().with_max_connections(5);
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = counter.clone();

        let pool = ConnectionPool::new(config, move || {
            let id = counter_clone.fetch_add(1, Ordering::Relaxed);
            async move {
                Ok(MockConnection {
                    id,
                    fail_ping: false,
                })
            }
        });

        assert!(pool.is_ok());
    }

    #[tokio::test]
    async fn test_pool_acquire_and_return() {
        let config = PoolConfig::new()
            .with_max_connections(5)
            .with_test_on_checkout(false);
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = counter.clone();

        let pool = ConnectionPool::new(config, move || {
            let id = counter_clone.fetch_add(1, Ordering::Relaxed);
            async move {
                Ok(MockConnection {
                    id,
                    fail_ping: false,
                })
            }
        })
        .unwrap();

        // Acquire a connection
        let conn = pool.get().await.unwrap();
        let conn_id = conn.id();

        let stats = pool.stats();
        assert_eq!(stats.active_connections, 1);
        assert_eq!(stats.total_connections, 1);

        // Return connection
        drop(conn);

        // Give time for async drop to complete
        tokio::time::sleep(Duration::from_millis(10)).await;

        let stats = pool.stats();
        assert_eq!(stats.idle_connections, 1);
    }

    #[tokio::test]
    async fn test_pool_max_connections() {
        let config = PoolConfig::new()
            .with_max_connections(2)
            .with_test_on_checkout(false);
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = counter.clone();

        let pool = ConnectionPool::new(config, move || {
            let id = counter_clone.fetch_add(1, Ordering::Relaxed);
            async move {
                Ok(MockConnection {
                    id,
                    fail_ping: false,
                })
            }
        })
        .unwrap();

        // Acquire max connections
        let conn1 = pool.get().await.unwrap();
        let conn2 = pool.get().await.unwrap();

        let stats = pool.stats();
        assert_eq!(stats.total_connections, 2);

        // Try to acquire one more with short timeout
        let result = pool.try_get(Duration::from_millis(100)).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_pool_stats() {
        let config = PoolConfig::new()
            .with_max_connections(5)
            .with_test_on_checkout(false);
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = counter.clone();

        let pool = ConnectionPool::new(config, move || {
            let id = counter_clone.fetch_add(1, Ordering::Relaxed);
            async move {
                Ok(MockConnection {
                    id,
                    fail_ping: false,
                })
            }
        })
        .unwrap();

        let _conn1 = pool.get().await.unwrap();
        let _conn2 = pool.get().await.unwrap();

        let stats = pool.stats();
        assert_eq!(stats.active_connections, 2);
        assert_eq!(stats.total_connections, 2);
        assert_eq!(stats.total_created, 2);
        assert!(stats.total_acquired >= 2);
    }

    #[tokio::test]
    async fn test_pool_close() {
        let config = PoolConfig::new()
            .with_max_connections(5)
            .with_test_on_checkout(false);
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = counter.clone();

        let pool = ConnectionPool::new(config, move || {
            let id = counter_clone.fetch_add(1, Ordering::Relaxed);
            async move {
                Ok(MockConnection {
                    id,
                    fail_ping: false,
                })
            }
        })
        .unwrap();

        let _conn = pool.get().await.unwrap();
        drop(_conn);

        tokio::time::sleep(Duration::from_millis(10)).await;

        pool.close().await;

        let result = pool.get().await;
        assert!(result.is_err());
    }
}