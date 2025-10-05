//! Database abstraction layer providing unified interfaces for database operations.
//!
//! This module provides the core abstraction layer that enables database-agnostic
//! operations across different database backends (PostgreSQL, MySQL, SQLite, etc.).
//!
//! # Overview
//!
//! The abstraction layer consists of four main components:
//!
//! ## Connection Management
//!
//! The [`connection`] module provides connection pooling and lifecycle management
//! through [`ConnectionPool`] and [`PooledConnection`]. Connection pools automatically
//! manage connection creation, reuse, and cleanup, ensuring efficient resource utilization.
//!
//! ```rust,ignore
//! use dabstract_core::abstraction::{ConnectionPool, PoolConfig};
//!
//! let config = PoolConfig::default()
//!     .with_max_connections(10)
//!     .with_min_connections(2);
//!
//! let pool = ConnectionPool::new(config, connection_factory);
//! let conn = pool.get().await?;
//! ```
//!
//! ## Transaction Management
//!
//! The [`transaction`] module provides ACID-compliant transaction management through
//! [`TransactionManager`]. It supports savepoints, isolation levels, and automatic
//! rollback on drop to prevent accidental data loss.
//!
//! ```rust,ignore
//! use dabstract_core::abstraction::{TransactionManager, TransactionOptions};
//! use dabstract_core::IsolationLevel;
//!
//! let options = TransactionOptions {
//!     isolation_level: IsolationLevel::RepeatableRead,
//!     read_only: false,
//!     timeout: None,
//! };
//!
//! let mut tx = TransactionManager::begin(connection, options).await?;
//! tx.execute("INSERT INTO users (name) VALUES ($1)", &[Value::String("Alice".into())]).await?;
//! tx.commit().await?;
//! ```
//!
//! ## Query Building
//!
//! The [`query_builder`] module provides type-safe, fluent query construction through
//! [`SelectBuilder`], [`InsertBuilder`], [`UpdateBuilder`], and [`DeleteBuilder`].
//! Query builders prevent SQL injection and provide compile-time safety.
//!
//! ```rust,ignore
//! use dabstract_core::abstraction::SelectBuilder;
//! use dabstract_core::Value;
//!
//! let (sql, params) = SelectBuilder::select(&["id", "name", "email"])
//!     .from("users")
//!     .where_clause("age > $1", &[Value::I32(18)])
//!     .order_by("name", OrderDirection::Asc)
//!     .limit(10)
//!     .build()?;
//! ```
//!
//! ## Result Set Handling
//!
//! The [`result_set`] module provides unified result handling through [`ResultSet`]
//! and [`Row`]. Results can be iterated, accessed by index or column name, and
//! deserialized to Rust types using serde.
//!
//! ```rust,ignore
//! use dabstract_core::abstraction::ResultSet;
//!
//! let result_set = connection.query("SELECT * FROM users", &[]).await?;
//!
//! for row in result_set.iter() {
//!     let id: i64 = row.get("id")?;
//!     let name: String = row.get("name")?;
//!     println!("User {}: {}", id, name);
//! }
//! ```
//!
//! # Architecture
//!
//! The abstraction layer sits between the high-level [`Database`](crate::Database) trait
//! and the low-level database adapters. It provides:
//!
//! - **Connection pooling**: Efficient connection reuse and lifecycle management
//! - **Transaction safety**: ACID guarantees with automatic rollback
//! - **Query safety**: SQL injection prevention through parameterized queries
//! - **Type safety**: Compile-time type checking for query parameters and results
//! - **Database agnostic**: Unified API across different database backends
//!
//! # Integration
//!
//! These components work together to provide a complete database abstraction:
//!
//! 1. **ConnectionPool** manages a pool of database connections
//! 2. **PooledConnection** provides access to individual connections
//! 3. **TransactionManager** wraps connections to provide transactional semantics
//! 4. **QueryBuilder** constructs safe, parameterized SQL queries
//! 5. **ResultSet** provides unified access to query results
//!
//! Database adapters (PostgreSQL, MySQL, SQLite) implement the core traits and
//! use these abstractions to provide consistent behavior across different backends.
//!
//! # Examples
//!
//! ## Complete workflow
//!
//! ```rust,ignore
//! use dabstract_core::{ConnectionConfig, DatabaseType};
//! use dabstract_core::abstraction::{ConnectionPool, PoolConfig, SelectBuilder};
//!
//! // Configure connection pool
//! let pool_config = PoolConfig::default()
//!     .with_max_connections(20)
//!     .with_connection_timeout(Duration::from_secs(30));
//!
//! // Create connection pool
//! let pool = ConnectionPool::new(pool_config, || {
//!     Box::pin(async {
//!         // Create database connection
//!         create_connection().await
//!     })
//! });
//!
//! // Acquire connection from pool
//! let conn = pool.get().await?;
//!
//! // Build and execute query
//! let (sql, params) = SelectBuilder::select(&["*"])
//!     .from("users")
//!     .where_clause("active = $1", &[Value::Bool(true)])
//!     .build()?;
//!
//! let results = conn.query(&sql, &params).await?;
//!
//! // Process results
//! for row in results.iter() {
//!     let name: String = row.get("name")?;
//!     println!("Active user: {}", name);
//! }
//! ```

// Module declarations
pub mod connection;
pub mod query_builder;
pub mod result_set;
pub mod transaction;

// Re-export main types for convenient access
pub use connection::{ConnectionPool, PoolConfig, PooledConnection};
pub use query_builder::{DeleteBuilder, InsertBuilder, QueryBuilder, SelectBuilder, UpdateBuilder};
pub use result_set::{ResultSet, Row, RowIterator};
pub use transaction::{TransactionManager, TransactionOptions};
