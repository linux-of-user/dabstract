//! Transaction management with ACID guarantees
//!
//! This module provides transaction lifecycle management including commit, rollback,
//! savepoints, and isolation level control across different database systems.

use std::time::{Duration, Instant};
use async_trait::async_trait;

use crate::{
    Connection, DatabaseType, ExecutionResult, IsolationLevel, Result, Value,
    error::{DatabaseError, TransactionError},
};

// ============================================================================
// TransactionOptions
// ============================================================================

/// Configuration options for database transactions
#[derive(Debug, Clone)]
pub struct TransactionOptions {
    /// Transaction isolation level
    pub isolation_level: IsolationLevel,
    
    /// Whether the transaction is read-only
    pub read_only: bool,
    
    /// Optional timeout for the transaction
    pub timeout: Option<Duration>,
}

impl Default for TransactionOptions {
    fn default() -> Self {
        Self {
            isolation_level: IsolationLevel::ReadCommitted,
            read_only: false,
            timeout: None,
        }
    }
}

impl TransactionOptions {
    /// Create a new TransactionOptions with default values
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Set the isolation level
    pub fn with_isolation_level(mut self, level: IsolationLevel) -> Self {
        self.isolation_level = level;
        self
    }
    
    /// Set read-only mode
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }
    
    /// Set transaction timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

// ============================================================================
// TransactionState
// ============================================================================

/// Internal state tracking for transactions
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransactionState {
    /// Transaction is active and can accept operations
    Active,
    
    /// Transaction has been committed
    Committed,
    
    /// Transaction has been rolled back
    RolledBack,
    
    /// Transaction failed with an error
    Failed(String),
}

// ============================================================================
// TransactionManager
// ============================================================================

/// Manages the lifecycle of a database transaction
///
/// This struct provides ACID guarantees and manages transaction state,
/// savepoints, and timeout tracking.
pub struct TransactionManager<C: Connection> {
    /// The underlying database connection
    connection: C,
    
    /// Current transaction state
    state: TransactionState,
    
    /// Stack of savepoint names
    savepoints: Vec<String>,
    
    /// Transaction configuration options
    options: TransactionOptions,
    
    /// Transaction start time for timeout tracking
    started_at: Instant,
    
    /// Database type for dialect-specific SQL generation
    db_type: DatabaseType,
}

impl<C: Connection> TransactionManager<C> {
    /// Begin a new transaction
    ///
    /// # Arguments
    ///
    /// * `connection` - Database connection to use for the transaction
    /// * `options` - Transaction configuration options
    /// * `db_type` - Database type for generating dialect-specific SQL
    ///
    /// # Returns
    ///
    /// A new TransactionManager instance or an error
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let options = TransactionOptions::default();
    /// let tx = TransactionManager::begin(connection, options, DatabaseType::PostgreSQL).await?;
    /// ```
    pub async fn begin(
        connection: C,
        options: TransactionOptions,
        db_type: DatabaseType,
    ) -> Result<Self> {
        let mut manager = Self {
            connection,
            state: TransactionState::Active,
            savepoints: Vec::new(),
            options: options.clone(),
            started_at: Instant::now(),
            db_type,
        };
        
        // Generate and execute BEGIN statement
        let begin_sql = begin_sql(db_type, &options)?;
        manager.connection.execute(&begin_sql, &[]).await?;
        
        // Set isolation level if not default
        if options.isolation_level != IsolationLevel::ReadCommitted {
            let isolation_sql = isolation_level_sql(db_type, options.isolation_level)?;
            manager.connection.execute(&isolation_sql, &[]).await?;
        }
        
        // Set read-only mode if requested
        if options.read_only {
            let readonly_sql = match db_type {
                DatabaseType::PostgreSQL => "SET TRANSACTION READ ONLY",
                DatabaseType::MySQL => "SET TRANSACTION READ ONLY",
                DatabaseType::SQLite => {
                    // SQLite doesn't have explicit read-only transaction mode
                    // Read-only is enforced at connection level
                    ""
                }
                _ => "SET TRANSACTION READ ONLY",
            };
            
            if !readonly_sql.is_empty() {
                manager.connection.execute(readonly_sql, &[]).await?;
            }
        }
        
        Ok(manager)
    }
    
    /// Check if the transaction is still active
    pub fn is_active(&self) -> bool {
        self.state == TransactionState::Active
    }
    
    /// Get the elapsed time since transaction started
    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }
    
    /// Check if the transaction has exceeded its timeout
    ///
    /// # Returns
    ///
    /// Ok if within timeout, TransactionTimeout error if exceeded
    pub async fn check_timeout(&self) -> Result<()> {
        if let Some(timeout) = self.options.timeout {
            if self.elapsed() > timeout {
                return Err(DatabaseError::Transaction(
                    TransactionError::TransactionTimeout,
                ));
            }
        }
        Ok(())
    }
    
    /// Execute a query within this transaction
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    /// * `params` - Query parameters
    ///
    /// # Returns
    ///
    /// Execution result or an error
    pub async fn execute(&self, query: &str, params: &[Value]) -> Result<ExecutionResult> {
        self.check_active()?;
        self.check_timeout().await?;
        self.connection.execute(query, params).await
    }
    
    /// Execute a query and return results within this transaction
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    /// * `params` - Query parameters
    ///
    /// # Returns
    ///
    /// Result set or an error
    pub async fn query(
        &self,
        query: &str,
        params: &[Value],
    ) -> Result<crate::ResultSet> {
        self.check_active()?;
        self.check_timeout().await?;
        self.connection.query(query, params).await
    }
    
    /// Check that the transaction is in an active state
    fn check_active(&self) -> Result<()> {
        match &self.state {
            TransactionState::Active => Ok(()),
            TransactionState::Committed => {
                Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted))
            }
            TransactionState::RolledBack => {
                Err(DatabaseError::Transaction(TransactionError::AlreadyRolledBack))
            }
            TransactionState::Failed(msg) => {
                Err(DatabaseError::Internal(format!("Transaction failed: {}", msg)))
            }
        }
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
            return Err(DatabaseError::Configuration(
                format!("Invalid savepoint name '{}': must contain only alphanumeric characters and underscores", name),
            ));
        }
        
        // Check length (reasonable limit)
        if name.len() > 64 {
            return Err(DatabaseError::Configuration(
                "Savepoint name too long (max 64 characters)".to_string(),
            ));
        }
        
        Ok(())
    }
}

#[async_trait]
impl<C: Connection> crate::Transaction for TransactionManager<C> {
    /// Commit the transaction
    ///
    /// This finalizes all changes made within the transaction and makes them permanent.
    async fn commit(mut self) -> Result<()> {
        self.check_active()?;
        self.check_timeout().await?;
        
        // Execute COMMIT
        self.connection.execute("COMMIT", &[]).await?;
        
        // Update state
        self.state = TransactionState::Committed;
        
        Ok(())
    }
    
    /// Rollback the transaction
    ///
    /// This discards all changes made within the transaction.
    async fn rollback(mut self) -> Result<()> {
        // Allow rollback even if already rolled back (idempotent)
        if self.state == TransactionState::RolledBack {
            return Ok(());
        }
        
        // Check if committed (cannot rollback after commit)
        if self.state == TransactionState::Committed {
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }
        
        // Execute ROLLBACK
        self.connection.execute("ROLLBACK", &[]).await?;
        
        // Update state
        self.state = TransactionState::RolledBack;
        self.savepoints.clear();
        
        Ok(())
    }
    
    /// Create a savepoint within the transaction
    ///
    /// Savepoints allow partial rollback of a transaction.
    ///
    /// # Arguments
    ///
    /// * `name` - Name for the savepoint (must be alphanumeric)
    async fn savepoint(&mut self, name: &str) -> Result<()> {
        self.check_active()?;
        self.check_timeout().await?;
        
        // Validate savepoint name
        Self::validate_savepoint_name(name)?;
        
        // Check if database supports savepoints
        match self.db_type {
            DatabaseType::PostgreSQL | DatabaseType::MySQL | DatabaseType::SQLite => {
                // These databases support savepoints
            }
            _ => {
                return Err(DatabaseError::Unsupported(
                    format!("Savepoints not supported for {:?}", self.db_type),
                ));
            }
        }
        
        // Execute SAVEPOINT command
        let savepoint_sql = format!("SAVEPOINT {}", name);
        self.connection.execute(&savepoint_sql, &[]).await?;
        
        // Add to savepoint stack
        self.savepoints.push(name.to_string());
        
        Ok(())
    }
    
    /// Rollback to a specific savepoint
    ///
    /// This discards changes made after the savepoint was created.
    ///
    /// # Arguments
    ///
    /// * `name` - Name of the savepoint to rollback to
    async fn rollback_to(&mut self, name: &str) -> Result<()> {
        self.check_active()?;
        self.check_timeout().await?;
        
        // Find the savepoint in the stack
        let position = self.savepoints.iter().position(|sp| sp == name);
        
        match position {
            Some(pos) => {
                // Execute ROLLBACK TO SAVEPOINT command
                let rollback_sql = format!("ROLLBACK TO SAVEPOINT {}", name);
                self.connection.execute(&rollback_sql, &[]).await?;
                
                // Remove savepoints after this one from the stack
                self.savepoints.truncate(pos + 1);
                
                Ok(())
            }
            None => {
                Err(DatabaseError::Transaction(
                    TransactionError::SavepointNotFound(name.to_string()),
                ))
            }
        }
    }
    
    /// Set the transaction isolation level
    ///
    /// Note: Some databases may not allow changing isolation level after
    /// the transaction has started.
    ///
    /// # Arguments
    ///
    /// * `level` - Desired isolation level
    async fn set_isolation_level(&mut self, level: IsolationLevel) -> Result<()> {
        self.check_active()?;
        self.check_timeout().await?;
        
        // Generate isolation level SQL
        let isolation_sql = isolation_level_sql(self.db_type, level)?;
        
        // Execute the command
        self.connection.execute(&isolation_sql, &[]).await?;
        
        // Update options
        self.options.isolation_level = level;
        
        Ok(())
    }
}

impl<C: Connection> Drop for TransactionManager<C> {
    fn drop(&mut self) {
        // If transaction is still active when dropped, log a warning
        if self.state == TransactionState::Active {
            eprintln!(
                "WARNING: Transaction dropped without explicit commit or rollback. \
                 This may indicate a logic error. Transaction will be rolled back."
            );
            
            // Note: We cannot perform async operations in Drop, so we cannot
            // actually rollback here. The database will automatically rollback
            // when the connection is closed or returned to the pool.
            // This is a safety feature of most databases.
            
            // Mark state as rolled back for consistency
            self.state = TransactionState::RolledBack;
        }
    }
}

// ============================================================================
// Database-Specific SQL Generation
// ============================================================================

/// Generate BEGIN statement for the specified database type
fn begin_sql(db_type: DatabaseType, options: &TransactionOptions) -> Result<String> {
    let sql = match db_type {
        DatabaseType::PostgreSQL => {
            // PostgreSQL uses BEGIN
            "BEGIN".to_string()
        }
        DatabaseType::MySQL => {
            // MySQL uses START TRANSACTION
            if options.read_only {
                "START TRANSACTION READ ONLY".to_string()
            } else {
                "START TRANSACTION".to_string()
            }
        }
        DatabaseType::SQLite => {
            // SQLite supports different transaction types
            match options.isolation_level {
                IsolationLevel::ReadUncommitted => "BEGIN DEFERRED TRANSACTION".to_string(),
                IsolationLevel::ReadCommitted => "BEGIN DEFERRED TRANSACTION".to_string(),
                IsolationLevel::RepeatableRead => "BEGIN IMMEDIATE TRANSACTION".to_string(),
                IsolationLevel::Serializable => "BEGIN EXCLUSIVE TRANSACTION".to_string(),
            }
        }
        DatabaseType::MSSQL => {
            "BEGIN TRANSACTION".to_string()
        }
        DatabaseType::Oracle => {
            // Oracle doesn't have explicit BEGIN, transactions start implicitly
            // We return empty string and handle it in the caller
            String::new()
        }
        _ => {
            return Err(DatabaseError::Unsupported(
                format!("Transactions not yet supported for {:?}", db_type),
            ));
        }
    };
    
    Ok(sql)
}

/// Generate SET TRANSACTION ISOLATION LEVEL statement
fn isolation_level_sql(db_type: DatabaseType, level: IsolationLevel) -> Result<String> {
    let level_str = match db_type {
        DatabaseType::PostgreSQL => match level {
            IsolationLevel::ReadUncommitted => "READ UNCOMMITTED",
            IsolationLevel::ReadCommitted => "READ COMMITTED",
            IsolationLevel::RepeatableRead => "REPEATABLE READ",
            IsolationLevel::Serializable => "SERIALIZABLE",
        },
        DatabaseType::MySQL => match level {
            IsolationLevel::ReadUncommitted => "READ UNCOMMITTED",
            IsolationLevel::ReadCommitted => "READ COMMITTED",
            IsolationLevel::RepeatableRead => "REPEATABLE READ",
            IsolationLevel::Serializable => "SERIALIZABLE",
        },
        DatabaseType::SQLite => {
            // SQLite doesn't support SET TRANSACTION ISOLATION LEVEL
            // Isolation is controlled via BEGIN statement type
            return Err(DatabaseError::Unsupported(
                "SQLite isolation level must be set via BEGIN statement".to_string(),
            ));
        }
        DatabaseType::MSSQL => match level {
            IsolationLevel::ReadUncommitted => "READ UNCOMMITTED",
            IsolationLevel::ReadCommitted => "READ COMMITTED",
            IsolationLevel::RepeatableRead => "REPEATABLE READ",
            IsolationLevel::Serializable => "SERIALIZABLE",
        },
        DatabaseType::Oracle => match level {
            IsolationLevel::ReadCommitted => "READ COMMITTED",
            IsolationLevel::Serializable => "SERIALIZABLE",
            _ => {
                return Err(DatabaseError::Transaction(
                    TransactionError::IsolationLevelNotSupported(level),
                ));
            }
        },
        _ => {
            return Err(DatabaseError::Unsupported(
                format!("Isolation level setting not supported for {:?}", db_type),
            ));
        }
    };
    
    let sql = match db_type {
        DatabaseType::PostgreSQL => {
            format!("SET TRANSACTION ISOLATION LEVEL {}", level_str)
        }
        DatabaseType::MySQL => {
            format!("SET TRANSACTION ISOLATION LEVEL {}", level_str)
        }
        DatabaseType::MSSQL => {
            format!("SET TRANSACTION ISOLATION LEVEL {}", level_str)
        }
        DatabaseType::Oracle => {
            format!("SET TRANSACTION ISOLATION LEVEL {}", level_str)
        }
        _ => {
            return Err(DatabaseError::Unsupported(
                format!("Isolation level not supported for {:?}", db_type),
            ));
        }
    };
    
    Ok(sql)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transaction_options_default() {
        let options = TransactionOptions::default();
        assert_eq!(options.isolation_level, IsolationLevel::ReadCommitted);
        assert!(!options.read_only);
        assert!(options.timeout.is_none());
    }

    #[test]
    fn test_transaction_options_builder() {
        let options = TransactionOptions::new()
            .with_isolation_level(IsolationLevel::Serializable)
            .with_read_only(true)
            .with_timeout(Duration::from_secs(30));
        
        assert_eq!(options.isolation_level, IsolationLevel::Serializable);
        assert!(options.read_only);
        assert_eq!(options.timeout, Some(Duration::from_secs(30)));
    }

    #[test]
    fn test_transaction_state() {
        let state = TransactionState::Active;
        assert_eq!(state, TransactionState::Active);
        
        let state = TransactionState::Committed;
        assert_eq!(state, TransactionState::Committed);
        
        let state = TransactionState::Failed("error".to_string());
        assert_eq!(state, TransactionState::Failed("error".to_string()));
    }

    #[test]
    fn test_validate_savepoint_name() {
        // Valid names
        assert!(TransactionManager::<MockConnection>::validate_savepoint_name("sp1").is_ok());
        assert!(TransactionManager::<MockConnection>::validate_savepoint_name("savepoint_1").is_ok());
        assert!(TransactionManager::<MockConnection>::validate_savepoint_name("SP_TEST_123").is_ok());
        
        // Invalid names
        assert!(TransactionManager::<MockConnection>::validate_savepoint_name("").is_err());
        assert!(TransactionManager::<MockConnection>::validate_savepoint_name("sp-1").is_err());
        assert!(TransactionManager::<MockConnection>::validate_savepoint_name("sp 1").is_err());
        assert!(TransactionManager::<MockConnection>::validate_savepoint_name("sp;DROP TABLE").is_err());
        
        // Too long
        let long_name = "a".repeat(65);
        assert!(TransactionManager::<MockConnection>::validate_savepoint_name(&long_name).is_err());
    }

    #[test]
    fn test_begin_sql_postgres() {
        let options = TransactionOptions::default();
        let sql = begin_sql(DatabaseType::PostgreSQL, &options).unwrap();
        assert_eq!(sql, "BEGIN");
    }

    #[test]
    fn test_begin_sql_mysql() {
        let options = TransactionOptions::default();
        let sql = begin_sql(DatabaseType::MySQL, &options).unwrap();
        assert_eq!(sql, "START TRANSACTION");
        
        let options = TransactionOptions::default().with_read_only(true);
        let sql = begin_sql(DatabaseType::MySQL, &options).unwrap();
        assert_eq!(sql, "START TRANSACTION READ ONLY");
    }

    #[test]
    fn test_begin_sql_sqlite() {
        let options = TransactionOptions::default();
        let sql = begin_sql(DatabaseType::SQLite, &options).unwrap();
        assert_eq!(sql, "BEGIN DEFERRED TRANSACTION");
        
        let options = TransactionOptions::default()
            .with_isolation_level(IsolationLevel::Serializable);
        let sql = begin_sql(DatabaseType::SQLite, &options).unwrap();
        assert_eq!(sql, "BEGIN EXCLUSIVE TRANSACTION");
    }

    #[test]
    fn test_isolation_level_sql_postgres() {
        let sql = isolation_level_sql(DatabaseType::PostgreSQL, IsolationLevel::ReadCommitted).unwrap();
        assert_eq!(sql, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
        
        let sql = isolation_level_sql(DatabaseType::PostgreSQL, IsolationLevel::Serializable).unwrap();
        assert_eq!(sql, "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE");
    }

    #[test]
    fn test_isolation_level_sql_mysql() {
        let sql = isolation_level_sql(DatabaseType::MySQL, IsolationLevel::RepeatableRead).unwrap();
        assert_eq!(sql, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
    }

    #[test]
    fn test_isolation_level_sql_sqlite_unsupported() {
        let result = isolation_level_sql(DatabaseType::SQLite, IsolationLevel::ReadCommitted);
        assert!(result.is_err());
    }

    #[test]
    fn test_isolation_level_sql_oracle_limited() {
        // Oracle only supports READ COMMITTED and SERIALIZABLE
        let sql = isolation_level_sql(DatabaseType::Oracle, IsolationLevel::ReadCommitted).unwrap();
        assert_eq!(sql, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
        
        let result = isolation_level_sql(DatabaseType::Oracle, IsolationLevel::ReadUncommitted);
        assert!(result.is_err());
    }

    // Mock connection for testing
    struct MockConnection;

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

        async fn query(&self, _query: &str, _params: &[Value]) -> Result<crate::ResultSet> {
            unimplemented!()
        }

        async fn prepare(&self, _query: &str) -> Result<crate::PreparedStatement> {
            unimplemented!()
        }

        async fn ping(&self) -> Result<()> {
            Ok(())
        }

        async fn close(self) -> Result<()> {
            Ok(())
        }
    }
}