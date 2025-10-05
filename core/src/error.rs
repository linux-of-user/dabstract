//! Error types for the database abstraction layer
//!
//! This module provides comprehensive error handling with detailed error types
//! for different failure scenarios including connection errors, query errors,
//! and transaction errors.

use thiserror::Error;

// ============================================================================
// Result Type Aliases
// ============================================================================

/// Main result type for database operations
pub type Result<T> = std::result::Result<T, DatabaseError>;

/// Result type for connection operations
pub type ConnectionResult<T> = std::result::Result<T, ConnectionError>;

/// Result type for query operations
pub type QueryResult<T> = std::result::Result<T, QueryError>;

/// Result type for transaction operations
pub type TransactionResult<T> = std::result::Result<T, TransactionError>;

// ============================================================================
// Main Error Enum
// ============================================================================

/// Main error type for database operations
#[derive(Error, Debug)]
pub enum DatabaseError {
    /// Connection-related errors
    #[error("Connection error: {0}")]
    Connection(#[from] ConnectionError),

    /// Query execution errors
    #[error("Query error: {0}")]
    Query(#[from] QueryError),

    /// Transaction-related errors
    #[error("Transaction error: {0}")]
    Transaction(#[from] TransactionError),

    /// Configuration validation errors
    #[error("Configuration error: {0}")]
    Configuration(String),

    /// Operations not supported by the database
    #[error("Unsupported operation: {0}")]
    Unsupported(String),

    /// Data serialization/deserialization errors
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// Internal library errors
    #[error("Internal error: {0}")]
    Internal(String),
}

// ============================================================================
// Connection Error Enum
// ============================================================================

/// Errors related to database connections
#[derive(Error, Debug)]
pub enum ConnectionError {
    /// Failed to establish connection
    #[error("Failed to connect: {message}")]
    ConnectionFailed {
        /// Error message
        message: String,
        /// Optional underlying error source
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    /// Authentication failed
    #[error("Authentication failed: {0}")]
    AuthenticationFailed(String),

    /// Connection timeout
    #[error("Connection timeout after {timeout_seconds}s")]
    Timeout {
        /// Timeout duration in seconds
        timeout_seconds: u64,
    },

    /// Connection pool exhausted
    #[error("Connection pool exhausted")]
    PoolExhausted,

    /// Connection was closed
    #[error("Connection closed")]
    ConnectionClosed,

    /// Invalid connection string format
    #[error("Invalid connection string: {0}")]
    InvalidConnectionString(String),

    /// TLS/SSL related errors
    #[error("TLS/SSL error: {0}")]
    TlsError(String),

    /// Network-related errors
    #[error("Network error: {0}")]
    NetworkError(String),
}

// ============================================================================
// Query Error Enum
// ============================================================================

/// Errors related to query execution
#[derive(Error, Debug)]
pub enum QueryError {
    /// SQL syntax error
    #[error("SQL syntax error: {message} at line {line}, column {column}")]
    SyntaxError {
        /// Error message
        message: String,
        /// Line number where error occurred
        line: usize,
        /// Column number where error occurred
        column: usize,
    },

    /// Database constraint violation
    #[error("Constraint violation: {constraint_name}")]
    ConstraintViolation {
        /// Name of the violated constraint
        constraint_name: String,
        /// Additional details about the violation
        details: String,
    },

    /// Unique constraint violation
    #[error("Unique constraint violation on {column}")]
    UniqueViolation {
        /// Column with unique constraint
        column: String,
    },

    /// Foreign key constraint violation
    #[error("Foreign key violation: {0}")]
    ForeignKeyViolation(String),

    /// Type mismatch in query or result
    #[error("Type mismatch: expected {expected}, got {actual}")]
    TypeMismatch {
        /// Expected type
        expected: String,
        /// Actual type received
        actual: String,
    },

    /// Column not found in result set or table
    #[error("Column not found: {0}")]
    ColumnNotFound(String),

    /// Table not found in database
    #[error("Table not found: {0}")]
    TableNotFound(String),

    /// Query execution timeout
    #[error("Query execution timeout")]
    ExecutionTimeout,

    /// Parameter count mismatch
    #[error("Too many parameters: expected {expected}, got {actual}")]
    ParameterCountMismatch {
        /// Expected parameter count
        expected: usize,
        /// Actual parameter count
        actual: usize,
    },

    /// Query returned no results when results were expected
    #[error("Query returned no results")]
    NoResults,
}

// ============================================================================
// Transaction Error Enum
// ============================================================================

/// Errors related to transaction management
#[derive(Error, Debug)]
pub enum TransactionError {
    /// Transaction already committed
    #[error("Transaction already committed")]
    AlreadyCommitted,

    /// Transaction already rolled back
    #[error("Transaction already rolled back")]
    AlreadyRolledBack,

    /// Deadlock detected
    #[error("Deadlock detected")]
    Deadlock,

    /// Serialization failure in transaction
    #[error("Serialization failure")]
    SerializationFailure,

    /// Savepoint not found
    #[error("Savepoint not found: {0}")]
    SavepointNotFound(String),

    /// Isolation level not supported by database
    #[error("Isolation level not supported: {0:?}")]
    IsolationLevelNotSupported(crate::IsolationLevel),

    /// Transaction timeout
    #[error("Transaction timeout")]
    TransactionTimeout,

    /// Nested transactions not supported
    #[error("Nested transaction not supported")]
    NestedTransactionNotSupported,
}

// ============================================================================
// Error Conversion Implementations
// ============================================================================

/// Convert sqlx errors to DatabaseError
#[cfg(feature = "sqlx")]
impl From<sqlx::Error> for DatabaseError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            // Connection errors
            sqlx::Error::PoolTimedOut => {
                DatabaseError::Connection(ConnectionError::PoolExhausted)
            }
            sqlx::Error::PoolClosed => {
                DatabaseError::Connection(ConnectionError::ConnectionClosed)
            }
            sqlx::Error::Io(io_err) => {
                DatabaseError::Connection(ConnectionError::NetworkError(io_err.to_string()))
            }
            sqlx::Error::Tls(tls_err) => {
                DatabaseError::Connection(ConnectionError::TlsError(tls_err.to_string()))
            }

            // Database-specific errors
            sqlx::Error::Database(db_err) => {
                let code = db_err.code().map(|c| c.to_string());
                let message = db_err.message().to_string();

                // Try to map to specific error types based on error codes
                // PostgreSQL error codes
                if let Some(ref code_str) = code {
                    match code_str.as_str() {
                        // Unique violation
                        "23505" => {
                            return DatabaseError::Query(QueryError::UniqueViolation {
                                column: extract_column_from_message(&message),
                            });
                        }
                        // Foreign key violation
                        "23503" => {
                            return DatabaseError::Query(QueryError::ForeignKeyViolation(message));
                        }
                        // Deadlock detected
                        "40P01" | "40001" => {
                            return DatabaseError::Transaction(TransactionError::Deadlock);
                        }
                        // Serialization failure
                        "40001" => {
                            return DatabaseError::Transaction(
                                TransactionError::SerializationFailure,
                            );
                        }
                        // Syntax error
                        "42601" => {
                            return DatabaseError::Query(QueryError::SyntaxError {
                                message: message.clone(),
                                line: 0,
                                column: 0,
                            });
                        }
                        // Undefined table
                        "42P01" => {
                            return DatabaseError::Query(QueryError::TableNotFound(
                                extract_table_from_message(&message),
                            ));
                        }
                        // Undefined column
                        "42703" => {
                            return DatabaseError::Query(QueryError::ColumnNotFound(
                                extract_column_from_message(&message),
                            ));
                        }
                        _ => {}
                    }
                }

                // MySQL error codes (numeric)
                if let Some(ref code_str) = code {
                    match code_str.as_str() {
                        "1062" => {
                            // Duplicate entry
                            return DatabaseError::Query(QueryError::UniqueViolation {
                                column: extract_column_from_message(&message),
                            });
                        }
                        "1451" | "1452" => {
                            // Foreign key constraint fails
                            return DatabaseError::Query(QueryError::ForeignKeyViolation(message));
                        }
                        "1213" => {
                            // Deadlock
                            return DatabaseError::Transaction(TransactionError::Deadlock);
                        }
                        "1205" => {
                            // Lock wait timeout
                            return DatabaseError::Query(QueryError::ExecutionTimeout);
                        }
                        _ => {}
                    }
                }

                // Generic constraint violation
                DatabaseError::Query(QueryError::ConstraintViolation {
                    constraint_name: code.unwrap_or_else(|| "unknown".to_string()),
                    details: message,
                })
            }

            // Column not found
            sqlx::Error::ColumnNotFound(col) => {
                DatabaseError::Query(QueryError::ColumnNotFound(col))
            }

            // Type mismatch
            sqlx::Error::ColumnDecode { index, source } => {
                DatabaseError::Query(QueryError::TypeMismatch {
                    expected: format!("column at index {}", index),
                    actual: source.to_string(),
                })
            }

            // Row not found
            sqlx::Error::RowNotFound => DatabaseError::Query(QueryError::NoResults),

            // Configuration errors
            sqlx::Error::Configuration(config_err) => {
                DatabaseError::Configuration(config_err.to_string())
            }

            // Catch-all for other errors
            _ => DatabaseError::Internal(err.to_string()),
        }
    }
}

/// Convert I/O errors to DatabaseError
impl From<std::io::Error> for DatabaseError {
    fn from(err: std::io::Error) -> Self {
        DatabaseError::Connection(ConnectionError::NetworkError(err.to_string()))
    }
}

/// Convert serde_json errors to DatabaseError
impl From<serde_json::Error> for DatabaseError {
    fn from(err: serde_json::Error) -> Self {
        DatabaseError::Serialization(err.to_string())
    }
}

/// Convert URL parsing errors to ConnectionError
impl From<url::ParseError> for ConnectionError {
    fn from(err: url::ParseError) -> Self {
        ConnectionError::InvalidConnectionString(err.to_string())
    }
}

// ============================================================================
// Helper Methods
// ============================================================================

impl DatabaseError {
    /// Determine if the error is retryable
    ///
    /// Returns `true` if the operation that caused this error can be safely retried.
    pub fn is_retryable(&self) -> bool {
        match self {
            DatabaseError::Connection(conn_err) => conn_err.is_transient(),
            DatabaseError::Transaction(TransactionError::Deadlock) => true,
            DatabaseError::Transaction(TransactionError::SerializationFailure) => true,
            DatabaseError::Query(QueryError::ExecutionTimeout) => true,
            _ => false,
        }
    }

    /// Extract database-specific error code if available
    pub fn error_code(&self) -> Option<&str> {
        match self {
            DatabaseError::Query(QueryError::ConstraintViolation {
                constraint_name, ..
            }) => Some(constraint_name),
            _ => None,
        }
    }

    /// Check if this is a connection-related error
    pub fn is_connection_error(&self) -> bool {
        matches!(self, DatabaseError::Connection(_))
    }

    /// Check if this is a query-related error
    pub fn is_query_error(&self) -> bool {
        matches!(self, DatabaseError::Query(_))
    }

    /// Check if this is a transaction-related error
    pub fn is_transaction_error(&self) -> bool {
        matches!(self, DatabaseError::Transaction(_))
    }
}

impl ConnectionError {
    /// Determine if the connection error is transient
    ///
    /// Returns `true` if the error is temporary and the operation might succeed if retried.
    pub fn is_transient(&self) -> bool {
        match self {
            ConnectionError::Timeout { .. } => true,
            ConnectionError::PoolExhausted => true,
            ConnectionError::NetworkError(_) => true,
            ConnectionError::ConnectionFailed { .. } => true,
            ConnectionError::AuthenticationFailed(_) => false,
            ConnectionError::InvalidConnectionString(_) => false,
            ConnectionError::ConnectionClosed => false,
            ConnectionError::TlsError(_) => false,
        }
    }
}

impl QueryError {
    /// Check if this is a constraint violation error
    pub fn is_constraint_violation(&self) -> bool {
        matches!(
            self,
            QueryError::ConstraintViolation { .. }
                | QueryError::UniqueViolation { .. }
                | QueryError::ForeignKeyViolation(_)
        )
    }

    /// Check if this is a not-found error
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            QueryError::ColumnNotFound(_) | QueryError::TableNotFound(_) | QueryError::NoResults
        )
    }
}

impl TransactionError {
    /// Check if the transaction can be retried
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            TransactionError::Deadlock | TransactionError::SerializationFailure
        )
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Extract column name from error message
fn extract_column_from_message(message: &str) -> String {
    // Try to extract column name from common error message patterns
    // This is a best-effort approach and may not work for all databases

    // PostgreSQL pattern: Key (column_name)=...
    if let Some(start) = message.find("Key (") {
        if let Some(end) = message[start + 5..].find(')') {
            return message[start + 5..start + 5 + end].to_string();
        }
    }

    // MySQL pattern: for key 'column_name'
    if let Some(start) = message.find("for key '") {
        if let Some(end) = message[start + 9..].find('\'') {
            return message[start + 9..start + 9 + end].to_string();
        }
    }

    // Fallback: return "unknown"
    "unknown".to_string()
}

/// Extract table name from error message
fn extract_table_from_message(message: &str) -> String {
    // Try to extract table name from common error message patterns

    // PostgreSQL pattern: relation "table_name" does not exist
    if let Some(start) = message.find("relation \"") {
        if let Some(end) = message[start + 10..].find('"') {
            return message[start + 10..start + 10 + end].to_string();
        }
    }

    // MySQL pattern: Table 'database.table_name' doesn't exist
    if let Some(start) = message.find("Table '") {
        if let Some(end) = message[start + 7..].find('\'') {
            let full_name = &message[start + 7..start + 7 + end];
            // Extract just the table name if it includes database prefix
            if let Some(dot_pos) = full_name.rfind('.') {
                return full_name[dot_pos + 1..].to_string();
            }
            return full_name.to_string();
        }
    }

    // Fallback: return "unknown"
    "unknown".to_string()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = DatabaseError::Configuration("Invalid pool size".to_string());
        assert_eq!(err.to_string(), "Configuration error: Invalid pool size");

        let err = ConnectionError::Timeout {
            timeout_seconds: 30,
        };
        assert_eq!(err.to_string(), "Connection timeout after 30s");

        let err = QueryError::ColumnNotFound("user_id".to_string());
        assert_eq!(err.to_string(), "Column not found: user_id");
    }

    #[test]
    fn test_is_retryable() {
        let err = DatabaseError::Connection(ConnectionError::Timeout {
            timeout_seconds: 30,
        });
        assert!(err.is_retryable());

        let err = DatabaseError::Transaction(TransactionError::Deadlock);
        assert!(err.is_retryable());

        let err = DatabaseError::Configuration("Invalid config".to_string());
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_is_transient() {
        let err = ConnectionError::Timeout {
            timeout_seconds: 30,
        };
        assert!(err.is_transient());

        let err = ConnectionError::PoolExhausted;
        assert!(err.is_transient());

        let err = ConnectionError::AuthenticationFailed("Bad password".to_string());
        assert!(!err.is_transient());
    }

    #[test]
    fn test_error_categorization() {
        let err = DatabaseError::Connection(ConnectionError::PoolExhausted);
        assert!(err.is_connection_error());
        assert!(!err.is_query_error());
        assert!(!err.is_transaction_error());

        let err = DatabaseError::Query(QueryError::NoResults);
        assert!(!err.is_connection_error());
        assert!(err.is_query_error());
        assert!(!err.is_transaction_error());
    }

    #[test]
    fn test_query_error_categorization() {
        let err = QueryError::UniqueViolation {
            column: "email".to_string(),
        };
        assert!(err.is_constraint_violation());
        assert!(!err.is_not_found());

        let err = QueryError::ColumnNotFound("id".to_string());
        assert!(!err.is_constraint_violation());
        assert!(err.is_not_found());
    }

    #[test]
    fn test_transaction_error_retryable() {
        let err = TransactionError::Deadlock;
        assert!(err.is_retryable());

        let err = TransactionError::AlreadyCommitted;
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_extract_column_from_message() {
        let msg = "Key (email)=(test@example.com) already exists";
        assert_eq!(extract_column_from_message(msg), "email");

        let msg = "Duplicate entry 'test' for key 'username'";
        assert_eq!(extract_column_from_message(msg), "username");

        let msg = "Some other error";
        assert_eq!(extract_column_from_message(msg), "unknown");
    }

    #[test]
    fn test_extract_table_from_message() {
        let msg = "relation \"users\" does not exist";
        assert_eq!(extract_table_from_message(msg), "users");

        let msg = "Table 'mydb.users' doesn't exist";
        assert_eq!(extract_table_from_message(msg), "users");

        let msg = "Some other error";
        assert_eq!(extract_table_from_message(msg), "unknown");
    }

    #[test]
    fn test_io_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let db_err: DatabaseError = io_err.into();
        assert!(db_err.is_connection_error());
    }

    #[test]
    fn test_serde_error_conversion() {
        let json_err = serde_json::from_str::<i32>("not a number").unwrap_err();
        let db_err: DatabaseError = json_err.into();
        assert!(matches!(db_err, DatabaseError::Serialization(_)));
    }
}