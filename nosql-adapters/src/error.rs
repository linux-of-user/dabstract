//! Error types for NoSQL database adapters
//!
//! This module provides comprehensive error handling for NoSQL databases,
//! extending the core error system with NoSQL-specific error types.

use thiserror::Error;
use universal_db_core::{ConnectionError as CoreConnectionError, DatabaseError, QueryError};

// ============================================================================
// Result Type Aliases
// ============================================================================

/// Main result type for NoSQL operations
pub type Result<T> = std::result::Result<T, NoSqlError>;

// ============================================================================
// NoSQL Error Enum
// ============================================================================

/// Error types specific to NoSQL database operations
#[derive(Error, Debug)]
pub enum NoSqlError {
    /// SQL-to-NoSQL translation failures
    #[error("SQL translation error: {0}")]
    TranslationError(String),

    /// Operations not supported by the NoSQL database
    #[error("Unsupported operation: {0}")]
    UnsupportedOperation(String),

    /// Document or key not found
    #[error("Document not found: {0}")]
    DocumentNotFound(String),

    /// Invalid NoSQL query syntax
    #[error("Invalid query: {0}")]
    InvalidQuery(String),

    /// NoSQL connection issues
    #[error("Connection error: {0}")]
    ConnectionError(String),

    /// BSON/JSON serialization failures
    #[error("Serialization error: {0}")]
    SerializationError(String),

    /// MongoDB-specific errors
    #[cfg(feature = "mongodb")]
    #[error("MongoDB error: {0}")]
    MongoDbError(String),

    /// Redis-specific errors
    #[cfg(feature = "redis")]
    #[error("Redis error: {0}")]
    RedisError(String),

    /// Cassandra-specific errors
    #[cfg(feature = "cassandra")]
    #[error("Cassandra error: {0}")]
    CassandraError(String),

    /// Elasticsearch-specific errors
    #[cfg(feature = "elasticsearch")]
    #[error("Elasticsearch error: {0}")]
    ElasticsearchError(String),

    /// SurrealDB-specific errors
    #[cfg(feature = "surrealdb")]
    #[error("SurrealDB error: {0}")]
    SurrealDbError(String),

    /// Index-related errors
    #[error("Index error: {0}")]
    IndexError(String),

    /// Aggregation pipeline errors
    #[error("Aggregation error: {0}")]
    AggregationError(String),

    /// Transaction not supported
    #[error("Transaction not supported: {0}")]
    TransactionNotSupported(String),

    /// Timeout errors
    #[error("Operation timeout: {0}")]
    Timeout(String),

    /// Authentication/authorization errors
    #[error("Authentication error: {0}")]
    AuthenticationError(String),

    /// Configuration errors
    #[error("Configuration error: {0}")]
    ConfigurationError(String),

    /// Internal errors
    #[error("Internal error: {0}")]
    InternalError(String),
}

// ============================================================================
// Conversion to Core DatabaseError
// ============================================================================

impl From<NoSqlError> for DatabaseError {
    fn from(err: NoSqlError) -> Self {
        match err {
            NoSqlError::TranslationError(msg) => {
                DatabaseError::Query(QueryError::SyntaxError {
                    message: msg,
                    line: 0,
                    column: 0,
                })
            }
            NoSqlError::UnsupportedOperation(msg) => DatabaseError::Unsupported(msg),
            NoSqlError::DocumentNotFound(msg) => DatabaseError::Query(QueryError::NoResults),
            NoSqlError::InvalidQuery(msg) => DatabaseError::Query(QueryError::SyntaxError {
                message: msg,
                line: 0,
                column: 0,
            }),
            NoSqlError::ConnectionError(msg) => {
                DatabaseError::Connection(CoreConnectionError::ConnectionFailed {
                    message: msg,
                    source: None,
                })
            }
            NoSqlError::SerializationError(msg) => DatabaseError::Serialization(msg),
            #[cfg(feature = "mongodb")]
            NoSqlError::MongoDbError(msg) => DatabaseError::Internal(msg),
            #[cfg(feature = "redis")]
            NoSqlError::RedisError(msg) => DatabaseError::Internal(msg),
            #[cfg(feature = "cassandra")]
            NoSqlError::CassandraError(msg) => DatabaseError::Internal(msg),
            #[cfg(feature = "elasticsearch")]
            NoSqlError::ElasticsearchError(msg) => DatabaseError::Internal(msg),
            #[cfg(feature = "surrealdb")]
            NoSqlError::SurrealDbError(msg) => DatabaseError::Internal(msg),
            NoSqlError::IndexError(msg) => DatabaseError::Query(QueryError::ConstraintViolation {
                constraint_name: "index".to_string(),
                details: msg,
            }),
            NoSqlError::AggregationError(msg) => DatabaseError::Query(QueryError::SyntaxError {
                message: msg,
                line: 0,
                column: 0,
            }),
            NoSqlError::TransactionNotSupported(msg) => DatabaseError::Unsupported(msg),
            NoSqlError::Timeout(msg) => {
                DatabaseError::Connection(CoreConnectionError::Timeout {
                    timeout_seconds: 0,
                })
            }
            NoSqlError::AuthenticationError(msg) => {
                DatabaseError::Connection(CoreConnectionError::AuthenticationFailed(msg))
            }
            NoSqlError::ConfigurationError(msg) => DatabaseError::Configuration(msg),
            NoSqlError::InternalError(msg) => DatabaseError::Internal(msg),
        }
    }
}

// ============================================================================
// Database-Specific Error Conversions
// ============================================================================

/// Convert MongoDB errors to NoSqlError
#[cfg(feature = "mongodb")]
impl From<mongodb::error::Error> for NoSqlError {
    fn from(err: mongodb::error::Error) -> Self {
        use mongodb::error::ErrorKind;

        match *err.kind {
            ErrorKind::Authentication { ref message, .. } => {
                NoSqlError::AuthenticationError(message.clone())
            }
            ErrorKind::InvalidArgument { ref message, .. } => NoSqlError::InvalidQuery(message.clone()),
            ErrorKind::Io(_) => NoSqlError::ConnectionError(err.to_string()),
            ErrorKind::ServerSelection { ref message, .. } => {
                NoSqlError::ConnectionError(message.clone())
            }
            ErrorKind::ConnectionPoolCleared { ref message, .. } => {
                NoSqlError::ConnectionError(message.clone())
            }
            ErrorKind::Write(ref write_failure) => {
                if let Some(ref write_err) = write_failure.write_concern_error {
                    NoSqlError::MongoDbError(write_err.message.clone())
                } else {
                    NoSqlError::MongoDbError(err.to_string())
                }
            }
            ErrorKind::Command(ref cmd_err) => {
                // Check for specific error codes
                match cmd_err.code {
                    11000 | 11001 => NoSqlError::InvalidQuery("Duplicate key error".to_string()),
                    _ => NoSqlError::MongoDbError(cmd_err.message.clone()),
                }
            }
            _ => NoSqlError::MongoDbError(err.to_string()),
        }
    }
}

/// Convert BSON serialization errors to NoSqlError
#[cfg(feature = "mongodb")]
impl From<bson::ser::Error> for NoSqlError {
    fn from(err: bson::ser::Error) -> Self {
        NoSqlError::SerializationError(err.to_string())
    }
}

/// Convert BSON deserialization errors to NoSqlError
#[cfg(feature = "mongodb")]
impl From<bson::de::Error> for NoSqlError {
    fn from(err: bson::de::Error) -> Self {
        NoSqlError::SerializationError(err.to_string())
    }
}

/// Convert Redis errors to NoSqlError
#[cfg(feature = "redis")]
impl From<redis::RedisError> for NoSqlError {
    fn from(err: redis::RedisError) -> Self {
        use redis::ErrorKind;

        match err.kind() {
            ErrorKind::AuthenticationFailed => {
                NoSqlError::AuthenticationError(err.to_string())
            }
            ErrorKind::TypeError => NoSqlError::SerializationError(err.to_string()),
            ErrorKind::IoError => NoSqlError::ConnectionError(err.to_string()),
            ErrorKind::ResponseError => NoSqlError::InvalidQuery(err.to_string()),
            ErrorKind::InvalidClientConfig => NoSqlError::ConfigurationError(err.to_string()),
            _ => NoSqlError::RedisError(err.to_string()),
        }
    }
}

/// Convert Cassandra errors to NoSqlError
#[cfg(feature = "cassandra")]
impl From<cassandra_cpp::Error> for NoSqlError {
    fn from(err: cassandra_cpp::Error) -> Self {
        use cassandra_cpp::ErrorKind;

        match err.kind() {
            ErrorKind::LIB_BAD_PARAMS => NoSqlError::InvalidQuery(err.to_string()),
            ErrorKind::LIB_NO_HOSTS_AVAILABLE => NoSqlError::ConnectionError(err.to_string()),
            ErrorKind::LIB_UNABLE_TO_CONNECT => NoSqlError::ConnectionError(err.to_string()),
            ErrorKind::LIB_REQUEST_TIMED_OUT => NoSqlError::Timeout(err.to_string()),
            ErrorKind::SERVER_SYNTAX_ERROR => NoSqlError::InvalidQuery(err.to_string()),
            ErrorKind::SERVER_INVALID_QUERY => NoSqlError::InvalidQuery(err.to_string()),
            ErrorKind::SERVER_UNAUTHORIZED => NoSqlError::AuthenticationError(err.to_string()),
            _ => NoSqlError::CassandraError(err.to_string()),
        }
    }
}

/// Convert Elasticsearch errors to NoSqlError
#[cfg(feature = "elasticsearch")]
impl From<elasticsearch::Error> for NoSqlError {
    fn from(err: elasticsearch::Error) -> Self {
        match err {
            elasticsearch::Error::Io(io_err) => NoSqlError::ConnectionError(io_err.to_string()),
            elasticsearch::Error::Json(json_err) => {
                NoSqlError::SerializationError(json_err.to_string())
            }
            _ => NoSqlError::ElasticsearchError(err.to_string()),
        }
    }
}

/// Convert SurrealDB errors to NoSqlError
#[cfg(feature = "surrealdb")]
impl From<surrealdb::Error> for NoSqlError {
    fn from(err: surrealdb::Error) -> Self {
        match err {
            surrealdb::Error::Db(db_err) => NoSqlError::InvalidQuery(db_err.to_string()),
            surrealdb::Error::Api(api_err) => NoSqlError::SurrealDbError(api_err.to_string()),
            _ => NoSqlError::SurrealDbError(err.to_string()),
        }
    }
}

// ============================================================================
// Standard Library Error Conversions
// ============================================================================

/// Convert serde_json errors to NoSqlError
impl From<serde_json::Error> for NoSqlError {
    fn from(err: serde_json::Error) -> Self {
        NoSqlError::SerializationError(err.to_string())
    }
}

/// Convert I/O errors to NoSqlError
impl From<std::io::Error> for NoSqlError {
    fn from(err: std::io::Error) -> Self {
        NoSqlError::ConnectionError(err.to_string())
    }
}

/// Convert URL parsing errors to NoSqlError
impl From<url::ParseError> for NoSqlError {
    fn from(err: url::ParseError) -> Self {
        NoSqlError::ConfigurationError(err.to_string())
    }
}

// ============================================================================
// Helper Methods
// ============================================================================

impl NoSqlError {
    /// Determine if the error is retryable
    ///
    /// Returns `true` if the operation that caused this error can be safely retried.
    pub fn is_retryable(&self) -> bool {
        match self {
            NoSqlError::ConnectionError(_) => true,
            NoSqlError::Timeout(_) => true,
            #[cfg(feature = "mongodb")]
            NoSqlError::MongoDbError(msg) => {
                // Retryable write errors in MongoDB
                msg.contains("RetryableWriteError") || msg.contains("network error")
            }
            #[cfg(feature = "redis")]
            NoSqlError::RedisError(msg) => {
                // Connection-related Redis errors are retryable
                msg.contains("connection") || msg.contains("timeout")
            }
            _ => false,
        }
    }

    /// Determine if the error is transient
    ///
    /// Returns `true` if the error is temporary and might not occur on retry.
    pub fn is_transient(&self) -> bool {
        match self {
            NoSqlError::ConnectionError(_) => true,
            NoSqlError::Timeout(_) => true,
            NoSqlError::TranslationError(_) => false,
            NoSqlError::UnsupportedOperation(_) => false,
            NoSqlError::InvalidQuery(_) => false,
            NoSqlError::SerializationError(_) => false,
            NoSqlError::AuthenticationError(_) => false,
            NoSqlError::ConfigurationError(_) => false,
            _ => false,
        }
    }

    /// Check if this is a connection-related error
    pub fn is_connection_error(&self) -> bool {
        matches!(
            self,
            NoSqlError::ConnectionError(_) | NoSqlError::Timeout(_)
        )
    }

    /// Check if this is a query-related error
    pub fn is_query_error(&self) -> bool {
        matches!(
            self,
            NoSqlError::InvalidQuery(_)
                | NoSqlError::TranslationError(_)
                | NoSqlError::UnsupportedOperation(_)
                | NoSqlError::AggregationError(_)
        )
    }

    /// Check if this is a not-found error
    pub fn is_not_found(&self) -> bool {
        matches!(self, NoSqlError::DocumentNotFound(_))
    }

    /// Check if this is a serialization error
    pub fn is_serialization_error(&self) -> bool {
        matches!(self, NoSqlError::SerializationError(_))
    }

    /// Check if this is an authentication error
    pub fn is_authentication_error(&self) -> bool {
        matches!(self, NoSqlError::AuthenticationError(_))
    }

    /// Get the error message
    pub fn message(&self) -> String {
        self.to_string()
    }

    /// Create a translation error
    pub fn translation<S: Into<String>>(msg: S) -> Self {
        NoSqlError::TranslationError(msg.into())
    }

    /// Create an unsupported operation error
    pub fn unsupported<S: Into<String>>(msg: S) -> Self {
        NoSqlError::UnsupportedOperation(msg.into())
    }

    /// Create a document not found error
    pub fn not_found<S: Into<String>>(msg: S) -> Self {
        NoSqlError::DocumentNotFound(msg.into())
    }

    /// Create an invalid query error
    pub fn invalid_query<S: Into<String>>(msg: S) -> Self {
        NoSqlError::InvalidQuery(msg.into())
    }

    /// Create a connection error
    pub fn connection<S: Into<String>>(msg: S) -> Self {
        NoSqlError::ConnectionError(msg.into())
    }

    /// Create a serialization error
    pub fn serialization<S: Into<String>>(msg: S) -> Self {
        NoSqlError::SerializationError(msg.into())
    }

    /// Create a timeout error
    pub fn timeout<S: Into<String>>(msg: S) -> Self {
        NoSqlError::Timeout(msg.into())
    }

    /// Create an authentication error
    pub fn authentication<S: Into<String>>(msg: S) -> Self {
        NoSqlError::AuthenticationError(msg.into())
    }

    /// Create a configuration error
    pub fn configuration<S: Into<String>>(msg: S) -> Self {
        NoSqlError::ConfigurationError(msg.into())
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = NoSqlError::TranslationError("Cannot translate JOIN".to_string());
        assert_eq!(err.to_string(), "SQL translation error: Cannot translate JOIN");

        let err = NoSqlError::UnsupportedOperation("Transactions not supported".to_string());
        assert_eq!(
            err.to_string(),
            "Unsupported operation: Transactions not supported"
        );

        let err = NoSqlError::DocumentNotFound("user_123".to_string());
        assert_eq!(err.to_string(), "Document not found: user_123");
    }

    #[test]
    fn test_is_retryable() {
        let err = NoSqlError::ConnectionError("Connection refused".to_string());
        assert!(err.is_retryable());

        let err = NoSqlError::Timeout("Operation timeout".to_string());
        assert!(err.is_retryable());

        let err = NoSqlError::InvalidQuery("Syntax error".to_string());
        assert!(!err.is_retryable());

        let err = NoSqlError::UnsupportedOperation("JOINs not supported".to_string());
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_is_transient() {
        let err = NoSqlError::ConnectionError("Network error".to_string());
        assert!(err.is_transient());

        let err = NoSqlError::Timeout("Timeout".to_string());
        assert!(err.is_transient());

        let err = NoSqlError::AuthenticationError("Bad credentials".to_string());
        assert!(!err.is_transient());

        let err = NoSqlError::ConfigurationError("Invalid config".to_string());
        assert!(!err.is_transient());
    }

    #[test]
    fn test_error_categorization() {
        let err = NoSqlError::ConnectionError("Connection lost".to_string());
        assert!(err.is_connection_error());
        assert!(!err.is_query_error());
        assert!(!err.is_not_found());

        let err = NoSqlError::InvalidQuery("Bad syntax".to_string());
        assert!(!err.is_connection_error());
        assert!(err.is_query_error());
        assert!(!err.is_not_found());

        let err = NoSqlError::DocumentNotFound("doc_123".to_string());
        assert!(!err.is_connection_error());
        assert!(!err.is_query_error());
        assert!(err.is_not_found());

        let err = NoSqlError::SerializationError("Invalid JSON".to_string());
        assert!(err.is_serialization_error());

        let err = NoSqlError::AuthenticationError("Unauthorized".to_string());
        assert!(err.is_authentication_error());
    }

    #[test]
    fn test_conversion_to_database_error() {
        let nosql_err = NoSqlError::TranslationError("Cannot translate".to_string());
        let db_err: DatabaseError = nosql_err.into();
        assert!(db_err.is_query_error());

        let nosql_err = NoSqlError::ConnectionError("Connection failed".to_string());
        let db_err: DatabaseError = nosql_err.into();
        assert!(db_err.is_connection_error());

        let nosql_err = NoSqlError::UnsupportedOperation("Not supported".to_string());
        let db_err: DatabaseError = nosql_err.into();
        assert!(matches!(db_err, DatabaseError::Unsupported(_)));
    }

    #[test]
    fn test_serde_json_conversion() {
        let json_err = serde_json::from_str::<i32>("not a number").unwrap_err();
        let nosql_err: NoSqlError = json_err.into();
        assert!(nosql_err.is_serialization_error());
    }

    #[test]
    fn test_io_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let nosql_err: NoSqlError = io_err.into();
        assert!(nosql_err.is_connection_error());
    }

    #[test]
    fn test_url_parse_error_conversion() {
        let url_err = url::Url::parse("not a url").unwrap_err();
        let nosql_err: NoSqlError = url_err.into();
        assert!(matches!(nosql_err, NoSqlError::ConfigurationError(_)));
    }

    #[test]
    fn test_builder_methods() {
        let err = NoSqlError::translation("Cannot translate JOIN");
        assert!(matches!(err, NoSqlError::TranslationError(_)));

        let err = NoSqlError::unsupported("Feature not supported");
        assert!(matches!(err, NoSqlError::UnsupportedOperation(_)));

        let err = NoSqlError::not_found("document_123");
        assert!(matches!(err, NoSqlError::DocumentNotFound(_)));

        let err = NoSqlError::invalid_query("Bad syntax");
        assert!(matches!(err, NoSqlError::InvalidQuery(_)));

        let err = NoSqlError::connection("Connection failed");
        assert!(matches!(err, NoSqlError::ConnectionError(_)));

        let err = NoSqlError::serialization("Invalid JSON");
        assert!(matches!(err, NoSqlError::SerializationError(_)));

        let err = NoSqlError::timeout("Operation timeout");
        assert!(matches!(err, NoSqlError::Timeout(_)));

        let err = NoSqlError::authentication("Unauthorized");
        assert!(matches!(err, NoSqlError::AuthenticationError(_)));

        let err = NoSqlError::configuration("Invalid config");
        assert!(matches!(err, NoSqlError::ConfigurationError(_)));
    }

    #[test]
    fn test_message() {
        let err = NoSqlError::InvalidQuery("Syntax error".to_string());
        assert_eq!(err.message(), "Invalid query: Syntax error");
    }
}