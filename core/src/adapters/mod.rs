//! Database adapters for different database systems
//!
//! This module provides concrete implementations of the database abstraction traits
//! for various database systems including PostgreSQL, MySQL, SQLite, and MSSQL.
//!
//! # Architecture
//!
//! Each adapter implements the core traits (`Database`, `Connection`, `Transaction`)
//! defined in the parent module, providing database-specific functionality while
//! maintaining a consistent API across all database types.
//!
//! # Features
//!
//! Adapters are gated behind feature flags to allow users to only compile support
//! for the databases they need:
//!
//! - `postgres` - PostgreSQL adapter using sqlx
//! - `mysql` - MySQL/MariaDB adapter using sqlx
//! - `sqlite` - SQLite adapter using sqlx
//! - `mssql` - Microsoft SQL Server adapter using sqlx
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType};
//! use universal_db_core::adapters::create_adapter;
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::PostgreSQL,
//!     connection_string: "postgresql://user:pass@localhost/db".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = create_adapter(&config)?;
//! // Use the adapter...
//! # Ok(())
//! # }
//! ```
//!
//! # Implementing Custom Adapters
//!
//! To implement a custom adapter for a new database:
//!
//! 1. Create a new module (e.g., `my_database.rs`)
//! 2. Implement the `Database` trait for your adapter struct
//! 3. Implement the `Connection` trait for your connection type
//! 4. Implement the `Transaction` trait for your transaction type
//! 5. Handle database-specific type conversions and error mapping
//! 6. Add your adapter to the factory function
//!
//! Example:
//!
//! ```rust,ignore
//! use async_trait::async_trait;
//! use universal_db_core::{Database, Connection, Transaction, Result};
//!
//! pub struct MyDatabaseAdapter {
//!     // adapter fields
//! }
//!
//! #[async_trait]
//! impl Database for MyDatabaseAdapter {
//!     type Connection = MyConnection;
//!     type Transaction = MyTransaction;
//!     
//!     async fn connect(&self, config: &ConnectionConfig) -> Result<Self::Connection> {
//!         // implementation
//!     }
//!     
//!     // ... other trait methods
//! }
//! ```

use std::collections::HashMap;
use url::Url;

use crate::{ConnectionConfig, Database, DatabaseError, DatabaseType, Result, Value};

// ============================================================================
// Module Declarations
// ============================================================================

#[cfg(feature = "postgres")]
pub mod postgres;

#[cfg(feature = "mysql")]
pub mod mysql;

#[cfg(feature = "sqlite")]
pub mod sqlite;

#[cfg(feature = "mssql")]
pub mod mssql;

// ============================================================================
// Re-exports
// ============================================================================

#[cfg(feature = "postgres")]
pub use postgres::PostgresAdapter;

#[cfg(feature = "mysql")]
pub use mysql::MySqlAdapter;

#[cfg(feature = "sqlite")]
pub use sqlite::SqliteAdapter;

#[cfg(feature = "mssql")]
pub use mssql::MssqlAdapter;

// ============================================================================
// Connection Parameters
// ============================================================================

/// Parsed connection parameters
#[derive(Debug, Clone)]
pub struct ConnectionParams {
    /// Database host
    pub host: String,
    
    /// Database port
    pub port: u16,
    
    /// Database name
    pub database: String,
    
    /// Username for authentication
    pub username: String,
    
    /// Password for authentication
    pub password: Option<String>,
    
    /// SSL/TLS mode
    pub ssl_mode: SslMode,
    
    /// Additional connection parameters
    pub additional_params: HashMap<String, String>,
}

/// SSL/TLS connection mode
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    /// Disable SSL/TLS
    Disable,
    
    /// Prefer SSL/TLS but allow non-encrypted connections
    Prefer,
    
    /// Require SSL/TLS connection
    Require,
    
    /// Require SSL/TLS and verify CA certificate
    VerifyCA,
    
    /// Require SSL/TLS and verify full certificate chain
    VerifyFull,
}

impl Default for SslMode {
    fn default() -> Self {
        SslMode::Prefer
    }
}

impl std::fmt::Display for SslMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SslMode::Disable => write!(f, "disable"),
            SslMode::Prefer => write!(f, "prefer"),
            SslMode::Require => write!(f, "require"),
            SslMode::VerifyCA => write!(f, "verify-ca"),
            SslMode::VerifyFull => write!(f, "verify-full"),
        }
    }
}

impl std::str::FromStr for SslMode {
    type Err = DatabaseError;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "disable" | "disabled" | "false" => Ok(SslMode::Disable),
            "prefer" | "preferred" => Ok(SslMode::Prefer),
            "require" | "required" | "true" => Ok(SslMode::Require),
            "verify-ca" | "verify_ca" => Ok(SslMode::VerifyCA),
            "verify-full" | "verify_full" => Ok(SslMode::VerifyFull),
            _ => Err(DatabaseError::Configuration(format!(
                "Invalid SSL mode: {}",
                s
            ))),
        }
    }
}

// ============================================================================
// Adapter Factory
// ============================================================================

/// Create a database adapter based on the configuration
///
/// This factory function creates the appropriate adapter implementation based on
/// the database type specified in the configuration. The adapter is returned as
/// a trait object (`Box<dyn Database>`) to allow for runtime polymorphism.
///
/// # Arguments
///
/// * `config` - Database connection configuration
///
/// # Returns
///
/// A boxed database adapter or an error if the database type is not supported
/// or the required feature is not enabled.
///
/// # Errors
///
/// Returns `DatabaseError::Unsupported` if:
/// - The database type is not supported
/// - The required feature flag is not enabled
/// - The adapter initialization fails
///
/// # Example
///
/// ```rust,no_run
/// use universal_db_core::{ConnectionConfig, DatabaseType};
/// use universal_db_core::adapters::create_adapter;
///
/// # async fn example() -> universal_db_core::Result<()> {
/// let config = ConnectionConfig {
///     database_type: DatabaseType::PostgreSQL,
///     connection_string: "postgresql://localhost/mydb".to_string(),
///     pool_size: Some(10),
///     timeout_seconds: Some(30),
///     retry_policy: None,
///     encryption: None,
///     rbac: None,
///     caching: None,
///     sharding: None,
/// };
///
/// let adapter = create_adapter(&config)?;
/// let health = adapter.health_check().await?;
/// println!("Database is healthy: {}", health.is_healthy);
/// # Ok(())
/// # }
/// ```
pub fn create_adapter(config: &ConnectionConfig) -> Result<Box<dyn Database<Connection = impl crate::Connection, Transaction = impl crate::Transaction>>> {
    match config.database_type {
        #[cfg(feature = "postgres")]
        DatabaseType::PostgreSQL => {
            let adapter = PostgresAdapter::new(config)?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "mysql")]
        DatabaseType::MySQL => {
            let adapter = MySqlAdapter::new(config)?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "sqlite")]
        DatabaseType::SQLite => {
            let adapter = SqliteAdapter::new(config)?;
            Ok(Box::new(adapter))
        }

        #[cfg(feature = "mssql")]
        DatabaseType::MSSQL => {
            let adapter = MssqlAdapter::new(config)?;
            Ok(Box::new(adapter))
        }

        _ => Err(DatabaseError::Unsupported(format!(
            "Database type {:?} not supported or feature not enabled. \
             Enable the corresponding feature flag in Cargo.toml",
            config.database_type
        ))),
    }
}

// ============================================================================
// Common Adapter Utilities
// ============================================================================

/// Parse a connection string into structured parameters
///
/// Supports various connection string formats:
/// - PostgreSQL: `postgresql://user:pass@host:port/database?options`
/// - MySQL: `mysql://user:pass@host:port/database?options`
/// - SQLite: `sqlite:///path/to/database.db` or `sqlite::memory:`
///
/// # Arguments
///
/// * `conn_str` - Connection string to parse
///
/// # Returns
///
/// Parsed connection parameters or an error if the string is invalid
///
/// # Errors
///
/// Returns `DatabaseError::Configuration` if the connection string cannot be parsed
pub fn parse_connection_string(conn_str: &str) -> Result<ConnectionParams> {
    // Handle SQLite special cases
    if conn_str.starts_with("sqlite:") {
        return parse_sqlite_connection_string(conn_str);
    }

    // Parse as URL
    let url = Url::parse(conn_str).map_err(|e| {
        DatabaseError::Configuration(format!("Invalid connection string: {}", e))
    })?;

    // Extract host
    let host = url
        .host_str()
        .ok_or_else(|| DatabaseError::Configuration("Missing host in connection string".to_string()))?
        .to_string();

    // Extract port with database-specific defaults
    let default_port = match url.scheme() {
        "postgresql" | "postgres" => 5432,
        "mysql" => 3306,
        "mssql" | "sqlserver" => 1433,
        _ => 5432,
    };
    let port = url.port().unwrap_or(default_port);

    // Extract database name from path
    let database = url
        .path()
        .trim_start_matches('/')
        .to_string();
    
    if database.is_empty() {
        return Err(DatabaseError::Configuration(
            "Missing database name in connection string".to_string(),
        ));
    }

    // Extract username
    let username = url.username().to_string();
    if username.is_empty() {
        return Err(DatabaseError::Configuration(
            "Missing username in connection string".to_string(),
        ));
    }

    // Extract password
    let password = url.password().map(|p| p.to_string());

    // Parse query parameters
    let mut additional_params = HashMap::new();
    let mut ssl_mode = SslMode::default();

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "sslmode" | "ssl-mode" | "ssl_mode" => {
                ssl_mode = value.parse()?;
            }
            _ => {
                additional_params.insert(key.to_string(), value.to_string());
            }
        }
    }

    Ok(ConnectionParams {
        host,
        port,
        database,
        username,
        password,
        ssl_mode,
        additional_params,
    })
}

/// Parse SQLite-specific connection string
fn parse_sqlite_connection_string(conn_str: &str) -> Result<ConnectionParams> {
    // Remove the sqlite: prefix
    let path = conn_str.strip_prefix("sqlite:").unwrap_or(conn_str);
    
    // Handle different SQLite formats
    let (database, additional_params) = if path.contains('?') {
        let parts: Vec<&str> = path.splitn(2, '?').collect();
        let db_path = parts[0].to_string();
        let mut params = HashMap::new();
        
        if parts.len() > 1 {
            for param in parts[1].split('&') {
                if let Some((key, value)) = param.split_once('=') {
                    params.insert(key.to_string(), value.to_string());
                }
            }
        }
        
        (db_path, params)
    } else {
        (path.to_string(), HashMap::new())
    };

    Ok(ConnectionParams {
        host: "localhost".to_string(),
        port: 0,
        database: database.trim_start_matches("//").to_string(),
        username: String::new(),
        password: None,
        ssl_mode: SslMode::Disable,
        additional_params,
    })
}

/// Build a connection string from structured parameters
///
/// # Arguments
///
/// * `params` - Connection parameters
///
/// # Returns
///
/// A formatted connection string
pub fn build_connection_string(params: &ConnectionParams) -> String {
    // Handle SQLite special case
    if params.port == 0 {
        let mut conn_str = format!("sqlite://{}", params.database);
        if !params.additional_params.is_empty() {
            conn_str.push('?');
            let params_str: Vec<String> = params
                .additional_params
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect();
            conn_str.push_str(&params_str.join("&"));
        }
        return conn_str;
    }

    // Build standard connection string
    let mut url = format!(
        "{}://{}",
        if params.port == 5432 { "postgresql" } else if params.port == 3306 { "mysql" } else { "mssql" },
        params.username
    );

    if let Some(ref password) = params.password {
        url.push(':');
        url.push_str(password);
    }

    url.push('@');
    url.push_str(&params.host);
    url.push(':');
    url.push_str(&params.port.to_string());
    url.push('/');
    url.push_str(&params.database);

    // Add SSL mode and additional parameters
    let mut query_params = params.additional_params.clone();
    if params.ssl_mode != SslMode::Prefer {
        query_params.insert("sslmode".to_string(), params.ssl_mode.to_string());
    }

    if !query_params.is_empty() {
        url.push('?');
        let params_str: Vec<String> = query_params
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect();
        url.push_str(&params_str.join("&"));
    }

    url
}

/// Convert sqlx error to DatabaseError
///
/// This function is already implemented in the error module via the From trait,
/// but we provide it here as a utility function for consistency.
///
/// # Arguments
///
/// * `err` - sqlx error
///
/// # Returns
///
/// Mapped DatabaseError
#[cfg(feature = "sqlx")]
pub fn map_sqlx_error(err: sqlx::Error) -> DatabaseError {
    err.into()
}

/// Convert our Value type to sqlx value type
///
/// Note: This is a placeholder. Actual implementation will be in database-specific
/// adapters since sqlx value types are database-specific.
///
/// # Arguments
///
/// * `value` - Our Value enum
///
/// # Returns
///
/// A string representation for now (actual implementation in adapters)
pub fn map_value_to_sqlx(value: &Value) -> String {
    match value {
        Value::Null => "NULL".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::I32(i) => i.to_string(),
        Value::I64(i) => i.to_string(),
        Value::F32(f) => f.to_string(),
        Value::F64(f) => f.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        Value::Bytes(b) => format!("'{}'", hex::encode(b)),
        Value::Timestamp(dt) => format!("'{}'", dt.to_rfc3339()),
        Value::Uuid(u) => format!("'{}'", u),
    }
}

/// Convert sqlx value to our Value type
///
/// Note: This is a placeholder. Actual implementation will be in database-specific
/// adapters since sqlx value types are database-specific.
///
/// # Arguments
///
/// * `value` - sqlx value (represented as string for now)
///
/// # Returns
///
/// Our Value enum
pub fn map_sqlx_to_value(value: String) -> Value {
    // This is a simplified placeholder implementation
    // Actual implementation will be in database-specific adapters
    if value == "NULL" || value.is_empty() {
        Value::Null
    } else if let Ok(i) = value.parse::<i64>() {
        Value::I64(i)
    } else if let Ok(f) = value.parse::<f64>() {
        Value::F64(f)
    } else {
        Value::String(value)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssl_mode_display() {
        assert_eq!(SslMode::Disable.to_string(), "disable");
        assert_eq!(SslMode::Prefer.to_string(), "prefer");
        assert_eq!(SslMode::Require.to_string(), "require");
        assert_eq!(SslMode::VerifyCA.to_string(), "verify-ca");
        assert_eq!(SslMode::VerifyFull.to_string(), "verify-full");
    }

    #[test]
    fn test_ssl_mode_from_str() {
        assert_eq!("disable".parse::<SslMode>().unwrap(), SslMode::Disable);
        assert_eq!("prefer".parse::<SslMode>().unwrap(), SslMode::Prefer);
        assert_eq!("require".parse::<SslMode>().unwrap(), SslMode::Require);
        assert_eq!("verify-ca".parse::<SslMode>().unwrap(), SslMode::VerifyCA);
        assert_eq!("verify_full".parse::<SslMode>().unwrap(), SslMode::VerifyFull);
        assert!("invalid".parse::<SslMode>().is_err());
    }

    #[test]
    fn test_parse_postgresql_connection_string() {
        let conn_str = "postgresql://user:pass@localhost:5432/mydb?sslmode=require";
        let params = parse_connection_string(conn_str).unwrap();

        assert_eq!(params.host, "localhost");
        assert_eq!(params.port, 5432);
        assert_eq!(params.database, "mydb");
        assert_eq!(params.username, "user");
        assert_eq!(params.password, Some("pass".to_string()));
        assert_eq!(params.ssl_mode, SslMode::Require);
    }

    #[test]
    fn test_parse_mysql_connection_string() {
        let conn_str = "mysql://root:secret@127.0.0.1:3306/testdb";
        let params = parse_connection_string(conn_str).unwrap();

        assert_eq!(params.host, "127.0.0.1");
        assert_eq!(params.port, 3306);
        assert_eq!(params.database, "testdb");
        assert_eq!(params.username, "root");
        assert_eq!(params.password, Some("secret".to_string()));
    }

    #[test]
    fn test_parse_sqlite_connection_string() {
        let conn_str = "sqlite:///path/to/database.db";
        let params = parse_connection_string(conn_str).unwrap();

        assert_eq!(params.database, "/path/to/database.db");
        assert_eq!(params.port, 0);
        assert_eq!(params.ssl_mode, SslMode::Disable);
    }

    #[test]
    fn test_parse_sqlite_memory_connection_string() {
        let conn_str = "sqlite::memory:";
        let params = parse_connection_string(conn_str).unwrap();

        assert_eq!(params.database, ":memory:");
    }

    #[test]
    fn test_parse_connection_string_with_additional_params() {
        let conn_str = "postgresql://user:pass@localhost/db?sslmode=require&connect_timeout=10";
        let params = parse_connection_string(conn_str).unwrap();

        assert_eq!(params.ssl_mode, SslMode::Require);
        assert_eq!(
            params.additional_params.get("connect_timeout"),
            Some(&"10".to_string())
        );
    }

    #[test]
    fn test_parse_connection_string_missing_host() {
        let conn_str = "postgresql:///mydb";
        assert!(parse_connection_string(conn_str).is_err());
    }

    #[test]
    fn test_parse_connection_string_missing_database() {
        let conn_str = "postgresql://user:pass@localhost:5432/";
        assert!(parse_connection_string(conn_str).is_err());
    }

    #[test]
    fn test_build_connection_string() {
        let params = ConnectionParams {
            host: "localhost".to_string(),
            port: 5432,
            database: "mydb".to_string(),
            username: "user".to_string(),
            password: Some("pass".to_string()),
            ssl_mode: SslMode::Require,
            additional_params: HashMap::new(),
        };

        let conn_str = build_connection_string(&params);
        assert!(conn_str.contains("user:pass@localhost:5432/mydb"));
        assert!(conn_str.contains("sslmode=require"));
    }

    #[test]
    fn test_build_sqlite_connection_string() {
        let params = ConnectionParams {
            host: "localhost".to_string(),
            port: 0,
            database: "/path/to/db.sqlite".to_string(),
            username: String::new(),
            password: None,
            ssl_mode: SslMode::Disable,
            additional_params: HashMap::new(),
        };

        let conn_str = build_connection_string(&params);
        assert_eq!(conn_str, "sqlite:///path/to/db.sqlite");
    }

    #[test]
    fn test_map_value_to_sqlx() {
        assert_eq!(map_value_to_sqlx(&Value::Null), "NULL");
        assert_eq!(map_value_to_sqlx(&Value::Bool(true)), "true");
        assert_eq!(map_value_to_sqlx(&Value::I32(42)), "42");
        assert_eq!(map_value_to_sqlx(&Value::String("test".to_string())), "'test'");
    }

    #[test]
    fn test_map_sqlx_to_value() {
        assert_eq!(map_sqlx_to_value("NULL".to_string()), Value::Null);
        assert_eq!(map_sqlx_to_value("42".to_string()), Value::I64(42));
        assert_eq!(map_sqlx_to_value("3.14".to_string()), Value::F64(3.14));
        assert_eq!(
            map_sqlx_to_value("test".to_string()),
            Value::String("test".to_string())
        );
    }

    #[test]
    fn test_create_adapter_unsupported() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MongoDB,
            connection_string: "mongodb://localhost".to_string(),
            pool_size: None,
            timeout_seconds: None,
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = create_adapter(&config);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), DatabaseError::Unsupported(_)));
    }
}