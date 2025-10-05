//! Configuration module for database connections
//!
//! This module provides configuration types and builders for setting up database connections,
//! including connection pooling, retry policies, and various database-specific settings.
//!
//! # Examples
//!
//! ## Using the builder pattern
//!
//! ```rust
//! use universal_db_core::config::{ConnectionConfigBuilder, RetryPolicy};
//! use universal_db_core::DatabaseType;
//!
//! # fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfigBuilder::new()
//!     .database_type(DatabaseType::PostgreSQL)
//!     .connection_string("postgresql://user:pass@localhost/mydb")
//!     .pool_size(10)
//!     .timeout(30)
//!     .retry_policy(RetryPolicy::default())
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Using presets
//!
//! ```rust
//! use universal_db_core::ConnectionConfig;
//!
//! # fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig::postgres("localhost", "mydb")
//!     .pool_size(20)
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Loading from environment
//!
//! ```rust,no_run
//! use universal_db_core::ConnectionConfig;
//!
//! # fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig::from_env()?;
//! # Ok(())
//! # }
//! ```

use crate::{
    ConnectionConfig, DatabaseError, DatabaseType, Result,
    CacheConfig, EncryptionConfig, RbacConfig, ShardingConfig,
};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;
use url::Url;

// ============================================================================
// Connection Config Builder
// ============================================================================

/// Builder for constructing `ConnectionConfig` instances
///
/// Provides a fluent API for building database connection configurations
/// with validation and sensible defaults.
#[derive(Debug, Clone, Default)]
pub struct ConnectionConfigBuilder {
    database_type: Option<DatabaseType>,
    connection_string: Option<String>,
    pool_size: Option<u32>,
    timeout_seconds: Option<u64>,
    retry_policy: Option<RetryPolicy>,
    encryption: Option<EncryptionConfig>,
    rbac: Option<RbacConfig>,
    caching: Option<CacheConfig>,
    sharding: Option<ShardingConfig>,
}

impl ConnectionConfigBuilder {
    /// Create a new configuration builder
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::ConnectionConfigBuilder;
    ///
    /// let builder = ConnectionConfigBuilder::new();
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the database type
    ///
    /// # Arguments
    ///
    /// * `db_type` - The type of database to connect to
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::ConnectionConfigBuilder;
    /// use universal_db_core::DatabaseType;
    ///
    /// let builder = ConnectionConfigBuilder::new()
    ///     .database_type(DatabaseType::PostgreSQL);
    /// ```
    #[must_use]
    pub fn database_type(mut self, db_type: DatabaseType) -> Self {
        self.database_type = Some(db_type);
        self
    }

    /// Set the connection string
    ///
    /// # Arguments
    ///
    /// * `conn_str` - Database connection URL or string
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::ConnectionConfigBuilder;
    ///
    /// let builder = ConnectionConfigBuilder::new()
    ///     .connection_string("postgresql://localhost/mydb");
    /// ```
    #[must_use]
    pub fn connection_string(mut self, conn_str: impl Into<String>) -> Self {
        self.connection_string = Some(conn_str.into());
        self
    }

    /// Set the connection pool size
    ///
    /// # Arguments
    ///
    /// * `size` - Maximum number of connections in the pool
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::ConnectionConfigBuilder;
    ///
    /// let builder = ConnectionConfigBuilder::new()
    ///     .pool_size(10);
    /// ```
    #[must_use]
    pub fn pool_size(mut self, size: u32) -> Self {
        self.pool_size = Some(size);
        self
    }

    /// Set the connection timeout in seconds
    ///
    /// # Arguments
    ///
    /// * `seconds` - Timeout duration in seconds
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::ConnectionConfigBuilder;
    ///
    /// let builder = ConnectionConfigBuilder::new()
    ///     .timeout(30);
    /// ```
    #[must_use]
    pub fn timeout(mut self, seconds: u64) -> Self {
        self.timeout_seconds = Some(seconds);
        self
    }

    /// Set the retry policy
    ///
    /// # Arguments
    ///
    /// * `policy` - Retry policy configuration
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::{ConnectionConfigBuilder, RetryPolicy};
    ///
    /// let builder = ConnectionConfigBuilder::new()
    ///     .retry_policy(RetryPolicy::aggressive());
    /// ```
    #[must_use]
    pub fn retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    /// Set the encryption configuration
    #[must_use]
    pub fn encryption(mut self, config: EncryptionConfig) -> Self {
        self.encryption = Some(config);
        self
    }

    /// Set the RBAC configuration
    #[must_use]
    pub fn rbac(mut self, config: RbacConfig) -> Self {
        self.rbac = Some(config);
        self
    }

    /// Set the caching configuration
    #[must_use]
    pub fn caching(mut self, config: CacheConfig) -> Self {
        self.caching = Some(config);
        self
    }

    /// Set the sharding configuration
    #[must_use]
    pub fn sharding(mut self, config: ShardingConfig) -> Self {
        self.sharding = Some(config);
        self
    }

    /// Build the connection configuration
    ///
    /// Validates all required fields and returns a `ConnectionConfig` instance.
    ///
    /// # Errors
    ///
    /// Returns `DatabaseError::Configuration` if:
    /// - Required fields are missing
    /// - Values are out of valid ranges
    /// - Connection string format is invalid
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::ConnectionConfigBuilder;
    /// use universal_db_core::DatabaseType;
    ///
    /// # fn example() -> universal_db_core::Result<()> {
    /// let config = ConnectionConfigBuilder::new()
    ///     .database_type(DatabaseType::PostgreSQL)
    ///     .connection_string("postgresql://localhost/mydb")
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn build(self) -> Result<ConnectionConfig> {
        // Validate required fields
        let database_type = self.database_type.ok_or_else(|| {
            DatabaseError::Configuration("database_type is required".to_string())
        })?;

        let connection_string = self.connection_string.ok_or_else(|| {
            DatabaseError::Configuration("connection_string is required".to_string())
        })?;

        // Validate connection string format
        validate_connection_string(&connection_string, database_type)?;

        // Validate pool size
        if let Some(size) = self.pool_size {
            if size == 0 || size > 1000 {
                return Err(DatabaseError::Configuration(
                    format!("pool_size must be between 1 and 1000, got {}", size),
                ));
            }
        }

        // Validate timeout
        if let Some(timeout) = self.timeout_seconds {
            if timeout == 0 || timeout > 3600 {
                return Err(DatabaseError::Configuration(
                    format!("timeout_seconds must be between 1 and 3600, got {}", timeout),
                ));
            }
        }

        Ok(ConnectionConfig {
            database_type,
            connection_string,
            pool_size: self.pool_size,
            timeout_seconds: self.timeout_seconds,
            retry_policy: self.retry_policy,
            encryption: self.encryption,
            rbac: self.rbac,
            caching: self.caching,
            sharding: self.sharding,
        })
    }
}

// ============================================================================
// Configuration Presets
// ============================================================================

impl ConnectionConfig {
    /// Create a PostgreSQL configuration builder with defaults
    ///
    /// # Arguments
    ///
    /// * `host` - Database host (e.g., "localhost" or "127.0.0.1")
    /// * `database` - Database name
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::ConnectionConfig;
    ///
    /// # fn example() -> universal_db_core::Result<()> {
    /// let config = ConnectionConfig::postgres("localhost", "mydb")
    ///     .pool_size(10)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn postgres(host: &str, database: &str) -> ConnectionConfigBuilder {
        ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string(format!("postgresql://{}:5432/{}", host, database))
            .pool_size(10)
            .timeout(30)
    }

    /// Create a MySQL configuration builder with defaults
    ///
    /// # Arguments
    ///
    /// * `host` - Database host
    /// * `database` - Database name
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::ConnectionConfig;
    ///
    /// # fn example() -> universal_db_core::Result<()> {
    /// let config = ConnectionConfig::mysql("localhost", "mydb")
    ///     .pool_size(10)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn mysql(host: &str, database: &str) -> ConnectionConfigBuilder {
        ConnectionConfigBuilder::new()
            .database_type(DatabaseType::MySQL)
            .connection_string(format!("mysql://{}:3306/{}", host, database))
            .pool_size(10)
            .timeout(30)
    }

    /// Create a SQLite file-based configuration builder
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the SQLite database file
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::ConnectionConfig;
    ///
    /// # fn example() -> universal_db_core::Result<()> {
    /// let config = ConnectionConfig::sqlite("./data/mydb.sqlite")
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn sqlite(path: &str) -> ConnectionConfigBuilder {
        ConnectionConfigBuilder::new()
            .database_type(DatabaseType::SQLite)
            .connection_string(format!("sqlite://{}", path))
            .pool_size(5)
            .timeout(30)
    }

    /// Create a SQLite in-memory configuration builder
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::ConnectionConfig;
    ///
    /// # fn example() -> universal_db_core::Result<()> {
    /// let config = ConnectionConfig::sqlite_memory()
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn sqlite_memory() -> ConnectionConfigBuilder {
        ConnectionConfigBuilder::new()
            .database_type(DatabaseType::SQLite)
            .connection_string("sqlite::memory:".to_string())
            .pool_size(1)
            .timeout(30)
    }

    /// Load configuration from environment variables
    ///
    /// Reads the following environment variables:
    /// - `DATABASE_URL` - Connection string (required)
    /// - `DATABASE_TYPE` - Database type (optional, inferred from URL if not set)
    /// - `DATABASE_POOL_SIZE` - Pool size (optional)
    /// - `DATABASE_TIMEOUT` - Timeout in seconds (optional)
    /// - `DATABASE_MAX_RETRIES` - Maximum retry attempts (optional)
    ///
    /// # Errors
    ///
    /// Returns an error if required environment variables are missing or invalid.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use universal_db_core::ConnectionConfig;
    ///
    /// # fn example() -> universal_db_core::Result<()> {
    /// // Set environment variable: DATABASE_URL=postgresql://localhost/mydb
    /// let config = ConnectionConfig::from_env()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_env() -> Result<Self> {
        let connection_string = std::env::var("DATABASE_URL")
            .map_err(|_| DatabaseError::Configuration(
                "DATABASE_URL environment variable not set".to_string()
            ))?;

        let database_type = if let Ok(db_type_str) = std::env::var("DATABASE_TYPE") {
            parse_database_type(&db_type_str)?
        } else {
            infer_database_type(&connection_string)?
        };

        let mut builder = ConnectionConfigBuilder::new()
            .database_type(database_type)
            .connection_string(connection_string);

        if let Ok(pool_size_str) = std::env::var("DATABASE_POOL_SIZE") {
            let pool_size = pool_size_str.parse::<u32>()
                .map_err(|_| DatabaseError::Configuration(
                    format!("Invalid DATABASE_POOL_SIZE: {}", pool_size_str)
                ))?;
            builder = builder.pool_size(pool_size);
        }

        if let Ok(timeout_str) = std::env::var("DATABASE_TIMEOUT") {
            let timeout = timeout_str.parse::<u64>()
                .map_err(|_| DatabaseError::Configuration(
                    format!("Invalid DATABASE_TIMEOUT: {}", timeout_str)
                ))?;
            builder = builder.timeout(timeout);
        }

        if let Ok(max_retries_str) = std::env::var("DATABASE_MAX_RETRIES") {
            let max_retries = max_retries_str.parse::<u32>()
                .map_err(|_| DatabaseError::Configuration(
                    format!("Invalid DATABASE_MAX_RETRIES: {}", max_retries_str)
                ))?;
            let retry_policy = RetryPolicy {
                max_retries,
                ..RetryPolicy::default()
            };
            builder = builder.retry_policy(retry_policy);
        }

        builder.build()
    }

    /// Load configuration from a file
    ///
    /// Supports TOML, YAML, and JSON formats. The format is determined by the file extension.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the configuration file
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or parsed.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use universal_db_core::ConnectionConfig;
    /// use std::path::Path;
    ///
    /// # fn example() -> universal_db_core::Result<()> {
    /// let config = ConnectionConfig::from_file(Path::new("config.toml"))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| DatabaseError::Configuration(
                format!("Failed to read config file: {}", e)
            ))?;

        let extension = path.extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        match extension {
            "toml" => {
                toml::from_str(&content)
                    .map_err(|e| DatabaseError::Configuration(
                        format!("Failed to parse TOML config: {}", e)
                    ))
            }
            "yaml" | "yml" => {
                serde_yaml::from_str(&content)
                    .map_err(|e| DatabaseError::Configuration(
                        format!("Failed to parse YAML config: {}", e)
                    ))
            }
            "json" => {
                serde_json::from_str(&content)
                    .map_err(|e| DatabaseError::Configuration(
                        format!("Failed to parse JSON config: {}", e)
                    ))
            }
            _ => Err(DatabaseError::Configuration(
                format!("Unsupported config file format: {}", extension)
            ))
        }
    }
}

// ============================================================================
// Retry Policy
// ============================================================================

/// Error kinds that can be retried
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Connection timeout errors
    ConnectionTimeout,
    /// Network-related errors
    NetworkError,
    /// Transient errors that may resolve on retry
    TransientError,
    /// Database deadlock errors
    Deadlock,
    /// Transaction serialization failures
    SerializationFailure,
}

/// Retry policy configuration for failed operations
///
/// Defines how and when to retry failed database operations using exponential backoff.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Maximum number of retry attempts
    pub max_retries: u32,
    
    /// Initial delay before first retry in milliseconds
    pub initial_delay_ms: u64,
    
    /// Maximum delay between retries in milliseconds
    pub max_delay_ms: u64,
    
    /// Exponential backoff multiplier
    pub backoff_multiplier: f64,
    
    /// Which error types should trigger retries
    pub retry_on: Vec<ErrorKind>,
}

impl Default for RetryPolicy {
    /// Create a retry policy with sensible defaults
    ///
    /// - max_retries: 3
    /// - initial_delay_ms: 100
    /// - max_delay_ms: 5000
    /// - backoff_multiplier: 2.0
    /// - retry_on: All transient error types
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_delay_ms: 100,
            max_delay_ms: 5000,
            backoff_multiplier: 2.0,
            retry_on: vec![
                ErrorKind::ConnectionTimeout,
                ErrorKind::NetworkError,
                ErrorKind::TransientError,
                ErrorKind::Deadlock,
                ErrorKind::SerializationFailure,
            ],
        }
    }
}

impl RetryPolicy {
    /// Create a retry policy with no retries
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::RetryPolicy;
    ///
    /// let policy = RetryPolicy::no_retry();
    /// assert_eq!(policy.max_retries, 0);
    /// ```
    #[must_use]
    pub fn no_retry() -> Self {
        Self {
            max_retries: 0,
            initial_delay_ms: 0,
            max_delay_ms: 0,
            backoff_multiplier: 1.0,
            retry_on: vec![],
        }
    }

    /// Create an aggressive retry policy
    ///
    /// More retries with shorter delays for time-sensitive operations.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::RetryPolicy;
    ///
    /// let policy = RetryPolicy::aggressive();
    /// assert_eq!(policy.max_retries, 5);
    /// ```
    #[must_use]
    pub fn aggressive() -> Self {
        Self {
            max_retries: 5,
            initial_delay_ms: 50,
            max_delay_ms: 2000,
            backoff_multiplier: 1.5,
            retry_on: vec![
                ErrorKind::ConnectionTimeout,
                ErrorKind::NetworkError,
                ErrorKind::TransientError,
                ErrorKind::Deadlock,
                ErrorKind::SerializationFailure,
            ],
        }
    }

    /// Calculate the delay for a given retry attempt using exponential backoff
    ///
    /// # Arguments
    ///
    /// * `attempt` - The retry attempt number (0-indexed)
    ///
    /// # Returns
    ///
    /// The duration to wait before the next retry
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::RetryPolicy;
    ///
    /// let policy = RetryPolicy::default();
    /// let delay = policy.calculate_delay(0);
    /// assert_eq!(delay.as_millis(), 100);
    ///
    /// let delay = policy.calculate_delay(1);
    /// assert_eq!(delay.as_millis(), 200);
    /// ```
    #[must_use]
    pub fn calculate_delay(&self, attempt: u32) -> Duration {
        if self.max_retries == 0 {
            return Duration::from_millis(0);
        }

        let delay_ms = (self.initial_delay_ms as f64 
            * self.backoff_multiplier.powi(attempt as i32)) as u64;
        
        let capped_delay = delay_ms.min(self.max_delay_ms);
        Duration::from_millis(capped_delay)
    }

    /// Determine if an error should trigger a retry
    ///
    /// # Arguments
    ///
    /// * `error` - The database error to check
    ///
    /// # Returns
    ///
    /// `true` if the error is retryable according to this policy
    ///
    /// # Examples
    ///
    /// ```rust
    /// use universal_db_core::config::RetryPolicy;
    /// use universal_db_core::{DatabaseError, error::ConnectionError};
    ///
    /// let policy = RetryPolicy::default();
    /// let error = DatabaseError::Connection(ConnectionError::Timeout { timeout_seconds: 30 });
    /// assert!(policy.should_retry(&error));
    /// ```
    #[must_use]
    pub fn should_retry(&self, error: &DatabaseError) -> bool {
        if self.max_retries == 0 {
            return false;
        }

        // Check if the error is retryable
        if !error.is_retryable() {
            return false;
        }

        // Map error to ErrorKind and check if it's in retry_on list
        let error_kind = match error {
            DatabaseError::Connection(conn_err) => {
                match conn_err {
                    crate::error::ConnectionError::Timeout { .. } => Some(ErrorKind::ConnectionTimeout),
                    crate::error::ConnectionError::NetworkError(_) => Some(ErrorKind::NetworkError),
                    crate::error::ConnectionError::PoolExhausted => Some(ErrorKind::TransientError),
                    crate::error::ConnectionError::ConnectionFailed { .. } => Some(ErrorKind::TransientError),
                    _ => None,
                }
            }
            DatabaseError::Transaction(tx_err) => {
                match tx_err {
                    crate::error::TransactionError::Deadlock => Some(ErrorKind::Deadlock),
                    crate::error::TransactionError::SerializationFailure => Some(ErrorKind::SerializationFailure),
                    _ => None,
                }
            }
            _ => None,
        };

        error_kind.map_or(false, |kind| self.retry_on.contains(&kind))
    }
}

// ============================================================================
// Connection String Utilities
// ============================================================================

/// Parsed connection string components
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedConnectionString {
    /// Protocol scheme (postgresql, mysql, sqlite, etc.)
    pub scheme: String,
    
    /// Username for authentication
    pub username: Option<String>,
    
    /// Password for authentication
    pub password: Option<String>,
    
    /// Database host
    pub host: Option<String>,
    
    /// Database port
    pub port: Option<u16>,
    
    /// Database name
    pub database: String,
    
    /// Additional query parameters
    pub parameters: HashMap<String, String>,
}

/// Connection parameters for building connection strings
#[derive(Debug, Clone)]
pub struct ConnectionParams {
    /// Database host
    pub host: String,
    
    /// Database port
    pub port: u16,
    
    /// Database name
    pub database: String,
    
    /// Username
    pub username: String,
    
    /// Password
    pub password: Option<String>,
    
    /// SSL mode
    pub ssl_mode: SslMode,
    
    /// Additional parameters
    pub additional_params: HashMap<String, String>,
}

/// SSL/TLS mode for database connections
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    /// Disable SSL/TLS
    Disable,
    /// Prefer SSL/TLS but allow unencrypted
    Prefer,
    /// Require SSL/TLS
    Require,
    /// Require SSL/TLS and verify CA
    VerifyCA,
    /// Require SSL/TLS and verify full certificate
    VerifyFull,
}

/// Parse a connection string into its components
///
/// # Arguments
///
/// * `conn_str` - Connection string to parse
///
/// # Errors
///
/// Returns an error if the connection string format is invalid.
///
/// # Examples
///
/// ```rust
/// use universal_db_core::config::parse_connection_string;
///
/// # fn example() -> universal_db_core::Result<()> {
/// let parsed = parse_connection_string("postgresql://user:pass@localhost:5432/mydb?sslmode=require")?;
/// assert_eq!(parsed.scheme, "postgresql");
/// assert_eq!(parsed.username, Some("user".to_string()));
/// assert_eq!(parsed.database, "mydb");
/// # Ok(())
/// # }
/// ```
pub fn parse_connection_string(conn_str: &str) -> Result<ParsedConnectionString> {
    // Handle SQLite special cases
    if conn_str.starts_with("sqlite:") {
        let database = conn_str.strip_prefix("sqlite:")
            .unwrap_or("")
            .trim_start_matches("//")
            .to_string();
        
        return Ok(ParsedConnectionString {
            scheme: "sqlite".to_string(),
            username: None,
            password: None,
            host: None,
            port: None,
            database,
            parameters: HashMap::new(),
        });
    }

    // Parse as URL
    let url = Url::parse(conn_str)
        .map_err(|e| DatabaseError::Configuration(
            format!("Invalid connection string: {}", e)
        ))?;

    let scheme = url.scheme().to_string();
    let username = if url.username().is_empty() {
        None
    } else {
        Some(url.username().to_string())
    };
    let password = url.password().map(|s| s.to_string());
    let host = url.host_str().map(|s| s.to_string());
    let port = url.port();
    
    let database = url.path()
        .trim_start_matches('/')
        .to_string();

    let mut parameters = HashMap::new();
    for (key, value) in url.query_pairs() {
        parameters.insert(key.to_string(), value.to_string());
    }

    Ok(ParsedConnectionString {
        scheme,
        username,
        password,
        host,
        port,
        database,
        parameters,
    })
}

/// Build a connection string from parameters
///
/// # Arguments
///
/// * `params` - Connection parameters
///
/// # Returns
///
/// A formatted connection string
///
/// # Examples
///
/// ```rust
/// use universal_db_core::config::{build_connection_string, ConnectionParams, SslMode};
/// use std::collections::HashMap;
///
/// let params = ConnectionParams {
///     host: "localhost".to_string(),
///     port: 5432,
///     database: "mydb".to_string(),
///     username: "user".to_string(),
///     password: Some("pass".to_string()),
///     ssl_mode: SslMode::Require,
///     additional_params: HashMap::new(),
/// };
///
/// let conn_str = build_connection_string(&params);
/// assert!(conn_str.contains("localhost"));
/// ```
#[must_use]
pub fn build_connection_string(params: &ConnectionParams) -> String {
    let mut url = format!("postgresql://{}@{}:{}/{}",
        params.username,
        params.host,
        params.port,
        params.database
    );

    if let Some(ref password) = params.password {
        url = format!("postgresql://{}:{}@{}:{}/{}",
            params.username,
            password,
            params.host,
            params.port,
            params.database
        );
    }

    if !params.additional_params.is_empty() {
        let query: Vec<String> = params.additional_params
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect();
        url.push('?');
        url.push_str(&query.join("&"));
    }

    url
}

/// Mask password in connection string for safe logging
///
/// # Arguments
///
/// * `conn_str` - Connection string with potential password
///
/// # Returns
///
/// Connection string with password replaced by asterisks
///
/// # Examples
///
/// ```rust
/// use universal_db_core::config::mask_password;
///
/// let conn_str = "postgresql://user:secret@localhost/mydb";
/// let masked = mask_password(conn_str);
/// assert!(masked.contains("***"));
/// assert!(!masked.contains("secret"));
/// ```
#[must_use]
pub fn mask_password(conn_str: &str) -> String {
    if let Ok(mut url) = Url::parse(conn_str) {
        if url.password().is_some() {
            let _ = url.set_password(Some("***"));
            return url.to_string();
        }
    }
    
    // Fallback for non-URL formats
    conn_str.to_string()
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Validate connection string format
fn validate_connection_string(conn_str: &str, db_type: DatabaseType) -> Result<()> {
    let parsed = parse_connection_string(conn_str)?;

    // Validate scheme matches database type
    let expected_scheme = match db_type {
        DatabaseType::PostgreSQL => "postgresql",
        DatabaseType::MySQL => "mysql",
        DatabaseType::SQLite => "sqlite",
        DatabaseType::MSSQL => "mssql",
        _ => return Ok(()), // Skip validation for other types
    };

    if parsed.scheme != expected_scheme && parsed.scheme != "postgres" {
        return Err(DatabaseError::Configuration(
            format!("Connection string scheme '{}' does not match database type {:?}",
                parsed.scheme, db_type)
        ));
    }

    // Validate required fields for non-SQLite databases
    if db_type != DatabaseType::SQLite {
        if parsed.host.is_none() {
            return Err(DatabaseError::Configuration(
                "Connection string must include host".to_string()
            ));
        }
        if parsed.database.is_empty() {
            return Err(DatabaseError::Configuration(
                "Connection string must include database name".to_string()
            ));
        }
    }

    Ok(())
}

/// Parse database type from string
fn parse_database_type(s: &str) -> Result<DatabaseType> {
    match s.to_lowercase().as_str() {
        "postgresql" | "postgres" => Ok(DatabaseType::PostgreSQL),
        "mysql" => Ok(DatabaseType::MySQL),
        "sqlite" => Ok(DatabaseType::SQLite),
        "mssql" | "sqlserver" => Ok(DatabaseType::MSSQL),
        "oracle" => Ok(DatabaseType::Oracle),
        "cockroachdb" | "cockroach" => Ok(DatabaseType::CockroachDB),
        "mongodb" | "mongo" => Ok(DatabaseType::MongoDB),
        "redis" => Ok(DatabaseType::Redis),
        "cassandra" => Ok(DatabaseType::Cassandra),
        "dynamodb" => Ok(DatabaseType::DynamoDB),
        "elasticsearch" | "elastic" => Ok(DatabaseType::ElasticSearch),
        "couchdb" | "couch" => Ok(DatabaseType::CouchDB),
        "neo4j" => Ok(DatabaseType::Neo4j),
        "influxdb" | "influx" => Ok(DatabaseType::InfluxDB),
        "surrealdb" | "surreal" => Ok(DatabaseType::SurrealDB),
        _ => Err(DatabaseError::Configuration(
            format!("Unknown database type: {}", s)
        )),
    }
}

/// Infer database type from connection string
fn infer_database_type(conn_str: &str) -> Result<DatabaseType> {
    if let Ok(parsed) = parse_connection_string(conn_str) {
        parse_database_type(&parsed.scheme)
    } else {
        Err(DatabaseError::Configuration(
            "Could not infer database type from connection string".to_string()
        ))
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builder_basic() {
        let config = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .pool_size(10)
            .timeout(30)
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::PostgreSQL);
        assert_eq!(config.pool_size, Some(10));
        assert_eq!(config.timeout_seconds, Some(30));
    }

    #[test]
    fn test_builder_missing_required() {
        let result = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_builder_invalid_pool_size() {
        let result = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .pool_size(0)
            .build();

        assert!(result.is_err());

        let result = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .pool_size(2000)
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_postgres_preset() {
        let config = ConnectionConfig::postgres("localhost", "mydb")
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::PostgreSQL);
        assert!(config.connection_string.contains("localhost"));
        assert!(config.connection_string.contains("mydb"));
    }

    #[test]
    fn test_mysql_preset() {
        let config = ConnectionConfig::mysql("localhost", "mydb")
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::MySQL);
    }

    #[test]
    fn test_sqlite_preset() {
        let config = ConnectionConfig::sqlite("./test.db")
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::SQLite);
    }

    #[test]
    fn test_sqlite_memory_preset() {
        let config = ConnectionConfig::sqlite_memory()
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::SQLite);
        assert!(config.connection_string.contains("memory"));
    }

    #[test]
    fn test_retry_policy_default() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.max_retries, 3);
        assert_eq!(policy.initial_delay_ms, 100);
    }

    #[test]
    fn test_retry_policy_no_retry() {
        let policy = RetryPolicy::no_retry();
        assert_eq!(policy.max_retries, 0);
    }

    #[test]
    fn test_retry_policy_aggressive() {
        let policy = RetryPolicy::aggressive();
        assert_eq!(policy.max_retries, 5);
    }

    #[test]
    fn test_retry_policy_calculate_delay() {
        let policy = RetryPolicy::default();
        
        let delay0 = policy.calculate_delay(0);
        assert_eq!(delay0.as_millis(), 100);

        let delay1 = policy.calculate_delay(1);
        assert_eq!(delay1.as_millis(), 200);

        let delay2 = policy.calculate_delay(2);
        assert_eq!(delay2.as_millis(), 400);

        // Test max delay cap
        let delay10 = policy.calculate_delay(10);
        assert_eq!(delay10.as_millis(), 5000);
    }

    #[test]
    fn test_parse_connection_string_postgres() {
        let parsed = parse_connection_string(
            "postgresql://user:pass@localhost:5432/mydb?sslmode=require"
        ).unwrap();

        assert_eq!(parsed.scheme, "postgresql");
        assert_eq!(parsed.username, Some("user".to_string()));
        assert_eq!(parsed.password, Some("pass".to_string()));
        assert_eq!(parsed.host, Some("localhost".to_string()));
        assert_eq!(parsed.port, Some(5432));
        assert_eq!(parsed.database, "mydb");
        assert_eq!(parsed.parameters.get("sslmode"), Some(&"require".to_string()));
    }

    #[test]
    fn test_parse_connection_string_sqlite() {
        let parsed = parse_connection_string("sqlite:///path/to/db.sqlite").unwrap();

        assert_eq!(parsed.scheme, "sqlite");
        assert_eq!(parsed.database, "/path/to/db.sqlite");
        assert!(parsed.host.is_none());
    }

    #[test]
    fn test_mask_password() {
        let conn_str = "postgresql://user:secret@localhost/mydb";
        let masked = mask_password(conn_str);
        
        assert!(masked.contains("***"));
        assert!(!masked.contains("secret"));
        assert!(masked.contains("user"));
        assert!(masked.contains("localhost"));
    }

    #[test]
    fn test_parse_database_type() {
        assert_eq!(parse_database_type("postgresql").unwrap(), DatabaseType::PostgreSQL);
        assert_eq!(parse_database_type("postgres").unwrap(), DatabaseType::PostgreSQL);
        assert_eq!(parse_database_type("mysql").unwrap(), DatabaseType::MySQL);
        assert_eq!(parse_database_type("sqlite").unwrap(), DatabaseType::SQLite);
        assert!(parse_database_type("unknown").is_err());
    }

    #[test]
    fn test_infer_database_type() {
        assert_eq!(
            infer_database_type("postgresql://localhost/test").unwrap(),
            DatabaseType::PostgreSQL
        );
        assert_eq!(
            infer_database_type("mysql://localhost/test").unwrap(),
            DatabaseType::MySQL
        );
        assert_eq!(
            infer_database_type("sqlite::memory:").unwrap(),
            DatabaseType::SQLite
        );
    }
}