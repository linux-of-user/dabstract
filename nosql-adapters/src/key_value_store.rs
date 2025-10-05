//! Key-Value Store Abstraction Layer
//!
//! This module provides a unified interface for key-value database operations
//! that can be implemented by Redis, Memcached, DynamoDB, and other key-value stores.
//!
//! ## Features
//!
//! - **Basic Operations**: GET, SET, DELETE with optional TTL
//! - **Batch Operations**: Multi-get, multi-set, pipelining
//! - **Data Structures**: Lists, Sets, Hashes, Sorted Sets
//! - **Pub/Sub**: Real-time messaging
//! - **Streams**: Event sourcing and message queues
//! - **Scanning**: Pattern-based key scanning
//!
//! ## Example
//!
//! ```rust,no_run
//! use nosql_adapters::key_value_store::{KeyValueStore, KeyValuePair};
//! use std::time::Duration;
//!
//! # async fn example(store: &impl KeyValueStore) -> Result<(), Box<dyn std::error::Error>> {
//! // Basic operations
//! store.set("user:1000", b"Alice".to_vec(), Some(Duration::from_secs(3600))).await?;
//! let value = store.get("user:1000").await?;
//!
//! // List operations
//! store.lpush("queue:tasks", &[b"task1".to_vec(), b"task2".to_vec()]).await?;
//! let task = store.lpop("queue:tasks").await?;
//!
//! // Hash operations
//! store.hset("user:1000:profile", "name", b"Alice".to_vec()).await?;
//! let profile = store.hgetall("user:1000:profile").await?;
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use universal_db_core::{
    Value, Result, DatabaseError,
    abstraction::result_set::{ResultSet, ResultSetBuilder, Row, ColumnMetadata, SqlType},
};

// ============================================================================
// Core Trait Definition
// ============================================================================

/// Key-Value Store trait for unified key-value database operations
///
/// This trait provides a database-agnostic interface for key-value operations
/// that can be implemented by Redis, Memcached, DynamoDB, and other key-value stores.
#[async_trait]
pub trait KeyValueStore: Send + Sync {
    // ========================================================================
    // Basic Operations
    // ========================================================================

    /// Get a value by key
    ///
    /// # Arguments
    ///
    /// * `key` - The key to retrieve
    ///
    /// # Returns
    ///
    /// The value as bytes, or None if the key doesn't exist
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;

    /// Set a key-value pair with optional TTL
    ///
    /// # Arguments
    ///
    /// * `key` - The key to set
    /// * `value` - The value as bytes
    /// * `ttl` - Optional time-to-live duration
    async fn set(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<()>;

    /// Delete a key
    ///
    /// # Arguments
    ///
    /// * `key` - The key to delete
    ///
    /// # Returns
    ///
    /// True if the key was deleted, false if it didn't exist
    async fn delete(&self, key: &str) -> Result<bool>;

    /// Check if a key exists
    ///
    /// # Arguments
    ///
    /// * `key` - The key to check
    ///
    /// # Returns
    ///
    /// True if the key exists, false otherwise
    async fn exists(&self, key: &str) -> Result<bool>;

    /// Set expiration time for a key
    ///
    /// # Arguments
    ///
    /// * `key` - The key to set expiration for
    /// * `ttl` - Time-to-live duration
    ///
    /// # Returns
    ///
    /// True if expiration was set, false if key doesn't exist
    async fn expire(&self, key: &str, ttl: Duration) -> Result<bool>;

    /// Get the time-to-live for a key
    ///
    /// # Arguments
    ///
    /// * `key` - The key to check
    ///
    /// # Returns
    ///
    /// The remaining TTL, or None if the key doesn't exist or has no expiration
    async fn ttl(&self, key: &str) -> Result<Option<Duration>>;

    // ========================================================================
    // Batch Operations
    // ========================================================================

    /// Get multiple values by keys
    ///
    /// # Arguments
    ///
    /// * `keys` - Slice of keys to retrieve
    ///
    /// # Returns
    ///
    /// Vector of optional values in the same order as keys
    async fn mget(&self, keys: &[&str]) -> Result<Vec<Option<Vec<u8>>>>;

    /// Set multiple key-value pairs
    ///
    /// # Arguments
    ///
    /// * `pairs` - Slice of (key, value) tuples
    async fn mset(&self, pairs: &[(&str, Vec<u8>)]) -> Result<()>;

    /// Delete multiple keys
    ///
    /// # Arguments
    ///
    /// * `keys` - Slice of keys to delete
    ///
    /// # Returns
    ///
    /// Number of keys that were deleted
    async fn mdel(&self, keys: &[&str]) -> Result<u64>;

    // ========================================================================
    // Numeric Operations
    // ========================================================================

    /// Increment a counter
    ///
    /// # Arguments
    ///
    /// * `key` - The key to increment
    /// * `delta` - Amount to increment by (can be negative for decrement)
    ///
    /// # Returns
    ///
    /// The new value after incrementing
    async fn incr(&self, key: &str, delta: i64) -> Result<i64>;

    // ========================================================================
    // List Operations
    // ========================================================================

    /// Push values to the left (head) of a list
    ///
    /// # Arguments
    ///
    /// * `key` - The list key
    /// * `values` - Values to push
    ///
    /// # Returns
    ///
    /// The new length of the list
    async fn lpush(&self, key: &str, values: &[Vec<u8>]) -> Result<u64>;

    /// Push values to the right (tail) of a list
    ///
    /// # Arguments
    ///
    /// * `key` - The list key
    /// * `values` - Values to push
    ///
    /// # Returns
    ///
    /// The new length of the list
    async fn rpush(&self, key: &str, values: &[Vec<u8>]) -> Result<u64>;

    /// Pop a value from the left (head) of a list
    ///
    /// # Arguments
    ///
    /// * `key` - The list key
    ///
    /// # Returns
    ///
    /// The popped value, or None if the list is empty
    async fn lpop(&self, key: &str) -> Result<Option<Vec<u8>>>;

    /// Pop a value from the right (tail) of a list
    ///
    /// # Arguments
    ///
    /// * `key` - The list key
    ///
    /// # Returns
    ///
    /// The popped value, or None if the list is empty
    async fn rpop(&self, key: &str) -> Result<Option<Vec<u8>>>;

    /// Get a range of values from a list
    ///
    /// # Arguments
    ///
    /// * `key` - The list key
    /// * `options` - Range options (start and stop indices)
    ///
    /// # Returns
    ///
    /// Vector of values in the specified range
    async fn lrange(&self, key: &str, options: ListOptions) -> Result<Vec<Vec<u8>>>;

    // ========================================================================
    // Set Operations
    // ========================================================================

    /// Add members to a set
    ///
    /// # Arguments
    ///
    /// * `key` - The set key
    /// * `members` - Members to add
    ///
    /// # Returns
    ///
    /// Number of members that were added (not including already existing members)
    async fn sadd(&self, key: &str, members: &[Vec<u8>]) -> Result<u64>;

    /// Remove members from a set
    ///
    /// # Arguments
    ///
    /// * `key` - The set key
    /// * `members` - Members to remove
    ///
    /// # Returns
    ///
    /// Number of members that were removed
    async fn srem(&self, key: &str, members: &[Vec<u8>]) -> Result<u64>;

    /// Get all members of a set
    ///
    /// # Arguments
    ///
    /// * `key` - The set key
    ///
    /// # Returns
    ///
    /// Vector of all members in the set
    async fn smembers(&self, key: &str) -> Result<Vec<Vec<u8>>>;

    /// Check if a value is a member of a set
    ///
    /// # Arguments
    ///
    /// * `key` - The set key
    /// * `member` - The member to check
    ///
    /// # Returns
    ///
    /// True if the member exists in the set, false otherwise
    async fn sismember(&self, key: &str, member: &[u8]) -> Result<bool>;

    // ========================================================================
    // Hash Operations
    // ========================================================================

    /// Set a field in a hash
    ///
    /// # Arguments
    ///
    /// * `key` - The hash key
    /// * `field` - The field name
    /// * `value` - The field value
    async fn hset(&self, key: &str, field: &str, value: Vec<u8>) -> Result<()>;

    /// Get a field from a hash
    ///
    /// # Arguments
    ///
    /// * `key` - The hash key
    /// * `field` - The field name
    ///
    /// # Returns
    ///
    /// The field value, or None if the field doesn't exist
    async fn hget(&self, key: &str, field: &str) -> Result<Option<Vec<u8>>>;

    /// Get all fields and values from a hash
    ///
    /// # Arguments
    ///
    /// * `key` - The hash key
    ///
    /// # Returns
    ///
    /// HashMap of all fields and values
    async fn hgetall(&self, key: &str) -> Result<HashMap<String, Vec<u8>>>;

    /// Delete fields from a hash
    ///
    /// # Arguments
    ///
    /// * `key` - The hash key
    /// * `fields` - Fields to delete
    ///
    /// # Returns
    ///
    /// Number of fields that were deleted
    async fn hdel(&self, key: &str, fields: &[&str]) -> Result<u64>;

    // ========================================================================
    // Sorted Set Operations
    // ========================================================================

    /// Add a member to a sorted set with a score
    ///
    /// # Arguments
    ///
    /// * `key` - The sorted set key
    /// * `score` - The score for ordering
    /// * `member` - The member to add
    ///
    /// # Returns
    ///
    /// True if the member was added, false if it already existed (score updated)
    async fn zadd(&self, key: &str, score: f64, member: Vec<u8>) -> Result<bool>;

    /// Get a range of members from a sorted set by index
    ///
    /// # Arguments
    ///
    /// * `key` - The sorted set key
    /// * `start` - Start index (0-based, can be negative)
    /// * `stop` - Stop index (inclusive, can be negative)
    ///
    /// # Returns
    ///
    /// Vector of (member, score) tuples
    async fn zrange(&self, key: &str, start: i64, stop: i64) -> Result<Vec<(Vec<u8>, f64)>>;

    // ========================================================================
    // Advanced Operations
    // ========================================================================

    /// Scan keys matching a pattern
    ///
    /// # Arguments
    ///
    /// * `options` - Scan options including pattern and cursor
    ///
    /// # Returns
    ///
    /// Vector of matching keys
    async fn scan(&self, options: ScanOptions) -> Result<Vec<String>>;

    /// Execute multiple commands in a pipeline
    ///
    /// # Arguments
    ///
    /// * `commands` - Vector of commands to execute
    ///
    /// # Returns
    ///
    /// Vector of results for each command
    async fn pipeline(&self, commands: Vec<KvCommand>) -> Result<Vec<KvResult>>;

    /// Publish a message to a channel
    ///
    /// # Arguments
    ///
    /// * `channel` - The channel name
    /// * `message` - The message to publish
    ///
    /// # Returns
    ///
    /// Number of subscribers that received the message
    async fn publish(&self, channel: &str, message: Vec<u8>) -> Result<u64>;

    /// Add an entry to a stream
    ///
    /// # Arguments
    ///
    /// * `stream` - The stream name
    /// * `fields` - Fields to add to the stream entry
    ///
    /// # Returns
    ///
    /// The ID of the added entry
    async fn xadd(&self, stream: &str, fields: Vec<HashField>) -> Result<String>;
}

// ============================================================================
// Supporting Types
// ============================================================================

/// Represents a key-value pair with optional TTL
#[derive(Debug, Clone, PartialEq)]
pub struct KeyValuePair {
    /// The key
    pub key: String,
    
    /// The value as bytes
    pub value: Vec<u8>,
    
    /// Optional time-to-live
    pub ttl: Option<Duration>,
}

impl KeyValuePair {
    /// Create a new key-value pair
    pub fn new(key: String, value: Vec<u8>) -> Self {
        Self {
            key,
            value,
            ttl: None,
        }
    }

    /// Create a new key-value pair with TTL
    pub fn with_ttl(key: String, value: Vec<u8>, ttl: Duration) -> Self {
        Self {
            key,
            value,
            ttl: Some(ttl),
        }
    }
}

/// Options for scanning keys
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Pattern to match keys (e.g., "user:*")
    pub pattern: Option<String>,
    
    /// Maximum number of keys to return
    pub count: Option<u64>,
    
    /// Cursor for pagination (database-specific)
    pub cursor: Option<String>,
}

impl ScanOptions {
    /// Create new scan options
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the pattern
    pub fn pattern(mut self, pattern: String) -> Self {
        self.pattern = Some(pattern);
        self
    }

    /// Set the count
    pub fn count(mut self, count: u64) -> Self {
        self.count = Some(count);
        self
    }

    /// Set the cursor
    pub fn cursor(mut self, cursor: String) -> Self {
        self.cursor = Some(cursor);
        self
    }
}

/// Options for list range operations
#[derive(Debug, Clone, Copy)]
pub struct ListOptions {
    /// Start index (0-based, can be negative for counting from end)
    pub start: i64,
    
    /// Stop index (inclusive, can be negative for counting from end)
    pub stop: i64,
}

impl ListOptions {
    /// Create new list options
    pub fn new(start: i64, stop: i64) -> Self {
        Self { start, stop }
    }

    /// Get all elements in the list
    pub fn all() -> Self {
        Self { start: 0, stop: -1 }
    }

    /// Get the first N elements
    pub fn first(n: i64) -> Self {
        Self { start: 0, stop: n - 1 }
    }

    /// Get the last N elements
    pub fn last(n: i64) -> Self {
        Self { start: -n, stop: -1 }
    }
}

/// Set operations for set data structures
#[derive(Debug, Clone, PartialEq)]
pub enum SetOperation {
    /// Add a member to the set
    Add(Vec<u8>),
    
    /// Remove a member from the set
    Remove(Vec<u8>),
    
    /// Check if a member exists in the set
    IsMember(Vec<u8>),
}

/// Hash field with name and value
#[derive(Debug, Clone, PartialEq)]
pub struct HashField {
    /// Field name
    pub field: String,
    
    /// Field value as bytes
    pub value: Vec<u8>,
}

impl HashField {
    /// Create a new hash field
    pub fn new(field: String, value: Vec<u8>) -> Self {
        Self { field, value }
    }
}

/// Key-value command for pipeline operations
#[derive(Debug, Clone)]
pub enum KvCommand {
    /// GET command
    Get { key: String },
    
    /// SET command
    Set { key: String, value: Vec<u8>, ttl: Option<Duration> },
    
    /// DELETE command
    Delete { key: String },
    
    /// INCREMENT command
    Incr { key: String, delta: i64 },
    
    /// LPUSH command
    LPush { key: String, values: Vec<Vec<u8>> },
    
    /// RPUSH command
    RPush { key: String, values: Vec<Vec<u8>> },
    
    /// SADD command
    SAdd { key: String, members: Vec<Vec<u8>> },
    
    /// HSET command
    HSet { key: String, field: String, value: Vec<u8> },
}

/// Result of a key-value command
#[derive(Debug, Clone)]
pub enum KvResult {
    /// Success with no value
    Ok,
    
    /// Success with a value
    Value(Option<Vec<u8>>),
    
    /// Success with multiple values
    Values(Vec<Option<Vec<u8>>>),
    
    /// Success with an integer result
    Integer(i64),
    
    /// Success with a boolean result
    Bool(bool),
    
    /// Error
    Error(String),
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Serialize a value to bytes using bincode
///
/// # Arguments
///
/// * `value` - The value to serialize
///
/// # Returns
///
/// The serialized bytes or an error
pub fn serialize_value<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| {
        DatabaseError::Serialization(format!("Failed to serialize value: {}", e))
    })
}

/// Deserialize bytes to a value using bincode
///
/// # Arguments
///
/// * `bytes` - The bytes to deserialize
///
/// # Returns
///
/// The deserialized value or an error
pub fn deserialize_value<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| {
        DatabaseError::Serialization(format!("Failed to deserialize value: {}", e))
    })
}

/// Convert a key-value pair to a Row for ResultSet
///
/// # Arguments
///
/// * `key` - The key
/// * `value` - The value as bytes
///
/// # Returns
///
/// A Row with "key" and "value" columns
pub fn key_value_to_row(key: &str, value: &[u8]) -> Row {
    let mut row = Row::new();
    row.insert("key".to_string(), Value::String(key.to_string()), 0);
    row.insert("value".to_string(), Value::Bytes(value.to_vec()), 1);
    row
}

/// Convert multiple key-value pairs to a ResultSet
///
/// # Arguments
///
/// * `pairs` - Vector of (key, value) tuples
///
/// # Returns
///
/// A ResultSet with "key" and "value" columns
pub fn key_values_to_result_set(pairs: Vec<(String, Vec<u8>)>) -> Result<ResultSet> {
    let mut builder = ResultSetBuilder::new();
    
    // Add column metadata
    builder.add_column(ColumnMetadata::new(
        "key".to_string(),
        SqlType::VarChar,
        false,
        0,
    ));
    builder.add_column(ColumnMetadata::new(
        "value".to_string(),
        SqlType::VarBinary,
        false,
        1,
    ));
    
    // Add rows
    for (key, value) in pairs {
        let row = key_value_to_row(&key, &value);
        builder.add_row(row)?;
    }
    
    builder.rows_affected(builder.rows.len() as u64);
    
    Ok(builder.build())
}

/// Convert a hash to a ResultSet
///
/// # Arguments
///
/// * `hash` - HashMap of field names to values
///
/// # Returns
///
/// A ResultSet with "field" and "value" columns
pub fn hash_to_result_set(hash: HashMap<String, Vec<u8>>) -> Result<ResultSet> {
    let mut builder = ResultSetBuilder::new();
    
    // Add column metadata
    builder.add_column(ColumnMetadata::new(
        "field".to_string(),
        SqlType::VarChar,
        false,
        0,
    ));
    builder.add_column(ColumnMetadata::new(
        "value".to_string(),
        SqlType::VarBinary,
        false,
        1,
    ));
    
    // Add rows
    for (field, value) in hash {
        let mut row = Row::new();
        row.insert("field".to_string(), Value::String(field), 0);
        row.insert("value".to_string(), Value::Bytes(value), 1);
        builder.add_row(row)?;
    }
    
    builder.rows_affected(builder.rows.len() as u64);
    
    Ok(builder.build())
}

/// Convert a list to a ResultSet
///
/// # Arguments
///
/// * `values` - Vector of values
///
/// # Returns
///
/// A ResultSet with "index" and "value" columns
pub fn list_to_result_set(values: Vec<Vec<u8>>) -> Result<ResultSet> {
    let mut builder = ResultSetBuilder::new();
    
    // Add column metadata
    builder.add_column(ColumnMetadata::new(
        "index".to_string(),
        SqlType::Integer,
        false,
        0,
    ));
    builder.add_column(ColumnMetadata::new(
        "value".to_string(),
        SqlType::VarBinary,
        false,
        1,
    ));
    
    // Add rows
    for (index, value) in values.into_iter().enumerate() {
        let mut row = Row::new();
        row.insert("index".to_string(), Value::I32(index as i32), 0);
        row.insert("value".to_string(), Value::Bytes(value), 1);
        builder.add_row(row)?;
    }
    
    builder.rows_affected(builder.rows.len() as u64);
    
    Ok(builder.build())
}

/// Convert a set to a ResultSet
///
/// # Arguments
///
/// * `members` - Vector of set members
///
/// # Returns
///
/// A ResultSet with a "member" column
pub fn set_to_result_set(members: Vec<Vec<u8>>) -> Result<ResultSet> {
    let mut builder = ResultSetBuilder::new();
    
    // Add column metadata
    builder.add_column(ColumnMetadata::new(
        "member".to_string(),
        SqlType::VarBinary,
        false,
        0,
    ));
    
    // Add rows
    for member in members {
        let mut row = Row::new();
        row.insert("member".to_string(), Value::Bytes(member), 0);
        builder.add_row(row)?;
    }
    
    builder.rows_affected(builder.rows.len() as u64);
    
    Ok(builder.build())
}

/// Convert a sorted set to a ResultSet
///
/// # Arguments
///
/// * `members` - Vector of (member, score) tuples
///
/// # Returns
///
/// A ResultSet with "member" and "score" columns
pub fn sorted_set_to_result_set(members: Vec<(Vec<u8>, f64)>) -> Result<ResultSet> {
    let mut builder = ResultSetBuilder::new();
    
    // Add column metadata
    builder.add_column(ColumnMetadata::new(
        "member".to_string(),
        SqlType::VarBinary,
        false,
        0,
    ));
    builder.add_column(ColumnMetadata::new(
        "score".to_string(),
        SqlType::Double,
        false,
        1,
    ));
    
    // Add rows
    for (member, score) in members {
        let mut row = Row::new();
        row.insert("member".to_string(), Value::Bytes(member), 0);
        row.insert("score".to_string(), Value::F64(score), 1);
        builder.add_row(row)?;
    }
    
    builder.rows_affected(builder.rows.len() as u64);
    
    Ok(builder.build())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_value_pair_creation() {
        let pair = KeyValuePair::new("key1".to_string(), b"value1".to_vec());
        assert_eq!(pair.key, "key1");
        assert_eq!(pair.value, b"value1");
        assert_eq!(pair.ttl, None);

        let pair_with_ttl = KeyValuePair::with_ttl(
            "key2".to_string(),
            b"value2".to_vec(),
            Duration::from_secs(60),
        );
        assert_eq!(pair_with_ttl.ttl, Some(Duration::from_secs(60)));
    }

    #[test]
    fn test_scan_options() {
        let options = ScanOptions::new()
            .pattern("user:*".to_string())
            .count(100);
        
        assert_eq!(options.pattern, Some("user:*".to_string()));
        assert_eq!(options.count, Some(100));
        assert_eq!(options.cursor, None);
    }

    #[test]
    fn test_list_options() {
        let all = ListOptions::all();
        assert_eq!(all.start, 0);
        assert_eq!(all.stop, -1);

        let first_10 = ListOptions::first(10);
        assert_eq!(first_10.start, 0);
        assert_eq!(first_10.stop, 9);

        let last_5 = ListOptions::last(5);
        assert_eq!(last_5.start, -5);
        assert_eq!(last_5.stop, -1);
    }

    #[test]
    fn test_hash_field() {
        let field = HashField::new("name".to_string(), b"Alice".to_vec());
        assert_eq!(field.field, "name");
        assert_eq!(field.value, b"Alice");
    }

    #[test]
    fn test_serialize_deserialize() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct TestData {
            id: u32,
            name: String,
        }

        let data = TestData {
            id: 42,
            name: "test".to_string(),
        };

        let bytes = serialize_value(&data).unwrap();
        let deserialized: TestData = deserialize_value(&bytes).unwrap();
        
        assert_eq!(data, deserialized);
    }

    #[test]
    fn test_key_value_to_row() {
        let row = key_value_to_row("test_key", b"test_value");
        
        assert!(row.contains("key"));
        assert!(row.contains("value"));
        
        let key: String = row.get("key").unwrap();
        assert_eq!(key, "test_key");
        
        let value: Vec<u8> = row.get("value").unwrap();
        assert_eq!(value, b"test_value");
    }

    #[test]
    fn test_key_values_to_result_set() {
        let pairs = vec![
            ("key1".to_string(), b"value1".to_vec()),
            ("key2".to_string(), b"value2".to_vec()),
            ("key3".to_string(), b"value3".to_vec()),
        ];

        let result_set = key_values_to_result_set(pairs).unwrap();
        
        assert_eq!(result_set.len(), 3);
        assert_eq!(result_set.columns().len(), 2);
        assert_eq!(result_set.columns()[0].name, "key");
        assert_eq!(result_set.columns()[1].name, "value");
        
        let first_row = result_set.first().unwrap();
        let key: String = first_row.get("key").unwrap();
        assert_eq!(key, "key1");
    }

    #[test]
    fn test_hash_to_result_set() {
        let mut hash = HashMap::new();
        hash.insert("field1".to_string(), b"value1".to_vec());
        hash.insert("field2".to_string(), b"value2".to_vec());

        let result_set = hash_to_result_set(hash).unwrap();
        
        assert_eq!(result_set.len(), 2);
        assert_eq!(result_set.columns().len(), 2);
        assert_eq!(result_set.columns()[0].name, "field");
        assert_eq!(result_set.columns()[1].name, "value");
    }

    #[test]
    fn test_list_to_result_set() {
        let values = vec![
            b"item1".to_vec(),
            b"item2".to_vec(),
            b"item3".to_vec(),
        ];

        let result_set = list_to_result_set(values).unwrap();
        
        assert_eq!(result_set.len(), 3);
        assert_eq!(result_set.columns().len(), 2);
        assert_eq!(result_set.columns()[0].name, "index");
        assert_eq!(result_set.columns()[1].name, "value");
        
        let first_row = result_set.first().unwrap();
        let index: i32 = first_row.get("index").unwrap();
        assert_eq!(index, 0);
    }

    #[test]
    fn test_set_to_result_set() {
        let members = vec![
            b"member1".to_vec(),
            b"member2".to_vec(),
        ];

        let result_set = set_to_result_set(members).unwrap();
        
        assert_eq!(result_set.len(), 2);
        assert_eq!(result_set.columns().len(), 1);
        assert_eq!(result_set.columns()[0].name, "member");
    }

    #[test]
    fn test_sorted_set_to_result_set() {
        let members = vec![
            (b"member1".to_vec(), 1.5),
            (b"member2".to_vec(), 2.5),
        ];

        let result_set = sorted_set_to_result_set(members).unwrap();
        
        assert_eq!(result_set.len(), 2);
        assert_eq!(result_set.columns().len(), 2);
        assert_eq!(result_set.columns()[0].name, "member");
        assert_eq!(result_set.columns()[1].name, "score");
        
        let first_row = result_set.first().unwrap();
        let score: f64 = first_row.get("score").unwrap();
        assert_eq!(score, 1.5);
    }

    #[test]
    fn test_kv_command_variants() {
        let get_cmd = KvCommand::Get { key: "test".to_string() };
        assert!(matches!(get_cmd, KvCommand::Get { .. }));

        let set_cmd = KvCommand::Set {
            key: "test".to_string(),
            value: b"value".to_vec(),
            ttl: None,
        };
        assert!(matches!(set_cmd, KvCommand::Set { .. }));
    }

    #[test]
    fn test_kv_result_variants() {
        let ok_result = KvResult::Ok;
        assert!(matches!(ok_result, KvResult::Ok));

        let value_result = KvResult::Value(Some(b"test".to_vec()));
        assert!(matches!(value_result, KvResult::Value(_)));

        let int_result = KvResult::Integer(42);
        assert!(matches!(int_result, KvResult::Integer(42)));
    }
}