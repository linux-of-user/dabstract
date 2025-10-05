//! NoSQL-specific abstraction traits
//!
//! This module defines traits for different NoSQL database paradigms:
//! - `DocumentStore`: Document-oriented databases (MongoDB, CouchDB)
//! - `KeyValueStore`: Key-value stores (Redis, DynamoDB)
//! - `GraphStore`: Graph databases (Neo4j, ArangoDB)
//! - `TimeSeriesStore`: Time-series databases (InfluxDB, TimescaleDB)
//!
//! These traits complement the core `Database` trait and provide
//! database-specific operations while maintaining a unified interface.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

// Re-export core types
use universal_db_core::Value;

// Import error types (will be defined in error.rs)
use crate::error::{NoSqlError, Result};

// ============================================================================
// Document Store Types
// ============================================================================

/// Document type for document-oriented databases
/// Uses JSON for flexible schema representation
pub type Document = serde_json::Value;

/// Filter for querying documents
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Filter {
    /// Filter conditions as a JSON object
    /// Supports MongoDB-style query operators: $eq, $ne, $gt, $lt, $gte, $lte, $in, $regex, etc.
    pub conditions: serde_json::Value,
}

impl Filter {
    /// Create a new empty filter (matches all documents)
    pub fn new() -> Self {
        Self {
            conditions: serde_json::json!({}),
        }
    }

    /// Create a filter from a JSON value
    pub fn from_json(conditions: serde_json::Value) -> Self {
        Self { conditions }
    }

    /// Create a simple equality filter
    pub fn eq(field: &str, value: serde_json::Value) -> Self {
        Self {
            conditions: serde_json::json!({ field: value }),
        }
    }
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

/// Update operations for documents
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Update {
    /// Update operations as a JSON object
    /// Supports MongoDB-style update operators: $set, $unset, $inc, $push, $pull, etc.
    pub operations: serde_json::Value,
}

impl Update {
    /// Create a new empty update
    pub fn new() -> Self {
        Self {
            operations: serde_json::json!({}),
        }
    }

    /// Create an update from a JSON value
    pub fn from_json(operations: serde_json::Value) -> Self {
        Self { operations }
    }

    /// Create a $set update operation
    pub fn set(fields: serde_json::Value) -> Self {
        Self {
            operations: serde_json::json!({ "$set": fields }),
        }
    }
}

impl Default for Update {
    fn default() -> Self {
        Self::new()
    }
}

/// Options for find operations
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindOptions {
    /// Fields to include/exclude in results (projection)
    pub projection: Option<serde_json::Value>,
    
    /// Sort order for results
    pub sort: Option<Vec<SortField>>,
    
    /// Maximum number of documents to return
    pub limit: Option<u64>,
    
    /// Number of documents to skip
    pub skip: Option<u64>,
}

/// Sort field specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SortField {
    /// Field name to sort by
    pub field: String,
    
    /// Sort direction
    pub direction: SortDirection,
}

/// Sort direction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortDirection {
    /// Ascending order
    Ascending,
    
    /// Descending order
    Descending,
}

/// Aggregation pipeline stage
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "stage", content = "params")]
pub enum AggregationStage {
    /// Match stage - filter documents
    Match(Filter),
    
    /// Group stage - group documents and compute aggregates
    Group {
        /// Field to group by (use null for single group)
        id: serde_json::Value,
        /// Aggregation operations
        fields: HashMap<String, AggregateOperation>,
    },
    
    /// Project stage - reshape documents
    Project(serde_json::Value),
    
    /// Sort stage - sort documents
    Sort(Vec<SortField>),
    
    /// Limit stage - limit number of documents
    Limit(u64),
    
    /// Skip stage - skip documents
    Skip(u64),
    
    /// Lookup stage - join with another collection
    Lookup {
        /// Collection to join with
        from: String,
        /// Local field
        local_field: String,
        /// Foreign field
        foreign_field: String,
        /// Output array field name
        as_field: String,
    },
    
    /// Unwind stage - deconstruct array field
    Unwind {
        /// Path to array field
        path: String,
        /// Preserve null and empty arrays
        preserve_null_and_empty: bool,
    },
}

/// Aggregation operation
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", content = "field")]
pub enum AggregateOperation {
    /// Sum of values
    Sum(String),
    
    /// Average of values
    Avg(String),
    
    /// Minimum value
    Min(String),
    
    /// Maximum value
    Max(String),
    
    /// Count of documents
    Count,
    
    /// First value
    First(String),
    
    /// Last value
    Last(String),
    
    /// Push values into array
    Push(String),
    
    /// Add values to set (unique)
    AddToSet(String),
}

/// Index keys specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexKeys {
    /// Fields to index with their sort order
    /// 1 for ascending, -1 for descending
    pub fields: HashMap<String, i32>,
}

impl IndexKeys {
    /// Create a new index keys specification
    pub fn new() -> Self {
        Self {
            fields: HashMap::new(),
        }
    }

    /// Add a field to the index
    pub fn add_field(mut self, field: String, ascending: bool) -> Self {
        self.fields.insert(field, if ascending { 1 } else { -1 });
        self
    }
}

impl Default for IndexKeys {
    fn default() -> Self {
        Self::new()
    }
}

/// Index options
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexOptions {
    /// Index name
    pub name: Option<String>,
    
    /// Unique index
    pub unique: bool,
    
    /// Sparse index (only index documents with the field)
    pub sparse: bool,
    
    /// TTL in seconds (for TTL indexes)
    pub expire_after_seconds: Option<u64>,
    
    /// Background index creation
    pub background: bool,
}

// ============================================================================
// Graph Store Types
// ============================================================================

/// Graph node
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    /// Node ID
    pub id: String,
    
    /// Node labels/types
    pub labels: Vec<String>,
    
    /// Node properties
    pub properties: HashMap<String, Value>,
}

impl Node {
    /// Create a new node
    pub fn new(id: String, labels: Vec<String>) -> Self {
        Self {
            id,
            labels,
            properties: HashMap::new(),
        }
    }

    /// Add a property to the node
    pub fn with_property(mut self, key: String, value: Value) -> Self {
        self.properties.insert(key, value);
        self
    }
}

/// Graph edge (relationship)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    /// Edge ID
    pub id: String,
    
    /// Source node ID
    pub from: String,
    
    /// Target node ID
    pub to: String,
    
    /// Edge type/label
    pub edge_type: String,
    
    /// Edge properties
    pub properties: HashMap<String, Value>,
}

impl Edge {
    /// Create a new edge
    pub fn new(id: String, from: String, to: String, edge_type: String) -> Self {
        Self {
            id,
            from,
            to,
            edge_type,
            properties: HashMap::new(),
        }
    }

    /// Add a property to the edge
    pub fn with_property(mut self, key: String, value: Value) -> Self {
        self.properties.insert(key, value);
        self
    }
}

/// Graph path (sequence of nodes and edges)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Path {
    /// Nodes in the path
    pub nodes: Vec<Node>,
    
    /// Edges in the path
    pub edges: Vec<Edge>,
}

impl Path {
    /// Create a new empty path
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }

    /// Get the length of the path (number of edges)
    pub fn length(&self) -> usize {
        self.edges.len()
    }

    /// Add a segment (node and edge) to the path
    pub fn add_segment(mut self, node: Node, edge: Option<Edge>) -> Self {
        self.nodes.push(node);
        if let Some(e) = edge {
            self.edges.push(e);
        }
        self
    }
}

impl Default for Path {
    fn default() -> Self {
        Self::new()
    }
}

/// Graph traversal pattern
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TraversalPattern {
    /// Follow outgoing edges
    OutgoingEdges {
        /// Edge types to follow (empty = all types)
        edge_types: Vec<String>,
    },
    
    /// Follow incoming edges
    IncomingEdges {
        /// Edge types to follow (empty = all types)
        edge_types: Vec<String>,
    },
    
    /// Follow edges in both directions
    BothDirections {
        /// Edge types to follow (empty = all types)
        edge_types: Vec<String>,
    },
    
    /// Custom traversal pattern (database-specific)
    Custom(String),
}

/// Query record (result from graph query)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    /// Fields in the record
    pub fields: HashMap<String, RecordValue>,
}

impl Record {
    /// Create a new empty record
    pub fn new() -> Self {
        Self {
            fields: HashMap::new(),
        }
    }

    /// Add a field to the record
    pub fn with_field(mut self, name: String, value: RecordValue) -> Self {
        self.fields.insert(name, value);
        self
    }
}

impl Default for Record {
    fn default() -> Self {
        Self::new()
    }
}

/// Value in a query record
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum RecordValue {
    /// Node value
    Node(Node),
    
    /// Edge value
    Edge(Edge),
    
    /// Path value
    Path(Path),
    
    /// Scalar value
    Scalar(Value),
    
    /// List of values
    List(Vec<RecordValue>),
}

// ============================================================================
// Time-Series Store Types
// ============================================================================

/// Tags for time-series data (indexed metadata)
pub type Tags = HashMap<String, String>;

/// Fields for time-series data (measured values)
pub type Fields = HashMap<String, FieldValue>;

/// Field value types for time-series data
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldValue {
    /// Floating point value
    Float(f64),
    
    /// Integer value
    Integer(i64),
    
    /// String value
    String(String),
    
    /// Boolean value
    Boolean(bool),
}

impl From<f64> for FieldValue {
    fn from(v: f64) -> Self {
        FieldValue::Float(v)
    }
}

impl From<i64> for FieldValue {
    fn from(v: i64) -> Self {
        FieldValue::Integer(v)
    }
}

impl From<String> for FieldValue {
    fn from(v: String) -> Self {
        FieldValue::String(v)
    }
}

impl From<bool> for FieldValue {
    fn from(v: bool) -> Self {
        FieldValue::Boolean(v)
    }
}

/// Time-series data point
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataPoint {
    /// Measurement name (like a table name)
    pub measurement: String,
    
    /// Tags (indexed metadata)
    pub tags: Tags,
    
    /// Fields (measured values)
    pub fields: Fields,
    
    /// Timestamp
    pub timestamp: DateTime<Utc>,
}

impl DataPoint {
    /// Create a new data point
    pub fn new(measurement: String, timestamp: DateTime<Utc>) -> Self {
        Self {
            measurement,
            tags: HashMap::new(),
            fields: HashMap::new(),
            timestamp,
        }
    }

    /// Add a tag
    pub fn with_tag(mut self, key: String, value: String) -> Self {
        self.tags.insert(key, value);
        self
    }

    /// Add a field
    pub fn with_field(mut self, key: String, value: FieldValue) -> Self {
        self.fields.insert(key, value);
        self
    }
}

/// Time range for queries
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeRange {
    /// Start time (inclusive)
    pub start: DateTime<Utc>,
    
    /// End time (inclusive)
    pub end: DateTime<Utc>,
}

impl TimeRange {
    /// Create a new time range
    pub fn new(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        Self { start, end }
    }

    /// Create a time range for the last N hours
    pub fn last_hours(hours: i64) -> Self {
        let end = Utc::now();
        let start = end - chrono::Duration::hours(hours);
        Self { start, end }
    }

    /// Create a time range for the last N days
    pub fn last_days(days: i64) -> Self {
        let end = Utc::now();
        let start = end - chrono::Duration::days(days);
        Self { start, end }
    }
}

/// Aggregation function for time-series data
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Aggregation {
    /// Mean/average
    Mean,
    
    /// Sum
    Sum,
    
    /// Count
    Count,
    
    /// Minimum
    Min,
    
    /// Maximum
    Max,
    
    /// First value
    First,
    
    /// Last value
    Last,
    
    /// Median
    Median,
    
    /// Standard deviation
    StdDev,
    
    /// Percentile
    Percentile(u8),
}

/// Aggregated data point
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedPoint {
    /// Timestamp (window start time)
    pub timestamp: DateTime<Utc>,
    
    /// Tags (if grouped by tags)
    pub tags: Tags,
    
    /// Aggregated values
    pub values: HashMap<String, f64>,
}

impl AggregatedPoint {
    /// Create a new aggregated point
    pub fn new(timestamp: DateTime<Utc>) -> Self {
        Self {
            timestamp,
            tags: HashMap::new(),
            values: HashMap::new(),
        }
    }
}

// ============================================================================
// Document Store Trait
// ============================================================================

/// Document store abstraction for document-oriented databases
///
/// Provides CRUD operations, querying, aggregation, and indexing
/// for document-based NoSQL databases like MongoDB and CouchDB.
#[async_trait]
pub trait DocumentStore: Send + Sync {
    /// Insert a single document into a collection
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `document` - Document to insert
    ///
    /// # Returns
    ///
    /// The ID of the inserted document
    async fn insert_one(&self, collection: &str, document: Document) -> Result<String>;

    /// Insert multiple documents into a collection
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `documents` - Documents to insert
    ///
    /// # Returns
    ///
    /// Vector of IDs of the inserted documents
    async fn insert_many(&self, collection: &str, documents: Vec<Document>) -> Result<Vec<String>>;

    /// Find a single document matching the filter
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `filter` - Query filter
    ///
    /// # Returns
    ///
    /// The matching document, or None if not found
    async fn find_one(&self, collection: &str, filter: Filter) -> Result<Option<Document>>;

    /// Find multiple documents matching the filter
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `filter` - Query filter
    /// * `options` - Query options (projection, sort, limit, skip)
    ///
    /// # Returns
    ///
    /// Vector of matching documents
    async fn find_many(
        &self,
        collection: &str,
        filter: Filter,
        options: FindOptions,
    ) -> Result<Vec<Document>>;

    /// Update a single document matching the filter
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `filter` - Query filter
    /// * `update` - Update operations
    ///
    /// # Returns
    ///
    /// Number of documents modified (0 or 1)
    async fn update_one(&self, collection: &str, filter: Filter, update: Update) -> Result<u64>;

    /// Update multiple documents matching the filter
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `filter` - Query filter
    /// * `update` - Update operations
    ///
    /// # Returns
    ///
    /// Number of documents modified
    async fn update_many(&self, collection: &str, filter: Filter, update: Update) -> Result<u64>;

    /// Delete a single document matching the filter
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `filter` - Query filter
    ///
    /// # Returns
    ///
    /// Number of documents deleted (0 or 1)
    async fn delete_one(&self, collection: &str, filter: Filter) -> Result<u64>;

    /// Delete multiple documents matching the filter
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `filter` - Query filter
    ///
    /// # Returns
    ///
    /// Number of documents deleted
    async fn delete_many(&self, collection: &str, filter: Filter) -> Result<u64>;

    /// Execute an aggregation pipeline
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `pipeline` - Aggregation pipeline stages
    ///
    /// # Returns
    ///
    /// Vector of result documents
    async fn aggregate(
        &self,
        collection: &str,
        pipeline: Vec<AggregationStage>,
    ) -> Result<Vec<Document>>;

    /// Create an index on a collection
    ///
    /// # Arguments
    ///
    /// * `collection` - Collection name
    /// * `keys` - Index keys specification
    /// * `options` - Index options
    ///
    /// # Returns
    ///
    /// The name of the created index
    async fn create_index(
        &self,
        collection: &str,
        keys: IndexKeys,
        options: IndexOptions,
    ) -> Result<String>;
}

// ============================================================================
// Key-Value Store Trait
// ============================================================================

/// Key-value store abstraction for key-value databases
///
/// Provides basic key-value operations, data structures (lists, sets, hashes),
/// and advanced features like TTL, pub/sub, and streams.
#[async_trait]
pub trait KeyValueStore: Send + Sync {
    // Basic Operations

    /// Get a value by key
    ///
    /// # Arguments
    ///
    /// * `key` - Key to retrieve
    ///
    /// # Returns
    ///
    /// The value as bytes, or None if key doesn't exist
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;

    /// Set a key-value pair with optional TTL
    ///
    /// # Arguments
    ///
    /// * `key` - Key to set
    /// * `value` - Value as bytes
    /// * `ttl` - Optional time-to-live duration
    async fn set(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<()>;

    /// Delete a key
    ///
    /// # Arguments
    ///
    /// * `key` - Key to delete
    ///
    /// # Returns
    ///
    /// True if key was deleted, false if key didn't exist
    async fn delete(&self, key: &str) -> Result<bool>;

    /// Check if a key exists
    ///
    /// # Arguments
    ///
    /// * `key` - Key to check
    ///
    /// # Returns
    ///
    /// True if key exists, false otherwise
    async fn exists(&self, key: &str) -> Result<bool>;

    // Batch Operations

    /// Get multiple values by keys
    ///
    /// # Arguments
    ///
    /// * `keys` - Keys to retrieve
    ///
    /// # Returns
    ///
    /// Vector of optional values (None for non-existent keys)
    async fn mget(&self, keys: &[&str]) -> Result<Vec<Option<Vec<u8>>>>;

    /// Set multiple key-value pairs
    ///
    /// # Arguments
    ///
    /// * `pairs` - Key-value pairs to set
    async fn mset(&self, pairs: &[(&str, Vec<u8>)]) -> Result<()>;

    // Counter Operations

    /// Increment a counter
    ///
    /// # Arguments
    ///
    /// * `key` - Key of the counter
    /// * `delta` - Amount to increment (can be negative)
    ///
    /// # Returns
    ///
    /// The new value after increment
    async fn incr(&self, key: &str, delta: i64) -> Result<i64>;

    // TTL Operations

    /// Set expiration time for a key
    ///
    /// # Arguments
    ///
    /// * `key` - Key to set expiration for
    /// * `ttl` - Time-to-live duration
    ///
    /// # Returns
    ///
    /// True if expiration was set, false if key doesn't exist
    async fn expire(&self, key: &str, ttl: Duration) -> Result<bool>;

    /// Get remaining time-to-live for a key
    ///
    /// # Arguments
    ///
    /// * `key` - Key to check
    ///
    /// # Returns
    ///
    /// Remaining TTL, or None if key doesn't exist or has no expiration
    async fn ttl(&self, key: &str) -> Result<Option<Duration>>;

    // List Operations

    /// Push values to the left (head) of a list
    ///
    /// # Arguments
    ///
    /// * `key` - List key
    /// * `values` - Values to push
    ///
    /// # Returns
    ///
    /// Length of the list after push
    async fn lpush(&self, key: &str, values: &[Vec<u8>]) -> Result<u64>;

    /// Push values to the right (tail) of a list
    ///
    /// # Arguments
    ///
    /// * `key` - List key
    /// * `values` - Values to push
    ///
    /// # Returns
    ///
    /// Length of the list after push
    async fn rpush(&self, key: &str, values: &[Vec<u8>]) -> Result<u64>;

    /// Pop a value from the left (head) of a list
    ///
    /// # Arguments
    ///
    /// * `key` - List key
    ///
    /// # Returns
    ///
    /// The popped value, or None if list is empty
    async fn lpop(&self, key: &str) -> Result<Option<Vec<u8>>>;

    /// Pop a value from the right (tail) of a list
    ///
    /// # Arguments
    ///
    /// * `key` - List key
    ///
    /// # Returns
    ///
    /// The popped value, or None if list is empty
    async fn rpop(&self, key: &str) -> Result<Option<Vec<u8>>>;

    /// Get a range of values from a list
    ///
    /// # Arguments
    ///
    /// * `key` - List key
    /// * `start` - Start index (0-based, negative counts from end)
    /// * `stop` - Stop index (inclusive, negative counts from end)
    ///
    /// # Returns
    ///
    /// Vector of values in the range
    async fn lrange(&self, key: &str, start: i64, stop: i64) -> Result<Vec<Vec<u8>>>;

    // Set Operations

    /// Add members to a set
    ///
    /// # Arguments
    ///
    /// * `key` - Set key
    /// * `members` - Members to add
    ///
    /// # Returns
    ///
    /// Number of members added (excluding duplicates)
    async fn sadd(&self, key: &str, members: &[Vec<u8>]) -> Result<u64>;

    /// Remove members from a set
    ///
    /// # Arguments
    ///
    /// * `key` - Set key
    /// * `members` - Members to remove
    ///
    /// # Returns
    ///
    /// Number of members removed
    async fn srem(&self, key: &str, members: &[Vec<u8>]) -> Result<u64>;

    /// Get all members of a set
    ///
    /// # Arguments
    ///
    /// * `key` - Set key
    ///
    /// # Returns
    ///
    /// Vector of all members
    async fn smembers(&self, key: &str) -> Result<Vec<Vec<u8>>>;

    /// Check if a value is a member of a set
    ///
    /// # Arguments
    ///
    /// * `key` - Set key
    /// * `member` - Member to check
    ///
    /// # Returns
    ///
    /// True if member exists in set, false otherwise
    async fn sismember(&self, key: &str, member: &[u8]) -> Result<bool>;

    // Hash Operations

    /// Set a field in a hash
    ///
    /// # Arguments
    ///
    /// * `key` - Hash key
    /// * `field` - Field name
    /// * `value` - Field value
    async fn hset(&self, key: &str, field: &str, value: Vec<u8>) -> Result<()>;

    /// Get a field from a hash
    ///
    /// # Arguments
    ///
    /// * `key` - Hash key
    /// * `field` - Field name
    ///
    /// # Returns
    ///
    /// Field value, or None if field doesn't exist
    async fn hget(&self, key: &str, field: &str) -> Result<Option<Vec<u8>>>;

    /// Get all fields and values from a hash
    ///
    /// # Arguments
    ///
    /// * `key` - Hash key
    ///
    /// # Returns
    ///
    /// HashMap of all fields and values
    async fn hgetall(&self, key: &str) -> Result<HashMap<String, Vec<u8>>>;

    /// Delete fields from a hash
    ///
    /// # Arguments
    ///
    /// * `key` - Hash key
    /// * `fields` - Fields to delete
    ///
    /// # Returns
    ///
    /// Number of fields deleted
    async fn hdel(&self, key: &str, fields: &[&str]) -> Result<u64>;
}

// ============================================================================
// Graph Store Trait
// ============================================================================

/// Graph store abstraction for graph databases
///
/// Provides operations for creating and querying graph structures,
/// including nodes, edges, paths, and graph algorithms.
#[async_trait]
pub trait GraphStore: Send + Sync {
    /// Create a new node in the graph
    ///
    /// # Arguments
    ///
    /// * `labels` - Node labels/types
    /// * `properties` - Node properties
    ///
    /// # Returns
    ///
    /// The ID of the created node
    async fn create_node(
        &self,
        labels: Vec<String>,
        properties: HashMap<String, Value>,
    ) -> Result<String>;

    /// Create a new edge between two nodes
    ///
    /// # Arguments
    ///
    /// * `from` - Source node ID
    /// * `to` - Target node ID
    /// * `edge_type` - Edge type/label
    /// * `properties` - Edge properties
    ///
    /// # Returns
    ///
    /// The ID of the created edge
    async fn create_edge(
        &self,
        from: &str,
        to: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> Result<String>;

    /// Find a node by ID
    ///
    /// # Arguments
    ///
    /// * `id` - Node ID
    ///
    /// # Returns
    ///
    /// The node, or None if not found
    async fn find_node(&self, id: &str) -> Result<Option<Node>>;

    /// Find nodes by labels and filter
    ///
    /// # Arguments
    ///
    /// * `labels` - Node labels to match
    /// * `filter` - Property filter
    ///
    /// # Returns
    ///
    /// Vector of matching nodes
    async fn find_nodes(&self, labels: Vec<String>, filter: Filter) -> Result<Vec<Node>>;

    /// Traverse the graph from a starting node
    ///
    /// # Arguments
    ///
    /// * `start` - Starting node ID
    /// * `pattern` - Traversal pattern
    /// * `depth` - Maximum traversal depth
    ///
    /// # Returns
    ///
    /// Vector of paths found
    async fn traverse(
        &self,
        start: &str,
        pattern: TraversalPattern,
        depth: u32,
    ) -> Result<Vec<Path>>;

    /// Execute a Cypher query
    ///
    /// # Arguments
    ///
    /// * `query` - Cypher query string
    /// * `params` - Query parameters
    ///
    /// # Returns
    ///
    /// Vector of result records
    async fn query_cypher(
        &self,
        query: &str,
        params: HashMap<String, Value>,
    ) -> Result<Vec<Record>>;

    /// Find the shortest path between two nodes
    ///
    /// # Arguments
    ///
    /// * `from` - Source node ID
    /// * `to` - Target node ID
    ///
    /// # Returns
    ///
    /// The shortest path, or None if no path exists
    async fn shortest_path(&self, from: &str, to: &str) -> Result<Option<Path>>;

    /// Delete a node from the graph
    ///
    /// # Arguments
    ///
    /// * `id` - Node ID
    ///
    /// # Returns
    ///
    /// True if node was deleted, false if node didn't exist
    async fn delete_node(&self, id: &str) -> Result<bool>;

    /// Delete an edge from the graph
    ///
    /// # Arguments
    ///
    /// * `id` - Edge ID
    ///
    /// # Returns
    ///
    /// True if edge was deleted, false if edge didn't exist
    async fn delete_edge(&self, id: &str) -> Result<bool>;
}

// ============================================================================
// Time-Series Store Trait
// ============================================================================

/// Time-series store abstraction for time-series databases
///
/// Provides operations for writing and querying time-series data,
/// including aggregations, retention policies, and continuous queries.
#[async_trait]
pub trait TimeSeriesStore: Send + Sync {
    /// Write a single data point
    ///
    /// # Arguments
    ///
    /// * `measurement` - Measurement name
    /// * `tags` - Tags (indexed metadata)
    /// * `fields` - Fields (measured values)
    /// * `timestamp` - Data point timestamp
    async fn write_point(
        &self,
        measurement: &str,
        tags: Tags,
        fields: Fields,
        timestamp: DateTime<Utc>,
    ) -> Result<()>;

    /// Write multiple data points
    ///
    /// # Arguments
    ///
    /// * `points` - Data points to write
    async fn write_points(&self, points: Vec<DataPoint>) -> Result<()>;

    /// Query data points in a time range
    ///
    /// # Arguments
    ///
    /// * `measurement` - Measurement name
    /// * `time_range` - Time range to query
    /// * `filters` - Additional filters on tags/fields
    ///
    /// # Returns
    ///
    /// Vector of matching data points
    async fn query(
        &self,
        measurement: &str,
        time_range: TimeRange,
        filters: Vec<Filter>,
    ) -> Result<Vec<DataPoint>>;

    /// Aggregate data over time windows
    ///
    /// # Arguments
    ///
    /// * `measurement` - Measurement name
    /// * `time_range` - Time range to aggregate
    /// * `aggregation` - Aggregation function
    /// * `window` - Time window duration
    ///
    /// # Returns
    ///
    /// Vector of aggregated points
    async fn aggregate(
        &self,
        measurement: &str,
        time_range: TimeRange,
        aggregation: Aggregation,
        window: Duration,
    ) -> Result<Vec<AggregatedPoint>>;

    /// Create a retention policy
    ///
    /// # Arguments
    ///
    /// * `name` - Policy name
    /// * `duration` - Data retention duration
    /// * `replication` - Replication factor
    async fn create_retention_policy(
        &self,
        name: &str,
        duration: Duration,
        replication: u32,
    ) -> Result<()>;

    /// Create a continuous query
    ///
    /// # Arguments
    ///
    /// * `name` - Query name
    /// * `query` - Query string
    async fn create_continuous_query(&self, name: &str, query: &str) -> Result<()>;

    /// Delete time series data
    ///
    /// # Arguments
    ///
    /// * `measurement` - Measurement name
    /// * `time_range` - Time range to delete
    ///
    /// # Returns
    ///
    /// Number of data points deleted
    async fn delete_series(&self, measurement: &str, time_range: TimeRange) -> Result<u64>;
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_creation() {
        let filter = Filter::new();
        assert_eq!(filter.conditions, serde_json::json!({}));

        let filter = Filter::eq("name", serde_json::json!("Alice"));
        assert_eq!(filter.conditions, serde_json::json!({"name": "Alice"}));
    }

    #[test]
    fn test_update_creation() {
        let update = Update::new();
        assert_eq!(update.operations, serde_json::json!({}));

        let update = Update::set(serde_json::json!({"age": 30}));
        assert_eq!(update.operations, serde_json::json!({"$set": {"age": 30}}));
    }

    #[test]
    fn test_sort_direction() {
        let asc = SortDirection::Ascending;
        let desc = SortDirection::Descending;
        assert_ne!(asc, desc);
    }

    #[test]
    fn test_index_keys() {
        let keys = IndexKeys::new()
            .add_field("name".to_string(), true)
            .add_field("age".to_string(), false);
        
        assert_eq!(keys.fields.get("name"), Some(&1));
        assert_eq!(keys.fields.get("age"), Some(&-1));
    }

    #[test]
    fn test_node_creation() {
        let node = Node::new("1".to_string(), vec!["User".to_string()])
            .with_property("name".to_string(), Value::String("Alice".to_string()));
        
        assert_eq!(node.id, "1");
        assert_eq!(node.labels, vec!["User"]);
        assert_eq!(node.properties.len(), 1);
    }

    #[test]
    fn test_edge_creation() {
        let edge = Edge::new(
            "e1".to_string(),
            "n1".to_string(),
            "n2".to_string(),
            "KNOWS".to_string(),
        )
        .with_property("since".to_string(), Value::I32(2020));
        
        assert_eq!(edge.id, "e1");
        assert_eq!(edge.from, "n1");
        assert_eq!(edge.to, "n2");
        assert_eq!(edge.edge_type, "KNOWS");
        assert_eq!(edge.properties.len(), 1);
    }

    #[test]
    fn test_path_length() {
        let path = Path::new();
        assert_eq!(path.length(), 0);

        let node = Node::new("1".to_string(), vec![]);
        let path = path.add_segment(node, None);
        assert_eq!(path.length(), 0);
    }

    #[test]
    fn test_data_point_creation() {
        let now = Utc::now();
        let point = DataPoint::new("temperature".to_string(), now)
            .with_tag("location".to_string(), "room1".to_string())
            .with_field("value".to_string(), FieldValue::Float(22.5));
        
        assert_eq!(point.measurement, "temperature");
        assert_eq!(point.tags.len(), 1);
        assert_eq!(point.fields.len(), 1);
    }

    #[test]
    fn test_time_range() {
        let range = TimeRange::last_hours(24);
        assert!(range.start < range.end);
        
        let duration = range.end.signed_duration_since(range.start);
        assert_eq!(duration.num_hours(), 24);
    }

    #[test]
    fn test_field_value_conversions() {
        let fv: FieldValue = 42.5.into();
        assert!(matches!(fv, FieldValue::Float(42.5)));

        let fv: FieldValue = 42i64.into();
        assert!(matches!(fv, FieldValue::Integer(42)));

        let fv: FieldValue = "test".to_string().into();
        assert!(matches!(fv, FieldValue::String(_)));

        let fv: FieldValue = true.into();
        assert!(matches!(fv, FieldValue::Boolean(true)));
    }

    #[test]
    fn test_aggregation_variants() {
        let agg = Aggregation::Mean;
        assert_eq!(agg, Aggregation::Mean);

        let agg = Aggregation::Percentile(95);
        assert!(matches!(agg, Aggregation::Percentile(95)));
    }

    #[test]
    fn test_traversal_pattern() {
        let pattern = TraversalPattern::OutgoingEdges {
            edge_types: vec!["KNOWS".to_string()],
        };
        
        match pattern {
            TraversalPattern::OutgoingEdges { edge_types } => {
                assert_eq!(edge_types.len(), 1);
            }
            _ => panic!("Wrong pattern type"),
        }
    }

    #[test]
    fn test_record_creation() {
        let record = Record::new()
            .with_field(
                "user".to_string(),
                RecordValue::Scalar(Value::String("Alice".to_string())),
            );
        
        assert_eq!(record.fields.len(), 1);
    }
}