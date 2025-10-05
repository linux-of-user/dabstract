# NoSQL Database Adapters

A unified interface for NoSQL databases with intelligent SQL-to-NoSQL query translation, providing seamless integration of document stores, key-value stores, graph databases, and time-series databases into the universal database abstraction layer.

## Purpose

The `nosql-adapters` crate provides:

- **Unified Interface**: Common abstraction layer across diverse NoSQL database types
- **SQL Translation**: Intelligent translation of SQL queries to native NoSQL operations
- **Type Safety**: Strongly-typed Rust interfaces for all NoSQL operations
- **Performance**: Database-specific optimizations while maintaining abstraction
- **Flexibility**: Support for both SQL-like queries and native NoSQL operations
- **Consistency**: Unified result format across all NoSQL databases

## Architecture Overview

The NoSQL adapters module employs a multi-layered architecture:

### Adapter Pattern
Each NoSQL database has a dedicated adapter implementing common traits:
- `DocumentStore` trait for document databases (MongoDB, CouchDB)
- `KeyValueStore` trait for key-value databases (Redis, DynamoDB)
- `GraphStore` trait for graph databases (Neo4j)
- `TimeSeriesStore` trait for time-series databases (InfluxDB)

### SQL-to-NoSQL Query Translation
Intelligent query translation engine that:
- Parses SQL queries using the core SQL parser
- Analyzes query structure and intent
- Translates to optimal native NoSQL operations
- Handles limitations and unsupported features gracefully
- Provides fallback strategies for complex operations

### Unified Result Format
All adapters return results in a consistent format:
- Common `ResultSet` type for query results
- Standardized error types across databases
- Metadata about query execution (timing, rows affected, etc.)
- Support for streaming large result sets

### Database-Specific Optimizations
While maintaining abstraction, each adapter leverages:
- Native query languages (CQL, Cypher, InfluxQL)
- Database-specific features (aggregation pipelines, graph algorithms)
- Optimal data structures and indexing strategies
- Connection pooling and caching tailored to each database

## Planned Directory Structure

```
nosql-adapters/
├── src/
│   ├── lib.rs                    # Module entry point, trait definitions
│   ├── error.rs                  # NoSQL-specific error types
│   ├── result.rs                 # Unified result format
│   │
│   ├── document_store.rs         # Document database abstraction
│   ├── document_store/
│   │   ├── mongodb.rs            # MongoDB adapter
│   │   ├── couchdb.rs            # CouchDB adapter
│   │   └── common.rs             # Shared document store utilities
│   │
│   ├── key_value_store.rs        # Key-value store abstraction
│   ├── key_value_store/
│   │   ├── redis.rs              # Redis adapter
│   │   ├── dynamodb.rs           # DynamoDB adapter
│   │   └── common.rs             # Shared KV store utilities
│   │
│   ├── wide_column_store.rs      # Wide-column store abstraction
│   ├── wide_column_store/
│   │   ├── cassandra.rs          # Cassandra adapter
│   │   └── common.rs             # Shared wide-column utilities
│   │
│   ├── graph_store.rs            # Graph database abstraction
│   ├── graph_store/
│   │   ├── neo4j.rs              # Neo4j adapter
│   │   └── common.rs             # Shared graph utilities
│   │
│   ├── time_series.rs            # Time-series database abstraction
│   ├── time_series/
│   │   ├── influxdb.rs           # InfluxDB adapter
│   │   └── common.rs             # Shared time-series utilities
│   │
│   ├── search_engine.rs          # Search engine abstraction
│   ├── search_engine/
│   │   ├── elasticsearch.rs      # Elasticsearch adapter
│   │   └── common.rs             # Shared search utilities
│   │
│   ├── multi_model.rs            # Multi-model database abstraction
│   ├── multi_model/
│   │   ├── surrealdb.rs          # SurrealDB adapter
│   │   └── common.rs             # Shared multi-model utilities
│   │
│   ├── sql_translator.rs         # SQL-to-NoSQL query translation
│   ├── sql_translator/
│   │   ├── select.rs             # SELECT query translation
│   │   ├── insert.rs             # INSERT query translation
│   │   ├── update.rs             # UPDATE query translation
│   │   ├── delete.rs             # DELETE query translation
│   │   ├── join.rs               # JOIN translation strategies
│   │   ├── aggregation.rs        # Aggregation translation
│   │   └── optimizer.rs          # Query optimization for NoSQL
│   │
│   └── utils/
│       ├── connection_pool.rs    # NoSQL connection pooling
│       ├── serialization.rs      # Data serialization utilities
│       └── retry.rs              # Retry logic for transient failures
│
├── tests/
│   ├── mongodb_tests.rs          # MongoDB integration tests
│   ├── redis_tests.rs            # Redis integration tests
│   ├── cassandra_tests.rs        # Cassandra integration tests
│   ├── neo4j_tests.rs            # Neo4j integration tests
│   ├── influxdb_tests.rs         # InfluxDB integration tests
│   ├── elasticsearch_tests.rs    # Elasticsearch integration tests
│   ├── surrealdb_tests.rs        # SurrealDB integration tests
│   ├── sql_translation_tests.rs  # SQL translation tests
│   └── common/
│       └── test_utils.rs         # Shared test utilities
│
├── benches/
│   ├── document_store_bench.rs   # Document store benchmarks
│   ├── key_value_bench.rs        # Key-value store benchmarks
│   ├── graph_bench.rs            # Graph database benchmarks
│   └── translation_bench.rs      # SQL translation benchmarks
│
├── examples/
│   ├── mongodb_example.rs        # MongoDB usage examples
│   ├── redis_example.rs          # Redis usage examples
│   ├── neo4j_example.rs          # Neo4j usage examples
│   └── sql_translation.rs        # SQL translation examples
│
├── Cargo.toml
└── README.md
```

## Supported NoSQL Databases

### MongoDB
**Type**: Document Store  
**Features**:
- Full CRUD operations on documents and collections
- Rich query language with filters, projections, and sorting
- Aggregation pipeline for complex data transformations
- Multi-document ACID transactions (MongoDB 4.0+)
- Change streams for real-time data monitoring
- GridFS for large file storage
- Geospatial queries and indexing
- Text search capabilities

**SQL Translation Support**:
- ✅ SELECT with WHERE, ORDER BY, LIMIT, OFFSET
- ✅ INSERT, UPDATE, DELETE operations
- ✅ Aggregations (COUNT, SUM, AVG, MIN, MAX, GROUP BY)
- ⚠️ JOINs (via $lookup aggregation stage, limited)
- ⚠️ Subqueries (via aggregation pipeline)
- ❌ Complex multi-table JOINs

### Redis
**Type**: In-Memory Key-Value Store  
**Features**:
- High-performance key-value operations (GET, SET, DEL)
- Rich data structures: Strings, Lists, Sets, Sorted Sets, Hashes, Bitmaps, HyperLogLogs, Streams
- Pub/Sub messaging for real-time communication
- Redis Streams for event sourcing and message queues
- Transactions with MULTI/EXEC
- Lua scripting for atomic operations
- Persistence options (RDB snapshots, AOF logs)
- Cluster mode for horizontal scaling
- Geospatial indexing and queries

**SQL Translation Support**:
- ✅ Simple SELECT by key (GET operations)
- ✅ INSERT/UPDATE (SET operations)
- ✅ DELETE operations
- ⚠️ Range queries (via sorted sets, limited)
- ❌ Complex queries, JOINs, aggregations
- 💡 Best used with native Redis commands

### Cassandra
**Type**: Wide-Column Store  
**Features**:
- Distributed architecture with no single point of failure
- CQL (Cassandra Query Language) similar to SQL
- Tunable consistency levels
- High write throughput and linear scalability
- Time-series data optimization
- Materialized views for query optimization
- Lightweight transactions (LWT)
- User-defined types and functions

**SQL Translation Support**:
- ✅ SELECT with WHERE (on partition/clustering keys)
- ✅ INSERT, UPDATE, DELETE operations
- ✅ Basic aggregations (COUNT, SUM, AVG)
- ⚠️ WHERE clauses (limited to indexed columns)
- ⚠️ ORDER BY (only on clustering columns)
- ❌ JOINs, subqueries, complex aggregations

### Elasticsearch
**Type**: Search and Analytics Engine  
**Features**:
- Full-text search with relevance scoring
- Real-time indexing and search
- Aggregations for analytics and visualization
- Geospatial search and filtering
- Machine learning features (anomaly detection, forecasting)
- SQL interface (Elasticsearch SQL)
- RESTful API
- Distributed architecture with automatic sharding

**SQL Translation Support**:
- ✅ SELECT with full-text search
- ✅ WHERE clauses with filters
- ✅ Aggregations (GROUP BY, COUNT, SUM, AVG)
- ✅ ORDER BY and pagination
- ⚠️ JOINs (via nested documents or parent-child relationships)
- ❌ Complex multi-index JOINs
- 💡 Native Elasticsearch SQL also available

### SurrealDB
**Type**: Multi-Model Database  
**Features**:
- Document, graph, and relational data models
- SurrealQL (SQL-like query language)
- Real-time subscriptions
- Built-in authentication and permissions
- ACID transactions
- Graph traversals and relationships
- Embedded and distributed modes
- WebSocket and HTTP APIs

**SQL Translation Support**:
- ✅ Full SQL support (native SQL-like language)
- ✅ SELECT, INSERT, UPDATE, DELETE
- ✅ JOINs and relationships
- ✅ Aggregations and subqueries
- ✅ Graph traversals
- 💡 Minimal translation needed due to SQL-like syntax

### Neo4j
**Type**: Graph Database  
**Features**:
- Native graph storage and processing
- Cypher query language for pattern matching
- ACID transactions
- Graph algorithms library (shortest path, centrality, community detection)
- Full-text search integration
- Spatial data support
- Causal clustering for high availability
- Visualization tools

**SQL Translation Support**:
- ⚠️ SELECT → Cypher MATCH patterns
- ⚠️ INSERT → CREATE nodes/relationships
- ⚠️ UPDATE → SET properties
- ⚠️ DELETE → DELETE nodes/relationships
- ⚠️ JOINs → Graph traversals
- ❌ Traditional SQL aggregations (use Cypher aggregations)
- 💡 Best used with native Cypher queries

### InfluxDB
**Type**: Time-Series Database  
**Features**:
- Optimized for time-series data ingestion and queries
- InfluxQL and Flux query languages
- Automatic data retention and downsampling
- Continuous queries for real-time aggregations
- High write throughput
- Built-in visualization (Chronograf)
- Telegraf for data collection
- Kapacitor for alerting

**SQL Translation Support**:
- ✅ SELECT with time-range filters
- ✅ INSERT (line protocol)
- ✅ Aggregations over time windows
- ⚠️ WHERE clauses (optimized for time ranges)
- ⚠️ GROUP BY (time-based grouping)
- ❌ JOINs, complex subqueries
- 💡 Best used with InfluxQL or Flux

### DynamoDB
**Type**: Managed NoSQL Key-Value and Document Store  
**Features**:
- Fully managed AWS service
- Single-digit millisecond latency
- Automatic scaling
- Global tables for multi-region replication
- DynamoDB Streams for change data capture
- Transactions across multiple items
- PartiQL for SQL-like queries
- On-demand and provisioned capacity modes

**SQL Translation Support**:
- ✅ SELECT by partition key and sort key
- ✅ INSERT, UPDATE, DELETE operations
- ⚠️ WHERE clauses (limited to key conditions and filters)
- ⚠️ Aggregations (via application-level processing)
- ❌ JOINs, complex queries
- 💡 PartiQL provides SQL-like interface

## SQL Translation

The SQL translation engine intelligently converts SQL queries to optimal NoSQL operations while handling database-specific limitations.

### SELECT Query Translation

**SQL Input**:
```sql
SELECT name, age, city FROM users WHERE age > 25 ORDER BY name LIMIT 10;
```

**MongoDB Translation**:
```javascript
db.users.find(
  { age: { $gt: 25 } },
  { name: 1, age: 1, city: 1, _id: 0 }
).sort({ name: 1 }).limit(10);
```

**Elasticsearch Translation**:
```json
{
  "query": { "range": { "age": { "gt": 25 } } },
  "_source": ["name", "age", "city"],
  "sort": [{ "name": "asc" }],
  "size": 10
}
```

**Cassandra Translation**:
```sql
SELECT name, age, city FROM users WHERE age > 25 LIMIT 10 ALLOW FILTERING;
```

### INSERT Query Translation

**SQL Input**:
```sql
INSERT INTO users (name, age, city) VALUES ('Alice', 30, 'NYC');
```

**MongoDB Translation**:
```javascript
db.users.insertOne({ name: 'Alice', age: 30, city: 'NYC' });
```

**Redis Translation**:
```
HSET user:alice name "Alice" age 30 city "NYC"
SADD users "user:alice"
```

**DynamoDB Translation**:
```json
{
  "TableName": "users",
  "Item": {
    "id": { "S": "generated-uuid" },
    "name": { "S": "Alice" },
    "age": { "N": "30" },
    "city": { "S": "NYC" }
  }
}
```

### UPDATE Query Translation

**SQL Input**:
```sql
UPDATE users SET age = 31 WHERE name = 'Alice';
```

**MongoDB Translation**:
```javascript
db.users.updateMany(
  { name: 'Alice' },
  { $set: { age: 31 } }
);
```

**Cassandra Translation**:
```sql
UPDATE users SET age = 31 WHERE name = 'Alice';
```

### DELETE Query Translation

**SQL Input**:
```sql
DELETE FROM users WHERE age < 18;
```

**MongoDB Translation**:
```javascript
db.users.deleteMany({ age: { $lt: 18 } });
```

**Neo4j Translation**:
```cypher
MATCH (u:User) WHERE u.age < 18 DELETE u;
```

### JOIN Translation

**SQL Input**:
```sql
SELECT u.name, o.total 
FROM users u 
JOIN orders o ON u.id = o.user_id 
WHERE u.city = 'NYC';
```

**MongoDB Translation** (using $lookup):
```javascript
db.users.aggregate([
  { $match: { city: 'NYC' } },
  { $lookup: {
      from: 'orders',
      localField: '_id',
      foreignField: 'user_id',
      as: 'orders'
  }},
  { $unwind: '$orders' },
  { $project: { name: 1, total: '$orders.total' } }
]);
```

**Application-Level Join** (for databases without native join support):
```rust
// 1. Query users
let users = db.query("SELECT * FROM users WHERE city = 'NYC'").await?;

// 2. Extract user IDs
let user_ids: Vec<_> = users.iter().map(|u| u.id).collect();

// 3. Query orders
let orders = db.query("SELECT * FROM orders WHERE user_id IN (?)", user_ids).await?;

// 4. Join in application memory
let results = join_results(users, orders);
```

### Aggregation Translation

**SQL Input**:
```sql
SELECT city, COUNT(*) as count, AVG(age) as avg_age 
FROM users 
GROUP BY city 
HAVING COUNT(*) > 10;
```

**MongoDB Translation**:
```javascript
db.users.aggregate([
  { $group: {
      _id: '$city',
      count: { $sum: 1 },
      avg_age: { $avg: '$age' }
  }},
  { $match: { count: { $gt: 10 } } },
  { $project: {
      city: '$_id',
      count: 1,
      avg_age: 1,
      _id: 0
  }}
]);
```

**InfluxDB Translation**:
```sql
SELECT COUNT(age), MEAN(age) 
FROM users 
GROUP BY city 
HAVING COUNT(age) > 10;
```

### Limitations and Unsupported Features

Each database has specific limitations documented in the adapter:

**MongoDB**:
- ❌ Complex multi-collection JOINs (limited to $lookup)
- ❌ Window functions
- ⚠️ Subqueries (can be emulated with aggregation pipeline)

**Redis**:
- ❌ Complex queries beyond key-based access
- ❌ JOINs, aggregations
- ❌ WHERE clauses on non-key fields

**Cassandra**:
- ❌ JOINs
- ❌ Subqueries
- ⚠️ WHERE clauses (only on partition/clustering keys or with ALLOW FILTERING)
- ⚠️ ORDER BY (only on clustering columns)

**Neo4j**:
- ⚠️ Traditional SQL semantics (use Cypher instead)
- ❌ Table-based operations (graph-oriented)

**InfluxDB**:
- ❌ JOINs across measurements
- ⚠️ UPDATE/DELETE (limited, not recommended for time-series)

## Document Store Adapter

The `DocumentStore` trait provides a unified interface for document-oriented databases.

### Core Trait Definition

```rust
#[async_trait]
pub trait DocumentStore: Send + Sync {
    // CRUD Operations
    async fn insert_one(&self, collection: &str, document: Document) -> Result<InsertResult>;
    async fn insert_many(&self, collection: &str, documents: Vec<Document>) -> Result<InsertManyResult>;
    async fn find_one(&self, collection: &str, filter: Filter) -> Result<Option<Document>>;
    async fn find_many(&self, collection: &str, query: Query) -> Result<Cursor>;
    async fn update_one(&self, collection: &str, filter: Filter, update: Update) -> Result<UpdateResult>;
    async fn update_many(&self, collection: &str, filter: Filter, update: Update) -> Result<UpdateResult>;
    async fn delete_one(&self, collection: &str, filter: Filter) -> Result<DeleteResult>;
    async fn delete_many(&self, collection: &str, filter: Filter) -> Result<DeleteResult>;
    
    // Advanced Queries
    async fn aggregate(&self, collection: &str, pipeline: Pipeline) -> Result<Cursor>;
    async fn count(&self, collection: &str, filter: Filter) -> Result<u64>;
    async fn distinct(&self, collection: &str, field: &str, filter: Filter) -> Result<Vec<Value>>;
    
    // Transactions
    async fn start_transaction(&self) -> Result<Transaction>;
    
    // Indexing
    async fn create_index(&self, collection: &str, keys: IndexKeys, options: IndexOptions) -> Result<String>;
    async fn list_indexes(&self, collection: &str) -> Result<Vec<IndexInfo>>;
    async fn drop_index(&self, collection: &str, name: &str) -> Result<()>;
}
```

### CRUD Operations

**Create (Insert)**:
- Single document insertion with automatic ID generation
- Bulk insertion with batch optimization
- Validation against schema (if defined)
- Duplicate key handling

**Read (Find)**:
- Flexible filtering with operators ($eq, $gt, $lt, $in, $regex, etc.)
- Projection to select specific fields
- Sorting by multiple fields
- Pagination with skip/limit
- Cursor-based iteration for large result sets

**Update**:
- Update operators ($set, $inc, $push, $pull, etc.)
- Upsert support (insert if not exists)
- Array updates and modifications
- Atomic operations

**Delete**:
- Single and bulk deletion
- Soft delete support (mark as deleted)
- Cascade deletion (if relationships defined)

### Complex Queries

**Filtering**:
```rust
let filter = doc! {
    "age": { "$gte": 18, "$lte": 65 },
    "city": { "$in": ["NYC", "LA", "Chicago"] },
    "status": "active"
};
```

**Projections**:
```rust
let projection = doc! {
    "name": 1,
    "email": 1,
    "_id": 0
};
```

**Sorting**:
```rust
let sort = doc! {
    "created_at": -1,  // Descending
    "name": 1          // Ascending
};
```

### Aggregation Pipeline

MongoDB-style aggregation pipeline for complex data transformations:

```rust
let pipeline = vec![
    doc! { "$match": { "status": "active" } },
    doc! { "$group": {
        "_id": "$city",
        "total_users": { "$sum": 1 },
        "avg_age": { "$avg": "$age" }
    }},
    doc! { "$sort": { "total_users": -1 } },
    doc! { "$limit": 10 }
];
```

**Supported Stages**:
- `$match`: Filter documents
- `$group`: Group and aggregate
- `$project`: Reshape documents
- `$sort`: Sort results
- `$limit` / `$skip`: Pagination
- `$lookup`: Join with other collections
- `$unwind`: Deconstruct arrays
- `$addFields`: Add computed fields

### Transactions

Multi-document ACID transactions for supported databases:

```rust
let mut transaction = store.start_transaction().await?;

transaction.insert_one("users", user_doc).await?;
transaction.update_one("accounts", filter, update).await?;
transaction.delete_one("sessions", filter).await?;

transaction.commit().await?;
// Or: transaction.rollback().await?;
```

## Key-Value Store Adapter

The `KeyValueStore` trait provides a unified interface for key-value databases.

### Core Trait Definition

```rust
#[async_trait]
pub trait KeyValueStore: Send + Sync {
    // Basic Operations
    async fn get(&self, key: &str) -> Result<Option<Value>>;
    async fn set(&self, key: &str, value: Value, ttl: Option<Duration>) -> Result<()>;
    async fn delete(&self, key: &str) -> Result<bool>;
    async fn exists(&self, key: &str) -> Result<bool>;
    async fn expire(&self, key: &str, ttl: Duration) -> Result<bool>;
    
    // Batch Operations
    async fn mget(&self, keys: &[&str]) -> Result<Vec<Option<Value>>>;
    async fn mset(&self, pairs: &[(&str, Value)]) -> Result<()>;
    async fn mdel(&self, keys: &[&str]) -> Result<u64>;
    
    // Data Structures
    async fn list_push(&self, key: &str, values: &[Value]) -> Result<u64>;
    async fn list_pop(&self, key: &str) -> Result<Option<Value>>;
    async fn list_range(&self, key: &str, start: i64, stop: i64) -> Result<Vec<Value>>;
    
    async fn set_add(&self, key: &str, members: &[Value]) -> Result<u64>;
    async fn set_members(&self, key: &str) -> Result<Vec<Value>>;
    async fn set_is_member(&self, key: &str, member: &Value) -> Result<bool>;
    
    async fn hash_set(&self, key: &str, field: &str, value: Value) -> Result<()>;
    async fn hash_get(&self, key: &str, field: &str) -> Result<Option<Value>>;
    async fn hash_get_all(&self, key: &str) -> Result<HashMap<String, Value>>;
    
    async fn sorted_set_add(&self, key: &str, score: f64, member: Value) -> Result<()>;
    async fn sorted_set_range(&self, key: &str, start: i64, stop: i64) -> Result<Vec<(Value, f64)>>;
    
    // Pub/Sub
    async fn publish(&self, channel: &str, message: Value) -> Result<u64>;
    async fn subscribe(&self, channels: &[&str]) -> Result<Subscription>;
    
    // Streams
    async fn stream_add(&self, stream: &str, fields: &[(&str, Value)]) -> Result<String>;
    async fn stream_read(&self, stream: &str, id: &str, count: usize) -> Result<Vec<StreamEntry>>;
}
```

### Basic Operations

**GET/SET**:
```rust
// Simple key-value
store.set("user:1000:name", "Alice".into(), None).await?;
let name = store.get("user:1000:name").await?;

// With TTL (time-to-live)
store.set("session:abc123", session_data, Some(Duration::from_secs(3600))).await?;
```

**DELETE/EXISTS**:
```rust
let deleted = store.delete("user:1000:temp").await?;
let exists = store.exists("user:1000:name").await?;
```

### Data Structures

**Lists** (ordered collections):
```rust
store.list_push("queue:tasks", &[task1, task2, task3]).await?;
let task = store.list_pop("queue:tasks").await?;
let all_tasks = store.list_range("queue:tasks", 0, -1).await?;
```

**Sets** (unique collections):
```rust
store.set_add("user:1000:tags", &["rust", "database", "async"]).await?;
let is_member = store.set_is_member("user:1000:tags", &"rust".into()).await?;
let all_tags = store.set_members("user:1000:tags").await?;
```

**Hashes** (field-value maps):
```rust
store.hash_set("user:1000", "name", "Alice".into()).await?;
store.hash_set("user:1000", "age", 30.into()).await?;
let user_data = store.hash_get_all("user:1000").await?;
```

**Sorted Sets** (scored collections):
```rust
store.sorted_set_add("leaderboard", 1000.0, "player1".into()).await?;
store.sorted_set_add("leaderboard", 1500.0, "player2".into()).await?;
let top_players = store.sorted_set_range("leaderboard", 0, 9).await?;
```

### Pub/Sub

Real-time messaging with publish/subscribe:

```rust
// Publisher
store.publish("notifications", notification_data).await?;

// Subscriber
let mut subscription = store.subscribe(&["notifications", "alerts"]).await?;
while let Some(message) = subscription.next().await {
    process_message(message).await?;
}
```

### Streams

Redis Streams for event sourcing and message queues:

```rust
// Producer
let id = store.stream_add("events", &[
    ("type", "user_created".into()),
    ("user_id", "1000".into()),
    ("timestamp", timestamp.into())
]).await?;

// Consumer
let entries = store.stream_read("events", "0", 100).await?;
for entry in entries {
    process_event(entry).await?;
}
```

## Graph Store Adapter

The `GraphStore` trait provides a unified interface for graph databases.

### Core Trait Definition

```rust
#[async_trait]
pub trait GraphStore: Send + Sync {
    // Node Operations
    async fn create_node(&self, labels: &[&str], properties: Properties) -> Result<Node>;
    async fn get_node(&self, id: NodeId) -> Result<Option<Node>>;
    async fn update_node(&self, id: NodeId, properties: Properties) -> Result<()>;
    async fn delete_node(&self, id: NodeId) -> Result<()>;
    
    // Edge Operations
    async fn create_edge(&self, from: NodeId, to: NodeId, rel_type: &str, properties: Properties) -> Result<Edge>;
    async fn get_edge(&self, id: EdgeId) -> Result<Option<Edge>>;
    async fn delete_edge(&self, id: EdgeId) -> Result<()>;
    
    // Traversals
    async fn traverse(&self, start: NodeId, pattern: TraversalPattern) -> Result<Vec<Path>>;
    async fn shortest_path(&self, from: NodeId, to: NodeId) -> Result<Option<Path>>;
    async fn neighbors(&self, node: NodeId, direction: Direction, rel_types: &[&str]) -> Result<Vec<Node>>;
    
    // Pattern Matching
    async fn match_pattern(&self, pattern: &str) -> Result<Vec<Match>>;
    
    // Algorithms
    async fn pagerank(&self, iterations: u32) -> Result<HashMap<NodeId, f64>>;
    async fn community_detection(&self) -> Result<HashMap<NodeId, CommunityId>>;
    async fn centrality(&self, algorithm: CentralityAlgorithm) -> Result<HashMap<NodeId, f64>>;
}
```

### Node and Edge Operations

**Create Nodes**:
```rust
let user = store.create_node(
    &["User", "Person"],
    properties! {
        "name" => "Alice",
        "age" => 30,
        "email" => "alice@example.com"
    }
).await?;
```

**Create Relationships**:
```rust
let friendship = store.create_edge(
    alice_id,
    bob_id,
    "FRIENDS_WITH",
    properties! {
        "since" => "2020-01-15",
        "strength" => 0.8
    }
).await?;
```

### Graph Traversals

**Find Neighbors**:
```rust
let friends = store.neighbors(
    user_id,
    Direction::Outgoing,
    &["FRIENDS_WITH"]
).await?;
```

**Shortest Path**:
```rust
let path = store.shortest_path(alice_id, charlie_id).await?;
if let Some(path) = path {
    println!("Path length: {}", path.length());
    for node in path.nodes() {
        println!("Node: {:?}", node);
    }
}
```

**Complex Traversals**:
```rust
let pattern = TraversalPattern::new()
    .start(user_id)
    .outgoing("FRIENDS_WITH")
    .outgoing("LIKES")
    .filter(|node| node.label() == "Product")
    .max_depth(3);

let paths = store.traverse(user_id, pattern).await?;
```

### Pattern Matching

Cypher-style pattern matching:

```rust
// Find users who like the same products
let pattern = r#"
    MATCH (u1:User)-[:LIKES]->(p:Product)<-[:LIKES]-(u2:User)
    WHERE u1.id = $user_id AND u1 <> u2
    RETURN u2, COUNT(p) as common_likes
    ORDER BY common_likes DESC
    LIMIT 10
"#;

let matches = store.match_pattern(pattern).await?;
```

### Graph Algorithms

**PageRank**:
```rust
let scores = store.pagerank(20).await?;
let top_nodes: Vec<_> = scores.iter()
    .sorted_by(|a, b| b.1.partial_cmp(a.1).unwrap())
    .take(10)
    .collect();
```

**Community Detection**:
```rust
let communities = store.community_detection().await?;
for (node_id, community_id) in communities {
    println!("Node {} belongs to community {}", node_id, community_id);
}
```

**Centrality Measures**:
```rust
let centrality = store.centrality(CentralityAlgorithm::Betweenness).await?;
```

## Time-Series Adapter

The `TimeSeriesStore` trait provides a unified interface for time-series databases.

### Core Trait Definition

```rust
#[async_trait]
pub trait TimeSeriesStore: Send + Sync {
    // Data Ingestion
    async fn write_point(&self, measurement: &str, point: Point) -> Result<()>;
    async fn write_points(&self, measurement: &str, points: Vec<Point>) -> Result<()>;
    
    // Queries
    async fn query(&self, query: TimeSeriesQuery) -> Result<Cursor>;
    async fn query_range(&self, measurement: &str, start: DateTime, end: DateTime, filters: Filters) -> Result<Vec<Point>>;
    
    // Aggregations
    async fn aggregate(&self, measurement: &str, aggregation: Aggregation, window: Duration) -> Result<Vec<AggregatePoint>>;
    
    // Retention Policies
    async fn create_retention_policy(&self, name: &str, duration: Duration, replication: u32) -> Result<()>;
    async fn list_retention_policies(&self) -> Result<Vec<RetentionPolicy>>;
    
    // Continuous Queries
    async fn create_continuous_query(&self, name: &str, query: &str) -> Result<()>;
    async fn list_continuous_queries(&self) -> Result<Vec<ContinuousQuery>>;
}
```

### Data Ingestion

**Write Single Point**:
```rust
let point = Point::new("temperature")
    .tag("location", "room1")
    .tag("sensor", "sensor1")
    .field("value", 22.5)
    .field("humidity", 45.0)
    .timestamp(Utc::now());

store.write_point("measurements", point).await?;
```

**Batch Write**:
```rust
let points: Vec<Point> = sensors.iter().map(|sensor| {
    Point::new("temperature")
        .tag("sensor", &sensor.id)
        .field("value", sensor.read_temperature())
        .timestamp(Utc::now())
}).collect();

store.write_points("measurements", points).await?;
```

### Time-Range Queries

**Query by Time Range**:
```rust
let start = Utc::now() - Duration::hours(24);
let end = Utc::now();

let points = store.query_range(
    "temperature",
    start,
    end,
    filters! {
        "location" => "room1"
    }
).await?;
```

**Complex Query**:
```rust
let query = TimeSeriesQuery::new()
    .measurement("temperature")
    .time_range(start, end)
    .filter("location", "room1")
    .filter_range("value", 20.0, 30.0)
    .order_by_time(Order::Descending)
    .limit(1000);

let results = store.query(query).await?;
```

### Aggregations

**Time-Window Aggregations**:
```rust
// Average temperature per hour
let aggregation = Aggregation::new()
    .function(AggregateFunction::Mean)
    .field("value")
    .group_by_time(Duration::hours(1))
    .group_by_tag("location");

let results = store.aggregate("temperature", aggregation, Duration::hours(1)).await?;
```

**Downsampling**:
```rust
// Downsample to 5-minute intervals
let query = r#"
    SELECT MEAN(value) as avg_temp, MAX(value) as max_temp
    FROM temperature
    WHERE time > now() - 7d
    GROUP BY time(5m), location
"#;
```

### Retention Policies

**Automatic Data Retention**:
```rust
// Keep raw data for 7 days
store.create_retention_policy("raw_data", Duration::days(7), 1).await?;

// Keep aggregated data for 1 year
store.create_retention_policy("aggregated", Duration::days(365), 1).await?;
```

### Continuous Queries

**Real-Time Aggregations**:
```rust
let query = r#"
    CREATE CONTINUOUS QUERY "hourly_avg" ON "mydb"
    BEGIN
        SELECT MEAN(value) INTO "average_temperature"
        FROM "temperature"
        GROUP BY time(1h), location
    END
"#;

store.create_continuous_query("hourly_avg", query).await?;
```

## Testing Strategy

### Unit Tests

**Adapter-Specific Tests**:
- Test each adapter's implementation of trait methods
- Mock database responses for isolated testing
- Test error handling and edge cases
- Validate connection pooling and retry logic

**SQL Translation Tests**:
- Test translation of various SQL constructs
- Verify correct handling of unsupported features
- Test optimization strategies
- Validate generated native queries

### Integration Tests

**Real Database Tests**:
```rust
#[tokio::test]
async fn test_mongodb_crud_operations() {
    let container = testcontainers::clients::Cli::default()
        .run(testcontainers::images::mongo::Mongo::default());
    
    let store = MongoDBAdapter::connect(&container.connection_string()).await?;
    
    // Test insert
    let doc = doc! { "name": "Alice", "age": 30 };
    let result = store.insert_one("users", doc).await?;
    assert!(result.inserted_id.is_some());
    
    // Test find
    let found = store.find_one("users", doc! { "name": "Alice" }).await?;
    assert!(found.is_some());
    
    // Test update
    let update_result = store.update_one(
        "users",
        doc! { "name": "Alice" },
        doc! { "$set": { "age": 31 } }
    ).await?;
    assert_eq!(update_result.modified_count, 1);
    
    // Test delete
    let delete_result = store.delete_one("users", doc! { "name": "Alice" }).await?;
    assert_eq!(delete_result.deleted_count, 1);
}
```

**Cross-Database Compatibility Tests**:
- Test same operations across different databases
- Verify consistent behavior and results
- Test SQL translation produces equivalent results

### Performance Benchmarks

**Throughput Benchmarks**:
```rust
fn bench_mongodb_insert(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let store = rt.block_on(setup_mongodb()).unwrap();
    
    c.bench_function("mongodb_insert_1000", |b| {
        b.to_async(&rt).iter(|| async {
            let docs: Vec<_> = (0..1000).map(|i| {
                doc! { "id": i, "data": "test" }
            }).collect();
            store.insert_many("bench", docs).await.unwrap();
        });
    });
}
```

**Latency Benchmarks**:
- Measure query execution time
- Test cache hit/miss performance
- Benchmark translation overhead
- Compare against native drivers

**Scalability Tests**:
- Test with increasing data volumes
- Measure performance under concurrent load
- Test connection pool behavior
- Benchmark sharding performance

### Compliance Tests

**SQL Standard Compliance**:
- Test support for SQL-92, SQL:1999, SQL:2003 features
- Document deviations and limitations
- Test edge cases and corner cases

**Database-Specific Features**:
- Test native features not in SQL standard
- Verify correct handling of database-specific types
- Test transaction isolation levels
- Validate consistency guarantees

## Dependencies

Key dependencies for the NoSQL adapters module:

- **mongodb** (^2.8): Official MongoDB Rust driver
- **redis** (^0.24): Redis client with async support
- **cassandra-cpp** (^3.0): DataStax Cassandra C++ driver bindings
- **elasticsearch** (^8.5): Elasticsearch client
- **surrealdb** (^1.0): SurrealDB client
- **neo4j** (^0.7): Neo4j Bolt protocol client
- **influxdb** (^0.7): InfluxDB client
- **aws-sdk-dynamodb** (^1.0): AWS DynamoDB SDK
- **tokio** (^1.35): Async runtime
- **serde** (^1.0): Serialization framework
- **serde_json** (^1.0): JSON support
- **thiserror** (^1.0): Error handling
- **tracing** (^0.1): Logging and instrumentation
- **async-trait** (^0.1): Async trait support

## Future Enhancements

- **Additional Databases**: CouchDB, RethinkDB, ArangoDB, OrientDB
- **Advanced SQL Translation**: Window functions, CTEs, recursive queries
- **Query Optimization**: Cost-based optimization for NoSQL queries
- **Caching Integration**: Intelligent caching of NoSQL query results
- **Replication Support**: Multi-region replication and consistency
- **Change Data Capture**: Real-time change streams across all databases
- **Schema Evolution**: Automatic schema migration for document stores
- **GraphQL Support**: GraphQL-to-NoSQL query translation
- **Machine Learning Integration**: ML-powered query optimization and prediction

## Contributing

Contributions are welcome! Areas for contribution:

- Implementing additional database adapters
- Improving SQL translation accuracy
- Adding database-specific optimizations
- Writing comprehensive tests
- Performance benchmarking and optimization
- Documentation improvements

Please see the main project [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.

## License

This project is dual-licensed under MIT OR Apache-2.0. See [LICENSE-MIT](../LICENSE-MIT) and [LICENSE-APACHE](../LICENSE-APACHE) for details.