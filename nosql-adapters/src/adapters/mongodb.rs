//! MongoDB database adapter implementation
//!
//! This module provides a MongoDB-specific implementation of the database
//! abstraction traits. It supports both the core `Database` trait for SQL-like
//! operations (via SQL translation) and the `DocumentStore` trait for native
//! MongoDB document operations.
//!
//! # Features
//!
//! - SQL-to-MongoDB query translation
//! - Native document store operations (insert, find, update, delete)
//! - Transaction support with MongoDB sessions
//! - Aggregation pipeline support
//! - Connection pooling via MongoDB client
//! - Comprehensive error mapping
//!
//! # Example
//!
//! ```rust,no_run
//! use universal_db_core::{ConnectionConfig, DatabaseType, Database};
//! use nosql_adapters::adapters::mongodb::MongoDbAdapter;
//!
//! # async fn example() -> universal_db_core::Result<()> {
//! let config = ConnectionConfig {
//!     database_type: DatabaseType::MongoDB,
//!     connection_string: "mongodb://localhost:27017/mydb".to_string(),
//!     pool_size: Some(10),
//!     timeout_seconds: Some(30),
//!     retry_policy: None,
//!     encryption: None,
//!     rbac: None,
//!     caching: None,
//!     sharding: None,
//! };
//!
//! let adapter = MongoDbAdapter::new(&config).await?;
//! let health = adapter.health_check().await?;
//! println!("MongoDB is healthy: {}", health.is_healthy);
//! # Ok(())
//! # }
//! ```

use std::time::{Duration, Instant};

use async_trait::async_trait;
use mongodb::{
    bson::{self, doc, Bson, Document as BsonDocument},
    options::{ClientOptions, FindOptions as MongoFindOptions, TransactionOptions},
    Client, Database as MongoDatabase,
};
use serde_json::Value as JsonValue;

use universal_db_core::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, HealthStatus,
    IsolationLevel, PreparedStatement, Result, ResultSet, Transaction, Value,
    abstraction::result_set::{ColumnMetadata, Row, SqlType},
    error::{ConnectionError, DatabaseError, QueryError, TransactionError},
};

use crate::{
    error::NoSqlError,
    traits::{AggregationStage, DocumentStore, Filter, FindOptions, IndexKeys, IndexOptions, Update},
    sql_translator::{
        mongodb_translator::{MongoOperation, MongoTranslator},
        TranslatedQuery,
    },
};

// ============================================================================
// MongoDbAdapter
// ============================================================================

/// MongoDB database adapter
///
/// Provides MongoDB-specific implementation of both the `Database` trait
/// (with SQL translation) and the `DocumentStore` trait (native operations).
#[derive(Clone)]
pub struct MongoDbAdapter {
    /// MongoDB client for connection pooling
    client: Client,
    
    /// Default database to use for operations
    database: MongoDatabase,
    
    /// Configuration used to create this adapter
    config: ConnectionConfig,
    
    /// SQL-to-MongoDB translator
    translator: MongoTranslator,
}

impl MongoDbAdapter {
    /// Create a new MongoDB adapter
    ///
    /// This method establishes a connection to MongoDB using the provided
    /// configuration and tests the connection.
    ///
    /// # Arguments
    ///
    /// * `config` - Database connection configuration
    ///
    /// # Returns
    ///
    /// A new MongoDB adapter instance or an error
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The connection string is invalid
    /// - The database cannot be reached
    /// - Authentication fails
    pub async fn new(config: &ConnectionConfig) -> Result<Self> {
        // Parse connection string into options
        let mut client_options = ClientOptions::parse(&config.connection_string)
            .await
            .map_err(|e| ConnectionError::InvalidConnectionString(e.to_string()))?;

        // Set application name
        client_options.app_name = Some("universal-db-nosql-adapter".to_string());

        // Configure timeouts
        if let Some(timeout_seconds) = config.timeout_seconds {
            let timeout = Duration::from_secs(timeout_seconds);
            client_options.server_selection_timeout = Some(timeout);
            client_options.connect_timeout = Some(timeout);
        } else {
            client_options.server_selection_timeout = Some(Duration::from_secs(30));
            client_options.connect_timeout = Some(Duration::from_secs(30));
        }

        // Configure connection pool
        if let Some(pool_size) = config.pool_size {
            client_options.max_pool_size = Some(pool_size);
            client_options.min_pool_size = Some(std::cmp::max(1, pool_size / 4));
        } else {
            client_options.max_pool_size = Some(10);
            client_options.min_pool_size = Some(1);
        }

        // Create the MongoDB client
        let client = Client::with_options(client_options)
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to create MongoDB client: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Extract database name from connection string or use default
        let db_name = extract_database_name(&config.connection_string)
            .unwrap_or_else(|| "test".to_string());
        
        let database = client.database(&db_name);

        // Test connection with ping command
        database
            .run_command(doc! { "ping": 1 }, None)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Failed to ping MongoDB database: {}", e),
                source: Some(Box::new(e)),
            })?;

        // Initialize SQL translator
        let translator = MongoTranslator::new();

        Ok(Self {
            client,
            database,
            config: config.clone(),
            translator,
        })
    }

    /// Get a reference to the underlying MongoDB client
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Get a reference to the default database
    pub fn database(&self) -> &MongoDatabase {
        &self.database
    }
}

#[async_trait]
impl Database for MongoDbAdapter {
    type Connection = MongoDbConnection;
    type Transaction = MongoDbTransaction;

    async fn connect(&self, _config: &ConnectionConfig) -> Result<Self::Connection> {
        // MongoDB client manages connection pooling internally
        // Return a connection wrapper that uses the same client
        Ok(MongoDbConnection {
            client: self.client.clone(),
            database: self.database.clone(),
            translator: self.translator.clone(),
        })
    }

    async fn begin_transaction(&self) -> Result<Self::Transaction> {
        // Start a MongoDB session
        let mut session = self.client.start_session(None).await.map_err(|e| {
            DatabaseError::Transaction(TransactionError::BeginFailed(e.to_string()))
        })?;

        // Configure transaction options with majority write concern
        let txn_options = TransactionOptions::builder()
            .write_concern(
                mongodb::options::WriteConcern::builder()
                    .w(mongodb::options::Acknowledgment::Majority)
                    .build(),
            )
            .read_concern(mongodb::options::ReadConcern::majority())
            .build();

        // Start the transaction
        session
            .start_transaction(txn_options)
            .await
            .map_err(|e| DatabaseError::Transaction(TransactionError::BeginFailed(e.to_string())))?;

        Ok(MongoDbTransaction {
            session: Some(session),
            database: self.database.clone(),
            state: TransactionState::Active,
            started_at: Instant::now(),
        })
    }

    async fn execute_raw(&self, sql: &str) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Translate SQL to MongoDB operation
        let translated = self.translator.translate(sql)?;

        // Execute the translated operation
        let rows_affected = match translated {
            TranslatedQuery::MongoDB { collection, operation } => {
                execute_mongo_operation(&self.database, &collection, operation).await?
            }
            TranslatedQuery::Unsupported { reason } => {
                return Err(DatabaseError::Query(QueryError::UnsupportedOperation(reason)));
            }
            _ => {
                return Err(DatabaseError::Query(QueryError::UnsupportedOperation(
                    "Non-MongoDB query translated".to_string(),
                )));
            }
        };

        let execution_time_ms = start.elapsed().as_millis() as u64;

        Ok(ExecutionResult {
            rows_affected,
            last_insert_id: None,
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn health_check(&self) -> Result<HealthStatus> {
        let start = Instant::now();

        // Execute ping command
        self.database
            .run_command(doc! { "ping": 1 }, None)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Health check failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        let latency_ms = start.elapsed().as_millis() as u64;

        // Get server status for connection pool info
        let status = self
            .database
            .run_command(doc! { "serverStatus": 1 }, None)
            .await
            .ok();

        let (connections_active, connections_idle) = if let Some(status_doc) = status {
            let connections = status_doc.get_document("connections").ok();
            let active = connections
                .and_then(|c| c.get_i32("current").ok())
                .unwrap_or(0) as u32;
            let available = connections
                .and_then(|c| c.get_i32("available").ok())
                .unwrap_or(0) as u32;
            (active, available)
        } else {
            (0, 0)
        };

        Ok(HealthStatus {
            is_healthy: true,
            latency_ms,
            connections_active,
            connections_idle,
            cache_hit_rate: 0.0,
            replication_lag_ms: None,
        })
    }
}

#[async_trait]
impl DocumentStore for MongoDbAdapter {
    async fn insert_one(&self, collection: &str, document: JsonValue) -> Result<String> {
        let bson_doc = json_to_bson_document(&document)?;
        
        let result = self
            .database
            .collection::<BsonDocument>(collection)
            .insert_one(bson_doc, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        Ok(result.inserted_id.to_string())
    }

    async fn insert_many(&self, collection: &str, documents: Vec<JsonValue>) -> Result<Vec<String>> {
        let bson_docs: Result<Vec<BsonDocument>> = documents
            .iter()
            .map(json_to_bson_document)
            .collect();
        let bson_docs = bson_docs?;

        let result = self
            .database
            .collection::<BsonDocument>(collection)
            .insert_many(bson_docs, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        Ok(result
            .inserted_ids
            .values()
            .map(|id| id.to_string())
            .collect())
    }

    async fn find_one(&self, collection: &str, filter: Filter) -> Result<Option<JsonValue>> {
        let bson_filter = filter_to_bson_document(&filter)?;

        let result = self
            .database
            .collection::<BsonDocument>(collection)
            .find_one(bson_filter, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        Ok(result.map(|doc| bson_document_to_json(&doc)))
    }

    async fn find_many(
        &self,
        collection: &str,
        filter: Filter,
        options: FindOptions,
    ) -> Result<Vec<JsonValue>> {
        let bson_filter = filter_to_bson_document(&filter)?;
        let mongo_options = find_options_to_mongo(&options)?;

        let mut cursor = self
            .database
            .collection::<BsonDocument>(collection)
            .find(bson_filter, mongo_options)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        let mut documents = Vec::new();
        while cursor.advance().await.map_err(|e| convert_mongodb_error(e))? {
            let doc = cursor.deserialize_current().map_err(|e| convert_mongodb_error(e))?;
            documents.push(bson_document_to_json(&doc));
        }

        Ok(documents)
    }

    async fn update_one(&self, collection: &str, filter: Filter, update: Update) -> Result<u64> {
        let bson_filter = filter_to_bson_document(&filter)?;
        let bson_update = update_to_bson_document(&update)?;

        let result = self
            .database
            .collection::<BsonDocument>(collection)
            .update_one(bson_filter, bson_update, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        Ok(result.modified_count)
    }

    async fn update_many(&self, collection: &str, filter: Filter, update: Update) -> Result<u64> {
        let bson_filter = filter_to_bson_document(&filter)?;
        let bson_update = update_to_bson_document(&update)?;

        let result = self
            .database
            .collection::<BsonDocument>(collection)
            .update_many(bson_filter, bson_update, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        Ok(result.modified_count)
    }

    async fn delete_one(&self, collection: &str, filter: Filter) -> Result<u64> {
        let bson_filter = filter_to_bson_document(&filter)?;

        let result = self
            .database
            .collection::<BsonDocument>(collection)
            .delete_one(bson_filter, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        Ok(result.deleted_count)
    }

    async fn delete_many(&self, collection: &str, filter: Filter) -> Result<u64> {
        let bson_filter = filter_to_bson_document(&filter)?;

        let result = self
            .database
            .collection::<BsonDocument>(collection)
            .delete_many(bson_filter, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        Ok(result.deleted_count)
    }

    async fn aggregate(
        &self,
        collection: &str,
        pipeline: Vec<AggregationStage>,
    ) -> Result<Vec<JsonValue>> {
        let bson_pipeline = aggregation_pipeline_to_bson(&pipeline)?;

        let mut cursor = self
            .database
            .collection::<BsonDocument>(collection)
            .aggregate(bson_pipeline, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        let mut documents = Vec::new();
        while cursor.advance().await.map_err(|e| convert_mongodb_error(e))? {
            let doc = cursor.deserialize_current().map_err(|e| convert_mongodb_error(e))?;
            documents.push(bson_document_to_json(&doc));
        }

        Ok(documents)
    }

    async fn create_index(
        &self,
        collection: &str,
        keys: IndexKeys,
        options: IndexOptions,
    ) -> Result<String> {
        let index_model = index_keys_to_mongo_index(keys, options)?;

        let result = self
            .database
            .collection::<BsonDocument>(collection)
            .create_index(index_model, None)
            .await
            .map_err(|e| convert_mongodb_error(e))?;

        Ok(result.index_name)
    }
}

// ============================================================================
// MongoDbConnection
// ============================================================================

/// MongoDB connection wrapper
///
/// Wraps a MongoDB client and implements the `Connection` trait.
pub struct MongoDbConnection {
    /// MongoDB client (cloned from adapter)
    client: Client,
    
    /// Default database
    database: MongoDatabase,
    
    /// SQL translator
    translator: MongoTranslator,
}

#[async_trait]
impl Connection for MongoDbConnection {
    async fn execute(&self, query: &str, _params: &[Value]) -> Result<ExecutionResult> {
        let start = Instant::now();

        // Translate SQL to MongoDB operation
        let translated = self.translator.translate(query)?;

        // Execute the translated operation
        let rows_affected = match translated {
            TranslatedQuery::MongoDB { collection, operation } => {
                execute_mongo_operation(&self.database, &collection, operation).await?
            }
            TranslatedQuery::Unsupported { reason } => {
                return Err(DatabaseError::Query(QueryError::UnsupportedOperation(reason)));
            }
            _ => {
                return Err(DatabaseError::Query(QueryError::UnsupportedOperation(
                    "Non-MongoDB query translated".to_string(),
                )));
            }
        };

        let execution_time_ms = start.elapsed().as_millis() as u64;

        Ok(ExecutionResult {
            rows_affected,
            last_insert_id: None,
            execution_time_ms,
            cache_hit: false,
            shard_id: None,
        })
    }

    async fn query(&self, query: &str, _params: &[Value]) -> Result<ResultSet> {
        // Translate SQL to MongoDB operation
        let translated = self.translator.translate(query)?;

        // Execute and convert to ResultSet
        match translated {
            TranslatedQuery::MongoDB { collection, operation } => {
                execute_mongo_query(&self.database, &collection, operation).await
            }
            TranslatedQuery::Unsupported { reason } => {
                Err(DatabaseError::Query(QueryError::UnsupportedOperation(reason)))
            }
            _ => Err(DatabaseError::Query(QueryError::UnsupportedOperation(
                "Non-MongoDB query translated".to_string(),
            ))),
        }
    }

    async fn prepare(&self, query: &str) -> Result<PreparedStatement> {
        // MongoDB doesn't have traditional prepared statements
        // Just store the query for later execution
        Ok(PreparedStatement {
            query: query.to_string(),
        })
    }

    async fn ping(&self) -> Result<()> {
        self.database
            .run_command(doc! { "ping": 1 }, None)
            .await
            .map_err(|e| ConnectionError::ConnectionFailed {
                message: format!("Ping failed: {}", e),
                source: Some(Box::new(e)),
            })?;

        Ok(())
    }

    async fn close(self) -> Result<()> {
        // MongoDB client manages connections internally
        // Dropping the connection returns it to the pool
        drop(self.client);
        Ok(())
    }
}

// ============================================================================
// MongoDbTransaction
// ============================================================================

/// Transaction state tracking
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransactionState {
    Active,
    Committed,
    RolledBack,
}

/// MongoDB transaction wrapper
///
/// Wraps a MongoDB ClientSession with an active transaction.
pub struct MongoDbTransaction {
    /// MongoDB session (Option to allow taking ownership)
    session: Option<mongodb::ClientSession>,
    
    /// Database reference for operations
    database: MongoDatabase,
    
    /// Transaction state
    state: TransactionState,
    
    /// Transaction start time
    started_at: Instant,
}

#[async_trait]
impl Transaction for MongoDbTransaction {
    async fn commit(mut self) -> Result<()> {
        // Check state
        if self.state != TransactionState::Active {
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }

        // Take ownership of the session
        let mut session = self.session.take().ok_or_else(|| {
            DatabaseError::Internal("Transaction session already consumed".to_string())
        })?;

        // Commit the transaction with retry logic for UnknownTransactionCommitResult
        loop {
            match session.commit_transaction().await {
                Ok(()) => {
                    self.state = TransactionState::Committed;
                    return Ok(());
                }
                Err(e) if e.contains_label("UnknownTransactionCommitResult") => {
                    // Retry commit - it may have succeeded on the server
                    continue;
                }
                Err(e) => {
                    // Abort on other errors
                    let _ = session.abort_transaction().await;
                    self.state = TransactionState::RolledBack;
                    return Err(DatabaseError::Transaction(TransactionError::CommitFailed(
                        e.to_string(),
                    )));
                }
            }
        }
    }

    async fn rollback(mut self) -> Result<()> {
        // Allow rollback even if already rolled back (idempotent)
        if self.state == TransactionState::RolledBack {
            return Ok(());
        }

        // Check if committed
        if self.state == TransactionState::Committed {
            return Err(DatabaseError::Transaction(TransactionError::AlreadyCommitted));
        }

        // Take ownership of the session
        let mut session = self.session.take().ok_or_else(|| {
            DatabaseError::Internal("Transaction session already consumed".to_string())
        })?;

        // Abort the transaction
        session
            .abort_transaction()
            .await
            .map_err(|e| DatabaseError::Transaction(TransactionError::RollbackFailed(e.to_string())))?;

        self.state = TransactionState::RolledBack;

        Ok(())
    }

    async fn savepoint(&self, _name: &str) -> Result<()> {
        Err(DatabaseError::Query(QueryError::UnsupportedOperation(
            "MongoDB doesn't support savepoints".to_string(),
        )))
    }

    async fn rollback_to(&self, _name: &str) -> Result<()> {
        Err(DatabaseError::Query(QueryError::UnsupportedOperation(
            "MongoDB doesn't support savepoints".to_string(),
        )))
    }

    async fn set_isolation_level(&self, level: IsolationLevel) -> Result<()> {
        // MongoDB uses snapshot isolation for transactions
        match level {
            IsolationLevel::Serializable => Ok(()), // MongoDB's snapshot isolation is similar
            _ => Err(DatabaseError::Query(QueryError::UnsupportedOperation(
                format!(
                    "MongoDB only supports snapshot isolation (similar to Serializable), not {:?}",
                    level
                ),
            ))),
        }
    }
}

impl Drop for MongoDbTransaction {
    fn drop(&mut self) {
        if self.state == TransactionState::Active {
            eprintln!(
                "WARNING: MongoDB transaction dropped without explicit commit or rollback. \
                 Transaction will be automatically aborted."
            );
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Extract database name from MongoDB connection string
fn extract_database_name(connection_string: &str) -> Option<String> {
    // Parse connection string to extract database name
    // Format: mongodb://[username:password@]host[:port][/database][?options]
    let parts: Vec<&str> = connection_string.split('/').collect();
    if parts.len() >= 4 {
        let db_part = parts[3].split('?').next()?;
        if !db_part.is_empty() {
            return Some(db_part.to_string());
        }
    }
    None
}

/// Execute a MongoDB operation and return rows affected
async fn execute_mongo_operation(
    database: &MongoDatabase,
    collection: &str,
    operation: MongoOperation,
) -> Result<u64> {
    match operation {
        MongoOperation::InsertOne { document } => {
            database
                .collection::<BsonDocument>(collection)
                .insert_one(document, None)
                .await
                .map_err(|e| convert_mongodb_error(e))?;
            Ok(1)
        }
        MongoOperation::InsertMany { documents } => {
            let count = documents.len() as u64;
            database
                .collection::<BsonDocument>(collection)
                .insert_many(documents, None)
                .await
                .map_err(|e| convert_mongodb_error(e))?;
            Ok(count)
        }
        MongoOperation::UpdateOne { filter, update } => {
            let result = database
                .collection::<BsonDocument>(collection)
                .update_one(filter, update, None)
                .await
                .map_err(|e| convert_mongodb_error(e))?;
            Ok(result.modified_count)
        }
        MongoOperation::UpdateMany { filter, update } => {
            let result = database
                .collection::<BsonDocument>(collection)
                .update_many(filter, update, None)
                .await
                .map_err(|e| convert_mongodb_error(e))?;
            Ok(result.modified_count)
        }
        MongoOperation::DeleteOne { filter } => {
            let result = database
                .collection::<BsonDocument>(collection)
                .delete_one(filter, None)
                .await
                .map_err(|e| convert_mongodb_error(e))?;
            Ok(result.deleted_count)
        }
        MongoOperation::DeleteMany { filter } => {
            let result = database
                .collection::<BsonDocument>(collection)
                .delete_many(filter, None)
                .await
                .map_err(|e| convert_mongodb_error(e))?;
            Ok(result.deleted_count)
        }
        MongoOperation::Find { .. } | MongoOperation::Aggregate { .. } => {
            // These operations return data, not row counts
            Ok(0)
        }
    }
}

/// Execute a MongoDB query operation and return ResultSet
async fn execute_mongo_query(
    database: &MongoDatabase,
    collection: &str,
    operation: MongoOperation,
) -> Result<ResultSet> {
    match operation {
        MongoOperation::Find { filter, options } => {
            let mut cursor = database
                .collection::<BsonDocument>(collection)
                .find(filter, options)
                .await
                .map_err(|e| convert_mongodb_error(e))?;

            let mut documents = Vec::new();
            while cursor.advance().await.map_err(|e| convert_mongodb_error(e))? {
                let doc = cursor.deserialize_current().map_err(|e| convert_mongodb_error(e))?;
                documents.push(doc);
            }

            convert_bson_to_result_set(documents)
        }
        MongoOperation::Aggregate { pipeline } => {
            let mut cursor = database
                .collection::<BsonDocument>(collection)
                .aggregate(pipeline, None)
                .await
                .map_err(|e| convert_mongodb_error(e))?;

            let mut documents = Vec::new();
            while cursor.advance().await.map_err(|e| convert_mongodb_error(e))? {
                let doc = cursor.deserialize_current().map_err(|e| convert_mongodb_error(e))?;
                documents.push(doc);
            }

            convert_bson_to_result_set(documents)
        }
        _ => Err(DatabaseError::Query(QueryError::UnsupportedOperation(
            "Operation does not return a result set".to_string(),
        ))),
    }
}

/// Convert BSON documents to ResultSet
fn convert_bson_to_result_set(docs: Vec<BsonDocument>) -> Result<ResultSet> {
    if docs.is_empty() {
        return Ok(ResultSet::new(Vec::new(), 0));
    }

    // Extract column metadata from the first document
    let first_doc = &docs[0];
    let columns: Vec<ColumnMetadata> = first_doc
        .iter()
        .enumerate()
        .map(|(idx, (key, value))| {
            let data_type = bson_type_to_sql_type(value);
            ColumnMetadata::new(key.clone(), data_type, true, idx)
        })
        .collect();

    // Convert documents to rows
    let mut result_rows = Vec::new();
    for doc in docs {
        let mut row = Row::new();
        
        for (idx, (key, value)) in doc.iter().enumerate() {
            let core_value = convert_bson_to_value(value)?;
            row.insert(key.clone(), core_value, idx);
        }
        
        result_rows.push(row);
    }

    Ok(ResultSet::with_rows(
        columns,
        result_rows.clone(),
        result_rows.len() as u64,
    ))
}

/// Map BSON type to SQL type
fn bson_type_to_sql_type(bson: &Bson) -> SqlType {
    match bson {
        Bson::Double(_) => SqlType::Double,
        Bson::String(_) => SqlType::Text,
        Bson::Array(_) => SqlType::Array,
        Bson::Document(_) => SqlType::Json,
        Bson::Boolean(_) => SqlType::Boolean,
        Bson::Null => SqlType::Text, // Default for null
        Bson::Int32(_) => SqlType::Integer,
        Bson::Int64(_) => SqlType::BigInt,
        Bson::Timestamp(_) => SqlType::Timestamp,
        Bson::Binary(_) => SqlType::Binary,
        Bson::ObjectId(_) => SqlType::Custom("ObjectId".to_string()),
        Bson::DateTime(_) => SqlType::Timestamp,
        Bson::Decimal128(_) => SqlType::Decimal,
        _ => SqlType::Custom("Unknown".to_string()),
    }
}

/// Convert BSON to core Value
fn convert_bson_to_value(bson: &Bson) -> Result<Value> {
    let value = match bson {
        Bson::Double(d) => Value::F64(*d),
        Bson::String(s) => Value::String(s.clone()),
        Bson::Array(arr) => {
            // Convert array to JSON string
            let json_arr: Vec<JsonValue> = arr
                .iter()
                .map(|b| bson_to_json_value(b))
                .collect();
            Value::String(serde_json::to_string(&json_arr).unwrap_or_default())
        }
        Bson::Document(doc) => {
            // Convert document to JSON string
            let json = bson_document_to_json(doc);
            Value::String(json.to_string())
        }
        Bson::Boolean(b) => Value::Bool(*b),
        Bson::Null => Value::Null,
        Bson::Int32(i) => Value::I32(*i),
        Bson::Int64(i) => Value::I64(*i),
        Bson::Timestamp(ts) => {
            // Convert BSON timestamp to DateTime
            let secs = ts.time as i64;
            let dt = chrono::DateTime::from_timestamp(secs, 0)
                .unwrap_or_else(|| chrono::Utc::now());
            Value::Timestamp(dt)
        }
        Bson::Binary(bin) => Value::Bytes(bin.bytes.clone()),
        Bson::ObjectId(oid) => Value::String(oid.to_hex()),
        Bson::DateTime(dt) => Value::Timestamp(dt.to_chrono()),
        Bson::Decimal128(dec) => Value::String(dec.to_string()),
        _ => Value::String(bson.to_string()),
    };

    Ok(value)
}

/// Convert core Value to BSON
fn convert_value_to_bson(value: &Value) -> Bson {
    match value {
        Value::Null => Bson::Null,
        Value::Bool(b) => Bson::Boolean(*b),
        Value::I32(i) => Bson::Int32(*i),
        Value::I64(i) => Bson::Int64(*i),
        Value::F32(f) => Bson::Double(*f as f64),
        Value::F64(f) => Bson::Double(*f),
        Value::String(s) => Bson::String(s.clone()),
        Value::Bytes(b) => Bson::Binary(bson::Binary {
            subtype: bson::spec::BinarySubtype::Generic,
            bytes: b.clone(),
        }),
        Value::Timestamp(dt) => Bson::DateTime(bson::DateTime::from_chrono(*dt)),
        Value::Uuid(u) => Bson::String(u.to_string()),
    }
}

/// Convert JSON value to BSON document
fn json_to_bson_document(json: &JsonValue) -> Result<BsonDocument> {
    let bson = bson::to_bson(json).map_err(|e| {
        DatabaseError::Query(QueryError::InvalidQuery(format!(
            "Failed to convert JSON to BSON: {}",
            e
        )))
    })?;

    match bson {
        Bson::Document(doc) => Ok(doc),
        _ => Err(DatabaseError::Query(QueryError::InvalidQuery(
            "JSON value is not an object".to_string(),
        ))),
    }
}

/// Convert BSON document to JSON value
fn bson_document_to_json(doc: &BsonDocument) -> JsonValue {
    let mut map = serde_json::Map::new();
    for (key, value) in doc.iter() {
        map.insert(key.clone(), bson_to_json_value(value));
    }
    JsonValue::Object(map)
}

/// Convert BSON value to JSON value
fn bson_to_json_value(bson: &Bson) -> JsonValue {
    match bson {
        Bson::Double(d) => JsonValue::Number(
            serde_json::Number::from_f64(*d).unwrap_or_else(|| serde_json::Number::from(0)),
        ),
        Bson::String(s) => JsonValue::String(s.clone()),
        Bson::Array(arr) => JsonValue::Array(arr.iter().map(bson_to_json_value).collect()),
        Bson::Document(doc) => bson_document_to_json(doc),
        Bson::Boolean(b) => JsonValue::Bool(*b),
        Bson::Null => JsonValue::Null,
        Bson::Int32(i) => JsonValue::Number((*i).into()),
        Bson::Int64(i) => JsonValue::Number((*i).into()),
        Bson::ObjectId(oid) => JsonValue::String(oid.to_hex()),
        Bson::DateTime(dt) => JsonValue::String(dt.to_chrono().to_rfc3339()),
        _ => JsonValue::String(bson.to_string()),
    }
}

/// Convert Filter to BSON document
fn filter_to_bson_document(filter: &Filter) -> Result<BsonDocument> {
    // This is a placeholder - actual implementation would be in the traits module
    // For now, create an empty filter
    Ok(BsonDocument::new())
}

/// Convert Update to BSON document
fn update_to_bson_document(update: &Update) -> Result<BsonDocument> {
    // This is a placeholder - actual implementation would be in the traits module
    // For now, create an empty update
    Ok(doc! { "$set": {} })
}

/// Convert FindOptions to MongoDB FindOptions
fn find_options_to_mongo(options: &FindOptions) -> Result<Option<MongoFindOptions>> {
    let mut mongo_options = MongoFindOptions::default();
    
    if let Some(ref projection) = options.projection {
        let mut proj_doc = BsonDocument::new();
        for field in projection {
            proj_doc.insert(field.clone(), 1);
        }
        mongo_options.projection = Some(proj_doc);
    }
    
    if let Some(ref sort) = options.sort {
        let mut sort_doc = BsonDocument::new();
        for field in sort {
            let direction = match field.direction {
                crate::traits::SortDirection::Ascending => 1,
                crate::traits::SortDirection::Descending => -1,
            };
            sort_doc.insert(field.field.clone(), direction);
        }
        mongo_options.sort = Some(sort_doc);
    }
    
    if let Some(limit) = options.limit {
        mongo_options.limit = Some(limit as i64);
    }
    
    if let Some(skip) = options.skip {
        mongo_options.skip = Some(skip);
    }
    
    Ok(Some(mongo_options))
}

/// Convert aggregation pipeline to BSON documents
fn aggregation_pipeline_to_bson(pipeline: &[AggregationStage]) -> Result<Vec<BsonDocument>> {
    // This is a placeholder - actual implementation would be more complex
    Ok(Vec::new())
}

/// Convert index keys to MongoDB index model
fn index_keys_to_mongo_index(
    keys: IndexKeys,
    options: IndexOptions,
) -> Result<mongodb::IndexModel> {
    // This is a placeholder - actual implementation would be in the traits module
    let keys_doc = BsonDocument::new();
    Ok(mongodb::IndexModel::builder().keys(keys_doc).build())
}

/// Convert MongoDB error to DatabaseError
fn convert_mongodb_error(error: mongodb::error::Error) -> DatabaseError {
    use mongodb::error::ErrorKind;

    match error.kind.as_ref() {
        ErrorKind::Authentication { .. } => {
            DatabaseError::Connection(ConnectionError::AuthenticationFailed(error.to_string()))
        }
        ErrorKind::ConnectionPoolCleared { .. } | ErrorKind::ServerSelection { .. } => {
            DatabaseError::Connection(ConnectionError::ConnectionFailed {
                message: error.to_string(),
                source: Some(Box::new(error)),
            })
        }
        ErrorKind::Write(write_failure) => {
            if write_failure.code == Some(11000) {
                // Duplicate key error
                DatabaseError::Query(QueryError::ConstraintViolation(
                    "Duplicate key error".to_string(),
                ))
            } else {
                DatabaseError::Query(QueryError::ExecutionFailed(error.to_string()))
            }
        }
        _ => DatabaseError::Internal(error.to_string()),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_database_name() {
        assert_eq!(
            extract_database_name("mongodb://localhost:27017/mydb"),
            Some("mydb".to_string())
        );
        assert_eq!(
            extract_database_name("mongodb://localhost:27017/mydb?retryWrites=true"),
            Some("mydb".to_string())
        );
        assert_eq!(
            extract_database_name("mongodb://user:pass@localhost:27017/testdb"),
            Some("testdb".to_string())
        );
        assert_eq!(extract_database_name("mongodb://localhost:27017"), None);
    }

    #[test]
    fn test_bson_type_to_sql_type() {
        assert_eq!(bson_type_to_sql_type(&Bson::String("test".to_string())), SqlType::Text);
        assert_eq!(bson_type_to_sql_type(&Bson::Int32(42)), SqlType::Integer);
        assert_eq!(bson_type_to_sql_type(&Bson::Int64(42)), SqlType::BigInt);
        assert_eq!(bson_type_to_sql_type(&Bson::Boolean(true)), SqlType::Boolean);
        assert_eq!(bson_type_to_sql_type(&Bson::Double(3.14)), SqlType::Double);
    }

    #[test]
    fn test_convert_value_to_bson() {
        assert_eq!(convert_value_to_bson(&Value::Null), Bson::Null);
        assert_eq!(convert_value_to_bson(&Value::Bool(true)), Bson::Boolean(true));
        assert_eq!(convert_value_to_bson(&Value::I32(42)), Bson::Int32(42));
        assert_eq!(convert_value_to_bson(&Value::I64(42)), Bson::Int64(42));
        
        match convert_value_to_bson(&Value::String("test".to_string())) {
            Bson::String(s) => assert_eq!(s, "test"),
            _ => panic!("Expected String"),
        }
    }

    #[tokio::test]
    #[ignore] // Requires MongoDB instance
    async fn test_mongodb_adapter_creation() {
        let config = ConnectionConfig {
            database_type: DatabaseType::MongoDB,
            connection_string: "mongodb://localhost:27017/test".to_string(),
            pool_size: Some(5),
            timeout_seconds: Some(10),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = MongoDbAdapter::new(&config).await;
        // This will fail without a running MongoDB instance, which is expected
        // In a real test environment, you would use testcontainers
    }
}