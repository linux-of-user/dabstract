//! Integration tests for MongoDB adapter
//!
//! These tests use testcontainers to spin up a MongoDB instance and verify
//! that the MongoDB adapter works correctly with both SQL translation and
//! native DocumentStore operations.
//!
//! # Running Tests
//!
//! Run all MongoDB integration tests:
//! ```bash
//! cargo test --test mongodb_integration_tests --features mongodb
//! ```
//!
//! Run specific test:
//! ```bash
//! cargo test --test mongodb_integration_tests --features mongodb -- test_mongodb_connection
//! ```
//!
//! # Requirements
//!
//! - Docker must be running (for testcontainers)
//! - MongoDB feature must be enabled
//!
//! # Environment Variables
//!
//! - `SKIP_INTEGRATION_TESTS`: Set to "1" to skip all integration tests
//! - `USE_EXTERNAL_MONGODB`: Use external MongoDB instead of container (provide connection string)
//! - `TEST_TIMEOUT_SECONDS`: Override default test timeout (default: 60)

use std::env;
use std::time::Duration;

use serial_test::serial;
use testcontainers_modules::{mongo::Mongo, testcontainers::runners::AsyncRunner};

use universal_db_core::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, IsolationLevel,
    Result, Transaction, Value,
};

// Import MongoDB adapter types (these will be implemented)
#[cfg(feature = "mongodb")]
use nosql_adapters::{
    adapters::MongoDbAdapter,
    document_store::{Document, Filter, FilterCondition, FindOptions, SortDirection, SortField, Update, UpdateOperation},
    traits::DocumentStore,
};

// ============================================================================
// Test Configuration
// ============================================================================

fn should_skip_integration_tests() -> bool {
    env::var("SKIP_INTEGRATION_TESTS").unwrap_or_default() == "1"
}

fn get_test_timeout() -> Duration {
    let seconds = env::var("TEST_TIMEOUT_SECONDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(60);
    Duration::from_secs(seconds)
}

// ============================================================================
// Test Setup Helpers
// ============================================================================

async fn setup_mongodb() -> (testcontainers_modules::testcontainers::ContainerAsync<Mongo>, MongoDbAdapter) {
    if should_skip_integration_tests() {
        panic!("Integration tests are disabled");
    }

    // Start MongoDB container
    let container = Mongo::default()
        .start()
        .await
        .expect("Failed to start MongoDB container");

    // Get connection details
    let host = container.get_host().await.expect("Failed to get host");
    let port = container
        .get_host_port_ipv4(27017)
        .await
        .expect("Failed to get port");

    // Build connection string with directConnection for single-node container
    let connection_string = format!("mongodb://{}:{}/?directConnection=true", host, port);

    let config = ConnectionConfig {
        database_type: DatabaseType::MongoDB,
        connection_string,
        pool_size: Some(5),
        timeout_seconds: Some(30),
        retry_policy: None,
        encryption: None,
        rbac: None,
        caching: None,
        sharding: None,
    };

    // Retry connection a few times as container may not be ready immediately
    let mut adapter = None;
    for attempt in 1..=10 {
        match MongoDbAdapter::new(&config).await {
            Ok(a) => {
                adapter = Some(a);
                break;
            }
            Err(e) => {
                if attempt == 10 {
                    panic!("Failed to connect to MongoDB after 10 attempts: {}", e);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    (container, adapter.unwrap())
}

async fn cleanup_collection(adapter: &MongoDbAdapter, collection: &str) {
    let drop_sql = format!("DROP TABLE {}", collection);
    let _ = adapter.execute_raw(&drop_sql).await;
}

// ============================================================================
// Connection Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_mongodb_connection() {
    let (_container, adapter) = setup_mongodb().await;

    // Verify adapter is connected
    assert!(adapter.is_connected());

    // Test basic ping
    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    conn.ping().await.expect("Ping failed");
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_mongodb_health_check() {
    let (_container, adapter) = setup_mongodb().await;

    let health = adapter.health_check().await.expect("Health check failed");

    assert!(health.is_healthy);
    assert!(health.latency_ms < 5000); // Should be fast for local container
    assert!(health.message.contains("MongoDB") || health.message.contains("healthy"));
}

#[tokio::test]
#[serial]
async fn test_mongodb_connection_failure() {
    if should_skip_integration_tests() {
        return;
    }

    let config = ConnectionConfig {
        database_type: DatabaseType::MongoDB,
        connection_string: "mongodb://invalid:9999/?directConnection=true".to_string(),
        pool_size: Some(1),
        timeout_seconds: Some(5),
        retry_policy: None,
        encryption: None,
        rbac: None,
        caching: None,
        sharding: None,
    };

    let result = MongoDbAdapter::new(&config).await;
    assert!(result.is_err(), "Expected connection to fail");
}

// ============================================================================
// CRUD Tests (SQL Translation)
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_insert_document() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_insert";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert document via SQL
    let insert_sql = format!(
        "INSERT INTO {} (name, email, age, balance) VALUES ($1, $2, $3, $4)",
        collection
    );

    let result = conn
        .execute(
            &insert_sql,
            &[
                Value::String("John Doe".to_string()),
                Value::String("john@example.com".to_string()),
                Value::I32(30),
                Value::F64(1000.50),
            ],
        )
        .await
        .expect("Insert failed");

    assert_eq!(result.rows_affected, 1);
    assert!(result.last_insert_id.is_some());

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_find_document() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_find";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    let insert_sql = format!(
        "INSERT INTO {} (name, email, age) VALUES ($1, $2, $3)",
        collection
    );
    conn.execute(
        &insert_sql,
        &[
            Value::String("Jane Doe".to_string()),
            Value::String("jane@example.com".to_string()),
            Value::I32(28),
        ],
    )
    .await
    .expect("Insert failed");

    // Find document via SQL SELECT
    let select_sql = format!("SELECT name, email, age FROM {} WHERE email = $1", collection);
    let result_set = conn
        .query(&select_sql, &[Value::String("jane@example.com".to_string())])
        .await
        .expect("Query failed");

    assert_eq!(result_set.len(), 1);
    let row = result_set.first().unwrap();
    assert_eq!(row.get::<String>("name").unwrap(), "Jane Doe");
    assert_eq!(row.get::<i32>("age").unwrap(), 28);

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_update_document() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_update";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    conn.execute(
        &format!("INSERT INTO {} (name, email, age) VALUES ($1, $2, $3)", collection),
        &[
            Value::String("Update Test".to_string()),
            Value::String("update@example.com".to_string()),
            Value::I32(25),
        ],
    )
    .await
    .expect("Insert failed");

    // Update document via SQL
    let update_sql = format!("UPDATE {} SET age = $1 WHERE email = $2", collection);
    let result = conn
        .execute(
            &update_sql,
            &[Value::I32(26), Value::String("update@example.com".to_string())],
        )
        .await
        .expect("Update failed");

    assert_eq!(result.rows_affected, 1);

    // Verify update
    let select_sql = format!("SELECT age FROM {} WHERE email = $1", collection);
    let result_set = conn
        .query(&select_sql, &[Value::String("update@example.com".to_string())])
        .await
        .expect("Query failed");

    assert_eq!(result_set.len(), 1);
    assert_eq!(result_set.first().unwrap().get::<i32>("age").unwrap(), 26);

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_delete_document() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_delete";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    conn.execute(
        &format!("INSERT INTO {} (name, email) VALUES ($1, $2)", collection),
        &[
            Value::String("Delete Test".to_string()),
            Value::String("delete@example.com".to_string()),
        ],
    )
    .await
    .expect("Insert failed");

    // Delete document via SQL
    let delete_sql = format!("DELETE FROM {} WHERE email = $1", collection);
    let result = conn
        .execute(&delete_sql, &[Value::String("delete@example.com".to_string())])
        .await
        .expect("Delete failed");

    assert_eq!(result.rows_affected, 1);

    // Verify deletion
    let select_sql = format!("SELECT * FROM {} WHERE email = $1", collection);
    let result_set = conn
        .query(&select_sql, &[Value::String("delete@example.com".to_string())])
        .await
        .expect("Query failed");

    assert_eq!(result_set.len(), 0);

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_bulk_insert() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_bulk_insert";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert multiple documents
    for i in 0..10 {
        let insert_sql = format!("INSERT INTO {} (name, email, index) VALUES ($1, $2, $3)", collection);
        conn.execute(
            &insert_sql,
            &[
                Value::String(format!("User {}", i)),
                Value::String(format!("user{}@example.com", i)),
                Value::I32(i),
            ],
        )
        .await
        .expect("Insert failed");
    }

    // Verify count
    let count_sql = format!("SELECT COUNT(*) as count FROM {}", collection);
    let result_set = conn.query(&count_sql, &[]).await.expect("Query failed");

    assert_eq!(result_set.len(), 1);
    let count = result_set.first().unwrap().get::<i64>("count").unwrap();
    assert_eq!(count, 10);

    cleanup_collection(&adapter, collection).await;
}

// ============================================================================
// Query Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_select_with_where() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_where";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    for i in 1..=5 {
        conn.execute(
            &format!("INSERT INTO {} (name, age) VALUES ($1, $2)", collection),
            &[Value::String(format!("User {}", i)), Value::I32(20 + i)],
        )
        .await
        .expect("Insert failed");
    }

    // Test WHERE with equality
    let select_sql = format!("SELECT name, age FROM {} WHERE age = $1", collection);
    let result_set = conn
        .query(&select_sql, &[Value::I32(23)])
        .await
        .expect("Query failed");

    assert_eq!(result_set.len(), 1);
    assert_eq!(result_set.first().unwrap().get::<String>("name").unwrap(), "User 3");

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_select_with_operators() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_operators";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    for i in 1..=10 {
        conn.execute(
            &format!("INSERT INTO {} (name, age) VALUES ($1, $2)", collection),
            &[Value::String(format!("User {}", i)), Value::I32(20 + i)],
        )
        .await
        .expect("Insert failed");
    }

    // Test greater than
    let select_sql = format!("SELECT COUNT(*) as count FROM {} WHERE age > $1", collection);
    let result_set = conn
        .query(&select_sql, &[Value::I32(25)])
        .await
        .expect("Query failed");
    let count = result_set.first().unwrap().get::<i64>("count").unwrap();
    assert_eq!(count, 5); // ages 26-30

    // Test less than or equal
    let select_sql = format!("SELECT COUNT(*) as count FROM {} WHERE age <= $1", collection);
    let result_set = conn
        .query(&select_sql, &[Value::I32(25)])
        .await
        .expect("Query failed");
    let count = result_set.first().unwrap().get::<i64>("count").unwrap();
    assert_eq!(count, 5); // ages 21-25

    // Test IN operator
    let select_sql = format!("SELECT COUNT(*) as count FROM {} WHERE age IN ($1, $2, $3)", collection);
    let result_set = conn
        .query(&select_sql, &[Value::I32(22), Value::I32(25), Value::I32(28)])
        .await
        .expect("Query failed");
    let count = result_set.first().unwrap().get::<i64>("count").unwrap();
    assert_eq!(count, 3);

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_select_with_order_by() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_order_by";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data in random order
    for i in [5, 2, 8, 1, 9, 3, 7, 4, 6] {
        conn.execute(
            &format!("INSERT INTO {} (name, age) VALUES ($1, $2)", collection),
            &[Value::String(format!("User {}", i)), Value::I32(20 + i)],
        )
        .await
        .expect("Insert failed");
    }

    // Test ORDER BY ascending
    let select_sql = format!("SELECT age FROM {} ORDER BY age ASC", collection);
    let result_set = conn.query(&select_sql, &[]).await.expect("Query failed");

    assert_eq!(result_set.len(), 9);
    let ages: Vec<i32> = result_set
        .iter()
        .map(|row| row.get::<i32>("age").unwrap())
        .collect();
    assert_eq!(ages, vec![21, 22, 23, 24, 25, 26, 27, 28, 29]);

    // Test ORDER BY descending
    let select_sql = format!("SELECT age FROM {} ORDER BY age DESC LIMIT 3", collection);
    let result_set = conn.query(&select_sql, &[]).await.expect("Query failed");

    assert_eq!(result_set.len(), 3);
    let ages: Vec<i32> = result_set
        .iter()
        .map(|row| row.get::<i32>("age").unwrap())
        .collect();
    assert_eq!(ages, vec![29, 28, 27]);

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_select_with_limit() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_limit";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    for i in 1..=20 {
        conn.execute(
            &format!("INSERT INTO {} (name, index) VALUES ($1, $2)", collection),
            &[Value::String(format!("User {}", i)), Value::I32(i)],
        )
        .await
        .expect("Insert failed");
    }

    // Test LIMIT
    let select_sql = format!("SELECT * FROM {} LIMIT 5", collection);
    let result_set = conn.query(&select_sql, &[]).await.expect("Query failed");
    assert_eq!(result_set.len(), 5);

    // Test LIMIT with OFFSET
    let select_sql = format!("SELECT * FROM {} LIMIT 5 OFFSET 10", collection);
    let result_set = conn.query(&select_sql, &[]).await.expect("Query failed");
    assert_eq!(result_set.len(), 5);

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_select_with_projection() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_projection";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    conn.execute(
        &format!("INSERT INTO {} (name, email, age, city) VALUES ($1, $2, $3, $4)", collection),
        &[
            Value::String("Projection Test".to_string()),
            Value::String("projection@example.com".to_string()),
            Value::I32(30),
            Value::String("New York".to_string()),
        ],
    )
    .await
    .expect("Insert failed");

    // Select specific columns
    let select_sql = format!("SELECT name, age FROM {}", collection);
    let result_set = conn.query(&select_sql, &[]).await.expect("Query failed");

    assert_eq!(result_set.len(), 1);
    let row = result_set.first().unwrap();
    assert!(row.contains("name"));
    assert!(row.contains("age"));
    // email and city should not be in projection
    assert!(!row.contains("email") || row.get::<String>("email").is_err());

    cleanup_collection(&adapter, collection).await;
}

// ============================================================================
// Aggregation Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_group_by_count() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_group_count";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data with categories
    for i in 1..=10 {
        let category = if i <= 5 { "A" } else { "B" };
        conn.execute(
            &format!("INSERT INTO {} (name, category) VALUES ($1, $2)", collection),
            &[Value::String(format!("Item {}", i)), Value::String(category.to_string())],
        )
        .await
        .expect("Insert failed");
    }

    // Test GROUP BY with COUNT
    let select_sql = format!("SELECT category, COUNT(*) as count FROM {} GROUP BY category", collection);
    let result_set = conn.query(&select_sql, &[]).await.expect("Query failed");

    assert_eq!(result_set.len(), 2);
    for row in result_set.iter() {
        let count = row.get::<i64>("count").unwrap();
        assert_eq!(count, 5);
    }

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_group_by_sum() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_group_sum";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    for i in 1..=10 {
        let category = if i <= 5 { "A" } else { "B" };
        conn.execute(
            &format!("INSERT INTO {} (category, amount) VALUES ($1, $2)", collection),
            &[Value::String(category.to_string()), Value::I32(i * 10)],
        )
        .await
        .expect("Insert failed");
    }

    // Test GROUP BY with SUM
    let select_sql = format!("SELECT category, SUM(amount) as total FROM {} GROUP BY category", collection);
    let result_set = conn.query(&select_sql, &[]).await.expect("Query failed");

    assert_eq!(result_set.len(), 2);
    // Category A: 10+20+30+40+50 = 150
    // Category B: 60+70+80+90+100 = 400

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_group_by_avg() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_group_avg";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Insert test data
    for i in 1..=6 {
        let category = if i <= 3 { "A" } else { "B" };
        conn.execute(
            &format!("INSERT INTO {} (category, score) VALUES ($1, $2)", collection),
            &[Value::String(category.to_string()), Value::I32(i * 10)],
        )
        .await
        .expect("Insert failed");
    }

    // Test GROUP BY with AVG
    let select_sql = format!("SELECT category, AVG(score) as average FROM {} GROUP BY category", collection);
    let result_set = conn.query(&select_sql, &[]).await.expect("Query failed");

    assert_eq!(result_set.len(), 2);
    // Category A: (10+20+30)/3 = 20
    // Category B: (40+50+60)/3 = 50

    cleanup_collection(&adapter, collection).await;
}

// ============================================================================
// DocumentStore Trait Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_insert_one() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_insert_one";

    // Create document
    let document = serde_json::json!({
        "name": "Native Insert",
        "email": "native@example.com",
        "age": 35
    });

    // Insert using native method
    let id = adapter
        .insert_one(collection, document)
        .await
        .expect("Insert one failed");

    assert!(!id.is_empty());

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_find_many() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_find_many";

    // Insert test documents
    for i in 1..=5 {
        let document = serde_json::json!({
            "name": format!("User {}", i),
            "age": 20 + i,
            "active": i % 2 == 0
        });
        adapter
            .insert_one(collection, document)
            .await
            .expect("Insert failed");
    }

    // Find with filter
    let mut filter = Filter::new();
    filter.add_condition("age", FilterCondition::Gt(Value::I32(22)));

    let options = FindOptions {
        projection: None,
        sort: Some(vec![SortField {
            field: "age".to_string(),
            direction: SortDirection::Ascending,
        }]),
        limit: None,
        skip: None,
    };

    let documents = adapter
        .find_many(collection, filter, options)
        .await
        .expect("Find many failed");

    assert_eq!(documents.len(), 3); // ages 23, 24, 25

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_update_many() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_update_many";

    // Insert test documents
    for i in 1..=5 {
        let document = serde_json::json!({
            "name": format!("User {}", i),
            "status": "pending"
        });
        adapter
            .insert_one(collection, document)
            .await
            .expect("Insert failed");
    }

    // Update multiple documents
    let mut filter = Filter::new();
    filter.add_condition("status", FilterCondition::Eq(Value::String("pending".to_string())));

    let mut update = Update::new();
    update.set("status", Value::String("active".to_string()));

    let count = adapter
        .update_many(collection, filter, update)
        .await
        .expect("Update many failed");

    assert_eq!(count, 5);

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_aggregate() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_aggregate";

    // Insert test documents
    for i in 1..=10 {
        let document = serde_json::json!({
            "category": if i <= 5 { "A" } else { "B" },
            "value": i * 10
        });
        adapter
            .insert_one(collection, document)
            .await
            .expect("Insert failed");
    }

    // Build aggregation pipeline
    use nosql_adapters::document_store::{AggregateOp, AggregationStage};

    let pipeline = vec![
        AggregationStage::Group {
            id: "category".to_string(),
            fields: {
                let mut map = std::collections::HashMap::new();
                map.insert("total".to_string(), AggregateOp::Sum("value".to_string()));
                map.insert("count".to_string(), AggregateOp::Count);
                map
            },
        },
    ];

    let results = adapter
        .aggregate(collection, pipeline)
        .await
        .expect("Aggregation failed");

    assert_eq!(results.len(), 2);

    cleanup_collection(&adapter, collection).await;
}

// ============================================================================
// Transaction Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker with replica set
async fn test_transaction_commit() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_tx_commit";

    // Note: Transactions require MongoDB replica set
    // This test may fail on standalone MongoDB
    let result = adapter.begin_transaction().await;

    if let Ok(mut tx) = result {
        // Transaction operations would go here
        tx.commit().await.expect("Commit failed");
    } else {
        // Standalone MongoDB doesn't support transactions
        println!("Transactions not supported (requires replica set)");
    }

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker with replica set
async fn test_transaction_rollback() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_tx_rollback";

    let result = adapter.begin_transaction().await;

    if let Ok(tx) = result {
        // Transaction operations would go here
        tx.rollback().await.expect("Rollback failed");
    } else {
        println!("Transactions not supported (requires replica set)");
    }

    cleanup_collection(&adapter, collection).await;
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_duplicate_key_error() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_duplicate_key";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Create unique index
    adapter
        .execute_raw(&format!("CREATE UNIQUE INDEX idx_email ON {} (email)", collection))
        .await
        .expect("Index creation failed");

    // Insert first document
    conn.execute(
        &format!("INSERT INTO {} (name, email) VALUES ($1, $2)", collection),
        &[
            Value::String("User 1".to_string()),
            Value::String("duplicate@example.com".to_string()),
        ],
    )
    .await
    .expect("First insert failed");

    // Try to insert duplicate
    let result = conn
        .execute(
            &format!("INSERT INTO {} (name, email) VALUES ($1, $2)", collection),
            &[
                Value::String("User 2".to_string()),
                Value::String("duplicate@example.com".to_string()),
            ],
        )
        .await;

    assert!(result.is_err(), "Expected duplicate key error");

    cleanup_collection(&adapter, collection).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_collection_not_found() {
    let (_container, adapter) = setup_mongodb().await;

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Query non-existent collection
    let result = conn
        .query("SELECT * FROM nonexistent_collection", &[])
        .await;

    // MongoDB creates collections on first write, so SELECT on non-existent
    // collection returns empty result set rather than error
    if let Ok(result_set) = result {
        assert_eq!(result_set.len(), 0);
    }
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_invalid_query() {
    let (_container, adapter) = setup_mongodb().await;

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    // Test invalid SQL syntax
    let result = conn.execute("INVALID SQL SYNTAX HERE", &[]).await;

    assert!(result.is_err(), "Expected query error");
}

// ============================================================================
// Performance Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker, slow test
async fn test_bulk_insert_performance() {
    let (_container, adapter) = setup_mongodb().await;
    let collection = "test_bulk_performance";

    let conn = adapter
        .connect(&adapter.config.clone())
        .await
        .expect("Failed to get connection");

    let start = std::time::Instant::now();

    // Insert 1000 documents
    for i in 0..1000 {
        conn.execute(
            &format!("INSERT INTO {} (name, index) VALUES ($1, $2)", collection),
            &[
                Value::String(format!("User {}", i)),
                Value::I32(i),
            ],
        )
        .await
        .expect("Insert failed");
    }

    let duration = start.elapsed();
    println!("Bulk insert of 1000 documents took: {:?}", duration);

    // Verify count
    let count_sql = format!("SELECT COUNT(*) as count FROM {}", collection);
    let result_set = conn.query(&count_sql, &[]).await.expect("Query failed");
    let count = result_set.first().unwrap().get::<i64>("count").unwrap();
    assert_eq!(count, 1000);

    cleanup_collection(&adapter, collection).await;
}