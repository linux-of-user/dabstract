//! Integration tests for Cassandra adapter
//!
//! These tests use testcontainers to spin up a Cassandra instance and verify
//! that the adapter works correctly with actual Cassandra databases.
//!
//! # Running Tests
//!
//! Run Cassandra integration tests:
//! ```bash
//! cargo test --test cassandra_integration_tests --features cassandra
//! ```
//!
//! # Environment Variables
//!
//! - `SKIP_INTEGRATION_TESTS`: Set to "1" to skip all integration tests
//! - `TEST_TIMEOUT_SECONDS`: Override default test timeout (default: 60 for Cassandra)
//! - `RUST_LOG`: Set logging level (e.g., "debug", "info")

use std::env;
use std::time::Duration;

use serial_test::serial;
use testcontainers::{clients::Cli, core::WaitFor, Image};
use universal_db_core::{Connection, ConnectionConfig, Database, DatabaseType, Result, Value};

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
        .unwrap_or(60); // Cassandra needs more time to start
    Duration::from_secs(seconds)
}

// ============================================================================
// Cassandra Container Image
// ============================================================================

#[derive(Debug, Default)]
struct CassandraImage {
    tag: String,
}

impl CassandraImage {
    fn new() -> Self {
        Self {
            tag: "4.1".to_string(),
        }
    }
}

impl Image for CassandraImage {
    type Args = ();

    fn name(&self) -> String {
        "cassandra".to_string()
    }

    fn tag(&self) -> String {
        self.tag.clone()
    }

    fn ready_conditions(&self) -> Vec<WaitFor> {
        vec![WaitFor::message_on_stdout("Startup complete")]
    }

    fn expose_ports(&self) -> Vec<u16> {
        vec![9042] // CQL native transport port
    }
}

// ============================================================================
// Test Utilities
// ============================================================================

async fn setup_cassandra() -> (Cli, testcontainers::Container<'static, CassandraImage>, nosql_adapters::adapters::CassandraAdapter) {
    if should_skip_integration_tests() {
        panic!("Integration tests are disabled");
    }

    let docker = Cli::default();
    let cassandra_image = CassandraImage::new();
    let container = docker.run(cassandra_image);

    let host_port = container.get_host_port_ipv4(9042);
    let connection_string = format!("cassandra://localhost:{}/test_keyspace", host_port);

    let config = ConnectionConfig {
        database_type: DatabaseType::Cassandra,
        connection_string,
        pool_size: Some(5),
        timeout_seconds: Some(60),
        retry_policy: None,
        encryption: None,
        rbac: None,
        caching: None,
        sharding: None,
    };

    // Retry connection as Cassandra takes time to fully initialize
    let mut adapter = None;
    for attempt in 1..=20 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        match nosql_adapters::adapters::CassandraAdapter::new(&config).await {
            Ok(a) => {
                adapter = Some(a);
                break;
            }
            Err(e) => {
                if attempt == 20 {
                    panic!("Failed to connect to Cassandra after 20 attempts: {}", e);
                }
                println!("Attempt {}/20 failed, retrying...", attempt);
            }
        }
    }

    let adapter = adapter.unwrap();

    // Create test keyspace
    let create_keyspace = "CREATE KEYSPACE IF NOT EXISTS test_keyspace WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}";
    adapter.execute_raw(create_keyspace).await.unwrap();

    (docker, container, adapter)
}

async fn setup_test_table(adapter: &nosql_adapters::adapters::CassandraAdapter, table_name: &str) {
    let create_sql = format!(
        "CREATE TABLE IF NOT EXISTS test_keyspace.{} (
            id UUID PRIMARY KEY,
            name TEXT,
            email TEXT,
            age INT,
            balance DECIMAL,
            is_active BOOLEAN,
            created_at TIMESTAMP
        )",
        table_name
    );

    adapter.execute_raw(&create_sql).await.unwrap();
}

async fn setup_test_table_with_clustering(
    adapter: &nosql_adapters::adapters::CassandraAdapter,
    table_name: &str,
) {
    let create_sql = format!(
        "CREATE TABLE IF NOT EXISTS test_keyspace.{} (
            user_id UUID,
            timestamp TIMESTAMP,
            event_type TEXT,
            data TEXT,
            PRIMARY KEY (user_id, timestamp)
        ) WITH CLUSTERING ORDER BY (timestamp DESC)",
        table_name
    );

    adapter.execute_raw(&create_sql).await.unwrap();
}

async fn cleanup_test_table(adapter: &nosql_adapters::adapters::CassandraAdapter, table_name: &str) {
    let drop_sql = format!("DROP TABLE IF EXISTS test_keyspace.{}", table_name);
    let _ = adapter.execute_raw(&drop_sql).await;
}

// ============================================================================
// Connection Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_cassandra_connection() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    
    // Test that we can get a connection
    let conn = adapter.connect(&adapter.config.clone()).await;
    assert!(conn.is_ok());
    
    // Test ping
    let conn = conn.unwrap();
    let ping_result = conn.ping().await;
    assert!(ping_result.is_ok());
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_cassandra_health_check() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    
    let health = adapter.health_check().await.unwrap();
    assert!(health.is_healthy);
    assert!(health.latency_ms < 5000); // Cassandra can be slower
}

// ============================================================================
// CRUD Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_insert_row() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_insert";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Generate a UUID for the test
    let id = uuid::Uuid::new_v4();
    
    let insert_sql = format!(
        "INSERT INTO test_keyspace.{} (id, name, email, age, is_active) VALUES (?, ?, ?, ?, ?)",
        table_name
    );
    
    let result = conn
        .execute(
            &insert_sql,
            &[
                Value::String(id.to_string()),
                Value::String("John Doe".to_string()),
                Value::String("john@example.com".to_string()),
                Value::I32(30),
                Value::Bool(true),
            ],
        )
        .await;

    assert!(result.is_ok());
    let exec_result = result.unwrap();
    assert_eq!(exec_result.rows_affected, 1);

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_select_row() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_select";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id = uuid::Uuid::new_v4();
    let insert_sql = format!(
        "INSERT INTO test_keyspace.{} (id, name, email, age) VALUES (?, ?, ?, ?)",
        table_name
    );
    
    conn.execute(
        &insert_sql,
        &[
            Value::String(id.to_string()),
            Value::String("Jane Doe".to_string()),
            Value::String("jane@example.com".to_string()),
            Value::I32(28),
        ],
    )
    .await
    .unwrap();

    // Select the data
    let select_sql = format!(
        "SELECT name, email, age FROM test_keyspace.{} WHERE id = ?",
        table_name
    );
    
    let result_set = conn
        .query(&select_sql, &[Value::String(id.to_string())])
        .await
        .unwrap();

    assert_eq!(result_set.len(), 1);
    let row = result_set.first().unwrap();
    assert_eq!(row.get::<String>("name").unwrap(), "Jane Doe".to_string());
    assert_eq!(row.get::<i32>("age").unwrap(), 28);

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_update_row() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_update";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id = uuid::Uuid::new_v4();
    let insert_sql = format!(
        "INSERT INTO test_keyspace.{} (id, name, age) VALUES (?, ?, ?)",
        table_name
    );
    
    conn.execute(
        &insert_sql,
        &[
            Value::String(id.to_string()),
            Value::String("Update Test".to_string()),
            Value::I32(25),
        ],
    )
    .await
    .unwrap();

    // Update the data
    let update_sql = format!(
        "UPDATE test_keyspace.{} SET age = ? WHERE id = ?",
        table_name
    );
    
    let result = conn
        .execute(&update_sql, &[Value::I32(26), Value::String(id.to_string())])
        .await
        .unwrap();

    assert_eq!(result.rows_affected, 1);

    // Verify the update
    let select_sql = format!(
        "SELECT age FROM test_keyspace.{} WHERE id = ?",
        table_name
    );
    
    let result_set = conn
        .query(&select_sql, &[Value::String(id.to_string())])
        .await
        .unwrap();

    assert_eq!(result_set.len(), 1);
    let row = result_set.first().unwrap();
    assert_eq!(row.get::<i32>("age").unwrap(), 26);

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_delete_row() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_delete";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id = uuid::Uuid::new_v4();
    let insert_sql = format!(
        "INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?)",
        table_name
    );
    
    conn.execute(
        &insert_sql,
        &[
            Value::String(id.to_string()),
            Value::String("Delete Test".to_string()),
        ],
    )
    .await
    .unwrap();

    // Delete the data
    let delete_sql = format!(
        "DELETE FROM test_keyspace.{} WHERE id = ?",
        table_name
    );
    
    let result = conn
        .execute(&delete_sql, &[Value::String(id.to_string())])
        .await
        .unwrap();

    assert_eq!(result.rows_affected, 1);

    // Verify deletion
    let select_sql = format!(
        "SELECT * FROM test_keyspace.{} WHERE id = ?",
        table_name
    );
    
    let result_set = conn
        .query(&select_sql, &[Value::String(id.to_string())])
        .await
        .unwrap();

    assert_eq!(result_set.len(), 0);

    cleanup_test_table(&adapter, table_name).await;
}

// ============================================================================
// CQL Translation Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_sql_to_cql_select() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_sql_select";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id = uuid::Uuid::new_v4();
    let insert_sql = format!(
        "INSERT INTO test_keyspace.{} (id, name, email) VALUES (?, ?, ?)",
        table_name
    );
    
    conn.execute(
        &insert_sql,
        &[
            Value::String(id.to_string()),
            Value::String("SQL Test".to_string()),
            Value::String("sql@example.com".to_string()),
        ],
    )
    .await
    .unwrap();

    // Test SQL SELECT translation
    let select_sql = format!(
        "SELECT * FROM test_keyspace.{} WHERE id = ?",
        table_name
    );
    
    let result_set = conn
        .query(&select_sql, &[Value::String(id.to_string())])
        .await
        .unwrap();

    assert_eq!(result_set.len(), 1);

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_sql_to_cql_insert() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_sql_insert";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Test SQL INSERT translation
    let id = uuid::Uuid::new_v4();
    let insert_sql = format!(
        "INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?)",
        table_name
    );
    
    let result = conn
        .execute(
            &insert_sql,
            &[
                Value::String(id.to_string()),
                Value::String("Insert Test".to_string()),
            ],
        )
        .await;

    assert!(result.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_sql_to_cql_update() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_sql_update";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id = uuid::Uuid::new_v4();
    conn.execute(
        &format!("INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?)", table_name),
        &[Value::String(id.to_string()), Value::String("Original".to_string())],
    )
    .await
    .unwrap();

    // Test SQL UPDATE translation
    let update_sql = format!(
        "UPDATE test_keyspace.{} SET name = ? WHERE id = ?",
        table_name
    );
    
    let result = conn
        .execute(
            &update_sql,
            &[Value::String("Updated".to_string()), Value::String(id.to_string())],
        )
        .await;

    assert!(result.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_sql_to_cql_delete() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_sql_delete";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id = uuid::Uuid::new_v4();
    conn.execute(
        &format!("INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?)", table_name),
        &[Value::String(id.to_string()), Value::String("To Delete".to_string())],
    )
    .await
    .unwrap();

    // Test SQL DELETE translation
    let delete_sql = format!(
        "DELETE FROM test_keyspace.{} WHERE id = ?",
        table_name
    );
    
    let result = conn
        .execute(&delete_sql, &[Value::String(id.to_string())])
        .await;

    assert!(result.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}

// ============================================================================
// WHERE Clause Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_where_with_partition_key() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_partition_key";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id = uuid::Uuid::new_v4();
    conn.execute(
        &format!("INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?)", table_name),
        &[Value::String(id.to_string()), Value::String("Partition Test".to_string())],
    )
    .await
    .unwrap();

    // Query with partition key (should succeed)
    let select_sql = format!(
        "SELECT * FROM test_keyspace.{} WHERE id = ?",
        table_name
    );
    
    let result = conn
        .query(&select_sql, &[Value::String(id.to_string())])
        .await;

    assert!(result.is_ok());
    assert_eq!(result.unwrap().len(), 1);

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_where_with_clustering_key() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_clustering_key";

    setup_test_table_with_clustering(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let user_id = uuid::Uuid::new_v4();
    let timestamp = chrono::Utc::now();
    
    conn.execute(
        &format!(
            "INSERT INTO test_keyspace.{} (user_id, timestamp, event_type, data) VALUES (?, ?, ?, ?)",
            table_name
        ),
        &[
            Value::String(user_id.to_string()),
            Value::String(timestamp.to_rfc3339()),
            Value::String("login".to_string()),
            Value::String("test data".to_string()),
        ],
    )
    .await
    .unwrap();

    // Query with partition key and clustering key
    let select_sql = format!(
        "SELECT * FROM test_keyspace.{} WHERE user_id = ? AND timestamp = ?",
        table_name
    );
    
    let result = conn
        .query(
            &select_sql,
            &[
                Value::String(user_id.to_string()),
                Value::String(timestamp.to_rfc3339()),
            ],
        )
        .await;

    assert!(result.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_where_without_partition_key() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_no_partition_key";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Try to query without partition key (should fail or require ALLOW FILTERING)
    let select_sql = format!(
        "SELECT * FROM test_keyspace.{} WHERE name = ?",
        table_name
    );
    
    let result = conn
        .query(&select_sql, &[Value::String("Test".to_string())])
        .await;

    // This should fail because partition key is not provided
    assert!(result.is_err());

    cleanup_test_table(&adapter, table_name).await;
}

// ============================================================================
// ORDER BY Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_order_by_clustering_column() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_order_by_valid";

    setup_test_table_with_clustering(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert multiple rows
    let user_id = uuid::Uuid::new_v4();
    
    for i in 0..3 {
        let timestamp = chrono::Utc::now() + chrono::Duration::seconds(i);
        conn.execute(
            &format!(
                "INSERT INTO test_keyspace.{} (user_id, timestamp, event_type) VALUES (?, ?, ?)",
                table_name
            ),
            &[
                Value::String(user_id.to_string()),
                Value::String(timestamp.to_rfc3339()),
                Value::String(format!("event_{}", i)),
            ],
        )
        .await
        .unwrap();
    }

    // Query with ORDER BY on clustering column (should succeed)
    let select_sql = format!(
        "SELECT * FROM test_keyspace.{} WHERE user_id = ? ORDER BY timestamp DESC",
        table_name
    );
    
    let result = conn
        .query(&select_sql, &[Value::String(user_id.to_string())])
        .await;

    assert!(result.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_order_by_non_clustering_column() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_order_by_invalid";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Try to ORDER BY a non-clustering column (should fail)
    let id = uuid::Uuid::new_v4();
    let select_sql = format!(
        "SELECT * FROM test_keyspace.{} WHERE id = ? ORDER BY name",
        table_name
    );
    
    let result = conn
        .query(&select_sql, &[Value::String(id.to_string())])
        .await;

    // This should fail because name is not a clustering column
    assert!(result.is_err());

    cleanup_test_table(&adapter, table_name).await;
}

// ============================================================================
// Batch Operations Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_batch_insert() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_batch_insert";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Execute batch insert
    let batch_sql = format!(
        "BEGIN BATCH
         INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?);
         INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?);
         APPLY BATCH",
        table_name, table_name
    );
    
    let id1 = uuid::Uuid::new_v4();
    let id2 = uuid::Uuid::new_v4();
    
    let result = conn
        .execute(
            &batch_sql,
            &[
                Value::String(id1.to_string()),
                Value::String("Batch 1".to_string()),
                Value::String(id2.to_string()),
                Value::String("Batch 2".to_string()),
            ],
        )
        .await;

    assert!(result.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_batch_update() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_batch_update";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id1 = uuid::Uuid::new_v4();
    let id2 = uuid::Uuid::new_v4();
    
    conn.execute(
        &format!("INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?)", table_name),
        &[Value::String(id1.to_string()), Value::String("Original 1".to_string())],
    )
    .await
    .unwrap();
    
    conn.execute(
        &format!("INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?)", table_name),
        &[Value::String(id2.to_string()), Value::String("Original 2".to_string())],
    )
    .await
    .unwrap();

    // Execute batch update
    let batch_sql = format!(
        "BEGIN BATCH
         UPDATE test_keyspace.{} SET name = ? WHERE id = ?;
         UPDATE test_keyspace.{} SET name = ? WHERE id = ?;
         APPLY BATCH",
        table_name, table_name
    );
    
    let result = conn
        .execute(
            &batch_sql,
            &[
                Value::String("Updated 1".to_string()),
                Value::String(id1.to_string()),
                Value::String("Updated 2".to_string()),
                Value::String(id2.to_string()),
            ],
        )
        .await;

    assert!(result.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}

// ============================================================================
// TTL Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_insert_with_ttl() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_insert_ttl";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert with TTL
    let id = uuid::Uuid::new_v4();
    let insert_sql = format!(
        "INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?) USING TTL 10",
        table_name
    );
    
    let result = conn
        .execute(
            &insert_sql,
            &[
                Value::String(id.to_string()),
                Value::String("TTL Test".to_string()),
            ],
        )
        .await;

    assert!(result.is_ok());

    // Verify data exists
    let select_sql = format!(
        "SELECT * FROM test_keyspace.{} WHERE id = ?",
        table_name
    );
    
    let result_set = conn
        .query(&select_sql, &[Value::String(id.to_string())])
        .await
        .unwrap();

    assert_eq!(result_set.len(), 1);

    cleanup_test_table(&adapter, table_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_update_with_ttl() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_update_ttl";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Insert test data
    let id = uuid::Uuid::new_v4();
    conn.execute(
        &format!("INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?)", table_name),
        &[Value::String(id.to_string()), Value::String("Original".to_string())],
    )
    .await
    .unwrap();

    // Update with TTL
    let update_sql = format!(
        "UPDATE test_keyspace.{} USING TTL 10 SET name = ? WHERE id = ?",
        table_name
    );
    
    let result = conn
        .execute(
            &update_sql,
            &[Value::String("Updated with TTL".to_string()), Value::String(id.to_string())],
        )
        .await;

    assert!(result.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_table_not_found() {
    let (_docker, _container, adapter) = setup_cassandra().await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Try to query non-existent table
    let select_sql = "SELECT * FROM test_keyspace.non_existent_table WHERE id = ?";
    
    let result = conn
        .query(&select_sql, &[Value::String(uuid::Uuid::new_v4().to_string())])
        .await;

    assert!(result.is_err());
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_invalid_cql() {
    let (_docker, _container, adapter) = setup_cassandra().await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Execute invalid CQL
    let result = conn.execute("INVALID CQL SYNTAX", &[]).await;

    assert!(result.is_err());
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_partition_key_required() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_partition_required";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    // Try to update without partition key
    let update_sql = format!(
        "UPDATE test_keyspace.{} SET name = ?",
        table_name
    );
    
    let result = conn
        .execute(&update_sql, &[Value::String("Test".to_string())])
        .await;

    // Should fail because partition key is required
    assert!(result.is_err());

    cleanup_test_table(&adapter, table_name).await;
}

// ============================================================================
// Transaction Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_transaction_not_supported() {
    let (_docker, _container, adapter) = setup_cassandra().await;

    // Try to begin a traditional transaction
    let result = adapter.begin_transaction().await;

    // Should return error because Cassandra doesn't support traditional transactions
    assert!(result.is_err());
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_lightweight_transaction() {
    let (_docker, _container, adapter) = setup_cassandra().await;
    let table_name = "test_lwt";

    setup_test_table(&adapter, table_name).await;

    let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

    let id = uuid::Uuid::new_v4();

    // Insert with IF NOT EXISTS (lightweight transaction)
    let insert_sql = format!(
        "INSERT INTO test_keyspace.{} (id, name) VALUES (?, ?) IF NOT EXISTS",
        table_name
    );
    
    let result1 = conn
        .execute(
            &insert_sql,
            &[
                Value::String(id.to_string()),
                Value::String("LWT Test".to_string()),
            ],
        )
        .await;

    assert!(result1.is_ok());

    // Try to insert again with IF NOT EXISTS (should fail)
    let result2 = conn
        .execute(
            &insert_sql,
            &[
                Value::String(id.to_string()),
                Value::String("LWT Test 2".to_string()),
            ],
        )
        .await;

    // The operation should succeed but rows_affected should be 0
    assert!(result2.is_ok());

    // Update with IF condition
    let update_sql = format!(
        "UPDATE test_keyspace.{} SET name = ? WHERE id = ? IF name = ?",
        table_name
    );
    
    let result3 = conn
        .execute(
            &update_sql,
            &[
                Value::String("Updated".to_string()),
                Value::String(id.to_string()),
                Value::String("LWT Test".to_string()),
            ],
        )
        .await;

    assert!(result3.is_ok());

    cleanup_test_table(&adapter, table_name).await;
}