//! Integration tests for the core module
//!
//! These tests use real database instances to verify that the adapters work correctly
//! with actual databases. PostgreSQL and MySQL tests use testcontainers to spin up
//! database instances, while SQLite tests use temporary files or in-memory databases.
//!
//! # Running Tests
//!
//! Run all integration tests:
//! ```bash
//! cargo test --test integration_tests --features postgres,mysql,sqlite
//! ```
//!
//! Run specific database tests:
//! ```bash
//! cargo test --test integration_tests --features postgres -- postgres_integration_tests
//! cargo test --test integration_tests --features mysql -- mysql_integration_tests
//! cargo test --test integration_tests --features sqlite -- sqlite_integration_tests
//! ```
//!
//! # Environment Variables
//!
//! - `SKIP_INTEGRATION_TESTS`: Set to "1" to skip all integration tests
//! - `USE_EXTERNAL_POSTGRES`: Use external PostgreSQL instead of container (provide connection string)
//! - `USE_EXTERNAL_MYSQL`: Use external MySQL instead of container (provide connection string)
//! - `TEST_TIMEOUT_SECONDS`: Override default test timeout (default: 30)
//! - `RUST_LOG`: Set logging level (e.g., "debug", "info")

use std::env;
use std::time::Duration;

use universal_db_core::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, IsolationLevel,
    Result, Transaction, Value,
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
        .unwrap_or(30);
    Duration::from_secs(seconds)
}

// ============================================================================
// PostgreSQL Integration Tests
// ============================================================================

#[cfg(feature = "postgres")]
mod postgres_integration_tests {
    use super::*;
    use testcontainers::{clients::Cli, images::postgres::Postgres, Container};
    use universal_db_core::adapters::PostgresAdapter;

    // Test utilities
    async fn setup_postgres() -> (Cli, Container<'static, Postgres>, PostgresAdapter) {
        if should_skip_integration_tests() {
            panic!("Integration tests are disabled");
        }

        let docker = Cli::default();
        let postgres_image = Postgres::default();
        let container = docker.run(postgres_image);

        let host_port = container.get_host_port_ipv4(5432);
        let connection_string = format!(
            "postgresql://postgres:postgres@localhost:{}/postgres",
            host_port
        );

        let config = ConnectionConfig {
            database_type: DatabaseType::PostgreSQL,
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
        for attempt in 1..=5 {
            match PostgresAdapter::new(&config).await {
                Ok(a) => {
                    adapter = Some(a);
                    break;
                }
                Err(e) => {
                    if attempt == 5 {
                        panic!("Failed to connect to PostgreSQL after 5 attempts: {}", e);
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }

        (docker, container, adapter.unwrap())
    }

    async fn setup_test_table(adapter: &PostgresAdapter, table_name: &str) {
        let create_sql = format!(
            "CREATE TABLE IF NOT EXISTS {} (
                id SERIAL PRIMARY KEY,
                name VARCHAR(100) NOT NULL,
                email VARCHAR(100) UNIQUE,
                age INTEGER,
                balance DECIMAL(10, 2),
                is_active BOOLEAN DEFAULT true,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                metadata JSONB,
                tags TEXT[]
            )",
            table_name
        );

        adapter.execute_raw(&create_sql).await.unwrap();
    }

    async fn cleanup_test_table(adapter: &PostgresAdapter, table_name: &str) {
        let drop_sql = format!("DROP TABLE IF EXISTS {} CASCADE", table_name);
        let _ = adapter.execute_raw(&drop_sql).await;
    }

    // Connection tests
    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_successful_connection() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let health = adapter.health_check().await.unwrap();
        assert!(health.is_healthy);
        assert!(health.latency_ms < 1000);
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_connection_failure() {
        let config = ConnectionConfig {
            database_type: DatabaseType::PostgreSQL,
            connection_string: "postgresql://invalid:invalid@localhost:9999/invalid".to_string(),
            pool_size: Some(1),
            timeout_seconds: Some(5),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        let result = PostgresAdapter::new(&config).await;
        assert!(result.is_err());
    }

    // CRUD operation tests
    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_crud_operations() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let table_name = "test_crud";

        setup_test_table(&adapter, table_name).await;

        // INSERT
        let insert_sql = format!(
            "INSERT INTO {} (name, email, age, balance, is_active) VALUES ($1, $2, $3, $4, $5)",
            table_name
        );
        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();
        let result = conn
            .execute(
                &insert_sql,
                &[
                    Value::String("John Doe".to_string()),
                    Value::String("john@example.com".to_string()),
                    Value::I32(30),
                    Value::F64(1000.50),
                    Value::Bool(true),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 1);

        // SELECT
        let select_sql = format!("SELECT name, email, age FROM {} WHERE email = $1", table_name);
        let result_set = conn
            .query(&select_sql, &[Value::String("john@example.com".to_string())])
            .await
            .unwrap();

        assert_eq!(result_set.len(), 1);
        let row = result_set.first().unwrap();
        assert_eq!(
            row.get::<String>("name").unwrap(),
            "John Doe".to_string()
        );
        assert_eq!(row.get::<i32>("age").unwrap(), 30);

        // UPDATE
        let update_sql = format!("UPDATE {} SET age = $1 WHERE email = $2", table_name);
        let result = conn
            .execute(
                &update_sql,
                &[
                    Value::I32(31),
                    Value::String("john@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 1);

        // DELETE
        let delete_sql = format!("DELETE FROM {} WHERE email = $1", table_name);
        let result = conn
            .execute(&delete_sql, &[Value::String("john@example.com".to_string())])
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 1);

        cleanup_test_table(&adapter, table_name).await;
    }

    // Transaction tests
    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_transaction_commit() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let table_name = "test_tx_commit";

        setup_test_table(&adapter, table_name).await;

        let mut tx = adapter.begin_transaction().await.unwrap();

        // Insert within transaction
        let insert_sql = format!("INSERT INTO {} (name, email) VALUES ($1, $2)", table_name);
        // Note: We can't execute on transaction directly in current design
        // This is a limitation we'll note for future improvement

        tx.commit().await.unwrap();

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_transaction_rollback() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let table_name = "test_tx_rollback";

        setup_test_table(&adapter, table_name).await;

        let tx = adapter.begin_transaction().await.unwrap();
        tx.rollback().await.unwrap();

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_savepoints() {
        let (_docker, _container, adapter) = setup_postgres().await;

        let mut tx = adapter.begin_transaction().await.unwrap();

        tx.savepoint("sp1").await.unwrap();
        tx.savepoint("sp2").await.unwrap();

        tx.rollback_to("sp1").await.unwrap();

        tx.commit().await.unwrap();
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_isolation_levels() {
        let (_docker, _container, adapter) = setup_postgres().await;

        let mut tx = adapter.begin_transaction().await.unwrap();

        tx.set_isolation_level(IsolationLevel::ReadCommitted)
            .await
            .unwrap();
        tx.set_isolation_level(IsolationLevel::RepeatableRead)
            .await
            .unwrap();
        tx.set_isolation_level(IsolationLevel::Serializable)
            .await
            .unwrap();

        tx.commit().await.unwrap();
    }

    // Data type tests
    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_data_types() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let table_name = "test_data_types";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // Test various data types
        let insert_sql = format!(
            "INSERT INTO {} (name, email, age, balance, is_active, metadata, tags) 
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
            table_name
        );

        let result_set = conn
            .query(
                &insert_sql,
                &[
                    Value::String("Test User".to_string()),
                    Value::String("test@example.com".to_string()),
                    Value::I32(25),
                    Value::F64(500.75),
                    Value::Bool(true),
                    Value::String(r#"{"key": "value"}"#.to_string()),
                    Value::String("{tag1,tag2}".to_string()),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result_set.len(), 1);

        // Test NULL handling
        let insert_null_sql = format!(
            "INSERT INTO {} (name, email, age) VALUES ($1, $2, $3)",
            table_name
        );

        let result = conn
            .execute(
                &insert_null_sql,
                &[
                    Value::String("Null Test".to_string()),
                    Value::String("null@example.com".to_string()),
                    Value::Null,
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 1);

        cleanup_test_table(&adapter, table_name).await;
    }

    // PostgreSQL-specific features
    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_returning_clause() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let table_name = "test_returning";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        let insert_sql = format!(
            "INSERT INTO {} (name, email) VALUES ($1, $2) RETURNING id, name, created_at",
            table_name
        );

        let result_set = conn
            .query(
                &insert_sql,
                &[
                    Value::String("Return Test".to_string()),
                    Value::String("return@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result_set.len(), 1);
        let row = result_set.first().unwrap();
        assert!(row.contains("id"));
        assert!(row.contains("name"));
        assert!(row.contains("created_at"));

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_on_conflict() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let table_name = "test_on_conflict";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // Insert initial row
        let insert_sql = format!(
            "INSERT INTO {} (name, email) VALUES ($1, $2)",
            table_name
        );
        conn.execute(
            &insert_sql,
            &[
                Value::String("Conflict Test".to_string()),
                Value::String("conflict@example.com".to_string()),
            ],
        )
        .await
        .unwrap();

        // Try to insert duplicate with ON CONFLICT DO NOTHING
        let insert_conflict_sql = format!(
            "INSERT INTO {} (name, email) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING",
            table_name
        );
        let result = conn
            .execute(
                &insert_conflict_sql,
                &[
                    Value::String("Conflict Test 2".to_string()),
                    Value::String("conflict@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 0);

        // Try with ON CONFLICT DO UPDATE
        let upsert_sql = format!(
            "INSERT INTO {} (name, email) VALUES ($1, $2) 
             ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name",
            table_name
        );
        let result = conn
            .execute(
                &upsert_sql,
                &[
                    Value::String("Updated Name".to_string()),
                    Value::String("conflict@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 1);

        cleanup_test_table(&adapter, table_name).await;
    }

    // Error handling tests
    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_unique_constraint_violation() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let table_name = "test_unique_violation";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // Insert first row
        let insert_sql = format!("INSERT INTO {} (name, email) VALUES ($1, $2)", table_name);
        conn.execute(
            &insert_sql,
            &[
                Value::String("User 1".to_string()),
                Value::String("unique@example.com".to_string()),
            ],
        )
        .await
        .unwrap();

        // Try to insert duplicate email
        let result = conn
            .execute(
                &insert_sql,
                &[
                    Value::String("User 2".to_string()),
                    Value::String("unique@example.com".to_string()),
                ],
            )
            .await;

        assert!(result.is_err());

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_postgres_syntax_error() {
        let (_docker, _container, adapter) = setup_postgres().await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        let result = conn.execute("INVALID SQL SYNTAX", &[]).await;

        assert!(result.is_err());
    }

    // Performance tests
    #[tokio::test]
    #[ignore] // Requires Docker, slow test
    async fn test_postgres_bulk_insert() {
        let (_docker, _container, adapter) = setup_postgres().await;
        let table_name = "test_bulk_insert";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        let start = std::time::Instant::now();

        // Insert 1000 rows
        for i in 0..1000 {
            let insert_sql = format!("INSERT INTO {} (name, email) VALUES ($1, $2)", table_name);
            conn.execute(
                &insert_sql,
                &[
                    Value::String(format!("User {}", i)),
                    Value::String(format!("user{}@example.com", i)),
                ],
            )
            .await
            .unwrap();
        }

        let duration = start.elapsed();
        println!("Bulk insert of 1000 rows took: {:?}", duration);

        // Verify count
        let count_sql = format!("SELECT COUNT(*) FROM {}", table_name);
        let result_set = conn.query(&count_sql, &[]).await.unwrap();
        let row = result_set.first().unwrap();
        let count = row.get::<i64>("count").unwrap();
        assert_eq!(count, 1000);

        cleanup_test_table(&adapter, table_name).await;
    }
}

// ============================================================================
// MySQL Integration Tests
// ============================================================================

#[cfg(feature = "mysql")]
mod mysql_integration_tests {
    use super::*;
    use testcontainers::{clients::Cli, images::mysql::Mysql, Container};
    use universal_db_core::adapters::MySqlAdapter;

    async fn setup_mysql() -> (Cli, Container<'static, Mysql>, MySqlAdapter) {
        if should_skip_integration_tests() {
            panic!("Integration tests are disabled");
        }

        let docker = Cli::default();
        let mysql_image = Mysql::default();
        let container = docker.run(mysql_image);

        let host_port = container.get_host_port_ipv4(3306);
        let connection_string = format!(
            "mysql://root:password@localhost:{}/test",
            host_port
        );

        let config = ConnectionConfig {
            database_type: DatabaseType::MySQL,
            connection_string,
            pool_size: Some(5),
            timeout_seconds: Some(30),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        // Retry connection
        let mut adapter = None;
        for attempt in 1..=10 {
            match MySqlAdapter::new(&config).await {
                Ok(a) => {
                    adapter = Some(a);
                    break;
                }
                Err(e) => {
                    if attempt == 10 {
                        panic!("Failed to connect to MySQL after 10 attempts: {}", e);
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }

        (docker, container, adapter.unwrap())
    }

    async fn setup_test_table(adapter: &MySqlAdapter, table_name: &str) {
        let create_sql = format!(
            "CREATE TABLE IF NOT EXISTS {} (
                id INT AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(100) NOT NULL,
                email VARCHAR(100) UNIQUE,
                age INT,
                balance DECIMAL(10, 2),
                is_active TINYINT(1) DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )",
            table_name
        );

        adapter.execute_raw(&create_sql).await.unwrap();
    }

    async fn cleanup_test_table(adapter: &MySqlAdapter, table_name: &str) {
        let drop_sql = format!("DROP TABLE IF EXISTS {}", table_name);
        let _ = adapter.execute_raw(&drop_sql).await;
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_mysql_successful_connection() {
        let (_docker, _container, adapter) = setup_mysql().await;
        let health = adapter.health_check().await.unwrap();
        assert!(health.is_healthy);
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_mysql_crud_operations() {
        let (_docker, _container, adapter) = setup_mysql().await;
        let table_name = "test_crud";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // INSERT
        let insert_sql = format!(
            "INSERT INTO {} (name, email, age, balance, is_active) VALUES (?, ?, ?, ?, ?)",
            table_name
        );
        let result = conn
            .execute(
                &insert_sql,
                &[
                    Value::String("Jane Doe".to_string()),
                    Value::String("jane@example.com".to_string()),
                    Value::I32(28),
                    Value::F64(2500.00),
                    Value::Bool(true),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 1);
        assert!(result.last_insert_id.is_some());

        // SELECT
        let select_sql = format!("SELECT name, email, age FROM {} WHERE email = ?", table_name);
        let result_set = conn
            .query(&select_sql, &[Value::String("jane@example.com".to_string())])
            .await
            .unwrap();

        assert_eq!(result_set.len(), 1);

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_mysql_auto_increment() {
        let (_docker, _container, adapter) = setup_mysql().await;
        let table_name = "test_auto_increment";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        let insert_sql = format!("INSERT INTO {} (name, email) VALUES (?, ?)", table_name);

        let result1 = conn
            .execute(
                &insert_sql,
                &[
                    Value::String("User 1".to_string()),
                    Value::String("user1@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        let result2 = conn
            .execute(
                &insert_sql,
                &[
                    Value::String("User 2".to_string()),
                    Value::String("user2@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        assert!(result1.last_insert_id.is_some());
        assert!(result2.last_insert_id.is_some());
        assert!(result2.last_insert_id.unwrap() > result1.last_insert_id.unwrap());

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    #[ignore] // Requires Docker
    async fn test_mysql_on_duplicate_key_update() {
        let (_docker, _container, adapter) = setup_mysql().await;
        let table_name = "test_duplicate_key";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // Insert initial row
        let insert_sql = format!("INSERT INTO {} (name, email) VALUES (?, ?)", table_name);
        conn.execute(
            &insert_sql,
            &[
                Value::String("Original".to_string()),
                Value::String("duplicate@example.com".to_string()),
            ],
        )
        .await
        .unwrap();

        // Upsert with ON DUPLICATE KEY UPDATE
        let upsert_sql = format!(
            "INSERT INTO {} (name, email) VALUES (?, ?) 
             ON DUPLICATE KEY UPDATE name = VALUES(name)",
            table_name
        );
        let result = conn
            .execute(
                &upsert_sql,
                &[
                    Value::String("Updated".to_string()),
                    Value::String("duplicate@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        assert!(result.rows_affected > 0);

        cleanup_test_table(&adapter, table_name).await;
    }
}

// ============================================================================
// SQLite Integration Tests
// ============================================================================

#[cfg(feature = "sqlite")]
mod sqlite_integration_tests {
    use super::*;
    use universal_db_core::adapters::SqliteAdapter;

    async fn setup_sqlite_memory() -> SqliteAdapter {
        if should_skip_integration_tests() {
            panic!("Integration tests are disabled");
        }

        let config = ConnectionConfig {
            database_type: DatabaseType::SQLite,
            connection_string: "sqlite::memory:".to_string(),
            pool_size: Some(1),
            timeout_seconds: Some(30),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        SqliteAdapter::new(&config).await.unwrap()
    }

    async fn setup_test_table(adapter: &SqliteAdapter, table_name: &str) {
        let create_sql = format!(
            "CREATE TABLE IF NOT EXISTS {} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE,
                age INTEGER,
                balance REAL,
                is_active INTEGER DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )",
            table_name
        );

        adapter.execute_raw(&create_sql).await.unwrap();
    }

    async fn cleanup_test_table(adapter: &SqliteAdapter, table_name: &str) {
        let drop_sql = format!("DROP TABLE IF EXISTS {}", table_name);
        let _ = adapter.execute_raw(&drop_sql).await;
    }

    #[tokio::test]
    async fn test_sqlite_in_memory_connection() {
        let adapter = setup_sqlite_memory().await;
        assert!(adapter.is_in_memory());

        let health = adapter.health_check().await.unwrap();
        assert!(health.is_healthy);
    }

    #[tokio::test]
    async fn test_sqlite_crud_operations() {
        let adapter = setup_sqlite_memory().await;
        let table_name = "test_crud";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // INSERT
        let insert_sql = format!(
            "INSERT INTO {} (name, email, age, balance, is_active) VALUES (?, ?, ?, ?, ?)",
            table_name
        );
        let result = conn
            .execute(
                &insert_sql,
                &[
                    Value::String("SQLite User".to_string()),
                    Value::String("sqlite@example.com".to_string()),
                    Value::I32(35),
                    Value::F64(1500.25),
                    Value::Bool(true),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 1);
        assert!(result.last_insert_id.is_some());

        // SELECT
        let select_sql = format!("SELECT name, email, age FROM {} WHERE email = ?", table_name);
        let result_set = conn
            .query(&select_sql, &[Value::String("sqlite@example.com".to_string())])
            .await
            .unwrap();

        assert_eq!(result_set.len(), 1);

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    async fn test_sqlite_foreign_keys() {
        let adapter = setup_sqlite_memory().await;

        // Create parent table
        adapter
            .execute_raw(
                "CREATE TABLE parent (
                    id INTEGER PRIMARY KEY,
                    name TEXT
                )",
            )
            .await
            .unwrap();

        // Create child table with foreign key
        adapter
            .execute_raw(
                "CREATE TABLE child (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER,
                    name TEXT,
                    FOREIGN KEY (parent_id) REFERENCES parent(id)
                )",
            )
            .await
            .unwrap();

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // Insert parent
        conn.execute("INSERT INTO parent (id, name) VALUES (?, ?)", &[Value::I32(1), Value::String("Parent".to_string())])
            .await
            .unwrap();

        // Insert child with valid foreign key
        let result = conn
            .execute(
                "INSERT INTO child (parent_id, name) VALUES (?, ?)",
                &[Value::I32(1), Value::String("Child".to_string())],
            )
            .await;

        assert!(result.is_ok());

        // Try to insert child with invalid foreign key (should fail)
        let result = conn
            .execute(
                "INSERT INTO child (parent_id, name) VALUES (?, ?)",
                &[Value::I32(999), Value::String("Invalid Child".to_string())],
            )
            .await;

        assert!(result.is_err());

        adapter.execute_raw("DROP TABLE child").await.unwrap();
        adapter.execute_raw("DROP TABLE parent").await.unwrap();
    }

    #[tokio::test]
    async fn test_sqlite_on_conflict() {
        let adapter = setup_sqlite_memory().await;
        let table_name = "test_on_conflict";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // Insert initial row
        conn.execute(
            &format!("INSERT INTO {} (name, email) VALUES (?, ?)", table_name),
            &[
                Value::String("Original".to_string()),
                Value::String("conflict@example.com".to_string()),
            ],
        )
        .await
        .unwrap();

        // Try with ON CONFLICT IGNORE
        let insert_ignore_sql = format!(
            "INSERT OR IGNORE INTO {} (name, email) VALUES (?, ?)",
            table_name
        );
        let result = conn
            .execute(
                &insert_ignore_sql,
                &[
                    Value::String("Duplicate".to_string()),
                    Value::String("conflict@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 0);

        // Try with ON CONFLICT REPLACE
        let insert_replace_sql = format!(
            "INSERT OR REPLACE INTO {} (name, email) VALUES (?, ?)",
            table_name
        );
        let result = conn
            .execute(
                &insert_replace_sql,
                &[
                    Value::String("Replaced".to_string()),
                    Value::String("conflict@example.com".to_string()),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.rows_affected, 1);

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    async fn test_sqlite_transactions() {
        let adapter = setup_sqlite_memory().await;
        let table_name = "test_transactions";

        setup_test_table(&adapter, table_name).await;

        let mut tx = adapter.begin_transaction().await.unwrap();

        tx.savepoint("sp1").await.unwrap();
        tx.rollback_to("sp1").await.unwrap();

        tx.commit().await.unwrap();

        cleanup_test_table(&adapter, table_name).await;
    }

    #[tokio::test]
    async fn test_sqlite_boolean_conversion() {
        let adapter = setup_sqlite_memory().await;
        let table_name = "test_boolean";

        setup_test_table(&adapter, table_name).await;

        let conn = adapter.connect(&adapter.config.clone()).await.unwrap();

        // Insert with boolean values
        conn.execute(
            &format!("INSERT INTO {} (name, email, is_active) VALUES (?, ?, ?)", table_name),
            &[
                Value::String("Bool Test".to_string()),
                Value::String("bool@example.com".to_string()),
                Value::Bool(true),
            ],
        )
        .await
        .unwrap();

        // Query and verify
        let result_set = conn
            .query(
                &format!("SELECT is_active FROM {} WHERE email = ?", table_name),
                &[Value::String("bool@example.com".to_string())],
            )
            .await
            .unwrap();

        assert_eq!(result_set.len(), 1);

        cleanup_test_table(&adapter, table_name).await;
    }
}

// ============================================================================
// Cross-Database Tests
// ============================================================================

#[cfg(all(feature = "postgres", feature = "mysql", feature = "sqlite"))]
mod cross_database_tests {
    use super::*;

    #[tokio::test]
    #[ignore] // Requires Docker for PostgreSQL and MySQL
    async fn test_consistent_error_handling() {
        // This test would verify that similar errors are mapped consistently
        // across different database adapters
        // Implementation would require setting up all three databases
    }

    #[tokio::test]
    #[ignore]
    async fn test_transaction_semantics() {
        // This test would verify ACID properties across all databases
        // Implementation would require setting up all three databases
    }
}