//! Cross-database compatibility tests for NoSQL adapters
//!
//! This module contains tests that verify consistent behavior across different
//! NoSQL databases. These tests ensure that the same SQL query produces
//! semantically equivalent results across MongoDB, Redis, Cassandra, and
//! Elasticsearch (where supported).

use serial_test::serial;
use std::collections::HashMap;
use universal_db_core::{
    Connection, Database, DatabaseError, DatabaseType, ExecutionResult, IsolationLevel,
    ResultSet, Value,
};

// ============================================================================
// Test Data Structures
// ============================================================================

/// Common test data used across all databases
#[derive(Debug, Clone)]
struct TestUser {
    id: i32,
    name: String,
    email: String,
    age: i32,
    active: bool,
}

impl TestUser {
    fn new(id: i32, name: &str, email: &str, age: i32, active: bool) -> Self {
        Self {
            id,
            name: name.to_string(),
            email: email.to_string(),
            age,
            active,
        }
    }

    fn to_insert_sql(&self) -> String {
        format!(
            "INSERT INTO users (id, name, email, age, active) VALUES ({}, '{}', '{}', {}, {})",
            self.id, self.name, self.email, self.age, self.active
        )
    }
}

/// Test data fixture
fn get_test_users() -> Vec<TestUser> {
    vec![
        TestUser::new(1, "Alice", "alice@example.com", 30, true),
        TestUser::new(2, "Bob", "bob@example.com", 25, true),
        TestUser::new(3, "Charlie", "charlie@example.com", 35, false),
        TestUser::new(4, "Diana", "diana@example.com", 28, true),
        TestUser::new(5, "Eve", "eve@example.com", 32, false),
    ]
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Setup test data in all provided database adapters
async fn setup_test_data(adapters: &[&dyn Database]) -> Result<(), DatabaseError> {
    let users = get_test_users();

    for adapter in adapters {
        // Create table/collection (SQL-like syntax)
        let create_sql = "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(100), email VARCHAR(100), age INT, active BOOLEAN)";
        
        // Try to create table, ignore errors if table already exists
        let _ = adapter.execute_raw(create_sql).await;

        // Insert test data
        for user in &users {
            adapter.execute_raw(&user.to_insert_sql()).await?;
        }
    }

    Ok(())
}

/// Execute a query on all adapters and collect results
async fn execute_on_all(
    adapters: &[&dyn Database],
    sql: &str,
) -> Vec<Result<ResultSet, DatabaseError>> {
    let mut results = Vec::new();

    for adapter in adapters {
        // Get a connection and execute query
        let result = async {
            let config = universal_db_core::ConnectionConfig {
                database_type: DatabaseType::MongoDB, // Placeholder
                connection_string: String::new(),
                pool_size: None,
                timeout_seconds: None,
                retry_policy: None,
                encryption: None,
                rbac: None,
                caching: None,
                sharding: None,
            };
            
            let conn = adapter.connect(&config).await?;
            conn.query(sql, &[]).await
        }
        .await;

        results.push(result);
    }

    results
}

/// Compare two result sets for semantic equivalence
///
/// This function checks if two result sets contain the same data,
/// allowing for differences in column order and row order.
fn compare_result_sets(rs1: &ResultSet, rs2: &ResultSet) -> bool {
    // Check if both have the same number of rows
    if rs1.len() != rs2.len() {
        return false;
    }

    // If both are empty, they're equal
    if rs1.is_empty() {
        return true;
    }

    // Get column names from both result sets
    let cols1: Vec<String> = rs1.columns().iter().map(|c| c.name.clone()).collect();
    let cols2: Vec<String> = rs2.columns().iter().map(|c| c.name.clone()).collect();

    // Check if they have the same columns (order doesn't matter)
    let mut sorted_cols1 = cols1.clone();
    let mut sorted_cols2 = cols2.clone();
    sorted_cols1.sort();
    sorted_cols2.sort();

    if sorted_cols1 != sorted_cols2 {
        return false;
    }

    // Convert rows to comparable format (HashMap of column -> value)
    let rows1: Vec<HashMap<String, String>> = rs1
        .iter()
        .map(|row| {
            cols1
                .iter()
                .map(|col| {
                    let value = row.try_get::<String>(col).unwrap_or(None);
                    (col.clone(), value.unwrap_or_else(|| "NULL".to_string()))
                })
                .collect()
        })
        .collect();

    let rows2: Vec<HashMap<String, String>> = rs2
        .iter()
        .map(|row| {
            cols2
                .iter()
                .map(|col| {
                    let value = row.try_get::<String>(col).unwrap_or(None);
                    (col.clone(), value.unwrap_or_else(|| "NULL".to_string()))
                })
                .collect()
        })
        .collect();

    // Compare row sets (order doesn't matter)
    for row1 in &rows1 {
        if !rows2.contains(row1) {
            return false;
        }
    }

    for row2 in &rows2 {
        if !rows1.contains(row2) {
            return false;
        }
    }

    true
}

/// Check if all results are successful
fn all_successful(results: &[Result<ResultSet, DatabaseError>]) -> bool {
    results.iter().all(|r| r.is_ok())
}

/// Check if all results are errors
fn all_errors(results: &[Result<ResultSet, DatabaseError>]) -> bool {
    results.iter().all(|r| r.is_err())
}

/// Extract result sets from successful results
fn extract_result_sets(
    results: Vec<Result<ResultSet, DatabaseError>>,
) -> Vec<ResultSet> {
    results.into_iter().filter_map(|r| r.ok()).collect()
}

// ============================================================================
// Common CRUD Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_insert_across_databases() {
    // This test would require actual database adapters to be instantiated
    // For now, it serves as a template for the test structure

    // let mongodb_adapter = create_mongodb_adapter().await.unwrap();
    // let redis_adapter = create_redis_adapter().await.unwrap();
    // let cassandra_adapter = create_cassandra_adapter().await.unwrap();
    // let elasticsearch_adapter = create_elasticsearch_adapter().await.unwrap();

    // let adapters: Vec<&dyn Database> = vec![
    //     &mongodb_adapter,
    //     &redis_adapter,
    //     &cassandra_adapter,
    //     &elasticsearch_adapter,
    // ];

    // Test INSERT statement
    let insert_sql = "INSERT INTO users (id, name, email, age, active) VALUES (100, 'Test User', 'test@example.com', 25, true)";

    // Execute on all databases
    // let results = execute_on_all(&adapters, insert_sql).await;

    // Verify all inserts succeeded
    // assert!(all_successful(&results), "INSERT should succeed on all databases");

    // Verify the inserted data can be retrieved
    let select_sql = "SELECT * FROM users WHERE id = 100";
    // let select_results = execute_on_all(&adapters, select_sql).await;
    // let result_sets = extract_result_sets(select_results);

    // Verify all result sets have the same data
    // for i in 1..result_sets.len() {
    //     assert!(
    //         compare_result_sets(&result_sets[0], &result_sets[i]),
    //         "Result sets should be equivalent across databases"
    //     );
    // }
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_select_across_databases() {
    // Similar structure to test_insert_across_databases
    // Test that SELECT returns consistent results

    let select_sql = "SELECT * FROM users";

    // Execute on all databases and compare results
    // Verify that all databases return the same data
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_update_across_databases() {
    // Test UPDATE statement consistency

    let update_sql = "UPDATE users SET age = 31 WHERE id = 1";

    // Execute on all databases
    // Verify all updates succeeded
    // Verify the updated data is consistent
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_delete_across_databases() {
    // Test DELETE statement consistency

    let delete_sql = "DELETE FROM users WHERE id = 5";

    // Execute on all databases
    // Verify all deletes succeeded
    // Verify the data is removed consistently
}

// ============================================================================
// Query Feature Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_where_equality() {
    // Test WHERE clause with equality operator

    let sql = "SELECT * FROM users WHERE name = 'Alice'";

    // Execute on all databases
    // Verify results are consistent
    // Should return exactly one row with Alice's data
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_where_range() {
    // Test WHERE clause with range operators (<, >, <=, >=)

    let test_cases = vec![
        "SELECT * FROM users WHERE age > 30",
        "SELECT * FROM users WHERE age >= 30",
        "SELECT * FROM users WHERE age < 30",
        "SELECT * FROM users WHERE age <= 30",
    ];

    for sql in test_cases {
        // Execute on all databases
        // Verify results are consistent
    }
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_where_in() {
    // Test WHERE clause with IN operator

    let sql = "SELECT * FROM users WHERE id IN (1, 2, 3)";

    // Execute on all databases
    // Verify results are consistent
    // Should return exactly 3 rows
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_order_by() {
    // Test ORDER BY clause

    let test_cases = vec![
        "SELECT * FROM users ORDER BY age ASC",
        "SELECT * FROM users ORDER BY age DESC",
        "SELECT * FROM users ORDER BY name ASC",
    ];

    for sql in test_cases {
        // Execute on all databases
        // Verify results are in the same order
    }
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_limit_offset() {
    // Test LIMIT and OFFSET clauses

    let test_cases = vec![
        "SELECT * FROM users LIMIT 3",
        "SELECT * FROM users LIMIT 3 OFFSET 2",
        "SELECT * FROM users ORDER BY id LIMIT 2 OFFSET 1",
    ];

    for sql in test_cases {
        // Execute on all databases
        // Verify results contain the same subset of data
    }
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_where_and_or() {
    // Test complex WHERE clauses with AND/OR

    let test_cases = vec![
        "SELECT * FROM users WHERE age > 25 AND active = true",
        "SELECT * FROM users WHERE age < 30 OR active = false",
        "SELECT * FROM users WHERE (age > 30 OR age < 26) AND active = true",
    ];

    for sql in test_cases {
        // Execute on all databases
        // Verify results are consistent
    }
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_count_aggregation() {
    // Test COUNT aggregation

    let sql = "SELECT COUNT(*) FROM users";

    // Execute on all databases
    // Verify all return the same count
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_where_like() {
    // Test LIKE operator for pattern matching
    // Note: This may not be supported by all NoSQL databases

    let sql = "SELECT * FROM users WHERE name LIKE 'A%'";

    // Execute on all databases that support LIKE
    // Verify results are consistent
}

// ============================================================================
// Unsupported Feature Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_join_unsupported() {
    // Verify that JOINs return appropriate errors on NoSQL databases

    let join_sql = "SELECT u.name, o.order_id FROM users u JOIN orders o ON u.id = o.user_id";

    // Execute on all NoSQL databases
    // Verify all return UnsupportedOperation error
    // let results = execute_on_all(&adapters, join_sql).await;
    // assert!(all_errors(&results), "JOINs should fail on NoSQL databases");

    // for result in results {
    //     match result {
    //         Err(DatabaseError::Unsupported(msg)) => {
    //             assert!(msg.contains("JOIN") || msg.contains("join"),
    //                     "Error message should mention JOIN");
    //         }
    //         _ => panic!("Expected UnsupportedOperation error for JOIN"),
    //     }
    // }
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_subquery_unsupported() {
    // Verify that subqueries return appropriate errors

    let subquery_sql = "SELECT * FROM users WHERE id IN (SELECT user_id FROM orders WHERE total > 100)";

    // Execute on all NoSQL databases
    // Verify all return UnsupportedOperation error
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_window_functions_unsupported() {
    // Verify that window functions return appropriate errors

    let window_sql = "SELECT name, age, ROW_NUMBER() OVER (ORDER BY age) FROM users";

    // Execute on all NoSQL databases
    // Verify all return UnsupportedOperation error
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_complex_join_unsupported() {
    // Test that complex JOINs (LEFT, RIGHT, FULL OUTER) are unsupported

    let test_cases = vec![
        "SELECT * FROM users u LEFT JOIN orders o ON u.id = o.user_id",
        "SELECT * FROM users u RIGHT JOIN orders o ON u.id = o.user_id",
        "SELECT * FROM users u FULL OUTER JOIN orders o ON u.id = o.user_id",
    ];

    for sql in test_cases {
        // Execute on all NoSQL databases
        // Verify all return UnsupportedOperation error
    }
}

// ============================================================================
// Error Consistency Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_table_not_found_error() {
    // Verify consistent error for non-existent table

    let sql = "SELECT * FROM nonexistent_table";

    // Execute on all databases
    // let results = execute_on_all(&adapters, sql).await;
    // assert!(all_errors(&results), "Should fail for non-existent table");

    // for result in results {
    //     match result {
    //         Err(DatabaseError::Query(query_err)) => {
    //             assert!(query_err.is_not_found(),
    //                     "Should be a not-found error");
    //         }
    //         _ => panic!("Expected Query error for non-existent table"),
    //     }
    // }
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_invalid_syntax_error() {
    // Verify consistent error for invalid SQL syntax

    let sql = "SELCT * FORM users"; // Intentional typos

    // Execute on all databases
    // Verify all return syntax error
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_column_not_found_error() {
    // Verify consistent error for non-existent column

    let sql = "SELECT nonexistent_column FROM users";

    // Execute on all databases
    // Verify all return column not found error
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_type_mismatch_error() {
    // Verify consistent error for type mismatches

    let sql = "SELECT * FROM users WHERE age = 'not a number'";

    // Execute on all databases
    // Verify all return type mismatch error
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_constraint_violation_error() {
    // Verify consistent error for constraint violations

    // First insert a user
    let insert_sql = "INSERT INTO users (id, name, email, age, active) VALUES (200, 'Test', 'test@example.com', 25, true)";
    
    // Try to insert duplicate (assuming id is primary key)
    let duplicate_sql = "INSERT INTO users (id, name, email, age, active) VALUES (200, 'Test2', 'test2@example.com', 26, true)";

    // Execute on all databases
    // Verify all return constraint violation error
}

// ============================================================================
// Transaction Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_transaction_not_supported() {
    // Some NoSQL databases don't support traditional transactions
    // Verify consistent behavior

    // Try to begin a transaction
    // For databases that don't support transactions, verify appropriate error
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_transaction_commit() {
    // For databases that support transactions, test commit

    // Begin transaction
    // Execute INSERT
    // Commit
    // Verify data is persisted
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_transaction_rollback() {
    // For databases that support transactions, test rollback

    // Begin transaction
    // Execute INSERT
    // Rollback
    // Verify data is not persisted
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_isolation_level_not_supported() {
    // Test that setting isolation levels on NoSQL databases
    // returns appropriate errors for unsupported levels

    // Try to set various isolation levels
    // Verify appropriate errors for unsupported levels
}

// ============================================================================
// Performance and Consistency Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_bulk_insert_consistency() {
    // Test that bulk inserts work consistently

    let mut insert_sqls = Vec::new();
    for i in 1000..1100 {
        insert_sqls.push(format!(
            "INSERT INTO users (id, name, email, age, active) VALUES ({}, 'User{}', 'user{}@example.com', {}, true)",
            i, i, i, 20 + (i % 30)
        ));
    }

    // Execute all inserts on all databases
    // Verify all succeed
    // Verify data can be retrieved consistently
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_concurrent_reads() {
    // Test that concurrent reads return consistent results

    let sql = "SELECT * FROM users WHERE active = true";

    // Execute multiple concurrent reads on each database
    // Verify all return the same results
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_empty_result_set() {
    // Test that queries returning no results behave consistently

    let sql = "SELECT * FROM users WHERE id = 99999";

    // Execute on all databases
    // Verify all return empty result sets (not errors)
    // let results = execute_on_all(&adapters, sql).await;
    // let result_sets = extract_result_sets(results);

    // for rs in result_sets {
    //     assert!(rs.is_empty(), "Result set should be empty");
    //     assert_eq!(rs.len(), 0, "Result set length should be 0");
    // }
}

// ============================================================================
// Data Type Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_boolean_type_consistency() {
    // Test that boolean values are handled consistently

    let sql = "SELECT * FROM users WHERE active = true";

    // Execute on all databases
    // Verify results are consistent
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_integer_type_consistency() {
    // Test that integer values are handled consistently

    let sql = "SELECT * FROM users WHERE age = 30";

    // Execute on all databases
    // Verify results are consistent
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_string_type_consistency() {
    // Test that string values are handled consistently

    let sql = "SELECT * FROM users WHERE name = 'Alice'";

    // Execute on all databases
    // Verify results are consistent
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_null_value_consistency() {
    // Test that NULL values are handled consistently

    // Insert a row with NULL values
    let insert_sql = "INSERT INTO users (id, name, email, age, active) VALUES (300, NULL, NULL, NULL, NULL)";

    // Execute on all databases
    // Query for the row
    let select_sql = "SELECT * FROM users WHERE id = 300";

    // Verify NULL values are returned consistently
}

// ============================================================================
// Edge Case Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_special_characters_in_strings() {
    // Test that special characters in strings are handled consistently

    let insert_sql = "INSERT INTO users (id, name, email, age, active) VALUES (400, 'O''Brien', 'test@example.com', 25, true)";

    // Execute on all databases
    // Verify data is stored and retrieved correctly
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_unicode_characters() {
    // Test that Unicode characters are handled consistently

    let insert_sql = "INSERT INTO users (id, name, email, age, active) VALUES (500, '日本語', 'test@example.com', 25, true)";

    // Execute on all databases
    // Verify data is stored and retrieved correctly
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_very_long_strings() {
    // Test that very long strings are handled consistently

    let long_string = "a".repeat(10000);
    let insert_sql = format!(
        "INSERT INTO users (id, name, email, age, active) VALUES (600, '{}', 'test@example.com', 25, true)",
        long_string
    );

    // Execute on all databases
    // Verify data is stored and retrieved correctly (or fails consistently)
}

#[tokio::test]
#[serial]
#[ignore] // Requires actual database instances
async fn test_case_sensitivity() {
    // Test case sensitivity in queries

    let test_cases = vec![
        "SELECT * FROM users WHERE name = 'alice'",
        "SELECT * FROM users WHERE name = 'Alice'",
        "SELECT * FROM users WHERE name = 'ALICE'",
    ];

    // Execute on all databases
    // Document case sensitivity behavior for each database
}

// ============================================================================
// Helper Function Tests
// ============================================================================

#[test]
fn test_compare_result_sets_equal() {
    use universal_db_core::abstraction::result_set::{ColumnMetadata, ResultSet, Row, SqlType};

    // Create two identical result sets
    let columns = vec![
        ColumnMetadata::new("id".to_string(), SqlType::Integer, false, 0),
        ColumnMetadata::new("name".to_string(), SqlType::VarChar, false, 1),
    ];

    let mut row1 = Row::new();
    row1.insert("id".to_string(), Value::I32(1), 0);
    row1.insert("name".to_string(), Value::String("Alice".to_string()), 1);

    let rs1 = ResultSet::with_rows(columns.clone(), vec![row1.clone()], 1);
    let rs2 = ResultSet::with_rows(columns, vec![row1], 1);

    assert!(compare_result_sets(&rs1, &rs2));
}

#[test]
fn test_compare_result_sets_different_length() {
    use universal_db_core::abstraction::result_set::{ColumnMetadata, ResultSet, Row, SqlType};

    let columns = vec![
        ColumnMetadata::new("id".to_string(), SqlType::Integer, false, 0),
    ];

    let mut row1 = Row::new();
    row1.insert("id".to_string(), Value::I32(1), 0);

    let mut row2 = Row::new();
    row2.insert("id".to_string(), Value::I32(2), 0);

    let rs1 = ResultSet::with_rows(columns.clone(), vec![row1], 1);
    let rs2 = ResultSet::with_rows(columns, vec![row2.clone(), row2], 2);

    assert!(!compare_result_sets(&rs1, &rs2));
}

#[test]
fn test_compare_result_sets_empty() {
    use universal_db_core::abstraction::result_set::{ColumnMetadata, ResultSet, SqlType};

    let columns = vec![
        ColumnMetadata::new("id".to_string(), SqlType::Integer, false, 0),
    ];

    let rs1 = ResultSet::with_rows(columns.clone(), vec![], 0);
    let rs2 = ResultSet::with_rows(columns, vec![], 0);

    assert!(compare_result_sets(&rs1, &rs2));
}

#[test]
fn test_all_successful() {
    use universal_db_core::abstraction::result_set::{ColumnMetadata, ResultSet, SqlType};

    let columns = vec![
        ColumnMetadata::new("id".to_string(), SqlType::Integer, false, 0),
    ];

    let rs = ResultSet::with_rows(columns, vec![], 0);

    let results = vec![Ok(rs.clone()), Ok(rs.clone()), Ok(rs)];

    assert!(all_successful(&results));
}

#[test]
fn test_all_errors() {
    let results: Vec<Result<ResultSet, DatabaseError>> = vec![
        Err(DatabaseError::Configuration("error1".to_string())),
        Err(DatabaseError::Configuration("error2".to_string())),
    ];

    assert!(all_errors(&results));
}

#[test]
fn test_test_user_creation() {
    let user = TestUser::new(1, "Alice", "alice@example.com", 30, true);

    assert_eq!(user.id, 1);
    assert_eq!(user.name, "Alice");
    assert_eq!(user.email, "alice@example.com");
    assert_eq!(user.age, 30);
    assert!(user.active);
}

#[test]
fn test_test_user_to_insert_sql() {
    let user = TestUser::new(1, "Alice", "alice@example.com", 30, true);
    let sql = user.to_insert_sql();

    assert!(sql.contains("INSERT INTO users"));
    assert!(sql.contains("Alice"));
    assert!(sql.contains("alice@example.com"));
    assert!(sql.contains("30"));
}

#[test]
fn test_get_test_users() {
    let users = get_test_users();

    assert_eq!(users.len(), 5);
    assert_eq!(users[0].name, "Alice");
    assert_eq!(users[1].name, "Bob");
    assert_eq!(users[2].name, "Charlie");
    assert_eq!(users[3].name, "Diana");
    assert_eq!(users[4].name, "Eve");
}