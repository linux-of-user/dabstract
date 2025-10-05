//! Integration tests for Elasticsearch adapter
//!
//! These tests use testcontainers to spin up an Elasticsearch instance
//! and verify that the adapter works correctly with actual Elasticsearch.
//!
//! # Running Tests
//!
//! Run all Elasticsearch integration tests:
//! ```bash
//! cargo test --test elasticsearch_integration_tests --features elasticsearch
//! ```
//!
//! # Requirements
//!
//! - Docker must be running
//! - Tests are marked with `#[ignore]` by default and use `#[serial]` to prevent conflicts
//!
//! # Environment Variables
//!
//! - `SKIP_INTEGRATION_TESTS`: Set to "1" to skip all integration tests
//! - `TEST_TIMEOUT_SECONDS`: Override default test timeout (default: 60)
//! - `RUST_LOG`: Set logging level (e.g., "debug", "info")

use std::env;
use std::time::Duration;

use serial_test::serial;
use testcontainers_modules::{
    elastic_search::{ElasticSearch, ELASTICSEARCH_API_PORT},
    testcontainers::{runners::AsyncRunner, ContainerAsync, ImageExt},
};

use universal_db_core::{
    Connection, ConnectionConfig, Database, DatabaseType, ExecutionResult, Result, Transaction,
    Value,
};

// Import the Elasticsearch adapter (will be implemented)
// use nosql_adapters::adapters::ElasticsearchAdapter;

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
// Test Setup Utilities
// ============================================================================

/// Setup Elasticsearch container and adapter
async fn setup_elasticsearch() -> (ContainerAsync<ElasticSearch>, String) {
    if should_skip_integration_tests() {
        panic!("Integration tests are disabled");
    }

    // Start Elasticsearch container with custom configuration
    let container = ElasticSearch::default()
        .with_tag("8.11.0")
        .with_env_var("discovery.type", "single-node")
        .with_env_var("xpack.security.enabled", "false")
        .with_env_var("ES_JAVA_OPTS", "-Xms512m -Xmx512m")
        .start()
        .await
        .expect("Failed to start Elasticsearch container");

    // Get connection details
    let host = container.get_host().await.expect("Failed to get host");
    let port = container
        .get_host_port_ipv4(ELASTICSEARCH_API_PORT)
        .await
        .expect("Failed to get port");

    let connection_string = format!("http://{}:{}", host, port);

    // Wait for Elasticsearch to be ready
    let client = reqwest::Client::new();
    for attempt in 1..=30 {
        match client
            .get(format!("{}/_cluster/health", connection_string))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                println!("Elasticsearch is ready after {} attempts", attempt);
                break;
            }
            _ => {
                if attempt == 30 {
                    panic!("Elasticsearch failed to become ready after 30 attempts");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    (container, connection_string)
}

/// Create a test index with sample mapping
async fn create_test_index(connection_string: &str, index_name: &str) {
    let client = reqwest::Client::new();

    // Delete index if it exists
    let _ = client
        .delete(format!("{}/{}", connection_string, index_name))
        .send()
        .await;

    // Create index with mapping
    let mapping = serde_json::json!({
        "mappings": {
            "properties": {
                "id": { "type": "keyword" },
                "name": { "type": "text" },
                "email": { "type": "keyword" },
                "age": { "type": "integer" },
                "balance": { "type": "double" },
                "is_active": { "type": "boolean" },
                "created_at": { "type": "date" },
                "description": { "type": "text" },
                "tags": { "type": "keyword" },
                "score": { "type": "double" }
            }
        }
    });

    let response = client
        .put(format!("{}/{}", connection_string, index_name))
        .json(&mapping)
        .send()
        .await
        .expect("Failed to create index");

    assert!(
        response.status().is_success(),
        "Failed to create index: {}",
        response.text().await.unwrap_or_default()
    );

    // Wait for index to be ready
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// Cleanup test index
async fn cleanup_test_index(connection_string: &str, index_name: &str) {
    let client = reqwest::Client::new();
    let _ = client
        .delete(format!("{}/{}", connection_string, index_name))
        .send()
        .await;
}

/// Refresh index to make documents searchable
async fn refresh_index(connection_string: &str, index_name: &str) {
    let client = reqwest::Client::new();
    let _ = client
        .post(format!("{}{}/_refresh", connection_string, index_name))
        .send()
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
}

// ============================================================================
// Connection Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_elasticsearch_connection() {
    let (_container, connection_string) = setup_elasticsearch().await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // let config = ConnectionConfig {
    //     database_type: DatabaseType::Elasticsearch,
    //     connection_string: connection_string.clone(),
    //     pool_size: Some(5),
    //     timeout_seconds: Some(30),
    //     retry_policy: None,
    //     encryption: None,
    //     rbac: None,
    //     caching: None,
    //     sharding: None,
    // };
    //
    // let adapter = ElasticsearchAdapter::new(&config)
    //     .await
    //     .expect("Failed to create Elasticsearch adapter");
    //
    // // Verify connection works
    // let conn = adapter
    //     .connect(&config)
    //     .await
    //     .expect("Failed to connect");
    //
    // conn.ping().await.expect("Ping failed");

    // For now, just verify the container is running
    let client = reqwest::Client::new();
    let response = client
        .get(format!("{}/_cluster/health", connection_string))
        .send()
        .await
        .expect("Failed to get cluster health");

    assert!(response.status().is_success());
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_elasticsearch_health_check() {
    let (_container, connection_string) = setup_elasticsearch().await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // let config = ConnectionConfig {
    //     database_type: DatabaseType::Elasticsearch,
    //     connection_string: connection_string.clone(),
    //     pool_size: Some(5),
    //     timeout_seconds: Some(30),
    //     retry_policy: None,
    //     encryption: None,
    //     rbac: None,
    //     caching: None,
    //     sharding: None,
    // };
    //
    // let adapter = ElasticsearchAdapter::new(&config)
    //     .await
    //     .expect("Failed to create adapter");
    //
    // let health = adapter.health_check().await.expect("Health check failed");
    //
    // assert!(health.is_healthy);
    // assert!(health.latency_ms < 5000);

    // For now, verify cluster health via HTTP
    let client = reqwest::Client::new();
    let response = client
        .get(format!("{}/_cluster/health", connection_string))
        .send()
        .await
        .expect("Failed to get cluster health");

    let health: serde_json::Value = response.json().await.expect("Failed to parse health");
    assert_eq!(health["status"], "green");
}

// ============================================================================
// Indexing Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_index_document() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_index_document";

    create_test_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // let config = ConnectionConfig {
    //     database_type: DatabaseType::Elasticsearch,
    //     connection_string: connection_string.clone(),
    //     pool_size: Some(5),
    //     timeout_seconds: Some(30),
    //     retry_policy: None,
    //     encryption: None,
    //     rbac: None,
    //     caching: None,
    //     sharding: None,
    // };
    //
    // let adapter = ElasticsearchAdapter::new(&config).await.unwrap();
    // let conn = adapter.connect(&config).await.unwrap();
    //
    // // Test SQL INSERT translation to Elasticsearch index operation
    // let insert_sql = format!(
    //     "INSERT INTO {} (id, name, email, age, balance, is_active) VALUES (?, ?, ?, ?, ?, ?)",
    //     index_name
    // );
    //
    // let result = conn
    //     .execute(
    //         &insert_sql,
    //         &[
    //             Value::String("1".to_string()),
    //             Value::String("John Doe".to_string()),
    //             Value::String("john@example.com".to_string()),
    //             Value::I32(30),
    //             Value::F64(1000.50),
    //             Value::Bool(true),
    //         ],
    //     )
    //     .await
    //     .expect("Failed to insert document");
    //
    // assert_eq!(result.rows_affected, 1);

    // For now, test direct indexing via HTTP
    let client = reqwest::Client::new();
    let document = serde_json::json!({
        "id": "1",
        "name": "John Doe",
        "email": "john@example.com",
        "age": 30,
        "balance": 1000.50,
        "is_active": true
    });

    let response = client
        .post(format!("{}/{}/_doc/1", connection_string, index_name))
        .json(&document)
        .send()
        .await
        .expect("Failed to index document");

    assert!(response.status().is_success());

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_bulk_index() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_bulk_index";

    create_test_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test bulk INSERT translation
    // let insert_sql = format!(
    //     "INSERT INTO {} (id, name, email) VALUES (?, ?, ?), (?, ?, ?), (?, ?, ?)",
    //     index_name
    // );
    //
    // let result = conn.execute(&insert_sql, &[
    //     Value::String("1".to_string()),
    //     Value::String("User 1".to_string()),
    //     Value::String("user1@example.com".to_string()),
    //     Value::String("2".to_string()),
    //     Value::String("User 2".to_string()),
    //     Value::String("user2@example.com".to_string()),
    //     Value::String("3".to_string()),
    //     Value::String("User 3".to_string()),
    //     Value::String("user3@example.com".to_string()),
    // ]).await.unwrap();
    //
    // assert_eq!(result.rows_affected, 3);

    // For now, test bulk indexing via HTTP
    let client = reqwest::Client::new();
    let bulk_body = format!(
        r#"{{ "index": {{ "_index": "{}", "_id": "1" }} }}
{{ "id": "1", "name": "User 1", "email": "user1@example.com" }}
{{ "index": {{ "_index": "{}", "_id": "2" }} }}
{{ "id": "2", "name": "User 2", "email": "user2@example.com" }}
{{ "index": {{ "_index": "{}", "_id": "3" }} }}
{{ "id": "3", "name": "User 3", "email": "user3@example.com" }}
"#,
        index_name, index_name, index_name
    );

    let response = client
        .post(format!("{}/_bulk", connection_string))
        .header("Content-Type", "application/x-ndjson")
        .body(bulk_body)
        .send()
        .await
        .expect("Failed to bulk index");

    assert!(response.status().is_success());

    cleanup_test_index(&connection_string, index_name).await;
}

// ============================================================================
// Search Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_search_all() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_search_all";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=5 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "email": format!("user{}@example.com", i),
            "age": 20 + i
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test SELECT * translation to match_all query
    // let select_sql = format!("SELECT * FROM {}", index_name);
    // let result_set = conn.query(&select_sql, &[]).await.unwrap();
    //
    // assert_eq!(result_set.len(), 5);

    // For now, test direct search via HTTP
    let search_query = serde_json::json!({
        "query": {
            "match_all": {}
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["hits"]["total"]["value"], 5);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_search_with_term() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_search_term";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    let document = serde_json::json!({
        "id": "1",
        "name": "John Doe",
        "email": "john@example.com",
        "age": 30
    });

    client
        .post(format!("{}/{}/_doc/1", connection_string, index_name))
        .json(&document)
        .send()
        .await
        .expect("Failed to index document");

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test WHERE = translation to term query
    // let select_sql = format!("SELECT * FROM {} WHERE email = ?", index_name);
    // let result_set = conn
    //     .query(&select_sql, &[Value::String("john@example.com".to_string())])
    //     .await
    //     .unwrap();
    //
    // assert_eq!(result_set.len(), 1);
    // let row = result_set.first().unwrap();
    // assert_eq!(row.get::<String>("name").unwrap(), "John Doe");

    // For now, test term query via HTTP
    let search_query = serde_json::json!({
        "query": {
            "term": {
                "email": "john@example.com"
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["hits"]["total"]["value"], 1);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_search_with_range() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_search_range";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=10 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 20 + i
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test range operators translation
    // let select_sql = format!("SELECT * FROM {} WHERE age >= ? AND age <= ?", index_name);
    // let result_set = conn
    //     .query(&select_sql, &[Value::I32(25), Value::I32(28)])
    //     .await
    //     .unwrap();
    //
    // assert_eq!(result_set.len(), 4); // ages 25, 26, 27, 28

    // For now, test range query via HTTP
    let search_query = serde_json::json!({
        "query": {
            "range": {
                "age": {
                    "gte": 25,
                    "lte": 28
                }
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["hits"]["total"]["value"], 4);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_search_with_wildcard() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_search_wildcard";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    let documents = vec![
        ("1", "john@example.com"),
        ("2", "jane@example.com"),
        ("3", "bob@test.com"),
    ];

    for (id, email) in documents {
        let document = serde_json::json!({
            "id": id,
            "email": email
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, id))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test LIKE translation to wildcard query
    // let select_sql = format!("SELECT * FROM {} WHERE email LIKE ?", index_name);
    // let result_set = conn
    //     .query(&select_sql, &[Value::String("%@example.com".to_string())])
    //     .await
    //     .unwrap();
    //
    // assert_eq!(result_set.len(), 2);

    // For now, test wildcard query via HTTP
    let search_query = serde_json::json!({
        "query": {
            "wildcard": {
                "email": "*@example.com"
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["hits"]["total"]["value"], 2);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_search_with_bool() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_search_bool";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=10 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 20 + i,
            "is_active": i % 2 == 0
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test AND/OR translation to bool query
    // let select_sql = format!(
    //     "SELECT * FROM {} WHERE age > ? AND is_active = ?",
    //     index_name
    // );
    // let result_set = conn
    //     .query(&select_sql, &[Value::I32(25), Value::Bool(true)])
    //     .await
    //     .unwrap();
    //
    // assert!(result_set.len() > 0);

    // For now, test bool query via HTTP
    let search_query = serde_json::json!({
        "query": {
            "bool": {
                "must": [
                    {
                        "range": {
                            "age": {
                                "gt": 25
                            }
                        }
                    },
                    {
                        "term": {
                            "is_active": true
                        }
                    }
                ]
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert!(result["hits"]["total"]["value"].as_u64().unwrap() > 0);

    cleanup_test_index(&connection_string, index_name).await;
}

// ============================================================================
// Full-Text Search Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_match_query() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_match_query";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    let documents = vec![
        ("1", "The quick brown fox jumps over the lazy dog"),
        ("2", "A fast brown fox leaps over a sleepy dog"),
        ("3", "The cat sits on the mat"),
    ];

    for (id, description) in documents {
        let document = serde_json::json!({
            "id": id,
            "description": description
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, id))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // Test full-text search with match query
    let search_query = serde_json::json!({
        "query": {
            "match": {
                "description": "brown fox"
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["hits"]["total"]["value"], 2);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_multi_match_query() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_multi_match";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    let documents = vec![
        ("1", "John Doe", "Software engineer with expertise in Rust"),
        ("2", "Jane Smith", "Data scientist specializing in machine learning"),
        ("3", "Bob Johnson", "Rust developer and systems programmer"),
    ];

    for (id, name, description) in documents {
        let document = serde_json::json!({
            "id": id,
            "name": name,
            "description": description
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, id))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // Test multi-field search
    let search_query = serde_json::json!({
        "query": {
            "multi_match": {
                "query": "Rust",
                "fields": ["name", "description"]
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["hits"]["total"]["value"], 2);

    cleanup_test_index(&connection_string, index_name).await;
}

// ============================================================================
// Aggregation Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_terms_aggregation() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_terms_agg";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=10 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 20 + (i % 3) * 10,
            "tags": if i % 2 == 0 { "even" } else { "odd" }
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test GROUP BY translation to terms aggregation
    // let select_sql = format!("SELECT tags, COUNT(*) FROM {} GROUP BY tags", index_name);
    // let result_set = conn.query(&select_sql, &[]).await.unwrap();
    //
    // assert_eq!(result_set.len(), 2); // even and odd

    // For now, test terms aggregation via HTTP
    let search_query = serde_json::json!({
        "size": 0,
        "aggs": {
            "tags_count": {
                "terms": {
                    "field": "tags"
                }
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(
        result["aggregations"]["tags_count"]["buckets"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_metric_aggregations() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_metric_agg";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=10 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 20 + i,
            "balance": 100.0 * i as f64
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test COUNT, SUM, AVG, MIN, MAX translation
    // let select_sql = format!(
    //     "SELECT COUNT(*), SUM(balance), AVG(age), MIN(age), MAX(age) FROM {}",
    //     index_name
    // );
    // let result_set = conn.query(&select_sql, &[]).await.unwrap();
    //
    // assert_eq!(result_set.len(), 1);

    // For now, test metric aggregations via HTTP
    let search_query = serde_json::json!({
        "size": 0,
        "aggs": {
            "total_count": {
                "value_count": {
                    "field": "id"
                }
            },
            "total_balance": {
                "sum": {
                    "field": "balance"
                }
            },
            "avg_age": {
                "avg": {
                    "field": "age"
                }
            },
            "min_age": {
                "min": {
                    "field": "age"
                }
            },
            "max_age": {
                "max": {
                    "field": "age"
                }
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["aggregations"]["total_count"]["value"], 10);
    assert_eq!(result["aggregations"]["total_balance"]["value"], 5500.0);
    assert_eq!(result["aggregations"]["min_age"]["value"], 21.0);
    assert_eq!(result["aggregations"]["max_age"]["value"], 30.0);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_nested_aggregations() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_nested_agg";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=20 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 20 + (i % 3) * 10,
            "tags": if i % 2 == 0 { "even" } else { "odd" },
            "balance": 100.0 * i as f64
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // Test nested aggregations (GROUP BY with aggregate functions)
    let search_query = serde_json::json!({
        "size": 0,
        "aggs": {
            "by_tags": {
                "terms": {
                    "field": "tags"
                },
                "aggs": {
                    "avg_balance": {
                        "avg": {
                            "field": "balance"
                        }
                    },
                    "total_balance": {
                        "sum": {
                            "field": "balance"
                        }
                    }
                }
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    let buckets = result["aggregations"]["by_tags"]["buckets"]
        .as_array()
        .unwrap();
    assert_eq!(buckets.len(), 2);

    cleanup_test_index(&connection_string, index_name).await;
}

// ============================================================================
// Update Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_update_by_query() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_update_by_query";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=5 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 20 + i,
            "is_active": false
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test UPDATE translation to update by query
    // let update_sql = format!("UPDATE {} SET is_active = ? WHERE age > ?", index_name);
    // let result = conn
    //     .execute(&update_sql, &[Value::Bool(true), Value::I32(23)])
    //     .await
    //     .unwrap();
    //
    // assert!(result.rows_affected > 0);

    // For now, test update by query via HTTP
    let update_query = serde_json::json!({
        "script": {
            "source": "ctx._source.is_active = true",
            "lang": "painless"
        },
        "query": {
            "range": {
                "age": {
                    "gt": 23
                }
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_update_by_query", connection_string, index_name))
        .json(&update_query)
        .send()
        .await
        .expect("Failed to update");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert!(result["updated"].as_u64().unwrap() > 0);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_update_single_document() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_update_single";

    create_test_index(&connection_string, index_name).await;

    // Index test document
    let client = reqwest::Client::new();
    let document = serde_json::json!({
        "id": "1",
        "name": "John Doe",
        "age": 30
    });

    client
        .post(format!("{}/{}/_doc/1", connection_string, index_name))
        .json(&document)
        .send()
        .await
        .expect("Failed to index document");

    refresh_index(&connection_string, index_name).await;

    // Update single document
    let update_doc = serde_json::json!({
        "doc": {
            "age": 31
        }
    });

    let response = client
        .post(format!("{}/{}/_update/1", connection_string, index_name))
        .json(&update_doc)
        .send()
        .await
        .expect("Failed to update");

    assert!(response.status().is_success());

    // Verify update
    refresh_index(&connection_string, index_name).await;

    let response = client
        .get(format!("{}/{}/_doc/1", connection_string, index_name))
        .send()
        .await
        .expect("Failed to get document");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["_source"]["age"], 31);

    cleanup_test_index(&connection_string, index_name).await;
}

// ============================================================================
// Delete Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_delete_by_query() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_delete_by_query";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=10 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 20 + i
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test DELETE translation to delete by query
    // let delete_sql = format!("DELETE FROM {} WHERE age < ?", index_name);
    // let result = conn
    //     .execute(&delete_sql, &[Value::I32(25)])
    //     .await
    //     .unwrap();
    //
    // assert!(result.rows_affected > 0);

    // For now, test delete by query via HTTP
    let delete_query = serde_json::json!({
        "query": {
            "range": {
                "age": {
                    "lt": 25
                }
            }
        }
    });

    let response = client
        .post(format!("{}/{}/_delete_by_query", connection_string, index_name))
        .json(&delete_query)
        .send()
        .await
        .expect("Failed to delete");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert!(result["deleted"].as_u64().unwrap() > 0);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_delete_single_document() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_delete_single";

    create_test_index(&connection_string, index_name).await;

    // Index test document
    let client = reqwest::Client::new();
    let document = serde_json::json!({
        "id": "1",
        "name": "John Doe"
    });

    client
        .post(format!("{}/{}/_doc/1", connection_string, index_name))
        .json(&document)
        .send()
        .await
        .expect("Failed to index document");

    refresh_index(&connection_string, index_name).await;

    // Delete single document
    let response = client
        .delete(format!("{}/{}/_doc/1", connection_string, index_name))
        .send()
        .await
        .expect("Failed to delete");

    assert!(response.status().is_success());

    // Verify deletion
    refresh_index(&connection_string, index_name).await;

    let response = client
        .get(format!("{}/{}/_doc/1", connection_string, index_name))
        .send()
        .await
        .expect("Failed to get document");

    assert_eq!(response.status(), 404);

    cleanup_test_index(&connection_string, index_name).await;
}

// ============================================================================
// Sorting and Pagination Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_sort() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_sort";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=10 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 30 - i // Reverse order
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test ORDER BY translation to sort
    // let select_sql = format!("SELECT * FROM {} ORDER BY age ASC", index_name);
    // let result_set = conn.query(&select_sql, &[]).await.unwrap();
    //
    // assert_eq!(result_set.len(), 10);
    // // Verify order
    // let first_age = result_set.first().unwrap().get::<i32>("age").unwrap();
    // let last_age = result_set.last().unwrap().get::<i32>("age").unwrap();
    // assert!(first_age < last_age);

    // For now, test sort via HTTP
    let search_query = serde_json::json!({
        "query": {
            "match_all": {}
        },
        "sort": [
            {
                "age": {
                    "order": "asc"
                }
            }
        ]
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    let hits = result["hits"]["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 10);

    // Verify ascending order
    let first_age = hits[0]["_source"]["age"].as_i64().unwrap();
    let last_age = hits[9]["_source"]["age"].as_i64().unwrap();
    assert!(first_age < last_age);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_pagination() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_pagination";

    create_test_index(&connection_string, index_name).await;

    // Index test documents
    let client = reqwest::Client::new();
    for i in 1..=20 {
        let document = serde_json::json!({
            "id": i.to_string(),
            "name": format!("User {}", i),
            "age": 20 + i
        });

        client
            .post(format!("{}/{}/_doc/{}", connection_string, index_name, i))
            .json(&document)
            .send()
            .await
            .expect("Failed to index document");
    }

    refresh_index(&connection_string, index_name).await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // Test LIMIT and OFFSET translation
    // let select_sql = format!("SELECT * FROM {} ORDER BY age LIMIT ? OFFSET ?", index_name);
    // let result_set = conn
    //     .query(&select_sql, &[Value::I32(5), Value::I32(10)])
    //     .await
    //     .unwrap();
    //
    // assert_eq!(result_set.len(), 5);

    // For now, test pagination via HTTP
    let search_query = serde_json::json!({
        "query": {
            "match_all": {}
        },
        "from": 10,
        "size": 5,
        "sort": [
            {
                "age": {
                    "order": "asc"
                }
            }
        ]
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    let hits = result["hits"]["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 5);

    cleanup_test_index(&connection_string, index_name).await;
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_index_not_found() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "non_existent_index";

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // let config = ConnectionConfig {
    //     database_type: DatabaseType::Elasticsearch,
    //     connection_string: connection_string.clone(),
    //     pool_size: Some(5),
    //     timeout_seconds: Some(30),
    //     retry_policy: None,
    //     encryption: None,
    //     rbac: None,
    //     caching: None,
    //     sharding: None,
    // };
    //
    // let adapter = ElasticsearchAdapter::new(&config).await.unwrap();
    // let conn = adapter.connect(&config).await.unwrap();
    //
    // let select_sql = format!("SELECT * FROM {}", index_name);
    // let result = conn.query(&select_sql, &[]).await;
    //
    // assert!(result.is_err());

    // For now, test index not found via HTTP
    let client = reqwest::Client::new();
    let search_query = serde_json::json!({
        "query": {
            "match_all": {}
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    assert_eq!(response.status(), 404);
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_invalid_query() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_invalid_query";

    create_test_index(&connection_string, index_name).await;

    // Test invalid query syntax
    let client = reqwest::Client::new();
    let invalid_query = serde_json::json!({
        "query": {
            "invalid_query_type": {}
        }
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&invalid_query)
        .send()
        .await
        .expect("Failed to search");

    assert_eq!(response.status(), 400);

    cleanup_test_index(&connection_string, index_name).await;
}

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_mapping_conflict() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_mapping_conflict";

    create_test_index(&connection_string, index_name).await;

    // Index document with integer age
    let client = reqwest::Client::new();
    let document1 = serde_json::json!({
        "id": "1",
        "age": 30
    });

    client
        .post(format!("{}/{}/_doc/1", connection_string, index_name))
        .json(&document1)
        .send()
        .await
        .expect("Failed to index document");

    refresh_index(&connection_string, index_name).await;

    // Try to index document with string age (should fail due to mapping)
    let document2 = serde_json::json!({
        "id": "2",
        "age": "thirty"
    });

    let response = client
        .post(format!("{}/{}/_doc/2", connection_string, index_name))
        .json(&document2)
        .send()
        .await
        .expect("Failed to index document");

    // Should fail with 400 due to type mismatch
    assert_eq!(response.status(), 400);

    cleanup_test_index(&connection_string, index_name).await;
}

// ============================================================================
// Transaction Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker
async fn test_transaction_not_supported() {
    let (_container, connection_string) = setup_elasticsearch().await;

    // TODO: Uncomment when ElasticsearchAdapter is implemented
    // let config = ConnectionConfig {
    //     database_type: DatabaseType::Elasticsearch,
    //     connection_string: connection_string.clone(),
    //     pool_size: Some(5),
    //     timeout_seconds: Some(30),
    //     retry_policy: None,
    //     encryption: None,
    //     rbac: None,
    //     caching: None,
    //     sharding: None,
    // };
    //
    // let adapter = ElasticsearchAdapter::new(&config).await.unwrap();
    //
    // // Elasticsearch doesn't support transactions
    // let result = adapter.begin_transaction().await;
    //
    // assert!(result.is_err());
    // // Verify error message indicates transactions are not supported
    // let error_msg = result.unwrap_err().to_string();
    // assert!(error_msg.contains("transaction") || error_msg.contains("not supported"));

    // For now, just document that Elasticsearch doesn't support transactions
    println!("Elasticsearch does not support traditional ACID transactions");
}

// ============================================================================
// Performance Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Requires Docker, slow test
async fn test_bulk_indexing_performance() {
    let (_container, connection_string) = setup_elasticsearch().await;
    let index_name = "test_bulk_performance";

    create_test_index(&connection_string, index_name).await;

    let client = reqwest::Client::new();
    let start = std::time::Instant::now();

    // Bulk index 1000 documents
    let mut bulk_body = String::new();
    for i in 1..=1000 {
        bulk_body.push_str(&format!(
            r#"{{ "index": {{ "_index": "{}", "_id": "{}" }} }}"#,
            index_name, i
        ));
        bulk_body.push('\n');
        bulk_body.push_str(&format!(
            r#"{{ "id": "{}", "name": "User {}", "age": {} }}"#,
            i,
            i,
            20 + (i % 50)
        ));
        bulk_body.push('\n');
    }

    let response = client
        .post(format!("{}/_bulk", connection_string))
        .header("Content-Type", "application/x-ndjson")
        .body(bulk_body)
        .send()
        .await
        .expect("Failed to bulk index");

    assert!(response.status().is_success());

    let duration = start.elapsed();
    println!("Bulk indexing of 1000 documents took: {:?}", duration);

    refresh_index(&connection_string, index_name).await;

    // Verify count
    let search_query = serde_json::json!({
        "query": {
            "match_all": {}
        },
        "size": 0
    });

    let response = client
        .post(format!("{}/{}/_search", connection_string, index_name))
        .json(&search_query)
        .send()
        .await
        .expect("Failed to search");

    let result: serde_json::Value = response.json().await.expect("Failed to parse result");
    assert_eq!(result["hits"]["total"]["value"], 1000);

    cleanup_test_index(&connection_string, index_name).await;
}