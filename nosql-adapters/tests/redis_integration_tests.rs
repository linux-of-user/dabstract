//! Integration tests for Redis adapter
//!
//! These tests use testcontainers to spin up a Redis instance and verify
//! that the Redis adapter works correctly with both SQL translation and
//! native KeyValueStore operations.
//!
//! # Running Tests
//!
//! Run all Redis integration tests:
//! ```bash
//! cargo test --test redis_integration_tests --features redis
//! ```
//!
//! Run specific test:
//! ```bash
//! cargo test --test redis_integration_tests --features redis -- test_redis_connection
//! ```
//!
//! # Requirements
//!
//! - Docker must be running for testcontainers
//! - Redis feature must be enabled

use std::time::Duration;
use serial_test::serial;
use testcontainers::{clients::Cli, images::redis::Redis, Container};
use universal_db_core::{Connection, ConnectionConfig, Database, DatabaseType, Value};

// Import Redis adapter and KeyValueStore trait (these will be implemented)
// use nosql_adapters::{RedisAdapter, KeyValueStore};

// ============================================================================
// Test Setup Utilities
// ============================================================================

/// Setup Redis container and adapter for testing
async fn setup_redis() -> (Cli, Container<'static, Redis>, /* RedisAdapter */) {
    let docker = Cli::default();
    let redis_image = Redis::default();
    let container = docker.run(redis_image);

    let host_port = container.get_host_port_ipv4(6379);
    let connection_string = format!("redis://localhost:{}", host_port);

    let config = ConnectionConfig {
        database_type: DatabaseType::Redis,
        connection_string,
        pool_size: Some(10),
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
        // TODO: Replace with actual RedisAdapter::new(&config).await
        // match RedisAdapter::new(&config).await {
        //     Ok(a) => {
        //         adapter = Some(a);
        //         break;
        //     }
        //     Err(e) => {
        //         if attempt == 5 {
        //             panic!("Failed to connect to Redis after 5 attempts: {}", e);
        //         }
        //         tokio::time::sleep(Duration::from_secs(1)).await;
        //     }
        // }
        
        // Placeholder for now
        tokio::time::sleep(Duration::from_millis(100)).await;
        break;
    }

    // TODO: Return actual adapter
    // (docker, container, adapter.unwrap())
    
    // Placeholder return - will be replaced when RedisAdapter is implemented
    panic!("RedisAdapter not yet implemented - this is a placeholder test file");
}

/// Cleanup Redis keys with a given prefix
async fn cleanup_keys(/* adapter: &RedisAdapter, */ prefix: &str) {
    // TODO: Implement key cleanup
    // let pattern = format!("{}*", prefix);
    // adapter.delete_pattern(&pattern).await.unwrap();
}

// ============================================================================
// Connection Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_redis_connection() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Verify connection is established
    // let health = adapter.health_check().await.unwrap();
    // assert!(health.is_healthy);
    // assert!(health.latency_ms < 1000);
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_redis_ping() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test PING command
    // let conn = adapter.connect(&adapter.config.clone()).await.unwrap();
    // conn.ping().await.unwrap();
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_redis_health_check() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test health check returns valid status
    // let health = adapter.health_check().await.unwrap();
    // assert!(health.is_healthy);
    // assert_eq!(health.database_type, DatabaseType::Redis);
    // assert!(health.latency_ms >= 0);
}

// ============================================================================
// Key-Value Tests (SQL Interface)
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_set_and_get() {
    let (_docker, _container, adapter) = setup_redis().await;
    let key = "test:user:123";
    
    // Test SET via SQL INSERT
    // let conn = adapter.connect(&adapter.config.clone()).await.unwrap();
    // let insert_sql = "INSERT INTO test (id, value) VALUES (?, ?)";
    // let result = conn.execute(
    //     insert_sql,
    //     &[
    //         Value::String("user:123".to_string()),
    //         Value::String("John Doe".to_string()),
    //     ],
    // ).await.unwrap();
    // assert_eq!(result.rows_affected, 1);
    
    // Test GET via SQL SELECT
    // let select_sql = "SELECT * FROM test WHERE id = ?";
    // let result_set = conn.query(
    //     select_sql,
    //     &[Value::String("user:123".to_string())],
    // ).await.unwrap();
    // assert_eq!(result_set.len(), 1);
    // let row = result_set.first().unwrap();
    // assert_eq!(row.get::<String>("value").unwrap(), "John Doe");
    
    cleanup_keys(/* &adapter, */ "test:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_delete_key() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set a key first
    // let conn = adapter.connect(&adapter.config.clone()).await.unwrap();
    // conn.execute(
    //     "INSERT INTO test (id, value) VALUES (?, ?)",
    //     &[
    //         Value::String("delete:123".to_string()),
    //         Value::String("to be deleted".to_string()),
    //     ],
    // ).await.unwrap();
    
    // Delete via SQL DELETE
    // let delete_sql = "DELETE FROM test WHERE id = ?";
    // let result = conn.execute(
    //     delete_sql,
    //     &[Value::String("delete:123".to_string())],
    // ).await.unwrap();
    // assert_eq!(result.rows_affected, 1);
    
    // Verify key is gone
    // let select_sql = "SELECT * FROM test WHERE id = ?";
    // let result_set = conn.query(
    //     select_sql,
    //     &[Value::String("delete:123".to_string())],
    // ).await.unwrap();
    // assert_eq!(result_set.len(), 0);
    
    cleanup_keys(/* &adapter, */ "test:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_key_not_found() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Query non-existent key
    // let conn = adapter.connect(&adapter.config.clone()).await.unwrap();
    // let select_sql = "SELECT * FROM test WHERE id = ?";
    // let result_set = conn.query(
    //     select_sql,
    //     &[Value::String("nonexistent:key".to_string())],
    // ).await.unwrap();
    // assert_eq!(result_set.len(), 0);
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_mget() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set multiple keys
    // let conn = adapter.connect(&adapter.config.clone()).await.unwrap();
    // for i in 1..=3 {
    //     conn.execute(
    //         "INSERT INTO test (id, value) VALUES (?, ?)",
    //         &[
    //             Value::String(format!("mget:{}", i)),
    //             Value::String(format!("value{}", i)),
    //         ],
    //     ).await.unwrap();
    // }
    
    // Test MGET via SQL SELECT with IN clause
    // let select_sql = "SELECT * FROM test WHERE id IN (?, ?, ?)";
    // let result_set = conn.query(
    //     select_sql,
    //     &[
    //         Value::String("mget:1".to_string()),
    //         Value::String("mget:2".to_string()),
    //         Value::String("mget:3".to_string()),
    //     ],
    // ).await.unwrap();
    // assert_eq!(result_set.len(), 3);
    
    cleanup_keys(/* &adapter, */ "test:").await;
}

// ============================================================================
// KeyValueStore Trait Tests (Native Interface)
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_set() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test native set method
    // let key = "kv:set:test";
    // let value = b"test value".to_vec();
    // adapter.set(key, value.clone(), None).await.unwrap();
    
    // Verify value was set
    // let retrieved = adapter.get(key).await.unwrap();
    // assert_eq!(retrieved, Some(value));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_get() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set a value
    // let key = "kv:get:test";
    // let value = b"get test value".to_vec();
    // adapter.set(key, value.clone(), None).await.unwrap();
    
    // Test native get method
    // let retrieved = adapter.get(key).await.unwrap();
    // assert_eq!(retrieved, Some(value));
    
    // Test get non-existent key
    // let none_result = adapter.get("kv:nonexistent").await.unwrap();
    // assert_eq!(none_result, None);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_delete() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set a value
    // let key = "kv:delete:test";
    // adapter.set(key, b"to delete".to_vec(), None).await.unwrap();
    
    // Test native delete method
    // let deleted = adapter.delete(key).await.unwrap();
    // assert!(deleted);
    
    // Verify key is gone
    // let result = adapter.get(key).await.unwrap();
    // assert_eq!(result, None);
    
    // Delete non-existent key
    // let not_deleted = adapter.delete("kv:nonexistent").await.unwrap();
    // assert!(!not_deleted);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_exists() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test exists on non-existent key
    // let key = "kv:exists:test";
    // let exists_before = adapter.exists(key).await.unwrap();
    // assert!(!exists_before);
    
    // Set the key
    // adapter.set(key, b"exists".to_vec(), None).await.unwrap();
    
    // Test exists on existing key
    // let exists_after = adapter.exists(key).await.unwrap();
    // assert!(exists_after);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_mget() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set multiple keys
    // let keys = vec!["kv:mget:1", "kv:mget:2", "kv:mget:3"];
    // adapter.set(keys[0], b"value1".to_vec(), None).await.unwrap();
    // adapter.set(keys[1], b"value2".to_vec(), None).await.unwrap();
    // adapter.set(keys[2], b"value3".to_vec(), None).await.unwrap();
    
    // Test native mget method
    // let values = adapter.mget(&keys).await.unwrap();
    // assert_eq!(values.len(), 3);
    // assert_eq!(values[0], Some(b"value1".to_vec()));
    // assert_eq!(values[1], Some(b"value2".to_vec()));
    // assert_eq!(values[2], Some(b"value3".to_vec()));
    
    // Test mget with non-existent key
    // let mixed_keys = vec!["kv:mget:1", "kv:nonexistent", "kv:mget:3"];
    // let mixed_values = adapter.mget(&mixed_keys).await.unwrap();
    // assert_eq!(mixed_values.len(), 3);
    // assert_eq!(mixed_values[0], Some(b"value1".to_vec()));
    // assert_eq!(mixed_values[1], None);
    // assert_eq!(mixed_values[2], Some(b"value3".to_vec()));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_mset() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test native mset method
    // let pairs = vec![
    //     ("kv:mset:1", b"value1".to_vec()),
    //     ("kv:mset:2", b"value2".to_vec()),
    //     ("kv:mset:3", b"value3".to_vec()),
    // ];
    // adapter.mset(&pairs).await.unwrap();
    
    // Verify all keys were set
    // let keys = vec!["kv:mset:1", "kv:mset:2", "kv:mset:3"];
    // let values = adapter.mget(&keys).await.unwrap();
    // assert_eq!(values.len(), 3);
    // assert_eq!(values[0], Some(b"value1".to_vec()));
    // assert_eq!(values[1], Some(b"value2".to_vec()));
    // assert_eq!(values[2], Some(b"value3".to_vec()));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_incr() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test increment on non-existent key (should start at 0)
    // let key = "kv:incr:counter";
    // let value1 = adapter.incr(key, 1).await.unwrap();
    // assert_eq!(value1, 1);
    
    // Test increment by 5
    // let value2 = adapter.incr(key, 5).await.unwrap();
    // assert_eq!(value2, 6);
    
    // Test decrement (negative delta)
    // let value3 = adapter.incr(key, -3).await.unwrap();
    // assert_eq!(value3, 3);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_expire() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set a key
    // let key = "kv:expire:test";
    // adapter.set(key, b"expiring".to_vec(), None).await.unwrap();
    
    // Set expiration
    // let ttl = Duration::from_secs(10);
    // let success = adapter.expire(key, ttl).await.unwrap();
    // assert!(success);
    
    // Verify TTL is set
    // let remaining = adapter.ttl(key).await.unwrap();
    // assert!(remaining.is_some());
    // let remaining_secs = remaining.unwrap().as_secs();
    // assert!(remaining_secs > 0 && remaining_secs <= 10);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_kv_ttl() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test TTL on key without expiration
    // let key = "kv:ttl:persistent";
    // adapter.set(key, b"no ttl".to_vec(), None).await.unwrap();
    // let ttl = adapter.ttl(key).await.unwrap();
    // assert_eq!(ttl, None); // No expiration set
    
    // Test TTL on key with expiration
    // let key_with_ttl = "kv:ttl:expiring";
    // adapter.set(key_with_ttl, b"with ttl".to_vec(), Some(Duration::from_secs(60))).await.unwrap();
    // let ttl = adapter.ttl(key_with_ttl).await.unwrap();
    // assert!(ttl.is_some());
    // let ttl_secs = ttl.unwrap().as_secs();
    // assert!(ttl_secs > 0 && ttl_secs <= 60);
    
    // Test TTL on non-existent key
    // let ttl_none = adapter.ttl("kv:nonexistent").await.unwrap();
    // assert_eq!(ttl_none, None);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

// ============================================================================
// List Operations Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_lpush_rpush() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test left push
    // let list_key = "kv:list:test";
    // let len1 = adapter.lpush(list_key, b"first".to_vec()).await.unwrap();
    // assert_eq!(len1, 1);
    
    // let len2 = adapter.lpush(list_key, b"second".to_vec()).await.unwrap();
    // assert_eq!(len2, 2);
    
    // Test right push
    // let len3 = adapter.rpush(list_key, b"third".to_vec()).await.unwrap();
    // assert_eq!(len3, 3);
    
    // Verify list order: [second, first, third]
    // let items = adapter.lrange(list_key, 0, -1).await.unwrap();
    // assert_eq!(items.len(), 3);
    // assert_eq!(items[0], b"second".to_vec());
    // assert_eq!(items[1], b"first".to_vec());
    // assert_eq!(items[2], b"third".to_vec());
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_lpop_rpop() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Setup list
    // let list_key = "kv:list:pop";
    // adapter.rpush(list_key, b"one".to_vec()).await.unwrap();
    // adapter.rpush(list_key, b"two".to_vec()).await.unwrap();
    // adapter.rpush(list_key, b"three".to_vec()).await.unwrap();
    
    // Test left pop
    // let left = adapter.lpop(list_key).await.unwrap();
    // assert_eq!(left, Some(b"one".to_vec()));
    
    // Test right pop
    // let right = adapter.rpop(list_key).await.unwrap();
    // assert_eq!(right, Some(b"three".to_vec()));
    
    // Verify remaining item
    // let remaining = adapter.lrange(list_key, 0, -1).await.unwrap();
    // assert_eq!(remaining.len(), 1);
    // assert_eq!(remaining[0], b"two".to_vec());
    
    // Pop from empty list
    // adapter.lpop(list_key).await.unwrap(); // Remove last item
    // let empty = adapter.lpop(list_key).await.unwrap();
    // assert_eq!(empty, None);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_lrange() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Setup list
    // let list_key = "kv:list:range";
    // for i in 1..=5 {
    //     adapter.rpush(list_key, format!("item{}", i).into_bytes()).await.unwrap();
    // }
    
    // Test full range
    // let all = adapter.lrange(list_key, 0, -1).await.unwrap();
    // assert_eq!(all.len(), 5);
    
    // Test partial range
    // let partial = adapter.lrange(list_key, 1, 3).await.unwrap();
    // assert_eq!(partial.len(), 3);
    // assert_eq!(partial[0], b"item2".to_vec());
    // assert_eq!(partial[1], b"item3".to_vec());
    // assert_eq!(partial[2], b"item4".to_vec());
    
    // Test negative indices
    // let last_two = adapter.lrange(list_key, -2, -1).await.unwrap();
    // assert_eq!(last_two.len(), 2);
    // assert_eq!(last_two[0], b"item4".to_vec());
    // assert_eq!(last_two[1], b"item5".to_vec());
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

// ============================================================================
// Set Operations Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_sadd() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test adding to set
    // let set_key = "kv:set:test";
    // let added1 = adapter.sadd(set_key, b"member1".to_vec()).await.unwrap();
    // assert_eq!(added1, 1);
    
    // let added2 = adapter.sadd(set_key, b"member2".to_vec()).await.unwrap();
    // assert_eq!(added2, 1);
    
    // Test adding duplicate (should not add)
    // let added3 = adapter.sadd(set_key, b"member1".to_vec()).await.unwrap();
    // assert_eq!(added3, 0);
    
    // Verify set members
    // let members = adapter.smembers(set_key).await.unwrap();
    // assert_eq!(members.len(), 2);
    // assert!(members.contains(&b"member1".to_vec()));
    // assert!(members.contains(&b"member2".to_vec()));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_srem() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Setup set
    // let set_key = "kv:set:remove";
    // adapter.sadd(set_key, b"keep".to_vec()).await.unwrap();
    // adapter.sadd(set_key, b"remove".to_vec()).await.unwrap();
    
    // Test removing member
    // let removed = adapter.srem(set_key, b"remove".to_vec()).await.unwrap();
    // assert_eq!(removed, 1);
    
    // Test removing non-existent member
    // let not_removed = adapter.srem(set_key, b"nonexistent".to_vec()).await.unwrap();
    // assert_eq!(not_removed, 0);
    
    // Verify remaining member
    // let members = adapter.smembers(set_key).await.unwrap();
    // assert_eq!(members.len(), 1);
    // assert_eq!(members[0], b"keep".to_vec());
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_smembers() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test empty set
    // let set_key = "kv:set:members";
    // let empty = adapter.smembers(set_key).await.unwrap();
    // assert_eq!(empty.len(), 0);
    
    // Add members
    // adapter.sadd(set_key, b"alpha".to_vec()).await.unwrap();
    // adapter.sadd(set_key, b"beta".to_vec()).await.unwrap();
    // adapter.sadd(set_key, b"gamma".to_vec()).await.unwrap();
    
    // Test getting all members
    // let members = adapter.smembers(set_key).await.unwrap();
    // assert_eq!(members.len(), 3);
    // assert!(members.contains(&b"alpha".to_vec()));
    // assert!(members.contains(&b"beta".to_vec()));
    // assert!(members.contains(&b"gamma".to_vec()));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_sismember() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Setup set
    // let set_key = "kv:set:ismember";
    // adapter.sadd(set_key, b"exists".to_vec()).await.unwrap();
    
    // Test membership check for existing member
    // let is_member = adapter.sismember(set_key, b"exists".to_vec()).await.unwrap();
    // assert!(is_member);
    
    // Test membership check for non-existent member
    // let not_member = adapter.sismember(set_key, b"notexists".to_vec()).await.unwrap();
    // assert!(!not_member);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

// ============================================================================
// Hash Operations Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_hset() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test setting hash field
    // let hash_key = "kv:hash:test";
    // let created = adapter.hset(hash_key, "field1", b"value1".to_vec()).await.unwrap();
    // assert_eq!(created, 1); // New field created
    
    // Test updating existing field
    // let updated = adapter.hset(hash_key, "field1", b"updated".to_vec()).await.unwrap();
    // assert_eq!(updated, 0); // Field updated, not created
    
    // Verify value
    // let value = adapter.hget(hash_key, "field1").await.unwrap();
    // assert_eq!(value, Some(b"updated".to_vec()));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_hget() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Setup hash
    // let hash_key = "kv:hash:get";
    // adapter.hset(hash_key, "name", b"John".to_vec()).await.unwrap();
    // adapter.hset(hash_key, "age", b"30".to_vec()).await.unwrap();
    
    // Test getting existing field
    // let name = adapter.hget(hash_key, "name").await.unwrap();
    // assert_eq!(name, Some(b"John".to_vec()));
    
    // Test getting non-existent field
    // let none = adapter.hget(hash_key, "nonexistent").await.unwrap();
    // assert_eq!(none, None);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_hgetall() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test empty hash
    // let hash_key = "kv:hash:getall";
    // let empty = adapter.hgetall(hash_key).await.unwrap();
    // assert_eq!(empty.len(), 0);
    
    // Setup hash
    // adapter.hset(hash_key, "field1", b"value1".to_vec()).await.unwrap();
    // adapter.hset(hash_key, "field2", b"value2".to_vec()).await.unwrap();
    // adapter.hset(hash_key, "field3", b"value3".to_vec()).await.unwrap();
    
    // Test getting all fields
    // let all = adapter.hgetall(hash_key).await.unwrap();
    // assert_eq!(all.len(), 3);
    // assert_eq!(all.get("field1"), Some(&b"value1".to_vec()));
    // assert_eq!(all.get("field2"), Some(&b"value2".to_vec()));
    // assert_eq!(all.get("field3"), Some(&b"value3".to_vec()));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_hdel() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Setup hash
    // let hash_key = "kv:hash:delete";
    // adapter.hset(hash_key, "keep", b"value1".to_vec()).await.unwrap();
    // adapter.hset(hash_key, "delete", b"value2".to_vec()).await.unwrap();
    
    // Test deleting field
    // let deleted = adapter.hdel(hash_key, "delete").await.unwrap();
    // assert_eq!(deleted, 1);
    
    // Test deleting non-existent field
    // let not_deleted = adapter.hdel(hash_key, "nonexistent").await.unwrap();
    // assert_eq!(not_deleted, 0);
    
    // Verify remaining field
    // let all = adapter.hgetall(hash_key).await.unwrap();
    // assert_eq!(all.len(), 1);
    // assert_eq!(all.get("keep"), Some(&b"value1".to_vec()));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

// ============================================================================
// TTL Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_set_with_ttl() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set key with TTL
    // let key = "kv:ttl:set";
    // let ttl = Duration::from_secs(5);
    // adapter.set(key, b"expiring".to_vec(), Some(ttl)).await.unwrap();
    
    // Verify key exists
    // let exists = adapter.exists(key).await.unwrap();
    // assert!(exists);
    
    // Verify TTL is set
    // let remaining = adapter.ttl(key).await.unwrap();
    // assert!(remaining.is_some());
    // let remaining_secs = remaining.unwrap().as_secs();
    // assert!(remaining_secs > 0 && remaining_secs <= 5);
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_key_expiration() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set key with very short TTL
    // let key = "kv:ttl:expire";
    // let ttl = Duration::from_secs(2);
    // adapter.set(key, b"will expire".to_vec(), Some(ttl)).await.unwrap();
    
    // Verify key exists
    // let exists_before = adapter.exists(key).await.unwrap();
    // assert!(exists_before);
    
    // Wait for expiration
    // tokio::time::sleep(Duration::from_secs(3)).await;
    
    // Verify key is gone
    // let exists_after = adapter.exists(key).await.unwrap();
    // assert!(!exists_after);
    
    // Verify get returns None
    // let value = adapter.get(key).await.unwrap();
    // assert_eq!(value, None);
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_invalid_command() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test executing invalid SQL that can't be translated
    // let conn = adapter.connect(&adapter.config.clone()).await.unwrap();
    // let result = conn.execute("INVALID SQL COMMAND", &[]).await;
    // assert!(result.is_err());
    
    // Verify error is translation error
    // let err = result.unwrap_err();
    // assert!(err.to_string().contains("translation") || err.to_string().contains("unsupported"));
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_type_mismatch() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Set a string value
    // let key = "kv:type:string";
    // adapter.set(key, b"string value".to_vec(), None).await.unwrap();
    
    // Try to use list operation on string key
    // let result = adapter.lpush(key, b"item".to_vec()).await;
    // assert!(result.is_err());
    
    // Verify error indicates type mismatch
    // let err = result.unwrap_err();
    // assert!(err.to_string().contains("type") || err.to_string().contains("WRONGTYPE"));
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_connection_failure() {
    // Test connection to invalid Redis instance
    // let config = ConnectionConfig {
    //     database_type: DatabaseType::Redis,
    //     connection_string: "redis://localhost:9999".to_string(),
    //     pool_size: Some(1),
    //     timeout_seconds: Some(5),
    //     retry_policy: None,
    //     encryption: None,
    //     rbac: None,
    //     caching: None,
    //     sharding: None,
    // };
    
    // let result = RedisAdapter::new(&config).await;
    // assert!(result.is_err());
}

// ============================================================================
// Transaction Tests (Redis MULTI/EXEC)
// ============================================================================

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_redis_transaction_commit() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Begin transaction
    // let mut tx = adapter.begin_transaction().await.unwrap();
    
    // Execute commands in transaction
    // Note: Actual implementation will depend on how transactions are exposed
    
    // Commit transaction
    // tx.commit().await.unwrap();
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_redis_transaction_rollback() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Begin transaction
    // let tx = adapter.begin_transaction().await.unwrap();
    
    // Rollback transaction (DISCARD in Redis)
    // tx.rollback().await.unwrap();
    
    cleanup_keys(/* &adapter, */ "kv:").await;
}

#[tokio::test]
#[serial]
#[ignore] // Remove this when RedisAdapter is implemented
async fn test_redis_transaction_not_supported_features() {
    let (_docker, _container, adapter) = setup_redis().await;
    
    // Test that savepoints are not supported
    // let mut tx = adapter.begin_transaction().await.unwrap();
    // let result = tx.savepoint("sp1").await;
    // assert!(result.is_err());
    
    // Test that isolation levels are not supported
    // let result = tx.set_isolation_level(IsolationLevel::ReadCommitted).await;
    // assert!(result.is_err());
}