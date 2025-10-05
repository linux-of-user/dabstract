//! Redis SQL Translator
//!
//! This module provides SQL-to-Redis command translation with very limited support.
//! Redis is a key-value store, so most SQL features are not applicable.
//!
//! # Supported Operations
//!
//! - **SELECT by key**: `SELECT * FROM table WHERE id = 'key'` → `GET table:key`
//! - **SELECT multiple keys**: `SELECT * FROM table WHERE id IN ('k1', 'k2')` → `MGET table:k1 table:k2`
//! - **INSERT**: `INSERT INTO table (id, value) VALUES ('key', 'value')` → `SET table:key value`
//! - **UPDATE**: `UPDATE table SET value = 'new' WHERE id = 'key'` → `SET table:key new`
//! - **DELETE**: `DELETE FROM table WHERE id = 'key'` → `DEL table:key`
//!
//! # Special Data Structures
//!
//! If the table name suggests a Redis data structure, appropriate commands are used:
//! - `list:*` → List operations (LRANGE, LPUSH, etc.)
//! - `set:*` → Set operations (SMEMBERS, SADD, etc.)
//! - `hash:*` → Hash operations (HGETALL, HSET, etc.)
//!
//! # Limitations
//!
//! - No WHERE clauses except simple key equality or IN
//! - No JOINs, GROUP BY, ORDER BY
//! - No complex queries or aggregations
//! - Table name is used as key prefix (e.g., `users:123`)
//!
//! # Examples
//!
//! ```rust
//! use nosql_adapters::sql_translator::redis_translator::RedisTranslator;
//! use nosql_adapters::sql_translator::SqlTranslator;
//!
//! # fn example() -> nosql_adapters::error::Result<()> {
//! let translator = RedisTranslator::new();
//!
//! // Simple GET
//! let query = translator.translate("SELECT * FROM users WHERE id = '123'")?;
//!
//! // Multiple keys
//! let query = translator.translate("SELECT * FROM users WHERE id IN ('1', '2', '3')")?;
//!
//! // SET operation
//! let query = translator.translate("INSERT INTO users (id, name) VALUES ('123', 'Alice')")?;
//! # Ok(())
//! # }
//! ```

use crate::error::{NoSqlError, Result};
use crate::sql_translator::parser::{
    parse_delete, parse_insert, parse_select, parse_update, DeleteQuery, FilterExpression,
    InsertQuery, SelectQuery, UpdateQuery,
};
use crate::sql_translator::{
    extract_table_name, extract_where_clause, parse_sql, RedisCommand, SqlTranslator,
    TranslatedQuery,
};
use sqlparser::ast::{Statement, Value as SqlValue};
use universal_db_core::Value;

/// Redis SQL translator
///
/// Provides very limited SQL-to-Redis translation. Redis is a key-value store,
/// so only simple key-based operations are supported.
pub struct RedisTranslator {
    // Currently no configuration needed, but kept for future extensibility
}

impl RedisTranslator {
    /// Create a new Redis translator
    pub fn new() -> Self {
        Self {}
    }

    /// Translate SELECT statement to Redis commands
    fn translate_select(&self, query: &SelectQuery) -> Result<TranslatedQuery> {
        // Check if this is a special data structure query
        if let Some(commands) = self.translate_special_structure_select(&query.table)? {
            return Ok(TranslatedQuery::Redis { commands });
        }

        // For regular tables, we need a WHERE clause with key equality
        let filter = query.filter.as_ref().ok_or_else(|| {
            NoSqlError::UnsupportedOperation(
                "Redis SELECT requires WHERE clause with key equality (e.g., WHERE id = 'key' or WHERE id IN (...))"
                    .to_string(),
            )
        })?;

        // Extract keys from the filter
        let keys = self.extract_keys_from_filter(&query.table, filter)?;

        // Generate appropriate command based on number of keys
        let commands = if keys.len() == 1 {
            vec![RedisCommand::Get {
                key: keys[0].clone(),
            }]
        } else if keys.is_empty() {
            return Err(NoSqlError::UnsupportedOperation(
                "No keys found in WHERE clause. Redis requires explicit key specification."
                    .to_string(),
            ));
        } else {
            vec![RedisCommand::MGet { keys }]
        };

        Ok(TranslatedQuery::Redis { commands })
    }

    /// Translate INSERT statement to Redis commands
    fn translate_insert(&self, query: &InsertQuery) -> Result<TranslatedQuery> {
        let mut commands = Vec::new();

        // Each row becomes a SET command
        for row in &query.rows {
            // Find the 'id' column index
            let id_index = query
                .columns
                .iter()
                .position(|col| col.eq_ignore_ascii_case("id"))
                .ok_or_else(|| {
                    NoSqlError::TranslationError(
                        "INSERT into Redis requires 'id' column for key".to_string(),
                    )
                })?;

            // Extract the key
            let key_value = &row[id_index];
            let key = self.build_key(&query.table, &self.sql_value_to_string(key_value)?);

            // Check for TTL column
            let ttl = if let Some(ttl_index) = query
                .columns
                .iter()
                .position(|col| col.eq_ignore_ascii_case("ttl") || col.eq_ignore_ascii_case("expire"))
            {
                Some(self.extract_ttl(&row[ttl_index])?)
            } else {
                None
            };

            // Serialize the entire row as the value
            let value = self.serialize_row(&query.columns, row, id_index)?;

            commands.push(RedisCommand::Set { key, value, ttl });
        }

        Ok(TranslatedQuery::Redis { commands })
    }

    /// Translate UPDATE statement to Redis commands
    fn translate_update(&self, query: &UpdateQuery) -> Result<TranslatedQuery> {
        // Extract key from WHERE clause
        let filter = query.filter.as_ref().ok_or_else(|| {
            NoSqlError::UnsupportedOperation(
                "Redis UPDATE requires WHERE clause with key equality".to_string(),
            )
        })?;

        let keys = self.extract_keys_from_filter(&query.table, filter)?;

        if keys.is_empty() {
            return Err(NoSqlError::UnsupportedOperation(
                "No keys found in WHERE clause. Redis UPDATE requires explicit key specification."
                    .to_string(),
            ));
        }

        // For UPDATE, we serialize the updates as the new value
        let value = self.serialize_updates(&query.updates)?;

        // Check for TTL in updates
        let ttl = if let Some(ttl_value) = query
            .updates
            .get("ttl")
            .or_else(|| query.updates.get("expire"))
        {
            Some(self.extract_ttl(ttl_value)?)
        } else {
            None
        };

        // Generate SET commands for each key
        let commands = keys
            .into_iter()
            .map(|key| RedisCommand::Set {
                key,
                value: value.clone(),
                ttl,
            })
            .collect();

        Ok(TranslatedQuery::Redis { commands })
    }

    /// Translate DELETE statement to Redis commands
    fn translate_delete(&self, query: &DeleteQuery) -> Result<TranslatedQuery> {
        // Extract keys from WHERE clause
        let filter = query.filter.as_ref().ok_or_else(|| {
            NoSqlError::UnsupportedOperation(
                "Redis DELETE requires WHERE clause with key equality".to_string(),
            )
        })?;

        let keys = self.extract_keys_from_filter(&query.table, filter)?;

        if keys.is_empty() {
            return Err(NoSqlError::UnsupportedOperation(
                "No keys found in WHERE clause. Redis DELETE requires explicit key specification."
                    .to_string(),
            ));
        }

        Ok(TranslatedQuery::Redis {
            commands: vec![RedisCommand::Del { keys }],
        })
    }

    /// Translate special data structure queries (list:, set:, hash:)
    fn translate_special_structure_select(&self, table: &str) -> Result<Option<Vec<RedisCommand>>> {
        if let Some(stripped) = table.strip_prefix("list:") {
            // LRANGE key 0 -1 (get all elements)
            Ok(Some(vec![RedisCommand::LRange {
                key: stripped.to_string(),
                start: 0,
                stop: -1,
            }]))
        } else if let Some(stripped) = table.strip_prefix("set:") {
            // SMEMBERS key
            Ok(Some(vec![RedisCommand::SMembers {
                key: stripped.to_string(),
            }]))
        } else if let Some(stripped) = table.strip_prefix("hash:") {
            // HGETALL key
            Ok(Some(vec![RedisCommand::HGetAll {
                key: stripped.to_string(),
            }]))
        } else {
            Ok(None)
        }
    }

    /// Extract keys from filter expression
    fn extract_keys_from_filter(&self, table: &str, filter: &FilterExpression) -> Result<Vec<String>> {
        match filter {
            FilterExpression::Eq(column, value) => {
                if column.eq_ignore_ascii_case("id") || column.eq_ignore_ascii_case("key") {
                    let key_str = self.sql_value_to_string(value)?;
                    Ok(vec![self.build_key(table, &key_str)])
                } else {
                    Err(NoSqlError::UnsupportedOperation(format!(
                        "Redis only supports WHERE clause on 'id' or 'key' column, not '{}'",
                        column
                    )))
                }
            }
            FilterExpression::In(column, values) => {
                if column.eq_ignore_ascii_case("id") || column.eq_ignore_ascii_case("key") {
                    let keys: Result<Vec<String>> = values
                        .iter()
                        .map(|v| {
                            let key_str = self.sql_value_to_string(v)?;
                            Ok(self.build_key(table, &key_str))
                        })
                        .collect();
                    keys
                } else {
                    Err(NoSqlError::UnsupportedOperation(format!(
                        "Redis only supports WHERE IN clause on 'id' or 'key' column, not '{}'",
                        column
                    )))
                }
            }
            FilterExpression::And(left, right) => {
                // Try to extract keys from both sides and combine
                let mut keys = self.extract_keys_from_filter(table, left)?;
                keys.extend(self.extract_keys_from_filter(table, right)?);
                Ok(keys)
            }
            _ => Err(NoSqlError::UnsupportedOperation(
                "Redis only supports simple WHERE clauses with key equality or IN operator"
                    .to_string(),
            )),
        }
    }

    /// Build Redis key from table name and ID
    fn build_key(&self, table: &str, id: &str) -> String {
        format!("{}:{}", table, id)
    }

    /// Convert SQL value to string
    fn sql_value_to_string(&self, value: &SqlValue) -> Result<String> {
        match value {
            SqlValue::Number(n, _) => Ok(n.clone()),
            SqlValue::SingleQuotedString(s) | SqlValue::DoubleQuotedString(s) => Ok(s.clone()),
            SqlValue::Boolean(b) => Ok(b.to_string()),
            SqlValue::Null => Ok("null".to_string()),
            _ => Err(NoSqlError::TranslationError(format!(
                "Cannot convert SQL value to string: {:?}",
                value
            ))),
        }
    }

    /// Extract TTL from SQL value (in seconds)
    fn extract_ttl(&self, value: &SqlValue) -> Result<u64> {
        match value {
            SqlValue::Number(n, _) => n.parse::<u64>().map_err(|_| {
                NoSqlError::TranslationError(format!("Invalid TTL value: {}", n))
            }),
            _ => Err(NoSqlError::TranslationError(
                "TTL must be a numeric value (seconds)".to_string(),
            )),
        }
    }

    /// Serialize a row to bytes (JSON format)
    fn serialize_row(
        &self,
        columns: &[String],
        values: &[SqlValue],
        skip_index: usize,
    ) -> Result<Vec<u8>> {
        let mut map = serde_json::Map::new();

        for (i, (col, val)) in columns.iter().zip(values.iter()).enumerate() {
            if i == skip_index {
                continue; // Skip the ID column as it's used for the key
            }

            let json_value = self.sql_value_to_json(val)?;
            map.insert(col.clone(), json_value);
        }

        let json = serde_json::Value::Object(map);
        serde_json::to_vec(&json).map_err(|e| NoSqlError::SerializationError(e.to_string()))
    }

    /// Serialize updates to bytes (JSON format)
    fn serialize_updates(&self, updates: &std::collections::HashMap<String, SqlValue>) -> Result<Vec<u8>> {
        let mut map = serde_json::Map::new();

        for (col, val) in updates {
            // Skip TTL/expire columns as they're handled separately
            if col.eq_ignore_ascii_case("ttl") || col.eq_ignore_ascii_case("expire") {
                continue;
            }

            let json_value = self.sql_value_to_json(val)?;
            map.insert(col.clone(), json_value);
        }

        let json = serde_json::Value::Object(map);
        serde_json::to_vec(&json).map_err(|e| NoSqlError::SerializationError(e.to_string()))
    }

    /// Convert SQL value to JSON value
    fn sql_value_to_json(&self, value: &SqlValue) -> Result<serde_json::Value> {
        match value {
            SqlValue::Number(n, _) => {
                // Try to parse as i64 first, then f64
                if let Ok(i) = n.parse::<i64>() {
                    Ok(serde_json::Value::Number(i.into()))
                } else if let Ok(f) = n.parse::<f64>() {
                    Ok(serde_json::Number::from_f64(f)
                        .map(serde_json::Value::Number)
                        .unwrap_or(serde_json::Value::Null))
                } else {
                    Ok(serde_json::Value::String(n.clone()))
                }
            }
            SqlValue::SingleQuotedString(s) | SqlValue::DoubleQuotedString(s) => {
                Ok(serde_json::Value::String(s.clone()))
            }
            SqlValue::Boolean(b) => Ok(serde_json::Value::Bool(*b)),
            SqlValue::Null => Ok(serde_json::Value::Null),
            _ => Err(NoSqlError::TranslationError(format!(
                "Cannot convert SQL value to JSON: {:?}",
                value
            ))),
        }
    }

    /// Convert core Value to Redis bytes
    pub fn convert_value_to_redis(value: &Value) -> Vec<u8> {
        match value {
            Value::Null => b"null".to_vec(),
            Value::Bool(b) => b.to_string().into_bytes(),
            Value::I32(i) => i.to_string().into_bytes(),
            Value::I64(i) => i.to_string().into_bytes(),
            Value::F32(f) => f.to_string().into_bytes(),
            Value::F64(f) => f.to_string().into_bytes(),
            Value::String(s) => s.as_bytes().to_vec(),
            Value::Bytes(b) => b.clone(),
            Value::Date(d) => d.to_string().into_bytes(),
            Value::Time(t) => t.to_string().into_bytes(),
            Value::DateTime(dt) => dt.to_string().into_bytes(),
            Value::Timestamp(ts) => ts.to_string().into_bytes(),
            Value::Json(j) => j.to_string().into_bytes(),
            Value::Uuid(u) => u.to_string().into_bytes(),
            Value::Decimal(d) => d.to_string().into_bytes(),
        }
    }
}

impl Default for RedisTranslator {
    fn default() -> Self {
        Self::new()
    }
}

impl SqlTranslator for RedisTranslator {
    fn translate(&self, sql: &str) -> Result<TranslatedQuery> {
        // Parse the SQL statement
        let statement = parse_sql(sql)?;

        // Translate based on statement type
        match statement {
            Statement::Query(query) => {
                let select_query = parse_select(&query)?;
                self.translate_select(&select_query)
            }
            Statement::Insert(insert) => {
                let insert_query = parse_insert(&insert)?;
                self.translate_insert(&insert_query)
            }
            Statement::Update(update) => {
                let update_query = parse_update(&update)?;
                self.translate_update(&update_query)
            }
            Statement::Delete(delete) => {
                let delete_query = parse_delete(&delete)?;
                self.translate_delete(&delete_query)
            }
            _ => Err(NoSqlError::UnsupportedOperation(format!(
                "Statement type not supported for Redis translation: {:?}",
                statement
            ))),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_translate_select_by_key() {
        let translator = RedisTranslator::new();
        let result = translator.translate("SELECT * FROM users WHERE id = '123'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::Get { key } = &commands[0] {
                assert_eq!(key, "users:123");
            } else {
                panic!("Expected GET command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_select_multiple_keys() {
        let translator = RedisTranslator::new();
        let result = translator.translate("SELECT * FROM users WHERE id IN ('1', '2', '3')");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::MGet { keys } = &commands[0] {
                assert_eq!(keys.len(), 3);
                assert_eq!(keys[0], "users:1");
                assert_eq!(keys[1], "users:2");
                assert_eq!(keys[2], "users:3");
            } else {
                panic!("Expected MGET command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_select_without_where() {
        let translator = RedisTranslator::new();
        let result = translator.translate("SELECT * FROM users");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("WHERE clause"));
        } else {
            panic!("Expected UnsupportedOperation error");
        }
    }

    #[test]
    fn test_translate_select_list() {
        let translator = RedisTranslator::new();
        let result = translator.translate("SELECT * FROM list:mylist");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::LRange { key, start, stop } = &commands[0] {
                assert_eq!(key, "mylist");
                assert_eq!(*start, 0);
                assert_eq!(*stop, -1);
            } else {
                panic!("Expected LRANGE command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_select_set() {
        let translator = RedisTranslator::new();
        let result = translator.translate("SELECT * FROM set:myset");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::SMembers { key } = &commands[0] {
                assert_eq!(key, "myset");
            } else {
                panic!("Expected SMEMBERS command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_select_hash() {
        let translator = RedisTranslator::new();
        let result = translator.translate("SELECT * FROM hash:myhash");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::HGetAll { key } = &commands[0] {
                assert_eq!(key, "myhash");
            } else {
                panic!("Expected HGETALL command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_insert() {
        let translator = RedisTranslator::new();
        let result = translator.translate("INSERT INTO users (id, name, age) VALUES ('123', 'Alice', 30)");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::Set { key, value, ttl } = &commands[0] {
                assert_eq!(key, "users:123");
                assert!(ttl.is_none());
                // Value should be JSON with name and age
                let json: serde_json::Value = serde_json::from_slice(value).unwrap();
                assert_eq!(json["name"], "Alice");
                assert_eq!(json["age"], 30);
            } else {
                panic!("Expected SET command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_insert_with_ttl() {
        let translator = RedisTranslator::new();
        let result = translator.translate("INSERT INTO sessions (id, token, ttl) VALUES ('abc', 'xyz', 3600)");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::Set { key, value: _, ttl } = &commands[0] {
                assert_eq!(key, "sessions:abc");
                assert_eq!(ttl, &Some(3600));
            } else {
                panic!("Expected SET command with TTL");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_update() {
        let translator = RedisTranslator::new();
        let result = translator.translate("UPDATE users SET name = 'Bob' WHERE id = '123'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::Set { key, value, ttl } = &commands[0] {
                assert_eq!(key, "users:123");
                assert!(ttl.is_none());
                let json: serde_json::Value = serde_json::from_slice(value).unwrap();
                assert_eq!(json["name"], "Bob");
            } else {
                panic!("Expected SET command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_delete() {
        let translator = RedisTranslator::new();
        let result = translator.translate("DELETE FROM users WHERE id = '123'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::Del { keys } = &commands[0] {
                assert_eq!(keys.len(), 1);
                assert_eq!(keys[0], "users:123");
            } else {
                panic!("Expected DEL command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_translate_delete_multiple() {
        let translator = RedisTranslator::new();
        let result = translator.translate("DELETE FROM users WHERE id IN ('1', '2', '3')");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Redis { commands }) = result {
            assert_eq!(commands.len(), 1);
            if let RedisCommand::Del { keys } = &commands[0] {
                assert_eq!(keys.len(), 3);
                assert_eq!(keys[0], "users:1");
                assert_eq!(keys[1], "users:2");
                assert_eq!(keys[2], "users:3");
            } else {
                panic!("Expected DEL command");
            }
        } else {
            panic!("Expected Redis translated query");
        }
    }

    #[test]
    fn test_unsupported_join() {
        let translator = RedisTranslator::new();
        let result = translator.translate("SELECT * FROM users JOIN orders ON users.id = orders.user_id");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("JOIN"));
        } else {
            panic!("Expected UnsupportedOperation error for JOIN");
        }
    }

    #[test]
    fn test_unsupported_complex_where() {
        let translator = RedisTranslator::new();
        let result = translator.translate("SELECT * FROM users WHERE age > 18");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(_)) = result {
            // Expected
        } else {
            panic!("Expected UnsupportedOperation error for complex WHERE");
        }
    }

    #[test]
    fn test_build_key() {
        let translator = RedisTranslator::new();
        let key = translator.build_key("users", "123");
        assert_eq!(key, "users:123");
    }

    #[test]
    fn test_convert_value_to_redis() {
        assert_eq!(
            RedisTranslator::convert_value_to_redis(&Value::String("hello".to_string())),
            b"hello"
        );
        assert_eq!(
            RedisTranslator::convert_value_to_redis(&Value::I64(42)),
            b"42"
        );
        assert_eq!(
            RedisTranslator::convert_value_to_redis(&Value::Bool(true)),
            b"true"
        );
        assert_eq!(
            RedisTranslator::convert_value_to_redis(&Value::Null),
            b"null"
        );
    }

    #[test]
    fn test_insert_without_id() {
        let translator = RedisTranslator::new();
        let result = translator.translate("INSERT INTO users (name, age) VALUES ('Alice', 30)");

        assert!(result.is_err());
        if let Err(NoSqlError::TranslationError(msg)) = result {
            assert!(msg.contains("id"));
        } else {
            panic!("Expected TranslationError for missing id column");
        }
    }

    #[test]
    fn test_update_without_where() {
        let translator = RedisTranslator::new();
        let result = translator.translate("UPDATE users SET name = 'Bob'");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("WHERE"));
        } else {
            panic!("Expected UnsupportedOperation error for UPDATE without WHERE");
        }
    }

    #[test]
    fn test_delete_without_where() {
        let translator = RedisTranslator::new();
        let result = translator.translate("DELETE FROM users");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("WHERE"));
        } else {
            panic!("Expected UnsupportedOperation error for DELETE without WHERE");
        }
    }
}