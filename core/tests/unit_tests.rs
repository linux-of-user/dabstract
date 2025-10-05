//! Unit tests for the core module
//!
//! This module contains comprehensive unit tests for all core functionality including
//! error handling, configuration, query building, SQL parsing, result sets, and value conversions.

#![allow(clippy::too_many_lines)]
#![allow(clippy::cognitive_complexity)]

use universal_db_core::{
    config::{
        build_connection_string, mask_password, parse_connection_string, ConnectionConfigBuilder,
        ConnectionParams, ErrorKind, RetryPolicy, SslMode,
    },
    error::{ConnectionError, DatabaseError, QueryError, TransactionError},
    abstraction::query_builder::{
        DeleteBuilder, InsertBuilder, OrderDirection, SelectBuilder, SqlDialect, UpdateBuilder,
    },
    sql_parser::{
        dialect::SqlDialect as ParserDialect,
        parser::{BinaryOp, Expr, Literal, OrderDirection as ParserOrderDirection, SqlParser, Statement, TransactionStatement},
    },
    ConnectionConfig, DatabaseType, IsolationLevel, Value,
};
use chrono::Utc;
use std::collections::HashMap;

// ============================================================================
// Error Tests
// ============================================================================

#[cfg(test)]
mod error_tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = DatabaseError::Configuration("Invalid pool size".to_string());
        assert_eq!(err.to_string(), "Configuration error: Invalid pool size");

        let err = ConnectionError::Timeout {
            timeout_seconds: 30,
        };
        assert_eq!(err.to_string(), "Connection timeout after 30s");

        let err = QueryError::ColumnNotFound("user_id".to_string());
        assert_eq!(err.to_string(), "Column not found: user_id");

        let err = TransactionError::Deadlock;
        assert_eq!(err.to_string(), "Deadlock detected");
    }

    #[test]
    fn test_error_is_retryable() {
        let err = DatabaseError::Connection(ConnectionError::Timeout {
            timeout_seconds: 30,
        });
        assert!(err.is_retryable());

        let err = DatabaseError::Transaction(TransactionError::Deadlock);
        assert!(err.is_retryable());

        let err = DatabaseError::Transaction(TransactionError::SerializationFailure);
        assert!(err.is_retryable());

        let err = DatabaseError::Query(QueryError::ExecutionTimeout);
        assert!(err.is_retryable());

        let err = DatabaseError::Configuration("Invalid config".to_string());
        assert!(!err.is_retryable());

        let err = DatabaseError::Query(QueryError::SyntaxError {
            message: "Bad SQL".to_string(),
            line: 1,
            column: 1,
        });
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_connection_error_is_transient() {
        let err = ConnectionError::Timeout {
            timeout_seconds: 30,
        };
        assert!(err.is_transient());

        let err = ConnectionError::PoolExhausted;
        assert!(err.is_transient());

        let err = ConnectionError::NetworkError("Connection refused".to_string());
        assert!(err.is_transient());

        let err = ConnectionError::AuthenticationFailed("Bad password".to_string());
        assert!(!err.is_transient());

        let err = ConnectionError::InvalidConnectionString("Bad format".to_string());
        assert!(!err.is_transient());
    }

    #[test]
    fn test_error_categorization() {
        let err = DatabaseError::Connection(ConnectionError::PoolExhausted);
        assert!(err.is_connection_error());
        assert!(!err.is_query_error());
        assert!(!err.is_transaction_error());

        let err = DatabaseError::Query(QueryError::NoResults);
        assert!(!err.is_connection_error());
        assert!(err.is_query_error());
        assert!(!err.is_transaction_error());

        let err = DatabaseError::Transaction(TransactionError::Deadlock);
        assert!(!err.is_connection_error());
        assert!(!err.is_query_error());
        assert!(err.is_transaction_error());
    }

    #[test]
    fn test_query_error_categorization() {
        let err = QueryError::UniqueViolation {
            column: "email".to_string(),
        };
        assert!(err.is_constraint_violation());
        assert!(!err.is_not_found());

        let err = QueryError::ForeignKeyViolation("FK violation".to_string());
        assert!(err.is_constraint_violation());
        assert!(!err.is_not_found());

        let err = QueryError::ColumnNotFound("id".to_string());
        assert!(!err.is_constraint_violation());
        assert!(err.is_not_found());

        let err = QueryError::TableNotFound("users".to_string());
        assert!(err.is_not_found());

        let err = QueryError::NoResults;
        assert!(err.is_not_found());
    }

    #[test]
    fn test_transaction_error_retryable() {
        let err = TransactionError::Deadlock;
        assert!(err.is_retryable());

        let err = TransactionError::SerializationFailure;
        assert!(err.is_retryable());

        let err = TransactionError::AlreadyCommitted;
        assert!(!err.is_retryable());

        let err = TransactionError::AlreadyRolledBack;
        assert!(!err.is_retryable());
    }

    #[test]
    fn test_error_from_io_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let db_err: DatabaseError = io_err.into();
        assert!(db_err.is_connection_error());
        assert!(matches!(
            db_err,
            DatabaseError::Connection(ConnectionError::NetworkError(_))
        ));
    }

    #[test]
    fn test_error_from_serde_error() {
        let json_err = serde_json::from_str::<i32>("not a number").unwrap_err();
        let db_err: DatabaseError = json_err.into();
        assert!(matches!(db_err, DatabaseError::Serialization(_)));
    }

    #[test]
    fn test_error_code_extraction() {
        let err = DatabaseError::Query(QueryError::ConstraintViolation {
            constraint_name: "pk_users".to_string(),
            details: "Primary key violation".to_string(),
        });
        assert_eq!(err.error_code(), Some("pk_users"));

        let err = DatabaseError::Configuration("Invalid".to_string());
        assert_eq!(err.error_code(), None);
    }

    #[test]
    fn test_syntax_error_with_location() {
        let err = QueryError::SyntaxError {
            message: "Unexpected token".to_string(),
            line: 5,
            column: 12,
        };
        let display = err.to_string();
        assert!(display.contains("line 5"));
        assert!(display.contains("column 12"));
    }

    #[test]
    fn test_parameter_count_mismatch() {
        let err = QueryError::ParameterCountMismatch {
            expected: 3,
            actual: 2,
        };
        let display = err.to_string();
        assert!(display.contains("expected 3"));
        assert!(display.contains("got 2"));
    }
}

// ============================================================================
// Configuration Tests
// ============================================================================

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn test_builder_basic() {
        let config = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .pool_size(10)
            .timeout(30)
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::PostgreSQL);
        assert_eq!(config.pool_size, Some(10));
        assert_eq!(config.timeout_seconds, Some(30));
    }

    #[test]
    fn test_builder_missing_database_type() {
        let result = ConnectionConfigBuilder::new()
            .connection_string("postgresql://localhost/test")
            .build();

        assert!(result.is_err());
        assert!(matches!(result, Err(DatabaseError::Configuration(_))));
    }

    #[test]
    fn test_builder_missing_connection_string() {
        let result = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_builder_invalid_pool_size_zero() {
        let result = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .pool_size(0)
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_builder_invalid_pool_size_too_large() {
        let result = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .pool_size(2000)
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_builder_invalid_timeout_zero() {
        let result = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .timeout(0)
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_builder_invalid_timeout_too_large() {
        let result = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .timeout(5000)
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_postgres_preset() {
        let config = ConnectionConfig::postgres("localhost", "mydb")
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::PostgreSQL);
        assert!(config.connection_string.contains("localhost"));
        assert!(config.connection_string.contains("mydb"));
        assert!(config.connection_string.contains("5432"));
        assert_eq!(config.pool_size, Some(10));
        assert_eq!(config.timeout_seconds, Some(30));
    }

    #[test]
    fn test_mysql_preset() {
        let config = ConnectionConfig::mysql("localhost", "mydb")
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::MySQL);
        assert!(config.connection_string.contains("localhost"));
        assert!(config.connection_string.contains("mydb"));
        assert!(config.connection_string.contains("3306"));
    }

    #[test]
    fn test_sqlite_preset() {
        let config = ConnectionConfig::sqlite("./test.db")
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::SQLite);
        assert!(config.connection_string.contains("test.db"));
    }

    #[test]
    fn test_sqlite_memory_preset() {
        let config = ConnectionConfig::sqlite_memory()
            .build()
            .unwrap();

        assert_eq!(config.database_type, DatabaseType::SQLite);
        assert!(config.connection_string.contains("memory"));
        assert_eq!(config.pool_size, Some(1));
    }

    #[test]
    fn test_retry_policy_default() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.max_retries, 3);
        assert_eq!(policy.initial_delay_ms, 100);
        assert_eq!(policy.max_delay_ms, 5000);
        assert_eq!(policy.backoff_multiplier, 2.0);
        assert!(!policy.retry_on.is_empty());
    }

    #[test]
    fn test_retry_policy_no_retry() {
        let policy = RetryPolicy::no_retry();
        assert_eq!(policy.max_retries, 0);
        assert!(policy.retry_on.is_empty());
    }

    #[test]
    fn test_retry_policy_aggressive() {
        let policy = RetryPolicy::aggressive();
        assert_eq!(policy.max_retries, 5);
        assert_eq!(policy.initial_delay_ms, 50);
        assert_eq!(policy.max_delay_ms, 2000);
    }

    #[test]
    fn test_retry_policy_calculate_delay() {
        let policy = RetryPolicy::default();

        let delay0 = policy.calculate_delay(0);
        assert_eq!(delay0.as_millis(), 100);

        let delay1 = policy.calculate_delay(1);
        assert_eq!(delay1.as_millis(), 200);

        let delay2 = policy.calculate_delay(2);
        assert_eq!(delay2.as_millis(), 400);

        let delay3 = policy.calculate_delay(3);
        assert_eq!(delay3.as_millis(), 800);

        // Test max delay cap
        let delay10 = policy.calculate_delay(10);
        assert_eq!(delay10.as_millis(), 5000);
    }

    #[test]
    fn test_retry_policy_should_retry() {
        let policy = RetryPolicy::default();

        let err = DatabaseError::Connection(ConnectionError::Timeout {
            timeout_seconds: 30,
        });
        assert!(policy.should_retry(&err));

        let err = DatabaseError::Transaction(TransactionError::Deadlock);
        assert!(policy.should_retry(&err));

        let err = DatabaseError::Configuration("Invalid".to_string());
        assert!(!policy.should_retry(&err));
    }

    #[test]
    fn test_retry_policy_no_retry_should_not_retry() {
        let policy = RetryPolicy::no_retry();

        let err = DatabaseError::Connection(ConnectionError::Timeout {
            timeout_seconds: 30,
        });
        assert!(!policy.should_retry(&err));
    }

    #[test]
    fn test_parse_connection_string_postgres() {
        let parsed =
            parse_connection_string("postgresql://user:pass@localhost:5432/mydb?sslmode=require")
                .unwrap();

        assert_eq!(parsed.scheme, "postgresql");
        assert_eq!(parsed.username, Some("user".to_string()));
        assert_eq!(parsed.password, Some("pass".to_string()));
        assert_eq!(parsed.host, Some("localhost".to_string()));
        assert_eq!(parsed.port, Some(5432));
        assert_eq!(parsed.database, "mydb");
        assert_eq!(
            parsed.parameters.get("sslmode"),
            Some(&"require".to_string())
        );
    }

    #[test]
    fn test_parse_connection_string_mysql() {
        let parsed = parse_connection_string("mysql://root:secret@127.0.0.1:3306/testdb").unwrap();

        assert_eq!(parsed.scheme, "mysql");
        assert_eq!(parsed.username, Some("root".to_string()));
        assert_eq!(parsed.password, Some("secret".to_string()));
        assert_eq!(parsed.host, Some("127.0.0.1".to_string()));
        assert_eq!(parsed.port, Some(3306));
        assert_eq!(parsed.database, "testdb");
    }

    #[test]
    fn test_parse_connection_string_sqlite_file() {
        let parsed = parse_connection_string("sqlite:///path/to/db.sqlite").unwrap();

        assert_eq!(parsed.scheme, "sqlite");
        assert_eq!(parsed.database, "/path/to/db.sqlite");
        assert!(parsed.host.is_none());
        assert!(parsed.port.is_none());
    }

    #[test]
    fn test_parse_connection_string_sqlite_memory() {
        let parsed = parse_connection_string("sqlite::memory:").unwrap();

        assert_eq!(parsed.scheme, "sqlite");
        assert_eq!(parsed.database, ":memory:");
    }

    #[test]
    fn test_parse_connection_string_no_password() {
        let parsed = parse_connection_string("postgresql://user@localhost/mydb").unwrap();

        assert_eq!(parsed.username, Some("user".to_string()));
        assert_eq!(parsed.password, None);
    }

    #[test]
    fn test_parse_connection_string_invalid() {
        let result = parse_connection_string("not a valid url");
        assert!(result.is_err());
    }

    #[test]
    fn test_mask_password() {
        let conn_str = "postgresql://user:secret@localhost/mydb";
        let masked = mask_password(conn_str);

        assert!(masked.contains("***"));
        assert!(!masked.contains("secret"));
        assert!(masked.contains("user"));
        assert!(masked.contains("localhost"));
    }

    #[test]
    fn test_mask_password_no_password() {
        let conn_str = "postgresql://user@localhost/mydb";
        let masked = mask_password(conn_str);

        assert_eq!(masked, conn_str);
    }

    #[test]
    fn test_build_connection_string() {
        let params = ConnectionParams {
            host: "localhost".to_string(),
            port: 5432,
            database: "mydb".to_string(),
            username: "user".to_string(),
            password: Some("pass".to_string()),
            ssl_mode: SslMode::Require,
            additional_params: HashMap::new(),
        };

        let conn_str = build_connection_string(&params);
        assert!(conn_str.contains("localhost"));
        assert!(conn_str.contains("5432"));
        assert!(conn_str.contains("mydb"));
        assert!(conn_str.contains("user"));
        assert!(conn_str.contains("pass"));
    }

    #[test]
    fn test_build_connection_string_with_params() {
        let mut additional_params = HashMap::new();
        additional_params.insert("sslmode".to_string(), "require".to_string());
        additional_params.insert("connect_timeout".to_string(), "10".to_string());

        let params = ConnectionParams {
            host: "localhost".to_string(),
            port: 5432,
            database: "mydb".to_string(),
            username: "user".to_string(),
            password: None,
            ssl_mode: SslMode::Require,
            additional_params,
        };

        let conn_str = build_connection_string(&params);
        assert!(conn_str.contains("sslmode=require"));
        assert!(conn_str.contains("connect_timeout=10"));
    }
}

// ============================================================================
// Query Builder Tests
// ============================================================================

#[cfg(test)]
mod query_builder_tests {
    use super::*;

    #[test]
    fn test_select_simple() {
        let (sql, params) = SelectBuilder::select(&["id", "name"])
            .from("users")
            .build()
            .unwrap();

        assert!(sql.contains("SELECT"));
        assert!(sql.contains("\"id\""));
        assert!(sql.contains("\"name\""));
        assert!(sql.contains("FROM"));
        assert!(sql.contains("\"users\""));
        assert!(params.is_empty());
    }

    #[test]
    fn test_select_wildcard() {
        let (sql, _) = SelectBuilder::select(&[])
            .from("users")
            .build()
            .unwrap();

        assert!(sql.contains("SELECT *"));
        assert!(sql.contains("FROM \"users\""));
    }

    #[test]
    fn test_select_with_where() {
        let (sql, params) = SelectBuilder::select(&["id", "name"])
            .from("users")
            .where_clause("id = $1", &[Value::I32(1)])
            .build()
            .unwrap();

        assert!(sql.contains("WHERE"));
        assert!(sql.contains("id = $1"));
        assert_eq!(params.len(), 1);
        assert_eq!(params[0], Value::I32(1));
    }

    #[test]
    fn test_select_with_multiple_where_and() {
        let (sql, params) = SelectBuilder::select(&["id"])
            .from("users")
            .where_clause("id = $1", &[Value::I32(1)])
            .and("active = $1", &[Value::Bool(true)])
            .build()
            .unwrap();

        assert!(sql.contains("WHERE"));
        assert!(sql.contains("AND"));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_select_with_multiple_where_or() {
        let (sql, params) = SelectBuilder::select(&["id"])
            .from("users")
            .where_clause("id = $1", &[Value::I32(1)])
            .or("id = $1", &[Value::I32(2)])
            .build()
            .unwrap();

        assert!(sql.contains("WHERE"));
        assert!(sql.contains("OR"));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_select_with_inner_join() {
        let (sql, _) = SelectBuilder::select(&["u.id", "p.title"])
            .from("users")
            .join("posts", "posts.user_id = users.id")
            .build()
            .unwrap();

        assert!(sql.contains("INNER JOIN"));
        assert!(sql.contains("\"posts\""));
        assert!(sql.contains("ON posts.user_id = users.id"));
    }

    #[test]
    fn test_select_with_left_join() {
        let (sql, _) = SelectBuilder::select(&["u.id"])
            .from("users")
            .left_join("posts", "posts.user_id = users.id")
            .build()
            .unwrap();

        assert!(sql.contains("LEFT JOIN"));
    }

    #[test]
    fn test_select_with_right_join() {
        let (sql, _) = SelectBuilder::select(&["u.id"])
            .from("users")
            .right_join("posts", "posts.user_id = users.id")
            .build()
            .unwrap();

        assert!(sql.contains("RIGHT JOIN"));
    }

    #[test]
    fn test_select_with_order_by_asc() {
        let (sql, _) = SelectBuilder::select(&["id", "name"])
            .from("users")
            .order_by("name", OrderDirection::Asc)
            .build()
            .unwrap();

        assert!(sql.contains("ORDER BY"));
        assert!(sql.contains("\"name\""));
        assert!(sql.contains("ASC"));
    }

    #[test]
    fn test_select_with_order_by_desc() {
        let (sql, _) = SelectBuilder::select(&["id"])
            .from("users")
            .order_by("created_at", OrderDirection::Desc)
            .build()
            .unwrap();

        assert!(sql.contains("ORDER BY"));
        assert!(sql.contains("DESC"));
    }

    #[test]
    fn test_select_with_limit() {
        let (sql, _) = SelectBuilder::select(&["id"])
            .from("users")
            .limit(10)
            .build()
            .unwrap();

        assert!(sql.contains("LIMIT 10"));
    }

    #[test]
    fn test_select_with_offset() {
        let (sql, _) = SelectBuilder::select(&["id"])
            .from("users")
            .offset(20)
            .build()
            .unwrap();

        assert!(sql.contains("OFFSET 20"));
    }

    #[test]
    fn test_select_with_limit_and_offset() {
        let (sql, _) = SelectBuilder::select(&["id"])
            .from("users")
            .limit(10)
            .offset(20)
            .build()
            .unwrap();

        assert!(sql.contains("LIMIT 10"));
        assert!(sql.contains("OFFSET 20"));
    }

    #[test]
    fn test_select_with_group_by() {
        let (sql, _) = SelectBuilder::select(&["category", "COUNT(*)"])
            .from("products")
            .group_by(&["category"])
            .build()
            .unwrap();

        assert!(sql.contains("GROUP BY"));
        assert!(sql.contains("\"category\""));
    }

    #[test]
    fn test_select_with_having() {
        let (sql, params) = SelectBuilder::select(&["category"])
            .from("products")
            .group_by(&["category"])
            .having("COUNT(*) > $1", &[Value::I32(5)])
            .build()
            .unwrap();

        assert!(sql.contains("HAVING"));
        assert_eq!(params.len(), 1);
    }

    #[test]
    fn test_select_without_from_fails() {
        let result = SelectBuilder::select(&["id"]).build();
        assert!(result.is_err());
    }

    #[test]
    fn test_select_mysql_dialect() {
        let (sql, _) = SelectBuilder::select(&["id"])
            .from("users")
            .to_sql(SqlDialect::MySQL)
            .unwrap();

        assert!(sql.contains("`id`"));
        assert!(sql.contains("`users`"));
    }

    #[test]
    fn test_select_mysql_limit_offset() {
        let (sql, _) = SelectBuilder::select(&["id"])
            .from("users")
            .limit(10)
            .offset(5)
            .to_sql(SqlDialect::MySQL)
            .unwrap();

        assert!(sql.contains("LIMIT 5, 10"));
    }

    #[test]
    fn test_insert_single_row() {
        let (sql, params) = InsertBuilder::into("users")
            .columns(&["name", "email"])
            .values(&[
                Value::String("John".to_string()),
                Value::String("john@example.com".to_string()),
            ])
            .build()
            .unwrap();

        assert!(sql.contains("INSERT INTO"));
        assert!(sql.contains("\"users\""));
        assert!(sql.contains("\"name\""));
        assert!(sql.contains("\"email\""));
        assert!(sql.contains("VALUES"));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_insert_multiple_rows() {
        let (sql, params) = InsertBuilder::into("users")
            .columns(&["name", "email"])
            .values(&[
                Value::String("John".to_string()),
                Value::String("john@example.com".to_string()),
            ])
            .values(&[
                Value::String("Jane".to_string()),
                Value::String("jane@example.com".to_string()),
            ])
            .build()
            .unwrap();

        assert!(sql.contains("VALUES"));
        assert_eq!(params.len(), 4);
        assert!(sql.matches("$1").count() > 0 || sql.matches('(').count() == 2);
    }

    #[test]
    fn test_insert_on_conflict_do_nothing() {
        let (sql, _) = InsertBuilder::into("users")
            .columns(&["email"])
            .values(&[Value::String("test@example.com".to_string())])
            .on_conflict_do_nothing()
            .build()
            .unwrap();

        assert!(sql.contains("ON CONFLICT DO NOTHING"));
    }

    #[test]
    fn test_insert_on_conflict_update() {
        let (sql, _) = InsertBuilder::into("users")
            .columns(&["email", "name"])
            .values(&[
                Value::String("test@example.com".to_string()),
                Value::String("Test".to_string()),
            ])
            .on_conflict_update(&["name"])
            .build()
            .unwrap();

        assert!(sql.contains("ON CONFLICT DO UPDATE"));
        assert!(sql.contains("EXCLUDED"));
    }

    #[test]
    fn test_insert_mysql_on_duplicate_key() {
        let (sql, _) = InsertBuilder::into("users")
            .columns(&["email", "name"])
            .values(&[
                Value::String("test@example.com".to_string()),
                Value::String("Test".to_string()),
            ])
            .on_conflict_update(&["name"])
            .to_sql(SqlDialect::MySQL)
            .unwrap();

        assert!(sql.contains("ON DUPLICATE KEY UPDATE"));
        assert!(sql.contains("VALUES"));
    }

    #[test]
    fn test_insert_without_columns_fails() {
        let result = InsertBuilder::into("users")
            .values(&[Value::String("test".to_string())])
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_insert_without_values_fails() {
        let result = InsertBuilder::into("users").columns(&["name"]).build();

        assert!(result.is_err());
    }

    #[test]
    fn test_insert_column_value_mismatch() {
        let result = InsertBuilder::into("users")
            .columns(&["name", "email"])
            .values(&[Value::String("John".to_string())])
            .build();

        assert!(result.is_err());
    }

    #[test]
    fn test_update_with_set() {
        let (sql, params) = UpdateBuilder::table("users")
            .set("name", Value::String("Jane".to_string()))
            .set("email", Value::String("jane@example.com".to_string()))
            .build()
            .unwrap();

        assert!(sql.contains("UPDATE"));
        assert!(sql.contains("\"users\""));
        assert!(sql.contains("SET"));
        assert!(sql.contains("\"name\""));
        assert!(sql.contains("\"email\""));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_update_with_where() {
        let (sql, params) = UpdateBuilder::table("users")
            .set("name", Value::String("Jane".to_string()))
            .where_clause("id = $1", &[Value::I32(1)])
            .build()
            .unwrap();

        assert!(sql.contains("WHERE"));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_update_without_set_fails() {
        let result = UpdateBuilder::table("users").build();
        assert!(result.is_err());
    }

    #[test]
    fn test_delete_with_where() {
        let (sql, params) = DeleteBuilder::from("users")
            .where_clause("id = $1", &[Value::I32(1)])
            .build()
            .unwrap();

        assert!(sql.contains("DELETE FROM"));
        assert!(sql.contains("\"users\""));
        assert!(sql.contains("WHERE"));
        assert_eq!(params.len(), 1);
    }

    #[test]
    fn test_delete_without_where() {
        let (sql, params) = DeleteBuilder::from("users").build().unwrap();

        assert!(sql.contains("DELETE FROM"));
        assert!(params.is_empty());
    }

    #[test]
    fn test_parameter_placeholder_postgres() {
        let (sql, _) = SelectBuilder::select(&["id"])
            .from("users")
            .where_clause("id = $1", &[Value::I32(1)])
            .to_sql(SqlDialect::PostgreSQL)
            .unwrap();

        assert!(sql.contains("$1"));
    }

    #[test]
    fn test_parameter_placeholder_mysql() {
        let (sql, _) = SelectBuilder::select(&["id"])
            .from("users")
            .where_clause("id = $1", &[Value::I32(1)])
            .to_sql(SqlDialect::MySQL)
            .unwrap();

        assert!(sql.contains('?'));
    }

    #[test]
    fn test_identifier_quoting_postgres() {
        let (sql, _) = SelectBuilder::select(&["user_id"])
            .from("my_table")
            .to_sql(SqlDialect::PostgreSQL)
            .unwrap();

        assert!(sql.contains("\"user_id\""));
        assert!(sql.contains("\"my_table\""));
    }

    #[test]
    fn test_identifier_quoting_mysql() {
        let (sql, _) = SelectBuilder::select(&["user_id"])
            .from("my_table")
            .to_sql(SqlDialect::MySQL)
            .unwrap();

        assert!(sql.contains("`user_id`"));
        assert!(sql.contains("`my_table`"));
    }
}

// ============================================================================
// SQL Parser Tests
// ============================================================================

#[cfg(test)]
mod sql_parser_tests {
    use super::*;

    #[test]
    fn test_parse_simple_select() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        assert_eq!(parsed.statement_count(), 1);
        assert!(parsed.is_read_only());
    }

    #[test]
    fn test_parse_select_with_columns() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT id, name, email FROM users");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        assert_eq!(parsed.statement_count(), 1);
    }

    #[test]
    fn test_parse_select_with_where() {
        let parser = SqlParser::new(ParserDialect::PostgreSQL);
        let result = parser.parse("SELECT id, name FROM users WHERE id = 1");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert!(select.where_clause.is_some());
            assert_eq!(select.from.len(), 1);
            assert_eq!(select.from[0].name, "users");
        } else {
            panic!("Expected SELECT statement");
        }
    }

    #[test]
    fn test_parse_select_with_join() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse(
            "SELECT u.id, p.title FROM users u JOIN posts p ON p.user_id = u.id"
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_select_with_order_by() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users ORDER BY name ASC");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert_eq!(select.order_by.len(), 1);
            assert_eq!(select.order_by[0].direction, ParserOrderDirection::Asc);
        }
    }

    #[test]
    fn test_parse_select_with_limit() {
        let parser = SqlParser::new(ParserDialect::PostgreSQL);
        let result = parser.parse("SELECT * FROM users LIMIT 10");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert!(select.limit.is_some());
        }
    }

    #[test]
    fn test_parse_select_with_limit_offset() {
        let parser = SqlParser::new(ParserDialect::PostgreSQL);
        let result = parser.parse("SELECT * FROM users LIMIT 10 OFFSET 5");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert!(select.limit.is_some());
            assert!(select.offset.is_some());
        }
    }

    #[test]
    fn test_parse_select_distinct() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT DISTINCT name FROM users");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert!(select.distinct);
        }
    }

    #[test]
    fn test_parse_multiple_statements() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users; SELECT * FROM orders;");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        assert_eq!(parsed.statement_count(), 2);
    }

    #[test]
    fn test_parse_transaction_begin() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse_statement("BEGIN");
        assert!(result.is_ok());

        assert!(matches!(
            result.unwrap(),
            Statement::Transaction(TransactionStatement::Begin)
        ));
    }

    #[test]
    fn test_parse_transaction_commit() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse_statement("COMMIT");
        assert!(result.is_ok());

        assert!(matches!(
            result.unwrap(),
            Statement::Transaction(TransactionStatement::Commit)
        ));
    }

    #[test]
    fn test_parse_transaction_rollback() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse_statement("ROLLBACK");
        assert!(result.is_ok());

        assert!(matches!(
            result.unwrap(),
            Statement::Transaction(TransactionStatement::Rollback)
        ));
    }

    #[test]
    fn test_parse_syntax_error() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_invalid_sql() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("THIS IS NOT SQL");
        assert!(result.is_err());
    }

    #[test]
    fn test_metadata_extraction_read_only() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users WHERE id = 1");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        assert!(parsed.is_read_only());
    }

    #[test]
    fn test_metadata_extraction_tables() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        let tables = parsed.tables_referenced();
        assert!(tables.contains(&"users".to_string()));
    }

    #[test]
    fn test_parse_with_table_alias() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT u.id FROM users u");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert_eq!(select.from.len(), 1);
            assert_eq!(select.from[0].name, "users");
            assert_eq!(select.from[0].alias, Some("u".to_string()));
        }
    }

    #[test]
    fn test_parse_function_call() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT COUNT(*) FROM users");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_binary_operator() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users WHERE id = 1 AND active = true");
        assert!(result.is_ok());

        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            if let Some(Expr::BinaryOp { op, .. }) = &select.where_clause {
                assert_eq!(*op, BinaryOp::And);
            }
        }
    }

    #[test]
    fn test_parse_literal_number() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT 42");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_literal_string() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT 'hello world'");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_literal_null() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT NULL");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_is_null() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users WHERE email IS NULL");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_is_not_null() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users WHERE email IS NOT NULL");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_in_list() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users WHERE id IN (1, 2, 3)");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_between() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users WHERE age BETWEEN 18 AND 65");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_cast() {
        let parser = SqlParser::new(ParserDialect::PostgreSQL);
        let result = parser.parse("SELECT CAST(id AS TEXT) FROM users");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_subquery() {
        let parser = SqlParser::new(ParserDialect::Generic);
        let result = parser.parse("SELECT * FROM users WHERE id IN (SELECT user_id FROM orders)");
        assert!(result.is_ok());
    }
}

// ============================================================================
// Value Conversion Tests
// ============================================================================

#[cfg(test)]
mod value_conversion_tests {
    use super::*;

    #[test]
    fn test_value_equality() {
        assert_eq!(Value::Null, Value::Null);
        assert_eq!(Value::Bool(true), Value::Bool(true));
        assert_eq!(Value::I32(42), Value::I32(42));
        assert_eq!(Value::I64(100), Value::I64(100));
        assert_eq!(Value::F32(3.14), Value::F32(3.14));
        assert_eq!(Value::F64(2.718), Value::F64(2.718));
        assert_eq!(
            Value::String("test".to_string()),
            Value::String("test".to_string())
        );
    }

    #[test]
    fn test_value_inequality() {
        assert_ne!(Value::I32(42), Value::I64(42));
        assert_ne!(Value::Bool(true), Value::Bool(false));
        assert_ne!(
            Value::String("test".to_string()),
            Value::String("other".to_string())
        );
    }

    #[test]
    fn test_value_null() {
        let val = Value::Null;
        assert_eq!(val, Value::Null);
    }

    #[test]
    fn test_value_bool() {
        let val_true = Value::Bool(true);
        let val_false = Value::Bool(false);
        assert_ne!(val_true, val_false);
    }

    #[test]
    fn test_value_integers() {
        let i32_val = Value::I32(42);
        let i64_val = Value::I64(42);
        assert_ne!(i32_val, i64_val);
    }

    #[test]
    fn test_value_floats() {
        let f32_val = Value::F32(3.14);
        let f64_val = Value::F64(3.14);
        assert_ne!(f32_val, f64_val);
    }

    #[test]
    fn test_value_string() {
        let val = Value::String("hello".to_string());
        assert_eq!(val, Value::String("hello".to_string()));
    }

    #[test]
    fn test_value_bytes() {
        let val = Value::Bytes(vec![1, 2, 3, 4]);
        assert_eq!(val, Value::Bytes(vec![1, 2, 3, 4]));
    }

    #[test]
    fn test_value_timestamp() {
        let now = Utc::now();
        let val = Value::Timestamp(now);
        assert_eq!(val, Value::Timestamp(now));
    }

    #[test]
    fn test_value_uuid() {
        let uuid = uuid::Uuid::new_v4();
        let val = Value::Uuid(uuid);
        assert_eq!(val, Value::Uuid(uuid));
    }

    #[test]
    fn test_value_clone() {
        let val = Value::String("test".to_string());
        let cloned = val.clone();
        assert_eq!(val, cloned);
    }

    #[test]
    fn test_value_debug() {
        let val = Value::I32(42);
        let debug_str = format!("{:?}", val);
        assert!(debug_str.contains("I32"));
        assert!(debug_str.contains("42"));
    }
}

// ============================================================================
// Miscellaneous Tests
// ============================================================================

#[cfg(test)]
mod misc_tests {
    use super::*;

    #[test]
    fn test_database_type_equality() {
        assert_eq!(DatabaseType::PostgreSQL, DatabaseType::PostgreSQL);
        assert_ne!(DatabaseType::PostgreSQL, DatabaseType::MySQL);
    }

    #[test]
    fn test_database_type_serialization() {
        let db_type = DatabaseType::PostgreSQL;
        let serialized = serde_json::to_string(&db_type).unwrap();
        let deserialized: DatabaseType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(db_type, deserialized);
    }

    #[test]
    fn test_isolation_level_equality() {
        assert_eq!(IsolationLevel::ReadCommitted, IsolationLevel::ReadCommitted);
        assert_ne!(IsolationLevel::ReadCommitted, IsolationLevel::Serializable);
    }

    #[test]
    fn test_connection_config_creation() {
        let config = ConnectionConfig {
            database_type: DatabaseType::PostgreSQL,
            connection_string: "postgresql://localhost/test".to_string(),
            pool_size: Some(10),
            timeout_seconds: Some(30),
            retry_policy: None,
            encryption: None,
            rbac: None,
            caching: None,
            sharding: None,
        };

        assert_eq!(config.database_type, DatabaseType::PostgreSQL);
        assert_eq!(config.pool_size, Some(10));
        assert_eq!(config.timeout_seconds, Some(30));
    }

    #[test]
    fn test_retry_policy_with_builder() {
        let config = ConnectionConfigBuilder::new()
            .database_type(DatabaseType::PostgreSQL)
            .connection_string("postgresql://localhost/test")
            .retry_policy(RetryPolicy::aggressive())
            .build()
            .unwrap();

        assert!(config.retry_policy.is_some());
        let policy = config.retry_policy.unwrap();
        assert_eq!(policy.max_retries, 5);
    }
}

// ============================================================================
// Test Utilities
// ============================================================================

#[cfg(test)]
mod test_utilities {
    use super::*;

    /// Create a test configuration for a given database type
    pub fn create_test_config(db_type: DatabaseType) -> ConnectionConfig {
        let connection_string = match db_type {
            DatabaseType::PostgreSQL => "postgresql://localhost/test",
            DatabaseType::MySQL => "mysql://localhost/test",
            DatabaseType::SQLite => "sqlite::memory:",
            _ => "generic://localhost/test",
        };

        ConnectionConfigBuilder::new()
            .database_type(db_type)
            .connection_string(connection_string)
            .pool_size(5)
            .timeout(30)
            .build()
            .unwrap()
    }

    /// Compare SQL queries ignoring whitespace differences
    pub fn assert_query_equal(actual: &str, expected: &str) {
        let normalize = |s: &str| -> String {
            s.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_uppercase()
        };

        assert_eq!(normalize(actual), normalize(expected));
    }

    #[test]
    fn test_create_test_config_postgres() {
        let config = create_test_config(DatabaseType::PostgreSQL);
        assert_eq!(config.database_type, DatabaseType::PostgreSQL);
        assert!(config.connection_string.contains("postgresql"));
    }

    #[test]
    fn test_create_test_config_mysql() {
        let config = create_test_config(DatabaseType::MySQL);
        assert_eq!(config.database_type, DatabaseType::MySQL);
    }

    #[test]
    fn test_create_test_config_sqlite() {
        let config = create_test_config(DatabaseType::SQLite);
        assert_eq!(config.database_type, DatabaseType::SQLite);
    }

    #[test]
    fn test_assert_query_equal_same() {
        assert_query_equal("SELECT * FROM users", "SELECT * FROM users");
    }

    #[test]
    fn test_assert_query_equal_whitespace() {
        assert_query_equal(
            "SELECT   *   FROM   users",
            "SELECT * FROM users"
        );
    }

    #[test]
    fn test_assert_query_equal_case() {
        assert_query_equal(
            "select * from users",
            "SELECT * FROM USERS"
        );
    }

    #[test]
    #[should_panic]
    fn test_assert_query_equal_different() {
        assert_query_equal("SELECT * FROM users", "SELECT * FROM orders");
    }
}