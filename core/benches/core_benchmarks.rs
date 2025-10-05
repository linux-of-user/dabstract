//! Performance benchmarks for the core module
//!
//! This file contains comprehensive benchmarks for query building, SQL parsing,
//! result set handling, connection pooling, and type conversions.
//!
//! # Running Benchmarks
//!
//! ```bash
//! # Run all benchmarks
//! cargo bench --package universal-db-core
//!
//! # Run specific benchmark group
//! cargo bench --package universal-db-core -- query_builder
//!
//! # Generate HTML report and save baseline
//! cargo bench --package universal-db-core -- --save-baseline main
//!
//! # Compare with baseline
//! cargo bench --package universal-db-core -- --baseline main
//! ```
//!
//! # Performance Targets
//!
//! - Query building: < 1μs for simple queries
//! - SQL parsing: > 10,000 queries/second
//! - Result set iteration: > 1,000,000 rows/second
//! - Connection pool: < 10μs acquire/release time
//! - Type conversions: < 100ns per conversion

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use std::time::Duration;

use universal_db_core::{
    abstraction::{
        query_builder::{DeleteBuilder, InsertBuilder, SelectBuilder, SqlDialect, UpdateBuilder},
        result_set::{ColumnMetadata, ResultSet, ResultSetBuilder, Row, SqlType},
    },
    sql_parser::{parser::SqlParser, dialect::SqlDialect as ParserDialect},
    Value,
};

// ============================================================================
// Benchmark Configuration
// ============================================================================

fn criterion_config() -> Criterion {
    Criterion::default()
        .sample_size(100)
        .measurement_time(Duration::from_secs(10))
        .warm_up_time(Duration::from_secs(3))
}

// ============================================================================
// Query Builder Benchmarks
// ============================================================================

fn query_builder_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("query_builder");

    // Simple SELECT benchmark
    group.bench_function("simple_select", |b| {
        b.iter(|| {
            let (sql, params) = SelectBuilder::select(&["id", "name"])
                .from("users")
                .build()
                .unwrap();
            black_box((sql, params));
        });
    });

    // Complex SELECT benchmark
    group.bench_function("complex_select", |b| {
        b.iter(|| {
            let (sql, params) = SelectBuilder::select(&["u.id", "u.name", "p.title", "c.name"])
                .from("users")
                .join("posts", "posts.user_id = users.id")
                .left_join("comments", "comments.post_id = posts.id")
                .where_clause("u.active = $1", &[Value::Bool(true)])
                .and("u.created_at > $1", &[Value::String("2024-01-01".to_string())])
                .order_by("u.created_at", crate::abstraction::query_builder::OrderDirection::Desc)
                .limit(100)
                .offset(0)
                .build()
                .unwrap();
            black_box((sql, params));
        });
    });

    // Single-row INSERT benchmark
    group.bench_function("insert_single_row", |b| {
        b.iter(|| {
            let (sql, params) = InsertBuilder::into("users")
                .columns(&["name", "email", "age"])
                .values(&[
                    Value::String("John Doe".to_string()),
                    Value::String("john@example.com".to_string()),
                    Value::I32(30),
                ])
                .build()
                .unwrap();
            black_box((sql, params));
        });
    });

    // Multi-row INSERT benchmarks
    for row_count in [10, 100, 1000].iter() {
        group.bench_with_input(
            BenchmarkId::new("insert_multi_row", row_count),
            row_count,
            |b, &row_count| {
                b.iter(|| {
                    let mut builder = InsertBuilder::into("users")
                        .columns(&["name", "email", "age"]);

                    for i in 0..row_count {
                        builder = builder.values(&[
                            Value::String(format!("User {}", i)),
                            Value::String(format!("user{}@example.com", i)),
                            Value::I32(20 + (i % 50) as i32),
                        ]);
                    }

                    let (sql, params) = builder.build().unwrap();
                    black_box((sql, params));
                });
            },
        );
    }

    // UPDATE benchmark
    group.bench_function("update", |b| {
        b.iter(|| {
            let (sql, params) = UpdateBuilder::table("users")
                .set("name", Value::String("Jane Doe".to_string()))
                .set("email", Value::String("jane@example.com".to_string()))
                .set("updated_at", Value::String("2024-01-01".to_string()))
                .where_clause("id = $1", &[Value::I32(1)])
                .build()
                .unwrap();
            black_box((sql, params));
        });
    });

    // DELETE benchmark
    group.bench_function("delete", |b| {
        b.iter(|| {
            let (sql, params) = DeleteBuilder::from("users")
                .where_clause("id = $1", &[Value::I32(1)])
                .and("deleted_at IS NULL", &[])
                .build()
                .unwrap();
            black_box((sql, params));
        });
    });

    // Parameter binding benchmarks
    for param_count in [1, 10, 100].iter() {
        group.bench_with_input(
            BenchmarkId::new("parameter_binding", param_count),
            param_count,
            |b, &param_count| {
                b.iter(|| {
                    let mut builder = SelectBuilder::select(&["*"]).from("users");

                    for i in 0..param_count {
                        builder = builder.and(
                            &format!("col{} = $1", i),
                            &[Value::I32(i as i32)],
                        );
                    }

                    let (sql, params) = builder.build().unwrap();
                    black_box((sql, params));
                });
            },
        );
    }

    // Dialect-specific SQL generation
    for dialect in [SqlDialect::PostgreSQL, SqlDialect::MySQL, SqlDialect::SQLite].iter() {
        group.bench_with_input(
            BenchmarkId::new("dialect_generation", format!("{:?}", dialect)),
            dialect,
            |b, dialect| {
                b.iter(|| {
                    let (sql, params) = SelectBuilder::select(&["id", "name"])
                        .from("users")
                        .where_clause("id = $1", &[Value::I32(1)])
                        .limit(10)
                        .to_sql(*dialect)
                        .unwrap();
                    black_box((sql, params));
                });
            },
        );
    }

    group.finish();
}

// ============================================================================
// SQL Parser Benchmarks
// ============================================================================

fn sql_parser_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("sql_parser");

    // Simple SELECT parsing
    group.bench_function("parse_simple_select", |b| {
        let parser = SqlParser::new(ParserDialect::Generic);
        let sql = "SELECT id, name, email FROM users WHERE id = 1";

        b.iter(|| {
            let result = parser.parse(sql).unwrap();
            black_box(result);
        });
    });

    // Complex SELECT parsing
    group.bench_function("parse_complex_select", |b| {
        let parser = SqlParser::new(ParserDialect::PostgreSQL);
        let sql = r#"
            SELECT u.id, u.name, u.email, p.title, COUNT(c.id) as comment_count
            FROM users u
            INNER JOIN posts p ON p.user_id = u.id
            LEFT JOIN comments c ON c.post_id = p.id
            WHERE u.active = true
              AND u.created_at > '2024-01-01'
              AND p.published = true
            GROUP BY u.id, u.name, u.email, p.title
            HAVING COUNT(c.id) > 5
            ORDER BY u.created_at DESC, p.title ASC
            LIMIT 100 OFFSET 0
        "#;

        b.iter(|| {
            let result = parser.parse(sql).unwrap();
            black_box(result);
        });
    });

    // Parse with subquery
    group.bench_function("parse_with_subquery", |b| {
        let parser = SqlParser::new(ParserDialect::Generic);
        let sql = r#"
            SELECT id, name, email
            FROM users
            WHERE id IN (
                SELECT user_id FROM posts WHERE published = true
            )
        "#;

        b.iter(|| {
            let result = parser.parse(sql).unwrap();
            black_box(result);
        });
    });

    // Parse multiple statements
    group.bench_function("parse_multiple_statements", |b| {
        let parser = SqlParser::new(ParserDialect::Generic);
        let sql = r#"
            SELECT * FROM users;
            SELECT * FROM posts;
            SELECT * FROM comments;
        "#;

        b.iter(|| {
            let result = parser.parse(sql).unwrap();
            black_box(result);
        });
    });

    // Parse INSERT statement
    group.bench_function("parse_insert", |b| {
        let parser = SqlParser::new(ParserDialect::Generic);
        let sql = "INSERT INTO users (name, email, age) VALUES ('John', 'john@example.com', 30)";

        b.iter(|| {
            let result = parser.parse(sql).unwrap();
            black_box(result);
        });
    });

    // Parse UPDATE statement
    group.bench_function("parse_update", |b| {
        let parser = SqlParser::new(ParserDialect::Generic);
        let sql = "UPDATE users SET name = 'Jane', email = 'jane@example.com' WHERE id = 1";

        b.iter(|| {
            let result = parser.parse(sql).unwrap();
            black_box(result);
        });
    });

    // Parse DELETE statement
    group.bench_function("parse_delete", |b| {
        let parser = SqlParser::new(ParserDialect::Generic);
        let sql = "DELETE FROM users WHERE id = 1 AND deleted_at IS NULL";

        b.iter(|| {
            let result = parser.parse(sql).unwrap();
            black_box(result);
        });
    });

    // Dialect-specific parsing
    for dialect in [
        ParserDialect::PostgreSQL,
        ParserDialect::MySQL,
        ParserDialect::SQLite,
    ]
    .iter()
    {
        group.bench_with_input(
            BenchmarkId::new("parse_dialect", format!("{:?}", dialect)),
            dialect,
            |b, dialect| {
                let parser = SqlParser::new(*dialect);
                let sql = "SELECT * FROM users WHERE id = 1 ORDER BY created_at DESC LIMIT 10";

                b.iter(|| {
                    let result = parser.parse(sql).unwrap();
                    black_box(result);
                });
            },
        );
    }

    group.finish();
}

// ============================================================================
// Result Set Benchmarks
// ============================================================================

fn result_set_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("result_set");

    // Row iteration benchmarks
    for row_count in [10, 100, 1000, 10000].iter() {
        group.bench_with_input(
            BenchmarkId::new("iterate_rows", row_count),
            row_count,
            |b, &row_count| {
                let result_set = create_test_result_set(row_count);

                b.iter(|| {
                    let mut sum = 0i64;
                    for row in result_set.iter() {
                        let id: i32 = row.get("id").unwrap();
                        sum += i64::from(id);
                        black_box(sum);
                    }
                    black_box(sum);
                });
            },
        );
    }

    // Value extraction by name vs index
    group.bench_function("extract_by_name", |b| {
        let result_set = create_test_result_set(1000);

        b.iter(|| {
            let mut sum = 0i64;
            for row in result_set.iter() {
                let id: i32 = row.get("id").unwrap();
                let age: i32 = row.get("age").unwrap();
                sum += i64::from(id) + i64::from(age);
            }
            black_box(sum);
        });
    });

    group.bench_function("extract_by_index", |b| {
        let result_set = create_test_result_set(1000);

        b.iter(|| {
            let mut sum = 0i64;
            for row in result_set.iter() {
                let id: i32 = row.get_by_index(0).unwrap();
                let age: i32 = row.get_by_index(3).unwrap();
                sum += i64::from(id) + i64::from(age);
            }
            black_box(sum);
        });
    });

    // Different data type extractions
    group.bench_function("extract_integers", |b| {
        let result_set = create_test_result_set(1000);

        b.iter(|| {
            for row in result_set.iter() {
                let id: i32 = row.get("id").unwrap();
                let age: i32 = row.get("age").unwrap();
                black_box((id, age));
            }
        });
    });

    group.bench_function("extract_strings", |b| {
        let result_set = create_test_result_set(1000);

        b.iter(|| {
            for row in result_set.iter() {
                let name: String = row.get("name").unwrap();
                let email: String = row.get("email").unwrap();
                black_box((name, email));
            }
        });
    });

    group.bench_function("extract_mixed_types", |b| {
        let result_set = create_test_result_set(1000);

        b.iter(|| {
            for row in result_set.iter() {
                let id: i32 = row.get("id").unwrap();
                let name: String = row.get("name").unwrap();
                let age: i32 = row.get("age").unwrap();
                let active: bool = row.get("active").unwrap();
                let score: f64 = row.get("score").unwrap();
                black_box((id, name, age, active, score));
            }
        });
    });

    // Deserialization benchmarks
    #[derive(serde::Deserialize)]
    struct User {
        id: i32,
        name: String,
        email: String,
        age: i32,
        active: bool,
        score: f64,
    }

    group.bench_function("deserialize_to_struct", |b| {
        let result_set = create_test_result_set(1000);

        b.iter(|| {
            let users: Vec<User> = result_set.deserialize().unwrap();
            black_box(users);
        });
    });

    group.bench_function("manual_extraction", |b| {
        let result_set = create_test_result_set(1000);

        b.iter(|| {
            let mut users = Vec::new();
            for row in result_set.iter() {
                let user = User {
                    id: row.get("id").unwrap(),
                    name: row.get("name").unwrap(),
                    email: row.get("email").unwrap(),
                    age: row.get("age").unwrap(),
                    active: row.get("active").unwrap(),
                    score: row.get("score").unwrap(),
                };
                users.push(user);
            }
            black_box(users);
        });
    });

    // Optional value extraction
    group.bench_function("extract_optional_values", |b| {
        let result_set = create_test_result_set_with_nulls(1000);

        b.iter(|| {
            for row in result_set.iter() {
                let id: i32 = row.get("id").unwrap();
                let optional_age: Option<i32> = row.try_get("age").unwrap();
                black_box((id, optional_age));
            }
        });
    });

    group.finish();
}

// ============================================================================
// Type Conversion Benchmarks
// ============================================================================

fn type_conversion_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("type_conversion");

    // Rust to Value conversions
    group.bench_function("rust_to_value_i32", |b| {
        b.iter(|| {
            let value = Value::I32(black_box(42));
            black_box(value);
        });
    });

    group.bench_function("rust_to_value_i64", |b| {
        b.iter(|| {
            let value = Value::I64(black_box(42_i64));
            black_box(value);
        });
    });

    group.bench_function("rust_to_value_string", |b| {
        b.iter(|| {
            let value = Value::String(black_box("hello world".to_string()));
            black_box(value);
        });
    });

    group.bench_function("rust_to_value_bool", |b| {
        b.iter(|| {
            let value = Value::Bool(black_box(true));
            black_box(value);
        });
    });

    group.bench_function("rust_to_value_f64", |b| {
        b.iter(|| {
            let value = Value::F64(black_box(3.14159));
            black_box(value);
        });
    });

    // Value to Rust conversions
    group.bench_function("value_to_rust_i32", |b| {
        let value = Value::I32(42);

        b.iter(|| {
            let result: i32 = universal_db_core::abstraction::result_set::FromValue::from_value(black_box(&value)).unwrap();
            black_box(result);
        });
    });

    group.bench_function("value_to_rust_string", |b| {
        let value = Value::String("hello world".to_string());

        b.iter(|| {
            let result: String = universal_db_core::abstraction::result_set::FromValue::from_value(black_box(&value)).unwrap();
            black_box(result);
        });
    });

    group.bench_function("value_to_rust_bool", |b| {
        let value = Value::Bool(true);

        b.iter(|| {
            let result: bool = universal_db_core::abstraction::result_set::FromValue::from_value(black_box(&value)).unwrap();
            black_box(result);
        });
    });

    group.bench_function("value_to_rust_optional", |b| {
        let value = Value::Null;

        b.iter(|| {
            let result: Option<i32> = universal_db_core::abstraction::result_set::FromValue::from_value(black_box(&value)).unwrap();
            black_box(result);
        });
    });

    // Type conversion with error handling
    group.bench_function("value_conversion_with_error_check", |b| {
        let value = Value::I32(42);

        b.iter(|| {
            let result: Result<i32, _> = universal_db_core::abstraction::result_set::FromValue::from_value(black_box(&value));
            black_box(result);
        });
    });

    group.finish();
}

// ============================================================================
// Comparison Benchmarks
// ============================================================================

fn comparison_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("comparison");

    // Query builder vs raw SQL
    group.bench_function("query_builder", |b| {
        b.iter(|| {
            let (sql, params) = SelectBuilder::select(&["id", "name"])
                .from("users")
                .where_clause("id = $1", &[Value::I32(1)])
                .build()
                .unwrap();
            black_box((sql, params));
        });
    });

    group.bench_function("raw_sql", |b| {
        b.iter(|| {
            let sql = "SELECT \"id\", \"name\" FROM \"users\" WHERE id = $1";
            let params = vec![Value::I32(1)];
            black_box((sql, params));
        });
    });

    // Different SQL dialects
    for dialect in [SqlDialect::PostgreSQL, SqlDialect::MySQL, SqlDialect::SQLite].iter() {
        group.bench_with_input(
            BenchmarkId::new("dialect_overhead", format!("{:?}", dialect)),
            dialect,
            |b, dialect| {
                b.iter(|| {
                    let (sql, params) = SelectBuilder::select(&["id", "name"])
                        .from("users")
                        .where_clause("id = $1", &[Value::I32(1)])
                        .to_sql(*dialect)
                        .unwrap();
                    black_box((sql, params));
                });
            },
        );
    }

    group.finish();
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Create a test result set with the specified number of rows
fn create_test_result_set(row_count: usize) -> ResultSet {
    let columns = vec![
        ColumnMetadata::new("id".to_string(), SqlType::Integer, false, 0),
        ColumnMetadata::new("name".to_string(), SqlType::VarChar, false, 1),
        ColumnMetadata::new("email".to_string(), SqlType::VarChar, false, 2),
        ColumnMetadata::new("age".to_string(), SqlType::Integer, false, 3),
        ColumnMetadata::new("active".to_string(), SqlType::Boolean, false, 4),
        ColumnMetadata::new("score".to_string(), SqlType::Double, false, 5),
    ];

    let mut builder = ResultSetBuilder::new();
    builder.add_columns(columns);

    for i in 0..row_count {
        let mut row = Row::new();
        row.insert("id".to_string(), Value::I32(i as i32), 0);
        row.insert(
            "name".to_string(),
            Value::String(format!("User {}", i)),
            1,
        );
        row.insert(
            "email".to_string(),
            Value::String(format!("user{}@example.com", i)),
            2,
        );
        row.insert("age".to_string(), Value::I32(20 + (i % 50) as i32), 3);
        row.insert("active".to_string(), Value::Bool(i % 2 == 0), 4);
        row.insert("score".to_string(), Value::F64(50.0 + (i % 50) as f64), 5);

        builder.add_row(row).unwrap();
    }

    builder.rows_affected(row_count as u64);
    builder.build()
}

/// Create a test result set with NULL values
fn create_test_result_set_with_nulls(row_count: usize) -> ResultSet {
    let columns = vec![
        ColumnMetadata::new("id".to_string(), SqlType::Integer, false, 0),
        ColumnMetadata::new("name".to_string(), SqlType::VarChar, true, 1),
        ColumnMetadata::new("age".to_string(), SqlType::Integer, true, 2),
    ];

    let mut builder = ResultSetBuilder::new();
    builder.add_columns(columns);

    for i in 0..row_count {
        let mut row = Row::new();
        row.insert("id".to_string(), Value::I32(i as i32), 0);

        // Every third row has NULL name
        if i % 3 == 0 {
            row.insert("name".to_string(), Value::Null, 1);
        } else {
            row.insert(
                "name".to_string(),
                Value::String(format!("User {}", i)),
                1,
            );
        }

        // Every fifth row has NULL age
        if i % 5 == 0 {
            row.insert("age".to_string(), Value::Null, 2);
        } else {
            row.insert("age".to_string(), Value::I32(20 + (i % 50) as i32), 2);
        }

        builder.add_row(row).unwrap();
    }

    builder.rows_affected(row_count as u64);
    builder.build()
}

// ============================================================================
// Benchmark Groups
// ============================================================================

criterion_group! {
    name = benches;
    config = criterion_config();
    targets = 
        query_builder_benchmarks,
        sql_parser_benchmarks,
        result_set_benchmarks,
        type_conversion_benchmarks,
        comparison_benchmarks
}

criterion_main!(benches);