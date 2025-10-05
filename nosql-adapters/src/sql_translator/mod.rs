//! SQL Translator Module
//!
//! This module provides SQL-to-NoSQL query translation capabilities, enabling
//! SQL queries to be executed against NoSQL databases by translating them into
//! database-specific operations.
//!
//! # Architecture
//!
//! The translator uses a two-phase approach:
//! 1. **Parsing**: SQL is parsed into an AST using the `sqlparser` crate
//! 2. **Translation**: The AST is translated into database-specific operations
//!
//! # Supported Databases
//!
//! - **MongoDB**: Document-oriented operations (find, insert, update, delete, aggregate)
//! - **Redis**: Key-value operations (get, set, delete, mget, mset)
//! - **Cassandra**: CQL translation (mostly direct SQL-to-CQL mapping)
//! - **Elasticsearch**: Query DSL translation (search, index, update, delete)
//!
//! # Limitations
//!
//! Each NoSQL database has inherent limitations when translating from SQL:
//! - **JOINs**: Not supported by most NoSQL databases
//! - **Subqueries**: Limited or no support
//! - **Transactions**: Vary by database (MongoDB supports, Redis limited, Elasticsearch none)
//! - **Complex aggregations**: May require database-specific features
//!
//! # Examples
//!
//! ```rust
//! use nosql_adapters::sql_translator::{create_translator, parse_sql};
//! use universal_db_core::DatabaseType;
//!
//! # fn example() -> nosql_adapters::error::Result<()> {
//! // Parse SQL
//! let sql = "SELECT * FROM users WHERE age > 18";
//! let statement = parse_sql(sql)?;
//!
//! // Create translator for MongoDB
//! let translator = create_translator(DatabaseType::MongoDB);
//! let translated = translator.translate(sql)?;
//!
//! // Use translated query with MongoDB adapter
//! # Ok(())
//! # }
//! ```

use crate::error::{NoSqlError, Result};
use serde::{Deserialize, Serialize};
use sqlparser::ast::{Expr, Ident, ObjectName, Select, SelectItem, SetExpr, Statement, TableFactor, TableWithJoins};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;
use universal_db_core::{DatabaseType, Value};

// Submodule declarations
pub mod parser;

#[cfg(feature = "mongodb")]
pub mod mongodb_translator;

#[cfg(feature = "redis")]
pub mod redis_translator;

#[cfg(feature = "cassandra")]
pub mod cassandra_translator;

#[cfg(feature = "elasticsearch")]
pub mod elasticsearch_translator;

// ============================================================================
// Core Types
// ============================================================================

/// Translated query result containing database-specific operations
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TranslatedQuery {
    /// MongoDB operation
    #[cfg(feature = "mongodb")]
    MongoDB {
        /// Collection name
        collection: String,
        /// MongoDB operation to perform
        operation: MongoOperation,
    },

    /// Redis commands
    #[cfg(feature = "redis")]
    Redis {
        /// List of Redis commands to execute
        commands: Vec<RedisCommand>,
    },

    /// Cassandra CQL query
    #[cfg(feature = "cassandra")]
    Cassandra {
        /// CQL query string
        cql: String,
        /// Query parameters
        params: Vec<Value>,
    },

    /// Elasticsearch query
    #[cfg(feature = "elasticsearch")]
    Elasticsearch {
        /// Index name
        index: String,
        /// Query DSL as JSON
        query: serde_json::Value,
    },

    /// Unsupported operation
    Unsupported {
        /// Reason why the operation is not supported
        reason: String,
    },
}

/// MongoDB operation types
#[cfg(feature = "mongodb")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MongoOperation {
    /// Find documents
    Find {
        /// Filter document
        filter: serde_json::Value,
        /// Query options (projection, sort, limit, skip)
        options: FindOptions,
    },

    /// Insert single document
    InsertOne {
        /// Document to insert
        document: serde_json::Value,
    },

    /// Insert multiple documents
    InsertMany {
        /// Documents to insert
        documents: Vec<serde_json::Value>,
    },

    /// Update documents
    UpdateMany {
        /// Filter to match documents
        filter: serde_json::Value,
        /// Update operations
        update: serde_json::Value,
    },

    /// Update single document
    UpdateOne {
        /// Filter to match document
        filter: serde_json::Value,
        /// Update operations
        update: serde_json::Value,
    },

    /// Delete documents
    DeleteMany {
        /// Filter to match documents
        filter: serde_json::Value,
    },

    /// Delete single document
    DeleteOne {
        /// Filter to match document
        filter: serde_json::Value,
    },

    /// Aggregation pipeline
    Aggregate {
        /// Pipeline stages
        pipeline: Vec<serde_json::Value>,
    },
}

/// MongoDB find options
#[cfg(feature = "mongodb")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindOptions {
    /// Projection (fields to include/exclude)
    pub projection: Option<serde_json::Value>,
    /// Sort specification
    pub sort: Option<serde_json::Value>,
    /// Limit number of results
    pub limit: Option<i64>,
    /// Skip number of results
    pub skip: Option<u64>,
}

/// Redis command types
#[cfg(feature = "redis")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RedisCommand {
    /// GET key
    Get { key: String },

    /// MGET key1 key2 ...
    MGet { keys: Vec<String> },

    /// SET key value [EX seconds]
    Set {
        key: String,
        value: Vec<u8>,
        ttl: Option<u64>,
    },

    /// MSET key1 value1 key2 value2 ...
    MSet { pairs: Vec<(String, Vec<u8>)> },

    /// DEL key1 key2 ...
    Del { keys: Vec<String> },

    /// KEYS pattern
    Keys { pattern: String },

    /// LRANGE key start stop
    LRange {
        key: String,
        start: i64,
        stop: i64,
    },

    /// SMEMBERS key
    SMembers { key: String },

    /// HGETALL key
    HGetAll { key: String },
}

// ============================================================================
// SQL Translator Trait
// ============================================================================

/// SQL translator trait for converting SQL to NoSQL operations
pub trait SqlTranslator: Send + Sync {
    /// Translate SQL query to database-specific operations
    ///
    /// # Arguments
    ///
    /// * `sql` - SQL query string to translate
    ///
    /// # Returns
    ///
    /// Translated query or error if translation fails
    ///
    /// # Errors
    ///
    /// Returns `NoSqlError::TranslationError` if:
    /// - SQL syntax is invalid
    /// - SQL features are not supported by the target database
    /// - Translation logic encounters an error
    fn translate(&self, sql: &str) -> Result<TranslatedQuery>;
}

// ============================================================================
// Factory Function
// ============================================================================

/// Create a SQL translator for the specified database type
///
/// # Arguments
///
/// * `db_type` - Target database type
///
/// # Returns
///
/// A boxed translator instance for the specified database
///
/// # Panics
///
/// Panics if the database type is not a NoSQL database or if the
/// corresponding feature is not enabled.
///
/// # Examples
///
/// ```rust
/// use nosql_adapters::sql_translator::create_translator;
/// use universal_db_core::DatabaseType;
///
/// let translator = create_translator(DatabaseType::MongoDB);
/// ```
pub fn create_translator(db_type: DatabaseType) -> Box<dyn SqlTranslator> {
    match db_type {
        #[cfg(feature = "mongodb")]
        DatabaseType::MongoDB => Box::new(mongodb_translator::MongoTranslator::new()),

        #[cfg(feature = "redis")]
        DatabaseType::Redis => Box::new(redis_translator::RedisTranslator::new()),

        #[cfg(feature = "cassandra")]
        DatabaseType::Cassandra => Box::new(cassandra_translator::CassandraTranslator::new()),

        #[cfg(feature = "elasticsearch")]
        DatabaseType::ElasticSearch => {
            Box::new(elasticsearch_translator::ElasticsearchTranslator::new())
        }

        _ => panic!(
            "Unsupported database type for NoSQL translation: {:?}",
            db_type
        ),
    }
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Parse SQL string into an AST statement
///
/// # Arguments
///
/// * `sql` - SQL query string
///
/// # Returns
///
/// Parsed SQL statement or error
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if SQL parsing fails
///
/// # Examples
///
/// ```rust
/// use nosql_adapters::sql_translator::parse_sql;
///
/// # fn example() -> nosql_adapters::error::Result<()> {
/// let statement = parse_sql("SELECT * FROM users")?;
/// # Ok(())
/// # }
/// ```
pub fn parse_sql(sql: &str) -> Result<Statement> {
    let dialect = GenericDialect {};
    let mut statements = Parser::parse_sql(&dialect, sql).map_err(|e| {
        NoSqlError::TranslationError(format!("Failed to parse SQL: {}", e))
    })?;

    if statements.is_empty() {
        return Err(NoSqlError::TranslationError(
            "No SQL statement found".to_string(),
        ));
    }

    if statements.len() > 1 {
        return Err(NoSqlError::TranslationError(
            "Multiple statements not supported in single translation".to_string(),
        ));
    }

    Ok(statements.remove(0))
}

/// Extract table name from a SQL statement
///
/// # Arguments
///
/// * `statement` - Parsed SQL statement
///
/// # Returns
///
/// Table name or error if not found
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if:
/// - Statement type doesn't have a table reference
/// - Multiple tables are referenced (JOINs)
/// - Table name cannot be extracted
///
/// # Examples
///
/// ```rust
/// use nosql_adapters::sql_translator::{parse_sql, extract_table_name};
///
/// # fn example() -> nosql_adapters::error::Result<()> {
/// let statement = parse_sql("SELECT * FROM users")?;
/// let table = extract_table_name(&statement)?;
/// assert_eq!(table, "users");
/// # Ok(())
/// # }
/// ```
pub fn extract_table_name(statement: &Statement) -> Result<String> {
    match statement {
        Statement::Query(query) => {
            if let SetExpr::Select(select) = &*query.body {
                extract_table_from_select(select)
            } else {
                Err(NoSqlError::TranslationError(
                    "Unsupported query type".to_string(),
                ))
            }
        }
        Statement::Insert { table_name, .. } => Ok(object_name_to_string(table_name)),
        Statement::Update { table, .. } => {
            if let TableFactor::Table { name, .. } = &table.relation {
                Ok(object_name_to_string(name))
            } else {
                Err(NoSqlError::TranslationError(
                    "Complex table references not supported".to_string(),
                ))
            }
        }
        Statement::Delete { tables, from, .. } => {
            if !tables.is_empty() {
                Ok(object_name_to_string(&tables[0]))
            } else if !from.is_empty() {
                extract_table_from_table_with_joins(&from[0])
            } else {
                Err(NoSqlError::TranslationError(
                    "No table found in DELETE statement".to_string(),
                ))
            }
        }
        _ => Err(NoSqlError::TranslationError(format!(
            "Cannot extract table name from statement type: {:?}",
            statement
        ))),
    }
}

/// Extract WHERE clause from a SQL statement
///
/// # Arguments
///
/// * `statement` - Parsed SQL statement
///
/// # Returns
///
/// Optional WHERE expression or error
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if statement type doesn't support WHERE
///
/// # Examples
///
/// ```rust
/// use nosql_adapters::sql_translator::{parse_sql, extract_where_clause};
///
/// # fn example() -> nosql_adapters::error::Result<()> {
/// let statement = parse_sql("SELECT * FROM users WHERE age > 18")?;
/// let where_clause = extract_where_clause(&statement)?;
/// assert!(where_clause.is_some());
/// # Ok(())
/// # }
/// ```
pub fn extract_where_clause(statement: &Statement) -> Result<Option<Expr>> {
    match statement {
        Statement::Query(query) => {
            if let SetExpr::Select(select) = &*query.body {
                Ok(select.selection.clone())
            } else {
                Ok(None)
            }
        }
        Statement::Update { selection, .. } => Ok(selection.clone()),
        Statement::Delete { selection, .. } => Ok(selection.clone()),
        _ => Err(NoSqlError::TranslationError(format!(
            "Statement type does not support WHERE clause: {:?}",
            statement
        ))),
    }
}

/// Extract column names from a SELECT statement
///
/// # Arguments
///
/// * `statement` - Parsed SQL statement
///
/// # Returns
///
/// Vector of column names or error
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if:
/// - Statement is not a SELECT
/// - Column extraction fails
///
/// # Examples
///
/// ```rust
/// use nosql_adapters::sql_translator::{parse_sql, extract_columns};
///
/// # fn example() -> nosql_adapters::error::Result<()> {
/// let statement = parse_sql("SELECT id, name FROM users")?;
/// let columns = extract_columns(&statement)?;
/// assert_eq!(columns, vec!["id", "name"]);
/// # Ok(())
/// # }
/// ```
pub fn extract_columns(statement: &Statement) -> Result<Vec<String>> {
    match statement {
        Statement::Query(query) => {
            if let SetExpr::Select(select) = &*query.body {
                let mut columns = Vec::new();

                for item in &select.projection {
                    match item {
                        SelectItem::UnnamedExpr(expr) => {
                            columns.push(expr_to_string(expr));
                        }
                        SelectItem::ExprWithAlias { expr, alias } => {
                            columns.push(alias.value.clone());
                        }
                        SelectItem::QualifiedWildcard(obj_name, _) => {
                            columns.push(format!("{}.*", object_name_to_string(obj_name)));
                        }
                        SelectItem::Wildcard(_) => {
                            columns.push("*".to_string());
                        }
                    }
                }

                Ok(columns)
            } else {
                Err(NoSqlError::TranslationError(
                    "Not a SELECT statement".to_string(),
                ))
            }
        }
        _ => Err(NoSqlError::TranslationError(
            "Statement is not a SELECT query".to_string(),
        )),
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Extract table name from a SELECT statement
fn extract_table_from_select(select: &Select) -> Result<String> {
    if select.from.is_empty() {
        return Err(NoSqlError::TranslationError(
            "No FROM clause found".to_string(),
        ));
    }

    if select.from.len() > 1 {
        return Err(NoSqlError::UnsupportedOperation(
            "Multiple tables in FROM clause not supported (no JOINs)".to_string(),
        ));
    }

    extract_table_from_table_with_joins(&select.from[0])
}

/// Extract table name from TableWithJoins
fn extract_table_from_table_with_joins(table_with_joins: &TableWithJoins) -> Result<String> {
    if !table_with_joins.joins.is_empty() {
        return Err(NoSqlError::UnsupportedOperation(
            "JOINs are not supported in NoSQL translation".to_string(),
        ));
    }

    match &table_with_joins.relation {
        TableFactor::Table { name, .. } => Ok(object_name_to_string(name)),
        TableFactor::Derived { .. } => Err(NoSqlError::UnsupportedOperation(
            "Subqueries are not supported".to_string(),
        )),
        TableFactor::TableFunction { .. } => Err(NoSqlError::UnsupportedOperation(
            "Table functions are not supported".to_string(),
        )),
        TableFactor::UNNEST { .. } => Err(NoSqlError::UnsupportedOperation(
            "UNNEST is not supported".to_string(),
        )),
        TableFactor::NestedJoin { .. } => Err(NoSqlError::UnsupportedOperation(
            "Nested JOINs are not supported".to_string(),
        )),
        _ => Err(NoSqlError::TranslationError(
            "Unsupported table factor type".to_string(),
        )),
    }
}

/// Convert ObjectName to string
fn object_name_to_string(name: &ObjectName) -> String {
    name.0
        .iter()
        .map(|ident| ident.value.clone())
        .collect::<Vec<_>>()
        .join(".")
}

/// Convert Expr to string representation
fn expr_to_string(expr: &Expr) -> String {
    match expr {
        Expr::Identifier(ident) => ident.value.clone(),
        Expr::CompoundIdentifier(idents) => idents
            .iter()
            .map(|i| i.value.clone())
            .collect::<Vec<_>>()
            .join("."),
        _ => format!("{}", expr),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sql_select() {
        let result = parse_sql("SELECT * FROM users");
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_sql_invalid() {
        let result = parse_sql("SELECT FROM");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_table_name_select() {
        let statement = parse_sql("SELECT * FROM users").unwrap();
        let table = extract_table_name(&statement).unwrap();
        assert_eq!(table, "users");
    }

    #[test]
    fn test_extract_table_name_insert() {
        let statement = parse_sql("INSERT INTO users (name) VALUES ('Alice')").unwrap();
        let table = extract_table_name(&statement).unwrap();
        assert_eq!(table, "users");
    }

    #[test]
    fn test_extract_where_clause() {
        let statement = parse_sql("SELECT * FROM users WHERE age > 18").unwrap();
        let where_clause = extract_where_clause(&statement).unwrap();
        assert!(where_clause.is_some());
    }

    #[test]
    fn test_extract_columns() {
        let statement = parse_sql("SELECT id, name FROM users").unwrap();
        let columns = extract_columns(&statement).unwrap();
        assert_eq!(columns, vec!["id", "name"]);
    }

    #[test]
    fn test_extract_columns_wildcard() {
        let statement = parse_sql("SELECT * FROM users").unwrap();
        let columns = extract_columns(&statement).unwrap();
        assert_eq!(columns, vec!["*"]);
    }

    #[test]
    fn test_join_not_supported() {
        let statement = parse_sql("SELECT * FROM users JOIN orders ON users.id = orders.user_id").unwrap();
        let result = extract_table_name(&statement);
        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("JOIN"));
        }
    }

    #[test]
    fn test_multiple_statements_not_supported() {
        let result = parse_sql("SELECT * FROM users; SELECT * FROM orders;");
        assert!(result.is_err());
    }

    #[test]
    fn test_object_name_to_string() {
        let name = ObjectName(vec![
            Ident::new("schema"),
            Ident::new("table"),
        ]);
        assert_eq!(object_name_to_string(&name), "schema.table");
    }

    #[test]
    fn test_expr_to_string_identifier() {
        let expr = Expr::Identifier(Ident::new("column"));
        assert_eq!(expr_to_string(&expr), "column");
    }

    #[test]
    fn test_expr_to_string_compound() {
        let expr = Expr::CompoundIdentifier(vec![
            Ident::new("table"),
            Ident::new("column"),
        ]);
        assert_eq!(expr_to_string(&expr), "table.column");
    }
}