//! Cassandra SQL-to-CQL Translator
//!
//! This module provides translation from SQL to Cassandra Query Language (CQL).
//! Since CQL is SQL-like, most translations are straightforward, but Cassandra
//! has specific restrictions that must be validated:
//!
//! # Cassandra Restrictions
//!
//! - **WHERE clauses**: Must include partition key, limited operators on clustering columns
//! - **No JOINs**: Cassandra is designed for denormalized data
//! - **ORDER BY**: Only on clustering columns in their defined order
//! - **No subqueries**: Not supported in CQL
//! - **No GROUP BY**: Use materialized views instead
//! - **Partition key required**: Most queries require partition key for performance
//!
//! # CQL Features
//!
//! - **TTL (Time To Live)**: Automatic expiration of data
//! - **Timestamps**: Track when data was written
//! - **Lightweight Transactions**: IF NOT EXISTS, IF conditions
//! - **Collections**: Lists, sets, maps
//! - **User-defined types**: Custom composite types
//!
//! # Examples
//!
//! ```rust
//! use nosql_adapters::sql_translator::cassandra_translator::CassandraTranslator;
//! use nosql_adapters::sql_translator::SqlTranslator;
//!
//! # fn example() -> nosql_adapters::error::Result<()> {
//! let translator = CassandraTranslator::new();
//!
//! // Simple SELECT
//! let result = translator.translate("SELECT * FROM users WHERE id = 'user123'")?;
//!
//! // INSERT with TTL
//! let result = translator.translate(
//!     "INSERT INTO sessions (id, data) VALUES ('sess123', 'data')"
//! )?;
//! # Ok(())
//! # }
//! ```

use crate::error::{NoSqlError, Result};
use crate::sql_translator::parser::{
    parse_delete, parse_insert, parse_select, parse_update, DeleteQuery, FilterExpression,
    InsertQuery, SelectQuery, SortDirection, SortField, UpdateQuery,
};
use crate::sql_translator::{parse_sql, SqlTranslator, TranslatedQuery};
use sqlparser::ast::{Statement, Value as SqlValue};
use std::collections::HashMap;
use universal_db_core::Value;

/// Cassandra SQL-to-CQL translator
///
/// Translates SQL queries to Cassandra Query Language (CQL). Since CQL is SQL-like,
/// most translations are straightforward, but Cassandra-specific restrictions are
/// validated and enforced.
#[derive(Debug, Clone)]
pub struct CassandraTranslator {
    /// Whether to add ALLOW FILTERING automatically (not recommended for production)
    allow_filtering: bool,
}

impl CassandraTranslator {
    /// Create a new Cassandra translator
    ///
    /// # Examples
    ///
    /// ```rust
    /// use nosql_adapters::sql_translator::cassandra_translator::CassandraTranslator;
    ///
    /// let translator = CassandraTranslator::new();
    /// ```
    pub fn new() -> Self {
        Self {
            allow_filtering: false,
        }
    }

    /// Create a new Cassandra translator with ALLOW FILTERING enabled
    ///
    /// **Warning**: ALLOW FILTERING can cause full table scans and should be avoided
    /// in production. Use only for development or when you know the data size is small.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use nosql_adapters::sql_translator::cassandra_translator::CassandraTranslator;
    ///
    /// let translator = CassandraTranslator::with_allow_filtering();
    /// ```
    pub fn with_allow_filtering() -> Self {
        Self {
            allow_filtering: true,
        }
    }

    /// Translate SELECT query to CQL
    fn translate_select(&self, query: &SelectQuery) -> Result<(String, Vec<Value>)> {
        let mut cql = String::from("SELECT ");

        // Add columns
        if query.columns.is_empty() {
            cql.push('*');
        } else {
            cql.push_str(&query.columns.join(", "));
        }

        // Add FROM clause
        cql.push_str(&format!(" FROM {}", query.table));

        // Add WHERE clause
        let mut params = Vec::new();
        if let Some(ref filter) = query.filter {
            cql.push_str(" WHERE ");
            let (where_clause, where_params) = self.build_where_clause(filter)?;
            cql.push_str(&where_clause);
            params.extend(where_params);

            // Validate WHERE clause for Cassandra restrictions
            self.validate_where_clause(filter)?;
        } else if !self.allow_filtering {
            // Warn about full table scan
            tracing::warn!(
                "SELECT without WHERE clause will perform full table scan on table '{}'",
                query.table
            );
        }

        // Add ORDER BY clause
        if !query.order_by.is_empty() {
            cql.push_str(" ORDER BY ");
            let order_parts: Vec<String> = query
                .order_by
                .iter()
                .map(|sort| {
                    let direction = match sort.direction {
                        SortDirection::Ascending => "ASC",
                        SortDirection::Descending => "DESC",
                    };
                    format!("{} {}", sort.column, direction)
                })
                .collect();
            cql.push_str(&order_parts.join(", "));

            // Validate ORDER BY is on clustering columns
            // Note: Without schema information, we can't fully validate this
            // The database will return an error if ORDER BY is invalid
        }

        // Add LIMIT clause
        if let Some(limit) = query.limit {
            cql.push_str(&format!(" LIMIT {}", limit));
        }

        // Add ALLOW FILTERING if enabled and no partition key in WHERE
        if self.allow_filtering && query.filter.is_some() {
            cql.push_str(" ALLOW FILTERING");
        }

        Ok((cql, params))
    }

    /// Translate INSERT query to CQL
    fn translate_insert(&self, query: &InsertQuery) -> Result<(String, Vec<Value>)> {
        if query.rows.is_empty() {
            return Err(NoSqlError::TranslationError(
                "INSERT must have at least one row".to_string(),
            ));
        }

        // Cassandra doesn't support multi-row INSERT in a single statement
        // We'll translate the first row and note that multiple rows need multiple statements
        if query.rows.len() > 1 {
            tracing::warn!(
                "Cassandra doesn't support multi-row INSERT. Only the first row will be translated. \
                 Execute multiple INSERT statements for multiple rows."
            );
        }

        let mut cql = format!("INSERT INTO {}", query.table);

        // Add column names
        if !query.columns.is_empty() {
            cql.push_str(&format!(" ({})", query.columns.join(", ")));
        }

        // Add VALUES
        cql.push_str(" VALUES (");
        let placeholders: Vec<String> = (0..query.rows[0].len()).map(|_| "?".to_string()).collect();
        cql.push_str(&placeholders.join(", "));
        cql.push(')');

        // Convert SQL values to core Values
        let params: Vec<Value> = query.rows[0]
            .iter()
            .map(|sql_val| convert_sql_value_to_core_value(sql_val))
            .collect();

        // Note: TTL and TIMESTAMP can be added via USING clause
        // Example: INSERT INTO table (col1, col2) VALUES (?, ?) USING TTL 3600
        // This would need to be specified in the original SQL or added separately

        Ok((cql, params))
    }

    /// Translate UPDATE query to CQL
    fn translate_update(&self, query: &UpdateQuery) -> Result<(String, Vec<Value>)> {
        let mut cql = format!("UPDATE {}", query.table);
        let mut params = Vec::new();

        // Add SET clause
        cql.push_str(" SET ");
        let mut set_parts = Vec::new();
        for (column, value) in &query.updates {
            set_parts.push(format!("{} = ?", column));
            params.push(convert_sql_value_to_core_value(value));
        }
        cql.push_str(&set_parts.join(", "));

        // Add WHERE clause
        if let Some(ref filter) = query.filter {
            cql.push_str(" WHERE ");
            let (where_clause, where_params) = self.build_where_clause(filter)?;
            cql.push_str(&where_clause);
            params.extend(where_params);

            // Validate WHERE clause includes partition key
            self.validate_where_clause_for_update(filter)?;
        } else {
            return Err(NoSqlError::TranslationError(
                "UPDATE without WHERE clause is not allowed in Cassandra. \
                 WHERE clause must include the partition key."
                    .to_string(),
            ));
        }

        // Note: TTL and TIMESTAMP can be added via USING clause
        // Example: UPDATE table USING TTL 3600 SET col1 = ? WHERE id = ?

        Ok((cql, params))
    }

    /// Translate DELETE query to CQL
    fn translate_delete(&self, query: &DeleteQuery) -> Result<(String, Vec<Value>)> {
        let mut cql = format!("DELETE FROM {}", query.table);
        let mut params = Vec::new();

        // Add WHERE clause
        if let Some(ref filter) = query.filter {
            cql.push_str(" WHERE ");
            let (where_clause, where_params) = self.build_where_clause(filter)?;
            cql.push_str(&where_clause);
            params.extend(where_params);

            // Validate WHERE clause includes partition key
            self.validate_where_clause_for_delete(filter)?;
        } else {
            return Err(NoSqlError::TranslationError(
                "DELETE without WHERE clause is not allowed in Cassandra. \
                 WHERE clause must include the partition key. \
                 Use TRUNCATE to delete all rows."
                    .to_string(),
            ));
        }

        Ok((cql, params))
    }

    /// Build WHERE clause from filter expression
    fn build_where_clause(&self, filter: &FilterExpression) -> Result<(String, Vec<Value>)> {
        let mut params = Vec::new();

        let clause = match filter {
            FilterExpression::Eq(column, value) => {
                params.push(convert_sql_value_to_core_value(value));
                format!("{} = ?", column)
            }
            FilterExpression::Ne(column, value) => {
                params.push(convert_sql_value_to_core_value(value));
                format!("{} != ?", column)
            }
            FilterExpression::Gt(column, value) => {
                params.push(convert_sql_value_to_core_value(value));
                format!("{} > ?", column)
            }
            FilterExpression::Gte(column, value) => {
                params.push(convert_sql_value_to_core_value(value));
                format!("{} >= ?", column)
            }
            FilterExpression::Lt(column, value) => {
                params.push(convert_sql_value_to_core_value(value));
                format!("{} < ?", column)
            }
            FilterExpression::Lte(column, value) => {
                params.push(convert_sql_value_to_core_value(value));
                format!("{} <= ?", column)
            }
            FilterExpression::In(column, values) => {
                let placeholders: Vec<String> = values
                    .iter()
                    .map(|v| {
                        params.push(convert_sql_value_to_core_value(v));
                        "?".to_string()
                    })
                    .collect();
                format!("{} IN ({})", column, placeholders.join(", "))
            }
            FilterExpression::Like(column, pattern) => {
                // CQL doesn't support LIKE, but supports CONTAINS for collections
                // For string matching, we'd need to use a different approach
                return Err(NoSqlError::UnsupportedOperation(
                    "LIKE operator is not supported in Cassandra. \
                     Consider using SASI indexes or Elasticsearch for text search."
                        .to_string(),
                ));
            }
            FilterExpression::NotLike(column, pattern) => {
                return Err(NoSqlError::UnsupportedOperation(
                    "NOT LIKE operator is not supported in Cassandra."
                        .to_string(),
                ));
            }
            FilterExpression::IsNull(column) => {
                // CQL doesn't have IS NULL, but you can check for null in application
                return Err(NoSqlError::UnsupportedOperation(
                    "IS NULL is not supported in Cassandra WHERE clauses. \
                     Null checks must be done in application code."
                        .to_string(),
                ));
            }
            FilterExpression::IsNotNull(column) => {
                return Err(NoSqlError::UnsupportedOperation(
                    "IS NOT NULL is not supported in Cassandra WHERE clauses."
                        .to_string(),
                ));
            }
            FilterExpression::And(left, right) => {
                let (left_clause, left_params) = self.build_where_clause(left)?;
                let (right_clause, right_params) = self.build_where_clause(right)?;
                params.extend(left_params);
                params.extend(right_params);
                format!("{} AND {}", left_clause, right_clause)
            }
            FilterExpression::Or(left, right) => {
                // CQL has limited OR support - only in certain contexts
                return Err(NoSqlError::UnsupportedOperation(
                    "OR operator has limited support in Cassandra. \
                     Consider restructuring your query or using IN clause."
                        .to_string(),
                ));
            }
            FilterExpression::Not(inner) => {
                return Err(NoSqlError::UnsupportedOperation(
                    "NOT operator is not supported in Cassandra WHERE clauses."
                        .to_string(),
                ));
            }
        };

        Ok((clause, params))
    }

    /// Validate WHERE clause for Cassandra restrictions
    ///
    /// Note: Without schema information, we can only perform basic validation.
    /// The database will return errors for invalid queries.
    fn validate_where_clause(&self, filter: &FilterExpression) -> Result<()> {
        // Check for unsupported operators
        match filter {
            FilterExpression::Like(_, _) | FilterExpression::NotLike(_, _) => {
                return Err(NoSqlError::UnsupportedOperation(
                    "LIKE/NOT LIKE operators are not supported in Cassandra".to_string(),
                ));
            }
            FilterExpression::IsNull(_) | FilterExpression::IsNotNull(_) => {
                return Err(NoSqlError::UnsupportedOperation(
                    "IS NULL/IS NOT NULL are not supported in Cassandra WHERE clauses"
                        .to_string(),
                ));
            }
            FilterExpression::Or(_, _) => {
                return Err(NoSqlError::UnsupportedOperation(
                    "OR operator has limited support in Cassandra".to_string(),
                ));
            }
            FilterExpression::Not(_) => {
                return Err(NoSqlError::UnsupportedOperation(
                    "NOT operator is not supported in Cassandra WHERE clauses".to_string(),
                ));
            }
            FilterExpression::And(left, right) => {
                // Recursively validate both sides
                self.validate_where_clause(left)?;
                self.validate_where_clause(right)?;
            }
            _ => {}
        }

        Ok(())
    }

    /// Validate WHERE clause for UPDATE (must include partition key)
    fn validate_where_clause_for_update(&self, filter: &FilterExpression) -> Result<()> {
        self.validate_where_clause(filter)?;

        // Note: We can't validate partition key presence without schema information
        // The database will return an error if partition key is missing
        tracing::debug!(
            "UPDATE WHERE clause validation passed. \
             Ensure partition key is included for optimal performance."
        );

        Ok(())
    }

    /// Validate WHERE clause for DELETE (must include partition key)
    fn validate_where_clause_for_delete(&self, filter: &FilterExpression) -> Result<()> {
        self.validate_where_clause(filter)?;

        // Note: We can't validate partition key presence without schema information
        // The database will return an error if partition key is missing
        tracing::debug!(
            "DELETE WHERE clause validation passed. \
             Ensure partition key is included for optimal performance."
        );

        Ok(())
    }
}

impl Default for CassandraTranslator {
    fn default() -> Self {
        Self::new()
    }
}

impl SqlTranslator for CassandraTranslator {
    fn translate(&self, sql: &str) -> Result<TranslatedQuery> {
        // Parse SQL
        let statement = parse_sql(sql)?;

        // Translate based on statement type
        let (cql, params) = match statement {
            Statement::Query(query) => {
                let select_query = parse_select(&query)?;
                self.translate_select(&select_query)?
            }
            Statement::Insert(insert) => {
                let insert_query = parse_insert(&insert)?;
                self.translate_insert(&insert_query)?
            }
            Statement::Update(update) => {
                let update_query = parse_update(&update)?;
                self.translate_update(&update_query)?
            }
            Statement::Delete(delete) => {
                let delete_query = parse_delete(&delete)?;
                self.translate_delete(&delete_query)?
            }
            Statement::CreateTable { .. } => {
                return Err(NoSqlError::UnsupportedOperation(
                    "CREATE TABLE translation is not supported. \
                     Use native CQL for schema creation."
                        .to_string(),
                ));
            }
            Statement::AlterTable { .. } => {
                return Err(NoSqlError::UnsupportedOperation(
                    "ALTER TABLE translation is not supported. \
                     Use native CQL for schema modifications."
                        .to_string(),
                ));
            }
            Statement::Drop { .. } => {
                return Err(NoSqlError::UnsupportedOperation(
                    "DROP translation is not supported. \
                     Use native CQL for schema deletion."
                        .to_string(),
                ));
            }
            _ => {
                return Err(NoSqlError::UnsupportedOperation(format!(
                    "Statement type not supported for Cassandra translation: {:?}",
                    statement
                )));
            }
        };

        Ok(TranslatedQuery::Cassandra { cql, params })
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Convert SQL value to core Value type
fn convert_sql_value_to_core_value(sql_value: &SqlValue) -> Value {
    match sql_value {
        SqlValue::Number(n, _) => {
            // Try to parse as i64 first, then f64
            if let Ok(i) = n.parse::<i64>() {
                Value::Integer(i)
            } else if let Ok(f) = n.parse::<f64>() {
                Value::Float(f)
            } else {
                Value::Text(n.clone())
            }
        }
        SqlValue::SingleQuotedString(s) | SqlValue::DoubleQuotedString(s) => Value::Text(s.clone()),
        SqlValue::Boolean(b) => Value::Boolean(*b),
        SqlValue::Null => Value::Null,
        SqlValue::Placeholder(_) => {
            // Placeholders should be handled separately
            Value::Null
        }
        _ => {
            // For other types, convert to string representation
            Value::Text(format!("{:?}", sql_value))
        }
    }
}

/// Convert core Value to CQL parameter representation
///
/// This is used when binding parameters to prepared statements.
pub fn convert_value_to_cql_param(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Boolean(b) => b.to_string(),
        Value::Integer(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Text(s) => format!("'{}'", s.replace('\'', "''")), // Escape single quotes
        Value::Bytes(b) => format!("0x{}", hex::encode(b)),
        Value::Timestamp(ts) => format!("'{}'", ts.to_rfc3339()),
        Value::Json(j) => format!("'{}'", j.to_string().replace('\'', "''")),
        Value::Uuid(u) => u.to_string(),
        Value::Array(_) => {
            // CQL collections need special handling
            "[...]".to_string()
        }
        Value::Map(_) => {
            // CQL maps need special handling
            "{...}".to_string()
        }
    }
}

/// Validate CQL query string for common issues
///
/// This performs basic validation before sending to the database.
pub fn validate_cql_query(cql: &str) -> Result<()> {
    let cql_upper = cql.to_uppercase();

    // Check for unsupported features
    if cql_upper.contains("JOIN") {
        return Err(NoSqlError::UnsupportedOperation(
            "JOINs are not supported in Cassandra".to_string(),
        ));
    }

    if cql_upper.contains("GROUP BY") {
        return Err(NoSqlError::UnsupportedOperation(
            "GROUP BY is not supported in Cassandra. Use materialized views instead.".to_string(),
        ));
    }

    if cql_upper.contains("HAVING") {
        return Err(NoSqlError::UnsupportedOperation(
            "HAVING clause is not supported in Cassandra".to_string(),
        ));
    }

    if cql_upper.contains("UNION") || cql_upper.contains("INTERSECT") || cql_upper.contains("EXCEPT")
    {
        return Err(NoSqlError::UnsupportedOperation(
            "Set operations (UNION, INTERSECT, EXCEPT) are not supported in Cassandra"
                .to_string(),
        ));
    }

    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_translate_simple_select() {
        let translator = CassandraTranslator::new();
        let result = translator.translate("SELECT * FROM users WHERE id = 'user123'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, params }) = result {
            assert!(cql.contains("SELECT * FROM users"));
            assert!(cql.contains("WHERE id = ?"));
            assert_eq!(params.len(), 1);
        }
    }

    #[test]
    fn test_translate_select_with_columns() {
        let translator = CassandraTranslator::new();
        let result = translator.translate("SELECT id, name, email FROM users WHERE id = 'user123'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, .. }) = result {
            assert!(cql.contains("SELECT id, name, email FROM users"));
        }
    }

    #[test]
    fn test_translate_select_with_order_by() {
        let translator = CassandraTranslator::new();
        let result =
            translator.translate("SELECT * FROM users WHERE id = 'user123' ORDER BY created_at DESC");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, .. }) = result {
            assert!(cql.contains("ORDER BY created_at DESC"));
        }
    }

    #[test]
    fn test_translate_select_with_limit() {
        let translator = CassandraTranslator::new();
        let result = translator.translate("SELECT * FROM users WHERE id = 'user123' LIMIT 10");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, .. }) = result {
            assert!(cql.contains("LIMIT 10"));
        }
    }

    #[test]
    fn test_translate_insert() {
        let translator = CassandraTranslator::new();
        let result =
            translator.translate("INSERT INTO users (id, name, email) VALUES ('user123', 'Alice', 'alice@example.com')");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, params }) = result {
            assert!(cql.contains("INSERT INTO users"));
            assert!(cql.contains("(id, name, email)"));
            assert!(cql.contains("VALUES (?, ?, ?)"));
            assert_eq!(params.len(), 3);
        }
    }

    #[test]
    fn test_translate_update() {
        let translator = CassandraTranslator::new();
        let result =
            translator.translate("UPDATE users SET name = 'Bob', email = 'bob@example.com' WHERE id = 'user123'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, params }) = result {
            assert!(cql.contains("UPDATE users"));
            assert!(cql.contains("SET"));
            assert!(cql.contains("WHERE id = ?"));
            assert_eq!(params.len(), 3); // 2 SET values + 1 WHERE value
        }
    }

    #[test]
    fn test_translate_delete() {
        let translator = CassandraTranslator::new();
        let result = translator.translate("DELETE FROM users WHERE id = 'user123'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, params }) = result {
            assert!(cql.contains("DELETE FROM users"));
            assert!(cql.contains("WHERE id = ?"));
            assert_eq!(params.len(), 1);
        }
    }

    #[test]
    fn test_translate_select_with_and() {
        let translator = CassandraTranslator::new();
        let result = translator
            .translate("SELECT * FROM users WHERE id = 'user123' AND status = 'active'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, params }) = result {
            assert!(cql.contains("WHERE id = ? AND status = ?"));
            assert_eq!(params.len(), 2);
        }
    }

    #[test]
    fn test_translate_select_with_in() {
        let translator = CassandraTranslator::new();
        let result =
            translator.translate("SELECT * FROM users WHERE id IN ('user1', 'user2', 'user3')");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, params }) = result {
            assert!(cql.contains("WHERE id IN (?, ?, ?)"));
            assert_eq!(params.len(), 3);
        }
    }

    #[test]
    fn test_reject_like_operator() {
        let translator = CassandraTranslator::new();
        let result = translator.translate("SELECT * FROM users WHERE name LIKE 'A%'");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("LIKE"));
        }
    }

    #[test]
    fn test_reject_or_operator() {
        let translator = CassandraTranslator::new();
        let result =
            translator.translate("SELECT * FROM users WHERE id = 'user1' OR id = 'user2'");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("OR"));
        }
    }

    #[test]
    fn test_reject_is_null() {
        let translator = CassandraTranslator::new();
        let result = translator.translate("SELECT * FROM users WHERE email IS NULL");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("IS NULL"));
        }
    }

    #[test]
    fn test_reject_update_without_where() {
        let translator = CassandraTranslator::new();
        let result = translator.translate("UPDATE users SET status = 'inactive'");

        assert!(result.is_err());
        if let Err(NoSqlError::TranslationError(msg)) = result {
            assert!(msg.contains("WHERE"));
        }
    }

    #[test]
    fn test_reject_delete_without_where() {
        let translator = CassandraTranslator::new();
        let result = translator.translate("DELETE FROM users");

        assert!(result.is_err());
        if let Err(NoSqlError::TranslationError(msg)) = result {
            assert!(msg.contains("WHERE"));
        }
    }

    #[test]
    fn test_reject_join() {
        let translator = CassandraTranslator::new();
        let result = translator
            .translate("SELECT * FROM users JOIN orders ON users.id = orders.user_id");

        assert!(result.is_err());
        if let Err(NoSqlError::UnsupportedOperation(msg)) = result {
            assert!(msg.contains("JOIN"));
        }
    }

    #[test]
    fn test_convert_sql_value_to_core_value() {
        let sql_val = SqlValue::Number("42".to_string(), false);
        let core_val = convert_sql_value_to_core_value(&sql_val);
        assert!(matches!(core_val, Value::Integer(42)));

        let sql_val = SqlValue::SingleQuotedString("hello".to_string());
        let core_val = convert_sql_value_to_core_value(&sql_val);
        assert!(matches!(core_val, Value::Text(_)));

        let sql_val = SqlValue::Boolean(true);
        let core_val = convert_sql_value_to_core_value(&sql_val);
        assert!(matches!(core_val, Value::Boolean(true)));

        let sql_val = SqlValue::Null;
        let core_val = convert_sql_value_to_core_value(&sql_val);
        assert!(matches!(core_val, Value::Null));
    }

    #[test]
    fn test_convert_value_to_cql_param() {
        assert_eq!(convert_value_to_cql_param(&Value::Null), "null");
        assert_eq!(convert_value_to_cql_param(&Value::Boolean(true)), "true");
        assert_eq!(convert_value_to_cql_param(&Value::Integer(42)), "42");
        assert_eq!(convert_value_to_cql_param(&Value::Float(3.14)), "3.14");
        assert_eq!(
            convert_value_to_cql_param(&Value::Text("hello".to_string())),
            "'hello'"
        );
    }

    #[test]
    fn test_validate_cql_query() {
        assert!(validate_cql_query("SELECT * FROM users WHERE id = ?").is_ok());
        assert!(validate_cql_query("INSERT INTO users (id) VALUES (?)").is_ok());

        assert!(validate_cql_query("SELECT * FROM users JOIN orders").is_err());
        assert!(validate_cql_query("SELECT * FROM users GROUP BY status").is_err());
        assert!(validate_cql_query("SELECT * FROM users HAVING count > 5").is_err());
        assert!(validate_cql_query("SELECT * FROM users UNION SELECT * FROM admins").is_err());
    }

    #[test]
    fn test_allow_filtering_mode() {
        let translator = CassandraTranslator::with_allow_filtering();
        let result = translator.translate("SELECT * FROM users WHERE status = 'active'");

        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { cql, .. }) = result {
            assert!(cql.contains("ALLOW FILTERING"));
        }
    }

    #[test]
    fn test_range_operators() {
        let translator = CassandraTranslator::new();

        let result = translator.translate("SELECT * FROM users WHERE age > 18");
        assert!(result.is_ok());

        let result = translator.translate("SELECT * FROM users WHERE age >= 18");
        assert!(result.is_ok());

        let result = translator.translate("SELECT * FROM users WHERE age < 65");
        assert!(result.is_ok());

        let result = translator.translate("SELECT * FROM users WHERE age <= 65");
        assert!(result.is_ok());
    }

    #[test]
    fn test_multi_row_insert_warning() {
        let translator = CassandraTranslator::new();
        let result = translator.translate(
            "INSERT INTO users (id, name) VALUES ('user1', 'Alice'), ('user2', 'Bob')",
        );

        // Should succeed but only translate first row
        assert!(result.is_ok());
        if let Ok(TranslatedQuery::Cassandra { params, .. }) = result {
            assert_eq!(params.len(), 2); // Only first row
        }
    }
}