//! SQL Parser Utilities for NoSQL Query Translation
//!
//! This module provides utilities for parsing SQL statements using the `sqlparser` crate
//! and converting them into structured query representations suitable for NoSQL database
//! translation.
//!
//! # Overview
//!
//! The parser extracts key components from SQL statements:
//! - Table names and aliases
//! - Column selections and projections
//! - WHERE clause conditions
//! - ORDER BY specifications
//! - LIMIT and OFFSET values
//! - INSERT/UPDATE/DELETE operations
//!
//! # Limitations
//!
//! Most NoSQL databases have significant limitations compared to SQL:
//! - **No JOINs**: Most NoSQL databases don't support multi-table joins
//! - **Limited WHERE clauses**: Some databases only support key-based lookups
//! - **No subqueries**: Nested queries are generally not supported
//! - **Limited aggregations**: GROUP BY and aggregate functions may be restricted
//!
//! The parser validates these constraints and returns appropriate errors for
//! unsupported features.

use crate::error::{NoSqlError, Result};
use sqlparser::ast::{
    BinaryOperator, Delete, Expr, Ident, Insert, ObjectName, OrderByExpr, Query, Select,
    SelectItem, SetExpr, Statement, TableFactor, TableWithJoins, UnaryOperator, Update, Value as SqlValue,
};
use std::collections::HashMap;

/// Represents a parsed SELECT query with all components extracted
#[derive(Debug, Clone, PartialEq)]
pub struct SelectQuery {
    /// The table name being queried
    pub table: String,
    
    /// Column names to select (empty means SELECT *)
    pub columns: Vec<String>,
    
    /// WHERE clause filter expression
    pub filter: Option<FilterExpression>,
    
    /// ORDER BY specifications
    pub order_by: Vec<SortField>,
    
    /// LIMIT value (maximum rows to return)
    pub limit: Option<u64>,
    
    /// OFFSET value (rows to skip)
    pub offset: Option<u64>,
    
    /// Whether DISTINCT was specified
    pub distinct: bool,
}

/// Represents a parsed INSERT query
#[derive(Debug, Clone, PartialEq)]
pub struct InsertQuery {
    /// The table name for insertion
    pub table: String,
    
    /// Column names (in order)
    pub columns: Vec<String>,
    
    /// Rows of values to insert
    pub rows: Vec<Vec<SqlValue>>,
}

/// Represents a parsed UPDATE query
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateQuery {
    /// The table name to update
    pub table: String,
    
    /// Map of column names to their new values
    pub updates: HashMap<String, SqlValue>,
    
    /// WHERE clause filter expression
    pub filter: Option<FilterExpression>,
}

/// Represents a parsed DELETE query
#[derive(Debug, Clone, PartialEq)]
pub struct DeleteQuery {
    /// The table name to delete from
    pub table: String,
    
    /// WHERE clause filter expression
    pub filter: Option<FilterExpression>,
}

/// Represents a filter expression tree for WHERE clauses
#[derive(Debug, Clone, PartialEq)]
pub enum FilterExpression {
    /// Equality comparison: column = value
    Eq(String, SqlValue),
    
    /// Not equal comparison: column != value
    Ne(String, SqlValue),
    
    /// Greater than: column > value
    Gt(String, SqlValue),
    
    /// Greater than or equal: column >= value
    Gte(String, SqlValue),
    
    /// Less than: column < value
    Lt(String, SqlValue),
    
    /// Less than or equal: column <= value
    Lte(String, SqlValue),
    
    /// IN clause: column IN (value1, value2, ...)
    In(String, Vec<SqlValue>),
    
    /// LIKE pattern matching: column LIKE pattern
    Like(String, String),
    
    /// NOT LIKE pattern matching: column NOT LIKE pattern
    NotLike(String, String),
    
    /// IS NULL: column IS NULL
    IsNull(String),
    
    /// IS NOT NULL: column IS NOT NULL
    IsNotNull(String),
    
    /// Logical AND: expr1 AND expr2
    And(Box<FilterExpression>, Box<FilterExpression>),
    
    /// Logical OR: expr1 OR expr2
    Or(Box<FilterExpression>, Box<FilterExpression>),
    
    /// Logical NOT: NOT expr
    Not(Box<FilterExpression>),
}

/// Represents a sort field specification
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortField {
    /// Column name to sort by
    pub column: String,
    
    /// Sort direction
    pub direction: SortDirection,
}

/// Sort direction for ORDER BY clauses
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    /// Ascending order (default)
    Ascending,
    
    /// Descending order
    Descending,
}

/// Parse a SELECT statement into a structured query
///
/// # Arguments
///
/// * `statement` - The parsed SELECT statement from sqlparser
///
/// # Returns
///
/// Returns a `SelectQuery` with all components extracted, or an error if the
/// query contains unsupported features.
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if:
/// - Multiple tables are referenced (JOINs not supported)
/// - Subqueries are used
/// - Complex expressions are used in projections
/// - Unsupported SQL features are detected
pub fn parse_select(query: &Query) -> Result<SelectQuery> {
    // Extract the SELECT body
    let select = match query.body.as_ref() {
        SetExpr::Select(select) => select.as_ref(),
        SetExpr::Query(_) => {
            return Err(NoSqlError::TranslationError(
                "Subqueries are not supported in NoSQL translation".to_string(),
            ));
        }
        SetExpr::SetOperation { .. } => {
            return Err(NoSqlError::TranslationError(
                "UNION/INTERSECT/EXCEPT operations are not supported in NoSQL translation".to_string(),
            ));
        }
        SetExpr::Values(_) => {
            return Err(NoSqlError::TranslationError(
                "VALUES clause without table is not supported".to_string(),
            ));
        }
        SetExpr::Insert(_) => {
            return Err(NoSqlError::TranslationError(
                "INSERT in SELECT is not supported".to_string(),
            ));
        }
        SetExpr::Update(_) => {
            return Err(NoSqlError::TranslationError(
                "UPDATE in SELECT is not supported".to_string(),
            ));
        }
        SetExpr::Table(_) => {
            return Err(NoSqlError::TranslationError(
                "TABLE clause is not supported".to_string(),
            ));
        }
    };

    // Extract table name
    let table = extract_table_name(&select.from)?;

    // Extract columns
    let (columns, distinct) = extract_columns(&select.projection, select.distinct.is_some())?;

    // Extract WHERE clause
    let filter = if let Some(ref selection) = select.selection {
        Some(parse_where_clause(selection)?)
    } else {
        None
    };

    // Check for unsupported features
    if !select.group_by.is_empty() {
        return Err(NoSqlError::TranslationError(
            "GROUP BY is not supported in basic SELECT translation. Use aggregation pipeline instead.".to_string(),
        ));
    }

    if select.having.is_some() {
        return Err(NoSqlError::TranslationError(
            "HAVING clause is not supported in NoSQL translation".to_string(),
        ));
    }

    // Extract ORDER BY from query level
    let order_by = parse_order_by(&query.order_by)?;

    // Extract LIMIT and OFFSET
    let limit = extract_limit(&query.limit)?;
    let offset = extract_offset(&query.offset)?;

    Ok(SelectQuery {
        table,
        columns,
        filter,
        order_by,
        limit,
        offset,
        distinct,
    })
}

/// Parse an INSERT statement into a structured query
///
/// # Arguments
///
/// * `statement` - The parsed INSERT statement from sqlparser
///
/// # Returns
///
/// Returns an `InsertQuery` with table, columns, and values extracted.
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if:
/// - INSERT ... SELECT is used (not supported)
/// - Column count doesn't match value count
pub fn parse_insert(statement: &Insert) -> Result<InsertQuery> {
    // Extract table name
    let table = extract_object_name(&statement.table_name)?;

    // Extract column names
    let columns: Vec<String> = statement
        .columns
        .iter()
        .map(|ident| ident.value.clone())
        .collect();

    // Extract values
    let rows = if let Some(source) = &statement.source {
        match source.body.as_ref() {
            SetExpr::Values(values) => {
                let mut rows = Vec::new();
                for row in &values.rows {
                    let mut row_values = Vec::new();
                    for expr in row {
                        let value = extract_literal_value(expr)?;
                        row_values.push(value);
                    }
                    
                    // Validate column count matches value count
                    if !columns.is_empty() && columns.len() != row_values.len() {
                        return Err(NoSqlError::TranslationError(
                            format!(
                                "Column count ({}) doesn't match value count ({})",
                                columns.len(),
                                row_values.len()
                            ),
                        ));
                    }
                    
                    rows.push(row_values);
                }
                rows
            }
            SetExpr::Select(_) => {
                return Err(NoSqlError::TranslationError(
                    "INSERT ... SELECT is not supported in NoSQL translation".to_string(),
                ));
            }
            _ => {
                return Err(NoSqlError::TranslationError(
                    "Unsupported INSERT source".to_string(),
                ));
            }
        }
    } else {
        return Err(NoSqlError::TranslationError(
            "INSERT statement must have VALUES clause".to_string(),
        ));
    };

    Ok(InsertQuery {
        table,
        columns,
        rows,
    })
}

/// Parse an UPDATE statement into a structured query
///
/// # Arguments
///
/// * `statement` - The parsed UPDATE statement from sqlparser
///
/// # Returns
///
/// Returns an `UpdateQuery` with table, updates, and filter extracted.
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if:
/// - Multiple tables are referenced
/// - Complex expressions are used in SET clause
pub fn parse_update(statement: &Update) -> Result<UpdateQuery> {
    // Extract table name
    let table = extract_table_with_joins(&statement.table)?;

    // Check for unsupported FROM clause
    if !statement.from.is_empty() {
        return Err(NoSqlError::TranslationError(
            "UPDATE with FROM clause is not supported in NoSQL translation".to_string(),
        ));
    }

    // Extract SET assignments
    let mut updates = HashMap::new();
    for assignment in &statement.assignments {
        let column = assignment
            .target
            .iter()
            .map(|id| id.value.clone())
            .collect::<Vec<_>>()
            .join(".");
        
        let value = extract_literal_value(&assignment.value)?;
        updates.insert(column, value);
    }

    // Extract WHERE clause
    let filter = if let Some(ref selection) = statement.selection {
        Some(parse_where_clause(selection)?)
    } else {
        None
    };

    Ok(UpdateQuery {
        table,
        updates,
        filter,
    })
}

/// Parse a DELETE statement into a structured query
///
/// # Arguments
///
/// * `statement` - The parsed DELETE statement from sqlparser
///
/// # Returns
///
/// Returns a `DeleteQuery` with table and filter extracted.
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if:
/// - Multiple tables are referenced
/// - USING clause is present
pub fn parse_delete(statement: &Delete) -> Result<DeleteQuery> {
    // Extract table name
    let table = extract_table_from_delete(statement)?;

    // Check for unsupported USING clause
    if !statement.using.is_empty() {
        return Err(NoSqlError::TranslationError(
            "DELETE with USING clause is not supported in NoSQL translation".to_string(),
        ));
    }

    // Extract WHERE clause
    let filter = if let Some(ref selection) = statement.selection {
        Some(parse_where_clause(selection)?)
    } else {
        None
    };

    Ok(DeleteQuery { table, filter })
}

/// Parse a WHERE clause expression into a filter expression tree
///
/// # Arguments
///
/// * `expr` - The SQL expression from the WHERE clause
///
/// # Returns
///
/// Returns a `FilterExpression` tree representing the condition.
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if:
/// - Unsupported operators are used
/// - Complex expressions that can't be translated are encountered
pub fn parse_where_clause(expr: &Expr) -> Result<FilterExpression> {
    match expr {
        // Binary operations
        Expr::BinaryOp { left, op, right } => {
            match op {
                BinaryOperator::Eq => {
                    let (column, value) = extract_comparison(left, right)?;
                    Ok(FilterExpression::Eq(column, value))
                }
                BinaryOperator::NotEq => {
                    let (column, value) = extract_comparison(left, right)?;
                    Ok(FilterExpression::Ne(column, value))
                }
                BinaryOperator::Gt => {
                    let (column, value) = extract_comparison(left, right)?;
                    Ok(FilterExpression::Gt(column, value))
                }
                BinaryOperator::GtEq => {
                    let (column, value) = extract_comparison(left, right)?;
                    Ok(FilterExpression::Gte(column, value))
                }
                BinaryOperator::Lt => {
                    let (column, value) = extract_comparison(left, right)?;
                    Ok(FilterExpression::Lt(column, value))
                }
                BinaryOperator::LtEq => {
                    let (column, value) = extract_comparison(left, right)?;
                    Ok(FilterExpression::Lte(column, value))
                }
                BinaryOperator::And => {
                    let left_filter = parse_where_clause(left)?;
                    let right_filter = parse_where_clause(right)?;
                    Ok(FilterExpression::And(
                        Box::new(left_filter),
                        Box::new(right_filter),
                    ))
                }
                BinaryOperator::Or => {
                    let left_filter = parse_where_clause(left)?;
                    let right_filter = parse_where_clause(right)?;
                    Ok(FilterExpression::Or(
                        Box::new(left_filter),
                        Box::new(right_filter),
                    ))
                }
                BinaryOperator::Like => {
                    let (column, value) = extract_comparison(left, right)?;
                    if let SqlValue::SingleQuotedString(pattern) = value {
                        Ok(FilterExpression::Like(column, pattern))
                    } else {
                        Err(NoSqlError::TranslationError(
                            "LIKE operator requires string pattern".to_string(),
                        ))
                    }
                }
                BinaryOperator::NotLike => {
                    let (column, value) = extract_comparison(left, right)?;
                    if let SqlValue::SingleQuotedString(pattern) = value {
                        Ok(FilterExpression::NotLike(column, pattern))
                    } else {
                        Err(NoSqlError::TranslationError(
                            "NOT LIKE operator requires string pattern".to_string(),
                        ))
                    }
                }
                _ => Err(NoSqlError::TranslationError(format!(
                    "Unsupported binary operator in WHERE clause: {:?}",
                    op
                ))),
            }
        }

        // IN clause
        Expr::InList { expr, list, negated } => {
            let column = extract_column_name(expr)?;
            let mut values = Vec::new();
            for item in list {
                values.push(extract_literal_value(item)?);
            }
            
            let in_expr = FilterExpression::In(column, values);
            if *negated {
                Ok(FilterExpression::Not(Box::new(in_expr)))
            } else {
                Ok(in_expr)
            }
        }

        // IS NULL / IS NOT NULL
        Expr::IsNull(expr) => {
            let column = extract_column_name(expr)?;
            Ok(FilterExpression::IsNull(column))
        }
        Expr::IsNotNull(expr) => {
            let column = extract_column_name(expr)?;
            Ok(FilterExpression::IsNotNull(column))
        }

        // Unary NOT
        Expr::UnaryOp { op: UnaryOperator::Not, expr } => {
            let inner = parse_where_clause(expr)?;
            Ok(FilterExpression::Not(Box::new(inner)))
        }

        // Nested expression
        Expr::Nested(inner) => parse_where_clause(inner),

        _ => Err(NoSqlError::TranslationError(format!(
            "Unsupported expression in WHERE clause: {:?}",
            expr
        ))),
    }
}

/// Parse ORDER BY clause into sort field specifications
///
/// # Arguments
///
/// * `order_by` - The ORDER BY expressions from the query
///
/// # Returns
///
/// Returns a vector of `SortField` specifications.
///
/// # Errors
///
/// Returns `NoSqlError::TranslationError` if complex expressions are used in ORDER BY.
pub fn parse_order_by(order_by: &[OrderByExpr]) -> Result<Vec<SortField>> {
    let mut sort_fields = Vec::new();

    for order_expr in order_by {
        let column = extract_column_name(&order_expr.expr)?;
        
        let direction = if let Some(asc) = order_expr.asc {
            if asc {
                SortDirection::Ascending
            } else {
                SortDirection::Descending
            }
        } else {
            SortDirection::Ascending // Default to ascending
        };

        sort_fields.push(SortField { column, direction });
    }

    Ok(sort_fields)
}

// Helper functions

/// Extract table name from FROM clause
fn extract_table_name(from: &[TableWithJoins]) -> Result<String> {
    if from.is_empty() {
        return Err(NoSqlError::TranslationError(
            "SELECT must have a FROM clause".to_string(),
        ));
    }

    if from.len() > 1 {
        return Err(NoSqlError::TranslationError(
            "Multiple tables in FROM clause are not supported (no JOINs in most NoSQL databases)".to_string(),
        ));
    }

    let table_with_joins = &from[0];
    
    if !table_with_joins.joins.is_empty() {
        return Err(NoSqlError::TranslationError(
            "JOINs are not supported in NoSQL translation. Consider using application-level joins or database-specific features like MongoDB $lookup.".to_string(),
        ));
    }

    match &table_with_joins.relation {
        TableFactor::Table { name, .. } => extract_object_name(name),
        TableFactor::Derived { .. } => Err(NoSqlError::TranslationError(
            "Derived tables (subqueries) are not supported in NoSQL translation".to_string(),
        )),
        _ => Err(NoSqlError::TranslationError(
            "Unsupported table reference in FROM clause".to_string(),
        )),
    }
}

/// Extract table name from TableWithJoins (for UPDATE)
fn extract_table_with_joins(table: &TableWithJoins) -> Result<String> {
    if !table.joins.is_empty() {
        return Err(NoSqlError::TranslationError(
            "JOINs in UPDATE are not supported in NoSQL translation".to_string(),
        ));
    }

    match &table.relation {
        TableFactor::Table { name, .. } => extract_object_name(name),
        _ => Err(NoSqlError::TranslationError(
            "Unsupported table reference in UPDATE".to_string(),
        )),
    }
}

/// Extract table name from DELETE statement
fn extract_table_from_delete(statement: &Delete) -> Result<String> {
    if statement.from.len() != 1 {
        return Err(NoSqlError::TranslationError(
            "DELETE must reference exactly one table".to_string(),
        ));
    }

    let table_with_joins = &statement.from[0];
    
    if !table_with_joins.joins.is_empty() {
        return Err(NoSqlError::TranslationError(
            "JOINs in DELETE are not supported in NoSQL translation".to_string(),
        ));
    }

    match &table_with_joins.relation {
        TableFactor::Table { name, .. } => extract_object_name(name),
        _ => Err(NoSqlError::TranslationError(
            "Unsupported table reference in DELETE".to_string(),
        )),
    }
}

/// Extract table name from ObjectName
fn extract_object_name(name: &ObjectName) -> Result<String> {
    if name.0.is_empty() {
        return Err(NoSqlError::TranslationError(
            "Empty table name".to_string(),
        ));
    }

    // For NoSQL, we typically use the last part of the name
    // (e.g., "schema.table" -> "table")
    Ok(name.0.last().unwrap().value.clone())
}

/// Extract columns from SELECT projection
fn extract_columns(projection: &[SelectItem], distinct: bool) -> Result<(Vec<String>, bool)> {
    let mut columns = Vec::new();

    for item in projection {
        match item {
            SelectItem::UnnamedExpr(Expr::Identifier(ident)) => {
                columns.push(ident.value.clone());
            }
            SelectItem::ExprWithAlias { expr, alias } => {
                if let Expr::Identifier(ident) = expr {
                    columns.push(ident.value.clone());
                } else {
                    // For complex expressions with aliases, use the alias
                    columns.push(alias.value.clone());
                }
            }
            SelectItem::QualifiedWildcard(_, _) => {
                return Err(NoSqlError::TranslationError(
                    "Qualified wildcards (table.*) are not supported in NoSQL translation".to_string(),
                ));
            }
            SelectItem::Wildcard(_) => {
                // SELECT * - return empty columns list to indicate all columns
                return Ok((Vec::new(), distinct));
            }
            _ => {
                return Err(NoSqlError::TranslationError(
                    "Complex expressions in SELECT are not supported in basic NoSQL translation".to_string(),
                ));
            }
        }
    }

    Ok((columns, distinct))
}

/// Extract column name from expression
fn extract_column_name(expr: &Expr) -> Result<String> {
    match expr {
        Expr::Identifier(ident) => Ok(ident.value.clone()),
        Expr::CompoundIdentifier(idents) => {
            // For compound identifiers like "table.column", use the last part
            Ok(idents.last().unwrap().value.clone())
        }
        _ => Err(NoSqlError::TranslationError(format!(
            "Expected column name, got complex expression: {:?}",
            expr
        ))),
    }
}

/// Extract literal value from expression
fn extract_literal_value(expr: &Expr) -> Result<SqlValue> {
    match expr {
        Expr::Value(value) => Ok(value.clone()),
        Expr::TypedString { data_type: _, value } => {
            Ok(SqlValue::SingleQuotedString(value.clone()))
        }
        _ => Err(NoSqlError::TranslationError(format!(
            "Expected literal value, got complex expression: {:?}",
            expr
        ))),
    }
}

/// Extract column and value from comparison expression
fn extract_comparison(left: &Expr, right: &Expr) -> Result<(String, SqlValue)> {
    // Try left as column, right as value
    if let Ok(column) = extract_column_name(left) {
        if let Ok(value) = extract_literal_value(right) {
            return Ok((column, value));
        }
    }

    // Try right as column, left as value (for expressions like "5 = id")
    if let Ok(column) = extract_column_name(right) {
        if let Ok(value) = extract_literal_value(left) {
            return Ok((column, value));
        }
    }

    Err(NoSqlError::TranslationError(
        "Comparison must be between a column and a literal value".to_string(),
    ))
}

/// Extract LIMIT value from query
fn extract_limit(limit: &Option<Expr>) -> Result<Option<u64>> {
    if let Some(expr) = limit {
        match expr {
            Expr::Value(SqlValue::Number(n, _)) => {
                n.parse::<u64>().map(Some).map_err(|_| {
                    NoSqlError::TranslationError(format!("Invalid LIMIT value: {}", n))
                })
            }
            _ => Err(NoSqlError::TranslationError(
                "LIMIT must be a numeric literal".to_string(),
            )),
        }
    } else {
        Ok(None)
    }
}

/// Extract OFFSET value from query
fn extract_offset(offset: &Option<sqlparser::ast::Offset>) -> Result<Option<u64>> {
    if let Some(offset_expr) = offset {
        match &offset_expr.value {
            Expr::Value(SqlValue::Number(n, _)) => {
                n.parse::<u64>().map(Some).map_err(|_| {
                    NoSqlError::TranslationError(format!("Invalid OFFSET value: {}", n))
                })
            }
            _ => Err(NoSqlError::TranslationError(
                "OFFSET must be a numeric literal".to_string(),
            )),
        }
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlparser::dialect::GenericDialect;
    use sqlparser::parser::Parser;

    fn parse_sql(sql: &str) -> Result<Statement> {
        let dialect = GenericDialect {};
        let statements = Parser::parse_sql(&dialect, sql)
            .map_err(|e| NoSqlError::TranslationError(format!("SQL parse error: {}", e)))?;
        
        if statements.is_empty() {
            return Err(NoSqlError::TranslationError("No statements parsed".to_string()));
        }
        
        Ok(statements[0].clone())
    }

    #[test]
    fn test_parse_simple_select() {
        let sql = "SELECT id, name FROM users WHERE age > 18";
        let stmt = parse_sql(sql).unwrap();
        
        if let Statement::Query(query) = stmt {
            let select_query = parse_select(&query).unwrap();
            assert_eq!(select_query.table, "users");
            assert_eq!(select_query.columns, vec!["id", "name"]);
            assert!(select_query.filter.is_some());
        } else {
            panic!("Expected Query statement");
        }
    }

    #[test]
    fn test_parse_select_with_order_by() {
        let sql = "SELECT * FROM products ORDER BY price DESC, name ASC";
        let stmt = parse_sql(sql).unwrap();
        
        if let Statement::Query(query) = stmt {
            let select_query = parse_select(&query).unwrap();
            assert_eq!(select_query.table, "products");
            assert_eq!(select_query.order_by.len(), 2);
            assert_eq!(select_query.order_by[0].column, "price");
            assert_eq!(select_query.order_by[0].direction, SortDirection::Descending);
            assert_eq!(select_query.order_by[1].column, "name");
            assert_eq!(select_query.order_by[1].direction, SortDirection::Ascending);
        } else {
            panic!("Expected Query statement");
        }
    }

    #[test]
    fn test_parse_insert() {
        let sql = "INSERT INTO users (name, age) VALUES ('Alice', 30)";
        let stmt = parse_sql(sql).unwrap();
        
        if let Statement::Insert(insert) = stmt {
            let insert_query = parse_insert(&insert).unwrap();
            assert_eq!(insert_query.table, "users");
            assert_eq!(insert_query.columns, vec!["name", "age"]);
            assert_eq!(insert_query.rows.len(), 1);
        } else {
            panic!("Expected Insert statement");
        }
    }

    #[test]
    fn test_parse_update() {
        let sql = "UPDATE users SET age = 31 WHERE name = 'Alice'";
        let stmt = parse_sql(sql).unwrap();
        
        if let Statement::Update(update) = stmt {
            let update_query = parse_update(&update).unwrap();
            assert_eq!(update_query.table, "users");
            assert!(update_query.updates.contains_key("age"));
            assert!(update_query.filter.is_some());
        } else {
            panic!("Expected Update statement");
        }
    }

    #[test]
    fn test_parse_delete() {
        let sql = "DELETE FROM users WHERE age < 18";
        let stmt = parse_sql(sql).unwrap();
        
        if let Statement::Delete(delete) = stmt {
            let delete_query = parse_delete(&delete).unwrap();
            assert_eq!(delete_query.table, "users");
            assert!(delete_query.filter.is_some());
        } else {
            panic!("Expected Delete statement");
        }
    }

    #[test]
    fn test_parse_where_and_or() {
        let sql = "SELECT * FROM users WHERE age > 18 AND (city = 'NYC' OR city = 'LA')";
        let stmt = parse_sql(sql).unwrap();
        
        if let Statement::Query(query) = stmt {
            let select_query = parse_select(&query).unwrap();
            assert!(select_query.filter.is_some());
            
            if let Some(FilterExpression::And(_, _)) = select_query.filter {
                // Successfully parsed AND expression
            } else {
                panic!("Expected AND expression");
            }
        } else {
            panic!("Expected Query statement");
        }
    }

    #[test]
    fn test_reject_join() {
        let sql = "SELECT * FROM users JOIN orders ON users.id = orders.user_id";
        let stmt = parse_sql(sql).unwrap();
        
        if let Statement::Query(query) = stmt {
            let result = parse_select(&query);
            assert!(result.is_err());
            assert!(result.unwrap_err().to_string().contains("JOIN"));
        } else {
            panic!("Expected Query statement");
        }
    }

    #[test]
    fn test_reject_subquery() {
        let sql = "SELECT * FROM (SELECT * FROM users) AS u";
        let stmt = parse_sql(sql).unwrap();
        
        if let Statement::Query(query) = stmt {
            let result = parse_select(&query);
            assert!(result.is_err());
        } else {
            panic!("Expected Query statement");
        }
    }
}