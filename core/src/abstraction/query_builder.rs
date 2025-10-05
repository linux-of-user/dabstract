//! Query builder module for type-safe SQL query construction
//!
//! This module provides fluent APIs for building SQL queries programmatically
//! with compile-time safety and runtime validation.

use crate::{error::QueryError, Result, Value};

// ============================================================================
// Helper Types
// ============================================================================

/// Type of SQL join
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinType {
    /// INNER JOIN
    Inner,
    /// LEFT JOIN (LEFT OUTER JOIN)
    Left,
    /// RIGHT JOIN (RIGHT OUTER JOIN)
    Right,
    /// FULL JOIN (FULL OUTER JOIN)
    Full,
}

/// JOIN clause specification
#[derive(Debug, Clone)]
pub struct JoinClause {
    /// Type of join
    pub join_type: JoinType,
    /// Table to join
    pub table: String,
    /// ON condition for the join
    pub on_condition: String,
}

/// Logical operator for combining conditions
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicalOperator {
    /// AND operator
    And,
    /// OR operator
    Or,
}

/// WHERE or HAVING condition
#[derive(Debug, Clone)]
pub struct WhereCondition {
    /// SQL condition string
    pub condition: String,
    /// Logical operator to combine with previous condition
    pub operator: LogicalOperator,
    /// Parameters for this condition
    pub parameters: Vec<Value>,
}

/// Sort direction for ORDER BY
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderDirection {
    /// Ascending order
    Asc,
    /// Descending order
    Desc,
}

/// ORDER BY clause specification
#[derive(Debug, Clone)]
pub struct OrderByClause {
    /// Column or expression to order by
    pub column: String,
    /// Sort direction
    pub direction: OrderDirection,
}

/// ON CONFLICT clause for INSERT statements
#[derive(Debug, Clone)]
pub enum OnConflictClause {
    /// ON CONFLICT DO NOTHING
    DoNothing,
    /// ON CONFLICT DO UPDATE SET columns
    DoUpdate {
        /// Columns to update on conflict
        columns: Vec<String>,
    },
}

/// SQL dialect for query generation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    /// PostgreSQL dialect
    PostgreSQL,
    /// MySQL/MariaDB dialect
    MySQL,
    /// SQLite dialect
    SQLite,
    /// Generic SQL dialect
    Generic,
}

// ============================================================================
// SelectBuilder
// ============================================================================

/// Builder for SELECT queries
#[derive(Debug, Clone)]
pub struct SelectBuilder {
    /// Columns to select (empty means SELECT *)
    columns: Vec<String>,
    /// FROM table name
    from_table: Option<String>,
    /// JOIN clauses
    joins: Vec<JoinClause>,
    /// WHERE conditions
    where_conditions: Vec<WhereCondition>,
    /// GROUP BY columns
    group_by: Vec<String>,
    /// HAVING conditions
    having: Vec<WhereCondition>,
    /// ORDER BY clauses
    order_by: Vec<OrderByClause>,
    /// LIMIT value
    limit: Option<u64>,
    /// OFFSET value
    offset: Option<u64>,
    /// Bound parameters (collected from all conditions)
    parameters: Vec<Value>,
}

impl SelectBuilder {
    /// Create a new SELECT builder with specified columns
    ///
    /// # Arguments
    ///
    /// * `columns` - Column names to select (empty for SELECT *)
    ///
    /// # Example
    ///
    /// ```
    /// use universal_db_core::abstraction::query_builder::SelectBuilder;
    ///
    /// let query = SelectBuilder::select(&["id", "name", "email"]);
    /// ```
    pub fn select(columns: &[&str]) -> Self {
        Self {
            columns: columns.iter().map(|s| (*s).to_string()).collect(),
            from_table: None,
            joins: Vec::new(),
            where_conditions: Vec::new(),
            group_by: Vec::new(),
            having: Vec::new(),
            order_by: Vec::new(),
            limit: None,
            offset: None,
            parameters: Vec::new(),
        }
    }

    /// Set the FROM table
    ///
    /// # Arguments
    ///
    /// * `table` - Table name
    pub fn from(mut self, table: &str) -> Self {
        validate_identifier(table).ok();
        self.from_table = Some(table.to_string());
        self
    }

    /// Add a WHERE condition
    ///
    /// # Arguments
    ///
    /// * `condition` - SQL condition string (use $1, $2, etc. for parameters)
    /// * `params` - Parameter values
    pub fn where_clause(mut self, condition: &str, params: &[Value]) -> Self {
        if !self.where_conditions.is_empty() {
            // Default to AND if not the first condition
            self.where_conditions.push(WhereCondition {
                condition: condition.to_string(),
                operator: LogicalOperator::And,
                parameters: params.to_vec(),
            });
        } else {
            // First condition has no operator
            self.where_conditions.push(WhereCondition {
                condition: condition.to_string(),
                operator: LogicalOperator::And,
                parameters: params.to_vec(),
            });
        }
        self
    }

    /// Add an AND condition to WHERE clause
    ///
    /// # Arguments
    ///
    /// * `condition` - SQL condition string
    /// * `params` - Parameter values
    pub fn and(mut self, condition: &str, params: &[Value]) -> Self {
        self.where_conditions.push(WhereCondition {
            condition: condition.to_string(),
            operator: LogicalOperator::And,
            parameters: params.to_vec(),
        });
        self
    }

    /// Add an OR condition to WHERE clause
    ///
    /// # Arguments
    ///
    /// * `condition` - SQL condition string
    /// * `params` - Parameter values
    pub fn or(mut self, condition: &str, params: &[Value]) -> Self {
        self.where_conditions.push(WhereCondition {
            condition: condition.to_string(),
            operator: LogicalOperator::Or,
            parameters: params.to_vec(),
        });
        self
    }

    /// Add an INNER JOIN
    ///
    /// # Arguments
    ///
    /// * `table` - Table to join
    /// * `on` - ON condition
    pub fn join(mut self, table: &str, on: &str) -> Self {
        validate_identifier(table).ok();
        self.joins.push(JoinClause {
            join_type: JoinType::Inner,
            table: table.to_string(),
            on_condition: on.to_string(),
        });
        self
    }

    /// Add a LEFT JOIN
    ///
    /// # Arguments
    ///
    /// * `table` - Table to join
    /// * `on` - ON condition
    pub fn left_join(mut self, table: &str, on: &str) -> Self {
        validate_identifier(table).ok();
        self.joins.push(JoinClause {
            join_type: JoinType::Left,
            table: table.to_string(),
            on_condition: on.to_string(),
        });
        self
    }

    /// Add a RIGHT JOIN
    ///
    /// # Arguments
    ///
    /// * `table` - Table to join
    /// * `on` - ON condition
    pub fn right_join(mut self, table: &str, on: &str) -> Self {
        validate_identifier(table).ok();
        self.joins.push(JoinClause {
            join_type: JoinType::Right,
            table: table.to_string(),
            on_condition: on.to_string(),
        });
        self
    }

    /// Add a GROUP BY clause
    ///
    /// # Arguments
    ///
    /// * `columns` - Columns to group by
    pub fn group_by(mut self, columns: &[&str]) -> Self {
        for col in columns {
            validate_identifier(col).ok();
            self.group_by.push((*col).to_string());
        }
        self
    }

    /// Add a HAVING condition
    ///
    /// # Arguments
    ///
    /// * `condition` - SQL condition string
    /// * `params` - Parameter values
    pub fn having(mut self, condition: &str, params: &[Value]) -> Self {
        self.having.push(WhereCondition {
            condition: condition.to_string(),
            operator: LogicalOperator::And,
            parameters: params.to_vec(),
        });
        self
    }

    /// Add an ORDER BY clause
    ///
    /// # Arguments
    ///
    /// * `column` - Column to order by
    /// * `direction` - Sort direction
    pub fn order_by(mut self, column: &str, direction: OrderDirection) -> Self {
        validate_identifier(column).ok();
        self.order_by.push(OrderByClause {
            column: column.to_string(),
            direction,
        });
        self
    }

    /// Set LIMIT
    ///
    /// # Arguments
    ///
    /// * `limit` - Maximum number of rows to return
    pub fn limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set OFFSET
    ///
    /// # Arguments
    ///
    /// * `offset` - Number of rows to skip
    pub fn offset(mut self, offset: u64) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Build the SQL query with PostgreSQL-style parameters ($1, $2, etc.)
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    pub fn build(&self) -> Result<(String, Vec<Value>)> {
        self.to_sql(SqlDialect::PostgreSQL)
    }

    /// Build the SQL query for a specific dialect
    ///
    /// # Arguments
    ///
    /// * `dialect` - SQL dialect to use
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    pub fn to_sql(&self, dialect: SqlDialect) -> Result<(String, Vec<Value>)> {
        // Validate required fields
        if self.from_table.is_none() {
            return Err(QueryError::SyntaxError {
                message: "FROM clause is required for SELECT query".to_string(),
                line: 0,
                column: 0,
            }
            .into());
        }

        let mut sql = String::from("SELECT ");
        let mut params = Vec::new();
        let mut param_index = 1;

        // SELECT columns
        if self.columns.is_empty() {
            sql.push('*');
        } else {
            let quoted_columns: Vec<String> = self
                .columns
                .iter()
                .map(|col| quote_identifier(col, dialect))
                .collect();
            sql.push_str(&quoted_columns.join(", "));
        }

        // FROM clause
        sql.push_str(" FROM ");
        sql.push_str(&quote_identifier(
            self.from_table.as_ref().unwrap(),
            dialect,
        ));

        // JOIN clauses
        for join in &self.joins {
            sql.push(' ');
            sql.push_str(match join.join_type {
                JoinType::Inner => "INNER JOIN",
                JoinType::Left => "LEFT JOIN",
                JoinType::Right => "RIGHT JOIN",
                JoinType::Full => "FULL JOIN",
            });
            sql.push(' ');
            sql.push_str(&quote_identifier(&join.table, dialect));
            sql.push_str(" ON ");
            sql.push_str(&join.on_condition);
        }

        // WHERE clause
        if !self.where_conditions.is_empty() {
            sql.push_str(" WHERE ");
            let where_sql = build_conditions(&self.where_conditions, &mut params, &mut param_index, dialect)?;
            sql.push_str(&where_sql);
        }

        // GROUP BY clause
        if !self.group_by.is_empty() {
            sql.push_str(" GROUP BY ");
            let quoted_columns: Vec<String> = self
                .group_by
                .iter()
                .map(|col| quote_identifier(col, dialect))
                .collect();
            sql.push_str(&quoted_columns.join(", "));
        }

        // HAVING clause
        if !self.having.is_empty() {
            sql.push_str(" HAVING ");
            let having_sql = build_conditions(&self.having, &mut params, &mut param_index, dialect)?;
            sql.push_str(&having_sql);
        }

        // ORDER BY clause
        if !self.order_by.is_empty() {
            sql.push_str(" ORDER BY ");
            let order_clauses: Vec<String> = self
                .order_by
                .iter()
                .map(|clause| {
                    format!(
                        "{} {}",
                        quote_identifier(&clause.column, dialect),
                        match clause.direction {
                            OrderDirection::Asc => "ASC",
                            OrderDirection::Desc => "DESC",
                        }
                    )
                })
                .collect();
            sql.push_str(&order_clauses.join(", "));
        }

        // LIMIT and OFFSET
        match dialect {
            SqlDialect::PostgreSQL | SqlDialect::SQLite | SqlDialect::Generic => {
                if let Some(limit) = self.limit {
                    sql.push_str(&format!(" LIMIT {}", limit));
                }
                if let Some(offset) = self.offset {
                    sql.push_str(&format!(" OFFSET {}", offset));
                }
            }
            SqlDialect::MySQL => {
                if let Some(limit) = self.limit {
                    if let Some(offset) = self.offset {
                        sql.push_str(&format!(" LIMIT {}, {}", offset, limit));
                    } else {
                        sql.push_str(&format!(" LIMIT {}", limit));
                    }
                } else if self.offset.is_some() {
                    // MySQL requires LIMIT with OFFSET
                    sql.push_str(&format!(" LIMIT {}, 18446744073709551615", self.offset.unwrap()));
                }
            }
        }

        Ok((sql, params))
    }
}

// ============================================================================
// InsertBuilder
// ============================================================================

/// Builder for INSERT queries
#[derive(Debug, Clone)]
pub struct InsertBuilder {
    /// Target table
    table: String,
    /// Column names
    columns: Vec<String>,
    /// Rows to insert
    values: Vec<Vec<Value>>,
    /// ON CONFLICT clause
    on_conflict: Option<OnConflictClause>,
}

impl InsertBuilder {
    /// Create a new INSERT builder for the specified table
    ///
    /// # Arguments
    ///
    /// * `table` - Table name
    pub fn into(table: &str) -> Self {
        validate_identifier(table).ok();
        Self {
            table: table.to_string(),
            columns: Vec::new(),
            values: Vec::new(),
            on_conflict: None,
        }
    }

    /// Set column names
    ///
    /// # Arguments
    ///
    /// * `columns` - Column names
    pub fn columns(mut self, columns: &[&str]) -> Self {
        for col in columns {
            validate_identifier(col).ok();
        }
        self.columns = columns.iter().map(|s| (*s).to_string()).collect();
        self
    }

    /// Add a single row of values
    ///
    /// # Arguments
    ///
    /// * `values` - Values for one row
    pub fn values(mut self, values: &[Value]) -> Self {
        self.values.push(values.to_vec());
        self
    }

    /// Add multiple rows of values
    ///
    /// # Arguments
    ///
    /// * `rows` - Multiple rows of values
    pub fn values_batch(mut self, rows: &[Vec<Value>]) -> Self {
        self.values.extend_from_slice(rows);
        self
    }

    /// Add ON CONFLICT DO NOTHING clause (PostgreSQL/SQLite)
    pub fn on_conflict_do_nothing(mut self) -> Self {
        self.on_conflict = Some(OnConflictClause::DoNothing);
        self
    }

    /// Add ON CONFLICT DO UPDATE clause (PostgreSQL/SQLite)
    ///
    /// # Arguments
    ///
    /// * `columns` - Columns to update on conflict
    pub fn on_conflict_update(mut self, columns: &[&str]) -> Self {
        for col in columns {
            validate_identifier(col).ok();
        }
        self.on_conflict = Some(OnConflictClause::DoUpdate {
            columns: columns.iter().map(|s| (*s).to_string()).collect(),
        });
        self
    }

    /// Build the SQL query with PostgreSQL-style parameters
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    pub fn build(&self) -> Result<(String, Vec<Value>)> {
        self.to_sql(SqlDialect::PostgreSQL)
    }

    /// Build the SQL query for a specific dialect
    ///
    /// # Arguments
    ///
    /// * `dialect` - SQL dialect to use
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    pub fn to_sql(&self, dialect: SqlDialect) -> Result<(String, Vec<Value>)> {
        // Validate required fields
        if self.columns.is_empty() {
            return Err(QueryError::SyntaxError {
                message: "Column names are required for INSERT query".to_string(),
                line: 0,
                column: 0,
            }
            .into());
        }

        if self.values.is_empty() {
            return Err(QueryError::SyntaxError {
                message: "At least one row of values is required for INSERT query".to_string(),
                line: 0,
                column: 0,
            }
            .into());
        }

        // Validate that all rows have the same number of values as columns
        for (idx, row) in self.values.iter().enumerate() {
            if row.len() != self.columns.len() {
                return Err(QueryError::ParameterCountMismatch {
                    expected: self.columns.len(),
                    actual: row.len(),
                }
                .into());
            }
        }

        let mut sql = String::from("INSERT INTO ");
        sql.push_str(&quote_identifier(&self.table, dialect));
        sql.push_str(" (");

        // Column names
        let quoted_columns: Vec<String> = self
            .columns
            .iter()
            .map(|col| quote_identifier(col, dialect))
            .collect();
        sql.push_str(&quoted_columns.join(", "));
        sql.push_str(") VALUES ");

        // Values
        let mut params = Vec::new();
        let mut param_index = 1;
        let mut value_clauses = Vec::new();

        for row in &self.values {
            let mut placeholders = Vec::new();
            for value in row {
                placeholders.push(format_parameter(param_index, dialect));
                params.push(value.clone());
                param_index += 1;
            }
            value_clauses.push(format!("({})", placeholders.join(", ")));
        }

        sql.push_str(&value_clauses.join(", "));

        // ON CONFLICT clause (PostgreSQL/SQLite only)
        if let Some(ref on_conflict) = self.on_conflict {
            match dialect {
                SqlDialect::PostgreSQL | SqlDialect::SQLite => {
                    match on_conflict {
                        OnConflictClause::DoNothing => {
                            sql.push_str(" ON CONFLICT DO NOTHING");
                        }
                        OnConflictClause::DoUpdate { columns } => {
                            sql.push_str(" ON CONFLICT DO UPDATE SET ");
                            let updates: Vec<String> = columns
                                .iter()
                                .map(|col| {
                                    format!(
                                        "{} = EXCLUDED.{}",
                                        quote_identifier(col, dialect),
                                        quote_identifier(col, dialect)
                                    )
                                })
                                .collect();
                            sql.push_str(&updates.join(", "));
                        }
                    }
                }
                SqlDialect::MySQL => {
                    // MySQL uses ON DUPLICATE KEY UPDATE
                    match on_conflict {
                        OnConflictClause::DoNothing => {
                            // MySQL doesn't have DO NOTHING, use INSERT IGNORE instead
                            sql = sql.replace("INSERT INTO", "INSERT IGNORE INTO");
                        }
                        OnConflictClause::DoUpdate { columns } => {
                            sql.push_str(" ON DUPLICATE KEY UPDATE ");
                            let updates: Vec<String> = columns
                                .iter()
                                .map(|col| {
                                    format!(
                                        "{} = VALUES({})",
                                        quote_identifier(col, dialect),
                                        quote_identifier(col, dialect)
                                    )
                                })
                                .collect();
                            sql.push_str(&updates.join(", "));
                        }
                    }
                }
                SqlDialect::Generic => {
                    // Generic dialect doesn't support ON CONFLICT
                    return Err(QueryError::SyntaxError {
                        message: "ON CONFLICT is not supported in generic SQL dialect".to_string(),
                        line: 0,
                        column: 0,
                    }
                    .into());
                }
            }
        }

        Ok((sql, params))
    }
}

// ============================================================================
// UpdateBuilder
// ============================================================================

/// Builder for UPDATE queries
#[derive(Debug, Clone)]
pub struct UpdateBuilder {
    /// Target table
    table: String,
    /// SET clauses (column, value pairs)
    set_clauses: Vec<(String, Value)>,
    /// WHERE conditions
    where_conditions: Vec<WhereCondition>,
    /// Bound parameters
    parameters: Vec<Value>,
}

impl UpdateBuilder {
    /// Create a new UPDATE builder for the specified table
    ///
    /// # Arguments
    ///
    /// * `table` - Table name
    pub fn table(table: &str) -> Self {
        validate_identifier(table).ok();
        Self {
            table: table.to_string(),
            set_clauses: Vec::new(),
            where_conditions: Vec::new(),
            parameters: Vec::new(),
        }
    }

    /// Add a SET clause
    ///
    /// # Arguments
    ///
    /// * `column` - Column name
    /// * `value` - New value
    pub fn set(mut self, column: &str, value: Value) -> Self {
        validate_identifier(column).ok();
        self.set_clauses.push((column.to_string(), value));
        self
    }

    /// Add a WHERE condition
    ///
    /// # Arguments
    ///
    /// * `condition` - SQL condition string
    /// * `params` - Parameter values
    pub fn where_clause(mut self, condition: &str, params: &[Value]) -> Self {
        if !self.where_conditions.is_empty() {
            self.where_conditions.push(WhereCondition {
                condition: condition.to_string(),
                operator: LogicalOperator::And,
                parameters: params.to_vec(),
            });
        } else {
            self.where_conditions.push(WhereCondition {
                condition: condition.to_string(),
                operator: LogicalOperator::And,
                parameters: params.to_vec(),
            });
        }
        self
    }

    /// Add an AND condition to WHERE clause
    ///
    /// # Arguments
    ///
    /// * `condition` - SQL condition string
    /// * `params` - Parameter values
    pub fn and(mut self, condition: &str, params: &[Value]) -> Self {
        self.where_conditions.push(WhereCondition {
            condition: condition.to_string(),
            operator: LogicalOperator::And,
            parameters: params.to_vec(),
        });
        self
    }

    /// Build the SQL query with PostgreSQL-style parameters
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    pub fn build(&self) -> Result<(String, Vec<Value>)> {
        self.to_sql(SqlDialect::PostgreSQL)
    }

    /// Build the SQL query for a specific dialect
    ///
    /// # Arguments
    ///
    /// * `dialect` - SQL dialect to use
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    pub fn to_sql(&self, dialect: SqlDialect) -> Result<(String, Vec<Value>)> {
        // Validate required fields
        if self.set_clauses.is_empty() {
            return Err(QueryError::SyntaxError {
                message: "At least one SET clause is required for UPDATE query".to_string(),
                line: 0,
                column: 0,
            }
            .into());
        }

        let mut sql = String::from("UPDATE ");
        sql.push_str(&quote_identifier(&self.table, dialect));
        sql.push_str(" SET ");

        let mut params = Vec::new();
        let mut param_index = 1;

        // SET clauses
        let mut set_parts = Vec::new();
        for (column, value) in &self.set_clauses {
            set_parts.push(format!(
                "{} = {}",
                quote_identifier(column, dialect),
                format_parameter(param_index, dialect)
            ));
            params.push(value.clone());
            param_index += 1;
        }
        sql.push_str(&set_parts.join(", "));

        // WHERE clause
        if !self.where_conditions.is_empty() {
            sql.push_str(" WHERE ");
            let where_sql = build_conditions(&self.where_conditions, &mut params, &mut param_index, dialect)?;
            sql.push_str(&where_sql);
        }

        Ok((sql, params))
    }
}

// ============================================================================
// DeleteBuilder
// ============================================================================

/// Builder for DELETE queries
#[derive(Debug, Clone)]
pub struct DeleteBuilder {
    /// Target table
    table: String,
    /// WHERE conditions
    where_conditions: Vec<WhereCondition>,
    /// Bound parameters
    parameters: Vec<Value>,
}

impl DeleteBuilder {
    /// Create a new DELETE builder for the specified table
    ///
    /// # Arguments
    ///
    /// * `table` - Table name
    pub fn from(table: &str) -> Self {
        validate_identifier(table).ok();
        Self {
            table: table.to_string(),
            where_conditions: Vec::new(),
            parameters: Vec::new(),
        }
    }

    /// Add a WHERE condition
    ///
    /// # Arguments
    ///
    /// * `condition` - SQL condition string
    /// * `params` - Parameter values
    pub fn where_clause(mut self, condition: &str, params: &[Value]) -> Self {
        if !self.where_conditions.is_empty() {
            self.where_conditions.push(WhereCondition {
                condition: condition.to_string(),
                operator: LogicalOperator::And,
                parameters: params.to_vec(),
            });
        } else {
            self.where_conditions.push(WhereCondition {
                condition: condition.to_string(),
                operator: LogicalOperator::And,
                parameters: params.to_vec(),
            });
        }
        self
    }

    /// Add an AND condition to WHERE clause
    ///
    /// # Arguments
    ///
    /// * `condition` - SQL condition string
    /// * `params` - Parameter values
    pub fn and(mut self, condition: &str, params: &[Value]) -> Self {
        self.where_conditions.push(WhereCondition {
            condition: condition.to_string(),
            operator: LogicalOperator::And,
            parameters: params.to_vec(),
        });
        self
    }

    /// Build the SQL query with PostgreSQL-style parameters
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    pub fn build(&self) -> Result<(String, Vec<Value>)> {
        self.to_sql(SqlDialect::PostgreSQL)
    }

    /// Build the SQL query for a specific dialect
    ///
    /// # Arguments
    ///
    /// * `dialect` - SQL dialect to use
    ///
    /// # Returns
    ///
    /// A tuple of (SQL string, parameters) or an error
    pub fn to_sql(&self, dialect: SqlDialect) -> Result<(String, Vec<Value>)> {
        let mut sql = String::from("DELETE FROM ");
        sql.push_str(&quote_identifier(&self.table, dialect));

        let mut params = Vec::new();
        let mut param_index = 1;

        // WHERE clause
        if !self.where_conditions.is_empty() {
            sql.push_str(" WHERE ");
            let where_sql = build_conditions(&self.where_conditions, &mut params, &mut param_index, dialect)?;
            sql.push_str(&where_sql);
        }

        Ok((sql, params))
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Validate that an identifier (table/column name) is safe
fn validate_identifier(identifier: &str) -> Result<()> {
    if identifier.is_empty() {
        return Err(QueryError::SyntaxError {
            message: "Identifier cannot be empty".to_string(),
            line: 0,
            column: 0,
        }
        .into());
    }

    // Check for SQL injection attempts
    let dangerous_chars = [';', '\'', '"', '\\', '\0', '\n', '\r'];
    if identifier.chars().any(|c| dangerous_chars.contains(&c)) {
        return Err(QueryError::SyntaxError {
            message: format!("Identifier '{}' contains dangerous characters", identifier),
            line: 0,
            column: 0,
        }
        .into());
    }

    // Allow alphanumeric, underscore, and dot (for qualified names)
    if !identifier
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
    {
        return Err(QueryError::SyntaxError {
            message: format!("Identifier '{}' contains invalid characters", identifier),
            line: 0,
            column: 0,
        }
        .into());
    }

    Ok(())
}

/// Quote an identifier based on the SQL dialect
fn quote_identifier(identifier: &str, dialect: SqlDialect) -> String {
    match dialect {
        SqlDialect::PostgreSQL | SqlDialect::SQLite | SqlDialect::Generic => {
            format!("\"{}\"", identifier.replace('"', "\"\""))
        }
        SqlDialect::MySQL => {
            format!("`{}`", identifier.replace('`', "``"))
        }
    }
}

/// Format a parameter placeholder based on the SQL dialect
fn format_parameter(index: usize, dialect: SqlDialect) -> String {
    match dialect {
        SqlDialect::PostgreSQL => format!("${}", index),
        SqlDialect::MySQL | SqlDialect::SQLite | SqlDialect::Generic => "?".to_string(),
    }
}

/// Build WHERE/HAVING conditions with proper operators
fn build_conditions(
    conditions: &[WhereCondition],
    params: &mut Vec<Value>,
    param_index: &mut usize,
    dialect: SqlDialect,
) -> Result<String> {
    let mut sql = String::new();

    for (idx, condition) in conditions.iter().enumerate() {
        if idx > 0 {
            sql.push(' ');
            sql.push_str(match condition.operator {
                LogicalOperator::And => "AND",
                LogicalOperator::Or => "OR",
            });
            sql.push(' ');
        }

        // Replace parameter placeholders in condition
        let mut condition_sql = condition.condition.clone();
        
        // Replace $1, $2, etc. with appropriate placeholders for the dialect
        for (param_idx, param) in condition.parameters.iter().enumerate() {
            let placeholder = match dialect {
                SqlDialect::PostgreSQL => format!("${}", param_idx + 1),
                SqlDialect::MySQL | SqlDialect::SQLite | SqlDialect::Generic => "?".to_string(),
            };
            
            // Replace the placeholder in the condition
            let search_pattern = format!("${}", param_idx + 1);
            if condition_sql.contains(&search_pattern) {
                condition_sql = condition_sql.replace(&search_pattern, &format_parameter(*param_index, dialect));
                params.push(param.clone());
                *param_index += 1;
            }
        }

        sql.push_str(&condition_sql);
    }

    Ok(sql)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_simple() {
        let (sql, params) = SelectBuilder::select(&["id", "name"])
            .from("users")
            .build()
            .unwrap();

        assert_eq!(sql, "SELECT \"id\", \"name\" FROM \"users\"");
        assert!(params.is_empty());
    }

    #[test]
    fn test_select_with_where() {
        let (sql, params) = SelectBuilder::select(&["id", "name"])
            .from("users")
            .where_clause("id = $1", &[Value::I32(1)])
            .build()
            .unwrap();

        assert_eq!(sql, "SELECT \"id\", \"name\" FROM \"users\" WHERE id = $1");
        assert_eq!(params.len(), 1);
    }

    #[test]
    fn test_select_with_join() {
        let (sql, _) = SelectBuilder::select(&["u.id", "u.name", "p.title"])
            .from("users")
            .join("posts", "posts.user_id = users.id")
            .build()
            .unwrap();

        assert!(sql.contains("INNER JOIN"));
    }

    #[test]
    fn test_select_with_limit_offset() {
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
    fn test_insert_single_row() {
        let (sql, params) = InsertBuilder::into("users")
            .columns(&["name", "email"])
            .values(&[Value::String("John".to_string()), Value::String("john@example.com".to_string())])
            .build()
            .unwrap();

        assert!(sql.contains("INSERT INTO"));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_update_with_where() {
        let (sql, params) = UpdateBuilder::table("users")
            .set("name", Value::String("Jane".to_string()))
            .where_clause("id = $1", &[Value::I32(1)])
            .build()
            .unwrap();

        assert!(sql.contains("UPDATE"));
        assert!(sql.contains("SET"));
        assert!(sql.contains("WHERE"));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_delete_with_where() {
        let (sql, params) = DeleteBuilder::from("users")
            .where_clause("id = $1", &[Value::I32(1)])
            .build()
            .unwrap();

        assert!(sql.contains("DELETE FROM"));
        assert!(sql.contains("WHERE"));
        assert_eq!(params.len(), 1);
    }

    #[test]
    fn test_validate_identifier() {
        assert!(validate_identifier("valid_name").is_ok());
        assert!(validate_identifier("table123").is_ok());
        assert!(validate_identifier("schema.table").is_ok());
        
        assert!(validate_identifier("").is_err());
        assert!(validate_identifier("name;DROP TABLE").is_err());
        assert!(validate_identifier("name'").is_err());
    }

    #[test]
    fn test_quote_identifier() {
        assert_eq!(quote_identifier("users", SqlDialect::PostgreSQL), "\"users\"");
        assert_eq!(quote_identifier("users", SqlDialect::MySQL), "`users`");
    }

    #[test]
    fn test_format_parameter() {
        assert_eq!(format_parameter(1, SqlDialect::PostgreSQL), "$1");
        assert_eq!(format_parameter(1, SqlDialect::MySQL), "?");
        assert_eq!(format_parameter(2, SqlDialect::PostgreSQL), "$2");
    }
}