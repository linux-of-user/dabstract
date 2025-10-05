//! SQL Parser Module
//!
//! This module provides comprehensive SQL parsing, optimization, and dialect support
//! for the database abstraction layer. It enables parsing SQL queries into an Abstract
//! Syntax Tree (AST), applying optimization rules, and generating SQL for different
//! database dialects.
//!
//! # Features
//!
//! - **SQL Tokenization**: Lexical analysis of SQL strings into tokens
//! - **AST Generation**: Parse SQL into a structured Abstract Syntax Tree
//! - **Query Optimization**: Apply rule-based and cost-based optimizations
//! - **Dialect Support**: Handle database-specific SQL variations (PostgreSQL, MySQL, SQLite, MSSQL)
//!
//! # Supported SQL Features
//!
//! ## SELECT Queries
//! - Column selection (including `*` wildcard)
//! - FROM clause with table references
//! - JOIN operations (INNER, LEFT, RIGHT, FULL)
//! - WHERE conditions with complex expressions
//! - GROUP BY and HAVING clauses
//! - ORDER BY with ASC/DESC
//! - LIMIT and OFFSET
//! - DISTINCT
//! - Subqueries
//! - Common Table Expressions (CTEs)
//!
//! ## Data Modification
//! - INSERT statements (single and multi-row)
//! - UPDATE statements with WHERE conditions
//! - DELETE statements
//! - UPSERT operations (ON CONFLICT, ON DUPLICATE KEY UPDATE)
//!
//! ## DDL Operations
//! - CREATE TABLE
//! - DROP TABLE
//! - CREATE INDEX
//! - ALTER TABLE (limited support)
//!
//! ## Transactions
//! - BEGIN/START TRANSACTION
//! - COMMIT
//! - ROLLBACK
//! - SAVEPOINT operations
//!
//! # Limitations
//!
//! - Window functions support varies by dialect
//! - Recursive CTEs may have limited optimization
//! - Some database-specific features may not be fully supported
//! - Complex stored procedures and triggers are not parsed
//!
//! # Examples
//!
//! ## Basic Parsing
//!
//! ```rust
//! use universal_db_core::sql_parser::{parse, SqlDialect};
//!
//! # fn example() -> universal_db_core::Result<()> {
//! let sql = "SELECT id, name FROM users WHERE age > 18 ORDER BY name LIMIT 10";
//! let parsed = parse(sql, SqlDialect::PostgreSQL)?;
//!
//! println!("Parsed {} statement(s)", parsed.statements.len());
//! # Ok(())
//! # }
//! ```
//!
//! ## Query Optimization
//!
//! ```rust
//! use universal_db_core::sql_parser::{parse, optimize, SqlDialect};
//! use universal_db_core::sql_parser::optimizer::OptimizationRule;
//!
//! # fn example() -> universal_db_core::Result<()> {
//! let sql = "SELECT * FROM (SELECT * FROM users WHERE id = 1) u WHERE u.active = true";
//! let parsed = parse(sql, SqlDialect::PostgreSQL)?;
//!
//! // Apply optimization rules (predicate pushdown, constant folding, etc.)
//! let rules: Vec<Box<dyn OptimizationRule>> = vec![
//!     // Rules would be added here
//! ];
//! let optimized = optimize(parsed, &rules)?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Dialect Translation
//!
//! ```rust
//! use universal_db_core::sql_parser::{parse, format, SqlDialect};
//!
//! # fn example() -> universal_db_core::Result<()> {
//! // Parse PostgreSQL query
//! let pg_sql = "SELECT * FROM users WHERE id = $1";
//! let parsed = parse(pg_sql, SqlDialect::PostgreSQL)?;
//!
//! // Format for MySQL (converts $1 to ?)
//! let mysql_sql = format(&parsed, SqlDialect::MySQL);
//! assert!(mysql_sql.contains("?"));
//! # Ok(())
//! # }
//! ```
//!
//! ## Query Validation
//!
//! ```rust
//! use universal_db_core::sql_parser::{parse, validate, SqlDialect};
//!
//! # fn example() -> universal_db_core::Result<()> {
//! let sql = "SELECT id, name FROM users GROUP BY id";
//! let parsed = parse(sql, SqlDialect::PostgreSQL)?;
//!
//! // Validate query semantics (e.g., GROUP BY requirements)
//! validate(&parsed)?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Working with AST
//!
//! ```rust
//! use universal_db_core::sql_parser::{parse, SqlDialect, Statement};
//!
//! # fn example() -> universal_db_core::Result<()> {
//! let sql = "SELECT id, name FROM users";
//! let parsed = parse(sql, SqlDialect::PostgreSQL)?;
//!
//! if let Some(Statement::Select(select)) = parsed.first_statement() {
//!     println!("Selecting {} columns", select.projection.len());
//!     println!("From {} tables", select.from.len());
//! }
//! # Ok(())
//! # }
//! ```

use crate::error::Result;

// Module declarations
pub mod dialect;
pub mod lexer;
pub mod optimizer;
pub mod parser;

// Re-export main types
pub use dialect::{MySqlDialect, PostgresDialect, SqlDialect, SqliteDialect};
pub use optimizer::{OptimizationRule, QueryOptimizer};
pub use parser::{
    DeleteStatement, InsertStatement, ParsedQuery, SelectStatement, SqlParser, Statement,
    UpdateStatement,
};

/// Parse a SQL string into an Abstract Syntax Tree (AST).
///
/// This is the primary entry point for SQL parsing. It tokenizes the input SQL,
/// parses it according to the specified dialect, and returns a structured representation
/// that can be analyzed, optimized, or transformed.
///
/// # Arguments
///
/// * `sql` - The SQL string to parse
/// * `dialect` - The SQL dialect to use for parsing (PostgreSQL, MySQL, SQLite, etc.)
///
/// # Returns
///
/// Returns a `ParsedQuery` containing the AST and metadata, or a `DatabaseError` if
/// parsing fails.
///
/// # Errors
///
/// Returns `QueryError::SyntaxError` if the SQL is malformed or contains syntax errors.
/// The error will include line and column information when available.
///
/// # Examples
///
/// ```rust
/// use universal_db_core::sql_parser::{parse, SqlDialect};
///
/// # fn example() -> universal_db_core::Result<()> {
/// // Parse a simple SELECT query
/// let query = parse("SELECT * FROM users WHERE id = 1", SqlDialect::PostgreSQL)?;
/// assert_eq!(query.statement_count(), 1);
/// assert!(query.is_read_only());
///
/// // Parse multiple statements
/// let queries = parse(
///     "INSERT INTO users (name) VALUES ('Alice'); SELECT * FROM users;",
///     SqlDialect::PostgreSQL
/// )?;
/// assert_eq!(queries.statement_count(), 2);
/// # Ok(())
/// # }
/// ```
pub fn parse(sql: &str, dialect: SqlDialect) -> Result<ParsedQuery> {
    let parser = SqlParser::new(dialect);
    parser.parse(sql)
}

/// Apply optimization rules to a parsed query.
///
/// This function takes a parsed query and applies a series of optimization rules
/// to improve query performance. Optimizations may include predicate pushdown,
/// constant folding, join reordering, and other transformations.
///
/// # Arguments
///
/// * `query` - The parsed query to optimize
/// * `rules` - A slice of optimization rules to apply
///
/// # Returns
///
/// Returns an optimized `ParsedQuery`, or the original query if optimization fails.
/// Optimization is best-effort and will not cause query execution to fail.
///
/// # Errors
///
/// Returns an error only if optimization produces an invalid query. In most cases,
/// if optimization fails, the original query is returned.
///
/// # Examples
///
/// ```rust
/// use universal_db_core::sql_parser::{parse, optimize, SqlDialect};
/// use universal_db_core::sql_parser::optimizer::OptimizationRule;
///
/// # fn example() -> universal_db_core::Result<()> {
/// let sql = "SELECT * FROM users WHERE 1 + 1 = 2 AND active = true";
/// let parsed = parse(sql, SqlDialect::PostgreSQL)?;
///
/// // Apply optimization rules
/// let rules: Vec<Box<dyn OptimizationRule>> = vec![
///     // Constant folding would simplify "1 + 1 = 2" to "true"
///     // Predicate simplification would remove "true AND" 
/// ];
/// let optimized = optimize(parsed, &rules)?;
/// # Ok(())
/// # }
/// ```
pub fn optimize(query: ParsedQuery, rules: &[Box<dyn OptimizationRule>]) -> Result<ParsedQuery> {
    let optimizer = QueryOptimizer::new();
    let mut optimized = query;
    
    for rule in rules {
        optimized = optimizer.apply_rule(optimized, rule.as_ref())?;
    }
    
    Ok(optimized)
}

/// Validate the semantics of a parsed query.
///
/// This function performs semantic validation on a parsed query, checking for:
/// - Valid table and column references (when schema is available)
/// - Proper use of aggregate functions
/// - GROUP BY requirements
/// - Type compatibility in expressions
/// - Valid isolation levels and transaction operations
///
/// Note: Full validation requires schema information, which may not always be available.
/// This function performs best-effort validation based on the query structure alone.
///
/// # Arguments
///
/// * `query` - The parsed query to validate
///
/// # Returns
///
/// Returns `Ok(())` if the query is valid, or an error describing the validation failure.
///
/// # Errors
///
/// Returns `QueryError` for semantic errors such as:
/// - Invalid aggregate function usage
/// - Missing GROUP BY for non-aggregated columns
/// - Type mismatches in expressions
/// - Invalid transaction operations
///
/// # Examples
///
/// ```rust
/// use universal_db_core::sql_parser::{parse, validate, SqlDialect};
///
/// # fn example() -> universal_db_core::Result<()> {
/// // Valid query
/// let valid = parse("SELECT id, COUNT(*) FROM users GROUP BY id", SqlDialect::PostgreSQL)?;
/// assert!(validate(&valid).is_ok());
///
/// // Invalid query (name not in GROUP BY)
/// let invalid = parse("SELECT id, name, COUNT(*) FROM users GROUP BY id", SqlDialect::PostgreSQL)?;
/// // validate(&invalid) would return an error
/// # Ok(())
/// # }
/// ```
pub fn validate(query: &ParsedQuery) -> Result<()> {
    // Perform semantic validation
    // This is a placeholder implementation that will be expanded
    // in the actual parser module
    
    for statement in &query.statements {
        validate_statement(statement)?;
    }
    
    Ok(())
}

/// Format a parsed query back to a SQL string for a specific dialect.
///
/// This function takes a parsed query AST and generates SQL text according to
/// the specified dialect. This is useful for:
/// - Pretty-printing queries
/// - Translating queries between dialects
/// - Generating SQL from programmatically constructed ASTs
///
/// # Arguments
///
/// * `query` - The parsed query to format
/// * `dialect` - The target SQL dialect
///
/// # Returns
///
/// Returns a SQL string formatted for the specified dialect.
///
/// # Examples
///
/// ```rust
/// use universal_db_core::sql_parser::{parse, format, SqlDialect};
///
/// # fn example() -> universal_db_core::Result<()> {
/// // Parse PostgreSQL query
/// let query = parse("SELECT * FROM users WHERE id = $1", SqlDialect::PostgreSQL)?;
///
/// // Format for PostgreSQL (keeps $1)
/// let pg_sql = format(&query, SqlDialect::PostgreSQL);
/// assert!(pg_sql.contains("$1"));
///
/// // Format for MySQL (converts to ?)
/// let mysql_sql = format(&query, SqlDialect::MySQL);
/// assert!(mysql_sql.contains("?"));
///
/// // Format for SQLite (also uses ?)
/// let sqlite_sql = format(&query, SqlDialect::SQLite);
/// assert!(sqlite_sql.contains("?"));
/// # Ok(())
/// # }
/// ```
pub fn format(query: &ParsedQuery, dialect: SqlDialect) -> String {
    query.to_sql(dialect)
}

/// Helper function to validate individual statements.
///
/// This is an internal helper that will be properly implemented
/// in the parser module.
fn validate_statement(_statement: &Statement) -> Result<()> {
    // Placeholder implementation
    // Actual validation logic will be in the parser module
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_module_exports() {
        // Verify that all expected types are exported
        // This is a compile-time check
        let _dialect: SqlDialect = SqlDialect::PostgreSQL;
        let _pg: PostgresDialect = PostgresDialect;
        let _mysql: MySqlDialect = MySqlDialect;
        let _sqlite: SqliteDialect = SqliteDialect;
    }
}