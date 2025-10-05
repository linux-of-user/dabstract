//! SQL dialect support for different database systems
//!
//! This module provides dialect-specific SQL syntax handling, feature detection,
//! translation between dialects, and compatibility checking.

use crate::{DatabaseType, error::{DatabaseError, QueryError, Result}};
use std::collections::HashMap;

// ============================================================================
// Core Dialect Types
// ============================================================================

/// SQL dialect enumeration for supported database systems
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlDialect {
    /// PostgreSQL dialect
    PostgreSQL,
    
    /// MySQL/MariaDB dialect
    MySQL,
    
    /// SQLite dialect
    SQLite,
    
    /// Microsoft SQL Server dialect
    MSSQL,
    
    /// Oracle Database dialect
    Oracle,
    
    /// Generic ANSI SQL dialect
    Generic,
}

/// SQL features that vary by dialect
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlFeature {
    /// RETURNING clause support (PostgreSQL, SQLite 3.35+)
    ReturningClause,
    
    /// ON CONFLICT clause (PostgreSQL, SQLite)
    OnConflict,
    
    /// ON DUPLICATE KEY UPDATE (MySQL)
    OnDuplicateKeyUpdate,
    
    /// UPSERT/MERGE support
    Upsert,
    
    /// WITH clause (Common Table Expressions)
    CommonTableExpressions,
    
    /// Recursive CTEs
    RecursiveCTE,
    
    /// Window functions (OVER clause)
    WindowFunctions,
    
    /// JSON operators (->, ->>)
    JsonOperators,
    
    /// Array data types
    ArrayTypes,
    
    /// Full-text search
    FullTextSearch,
    
    /// Transactional DDL statements
    TransactionalDDL,
    
    /// Savepoint support
    Savepoints,
    
    /// Named parameters (@param, :param)
    NamedParameters,
    
    /// Positional parameters ($1, ?)
    PositionalParameters,
    
    /// LIMIT/OFFSET syntax
    LimitOffset,
    
    /// TOP N syntax (MSSQL)
    TopN,
    
    /// FETCH FIRST syntax (ANSI SQL)
    FetchFirst,
}

/// Source location in SQL query
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLocation {
    /// Line number (1-indexed)
    pub line: usize,
    
    /// Column number (1-indexed)
    pub column: usize,
    
    /// Byte offset in source
    pub offset: usize,
}

/// Compatibility issue found during validation
#[derive(Debug, Clone)]
pub struct CompatibilityIssue {
    /// Unsupported feature
    pub feature: SqlFeature,
    
    /// Location in query where issue was found
    pub location: Option<SourceLocation>,
    
    /// Description of the issue
    pub message: String,
    
    /// Suggested alternative or workaround
    pub suggestion: Option<String>,
}

// ============================================================================
// SqlDialect Implementation
// ============================================================================

impl SqlDialect {
    /// Convert from DatabaseType to SqlDialect
    ///
    /// # Arguments
    ///
    /// * `db_type` - Database type to convert
    ///
    /// # Returns
    ///
    /// Corresponding SQL dialect
    pub fn from_database_type(db_type: DatabaseType) -> Self {
        match db_type {
            DatabaseType::PostgreSQL | DatabaseType::CockroachDB => SqlDialect::PostgreSQL,
            DatabaseType::MySQL => SqlDialect::MySQL,
            DatabaseType::SQLite => SqlDialect::SQLite,
            DatabaseType::MSSQL => SqlDialect::MSSQL,
            DatabaseType::Oracle => SqlDialect::Oracle,
            _ => SqlDialect::Generic,
        }
    }
    
    /// Check if dialect supports a specific feature
    ///
    /// # Arguments
    ///
    /// * `feature` - SQL feature to check
    ///
    /// # Returns
    ///
    /// `true` if feature is supported, `false` otherwise
    pub fn supports_feature(&self, feature: SqlFeature) -> bool {
        match (self, feature) {
            // PostgreSQL features
            (SqlDialect::PostgreSQL, SqlFeature::ReturningClause) => true,
            (SqlDialect::PostgreSQL, SqlFeature::OnConflict) => true,
            (SqlDialect::PostgreSQL, SqlFeature::Upsert) => true,
            (SqlDialect::PostgreSQL, SqlFeature::CommonTableExpressions) => true,
            (SqlDialect::PostgreSQL, SqlFeature::RecursiveCTE) => true,
            (SqlDialect::PostgreSQL, SqlFeature::WindowFunctions) => true,
            (SqlDialect::PostgreSQL, SqlFeature::JsonOperators) => true,
            (SqlDialect::PostgreSQL, SqlFeature::ArrayTypes) => true,
            (SqlDialect::PostgreSQL, SqlFeature::FullTextSearch) => true,
            (SqlDialect::PostgreSQL, SqlFeature::TransactionalDDL) => true,
            (SqlDialect::PostgreSQL, SqlFeature::Savepoints) => true,
            (SqlDialect::PostgreSQL, SqlFeature::PositionalParameters) => true,
            (SqlDialect::PostgreSQL, SqlFeature::LimitOffset) => true,
            
            // MySQL features
            (SqlDialect::MySQL, SqlFeature::OnDuplicateKeyUpdate) => true,
            (SqlDialect::MySQL, SqlFeature::Upsert) => true,
            (SqlDialect::MySQL, SqlFeature::CommonTableExpressions) => true, // 8.0+
            (SqlDialect::MySQL, SqlFeature::RecursiveCTE) => true, // 8.0+
            (SqlDialect::MySQL, SqlFeature::WindowFunctions) => true, // 8.0+
            (SqlDialect::MySQL, SqlFeature::JsonOperators) => true, // 5.7+
            (SqlDialect::MySQL, SqlFeature::FullTextSearch) => true,
            (SqlDialect::MySQL, SqlFeature::PositionalParameters) => true,
            (SqlDialect::MySQL, SqlFeature::LimitOffset) => true,
            
            // SQLite features
            (SqlDialect::SQLite, SqlFeature::ReturningClause) => true, // 3.35+
            (SqlDialect::SQLite, SqlFeature::OnConflict) => true,
            (SqlDialect::SQLite, SqlFeature::Upsert) => true,
            (SqlDialect::SQLite, SqlFeature::CommonTableExpressions) => true,
            (SqlDialect::SQLite, SqlFeature::RecursiveCTE) => true,
            (SqlDialect::SQLite, SqlFeature::WindowFunctions) => true, // 3.25+
            (SqlDialect::SQLite, SqlFeature::Savepoints) => true,
            (SqlDialect::SQLite, SqlFeature::NamedParameters) => true,
            (SqlDialect::SQLite, SqlFeature::PositionalParameters) => true,
            (SqlDialect::SQLite, SqlFeature::LimitOffset) => true,
            
            // MSSQL features
            (SqlDialect::MSSQL, SqlFeature::CommonTableExpressions) => true,
            (SqlDialect::MSSQL, SqlFeature::RecursiveCTE) => true,
            (SqlDialect::MSSQL, SqlFeature::WindowFunctions) => true,
            (SqlDialect::MSSQL, SqlFeature::FullTextSearch) => true,
            (SqlDialect::MSSQL, SqlFeature::Savepoints) => true,
            (SqlDialect::MSSQL, SqlFeature::NamedParameters) => true,
            (SqlDialect::MSSQL, SqlFeature::TopN) => true,
            (SqlDialect::MSSQL, SqlFeature::FetchFirst) => true,
            
            // Oracle features
            (SqlDialect::Oracle, SqlFeature::CommonTableExpressions) => true,
            (SqlDialect::Oracle, SqlFeature::RecursiveCTE) => true,
            (SqlDialect::Oracle, SqlFeature::WindowFunctions) => true,
            (SqlDialect::Oracle, SqlFeature::FullTextSearch) => true,
            (SqlDialect::Oracle, SqlFeature::Savepoints) => true,
            (SqlDialect::Oracle, SqlFeature::NamedParameters) => true,
            (SqlDialect::Oracle, SqlFeature::FetchFirst) => true,
            
            // Generic SQL features (ANSI SQL)
            (SqlDialect::Generic, SqlFeature::CommonTableExpressions) => true,
            (SqlDialect::Generic, SqlFeature::WindowFunctions) => true,
            (SqlDialect::Generic, SqlFeature::LimitOffset) => true,
            (SqlDialect::Generic, SqlFeature::FetchFirst) => true,
            
            // Default: not supported
            _ => false,
        }
    }
    
    /// Get parameter placeholder format for this dialect
    ///
    /// # Arguments
    ///
    /// * `index` - Parameter index (1-based)
    ///
    /// # Returns
    ///
    /// Parameter placeholder string
    pub fn parameter_placeholder(&self, index: usize) -> String {
        match self {
            SqlDialect::PostgreSQL => format!("${}", index),
            SqlDialect::MySQL | SqlDialect::SQLite => "?".to_string(),
            SqlDialect::MSSQL => format!("@param{}", index),
            SqlDialect::Oracle => format!(":param{}", index),
            SqlDialect::Generic => "?".to_string(),
        }
    }
    
    /// Get identifier quote character for this dialect
    ///
    /// # Returns
    ///
    /// Character used to quote identifiers
    pub fn identifier_quote_char(&self) -> char {
        match self {
            SqlDialect::PostgreSQL | SqlDialect::SQLite | SqlDialect::Oracle => '"',
            SqlDialect::MySQL => '`',
            SqlDialect::MSSQL => '[',
            SqlDialect::Generic => '"',
        }
    }
    
    /// Get closing identifier quote character for this dialect
    ///
    /// # Returns
    ///
    /// Character used to close quoted identifiers
    pub fn identifier_close_quote_char(&self) -> char {
        match self {
            SqlDialect::MSSQL => ']',
            _ => self.identifier_quote_char(),
        }
    }
    
    /// Get string literal quote character for this dialect
    ///
    /// # Returns
    ///
    /// Character used to quote string literals
    pub fn string_quote_char(&self) -> char {
        '\''
    }
    
    /// Quote an identifier for this dialect
    ///
    /// # Arguments
    ///
    /// * `identifier` - Identifier to quote
    ///
    /// # Returns
    ///
    /// Quoted identifier string
    pub fn quote_identifier(&self, identifier: &str) -> String {
        let open = self.identifier_quote_char();
        let close = self.identifier_close_quote_char();
        format!("{}{}{}", open, identifier, close)
    }
    
    /// Get the name of this dialect
    pub fn name(&self) -> &'static str {
        match self {
            SqlDialect::PostgreSQL => "PostgreSQL",
            SqlDialect::MySQL => "MySQL",
            SqlDialect::SQLite => "SQLite",
            SqlDialect::MSSQL => "MSSQL",
            SqlDialect::Oracle => "Oracle",
            SqlDialect::Generic => "Generic",
        }
    }
}

// ============================================================================
// Dialect Translator
// ============================================================================

/// SQL dialect translator for converting SQL between dialects
pub struct DialectTranslator {
    function_mappings: HashMap<(SqlDialect, String), String>,
}

impl DialectTranslator {
    /// Create a new dialect translator with default function mappings
    pub fn new() -> Self {
        let mut translator = Self {
            function_mappings: HashMap::new(),
        };
        translator.initialize_function_mappings();
        translator
    }
    
    /// Initialize function name mappings between dialects
    fn initialize_function_mappings(&mut self) {
        // String functions
        self.add_mapping(SqlDialect::SQLite, "SUBSTRING", "SUBSTR");
        self.add_mapping(SqlDialect::MySQL, "SUBSTRING", "SUBSTR");
        
        // Date/time functions
        self.add_mapping(SqlDialect::MySQL, "CURRENT_TIMESTAMP", "NOW()");
        self.add_mapping(SqlDialect::MSSQL, "CURRENT_TIMESTAMP", "GETDATE()");
        
        // NULL handling
        self.add_mapping(SqlDialect::MySQL, "COALESCE", "IFNULL");
        self.add_mapping(SqlDialect::SQLite, "COALESCE", "IFNULL");
        
        // String concatenation
        self.add_mapping(SqlDialect::MySQL, "CONCAT_OP", "CONCAT");
        self.add_mapping(SqlDialect::MSSQL, "CONCAT_OP", "+");
    }
    
    /// Add a function mapping
    fn add_mapping(&mut self, dialect: SqlDialect, from: &str, to: &str) {
        self.function_mappings.insert(
            (dialect, from.to_uppercase()),
            to.to_string(),
        );
    }
    
    /// Translate SQL from one dialect to another
    ///
    /// # Arguments
    ///
    /// * `sql` - SQL query to translate
    /// * `from` - Source dialect
    /// * `to` - Target dialect
    ///
    /// # Returns
    ///
    /// Translated SQL or error
    pub fn translate(&self, sql: &str, from: SqlDialect, to: SqlDialect) -> Result<String> {
        if from == to {
            return Ok(sql.to_string());
        }
        
        let mut result = sql.to_string();
        
        // Translate parameter placeholders
        result = self.translate_parameters(&result, from, to)?;
        
        // Translate identifier quotes
        result = self.translate_identifier_quotes(&result, from, to);
        
        // Translate boolean literals
        result = self.translate_boolean_literals(&result, from, to);
        
        // Translate LIMIT/OFFSET syntax
        result = self.translate_limit_offset(&result, from, to)?;
        
        // Translate type casts
        result = self.translate_type_casts(&result, from, to);
        
        // Translate function names
        result = self.translate_functions(&result, to);
        
        Ok(result)
    }
    
    /// Translate parameter placeholders
    fn translate_parameters(&self, sql: &str, from: SqlDialect, to: SqlDialect) -> Result<String> {
        let mut result = sql.to_string();
        
        // PostgreSQL $1, $2, ... to other formats
        if matches!(from, SqlDialect::PostgreSQL) {
            let mut param_index = 1;
            while result.contains(&format!("${}", param_index)) {
                let from_placeholder = format!("${}", param_index);
                let to_placeholder = to.parameter_placeholder(param_index);
                result = result.replace(&from_placeholder, &to_placeholder);
                param_index += 1;
            }
        }
        
        // MSSQL @param1, @param2, ... to other formats
        if matches!(from, SqlDialect::MSSQL) {
            let mut param_index = 1;
            while result.contains(&format!("@param{}", param_index)) {
                let from_placeholder = format!("@param{}", param_index);
                let to_placeholder = to.parameter_placeholder(param_index);
                result = result.replace(&from_placeholder, &to_placeholder);
                param_index += 1;
            }
        }
        
        Ok(result)
    }
    
    /// Translate identifier quotes
    fn translate_identifier_quotes(&self, sql: &str, from: SqlDialect, to: SqlDialect) -> String {
        let from_open = from.identifier_quote_char();
        let from_close = from.identifier_close_quote_char();
        let to_open = to.identifier_quote_char();
        let to_close = to.identifier_close_quote_char();
        
        if from_open == to_open && from_close == to_close {
            return sql.to_string();
        }
        
        // Simple replacement (doesn't handle escaped quotes)
        sql.replace(from_open, &to_open.to_string())
            .replace(from_close, &to_close.to_string())
    }
    
    /// Translate boolean literals
    fn translate_boolean_literals(&self, sql: &str, from: SqlDialect, to: SqlDialect) -> String {
        let mut result = sql.to_string();
        
        // PostgreSQL true/false to numeric
        if matches!(from, SqlDialect::PostgreSQL) && !matches!(to, SqlDialect::PostgreSQL) {
            result = result.replace(" true", " 1");
            result = result.replace(" false", " 0");
            result = result.replace("(true)", "(1)");
            result = result.replace("(false)", "(0)");
        }
        
        // Numeric to PostgreSQL true/false
        if !matches!(from, SqlDialect::PostgreSQL) && matches!(to, SqlDialect::PostgreSQL) {
            // This is more complex and context-dependent
            // Simplified implementation
        }
        
        result
    }
    
    /// Translate LIMIT/OFFSET syntax
    fn translate_limit_offset(&self, sql: &str, from: SqlDialect, to: SqlDialect) -> Result<String> {
        let mut result = sql.to_string();
        
        // LIMIT/OFFSET to TOP (MSSQL)
        if matches!(to, SqlDialect::MSSQL) {
            // Simple pattern matching for LIMIT
            if let Some(limit_pos) = result.to_uppercase().find("LIMIT") {
                // Extract LIMIT value
                // This is a simplified implementation
                // Full implementation would use proper parsing
            }
        }
        
        Ok(result)
    }
    
    /// Translate type cast syntax
    fn translate_type_casts(&self, sql: &str, from: SqlDialect, to: SqlDialect) -> String {
        let mut result = sql.to_string();
        
        // PostgreSQL :: to CAST()
        if matches!(from, SqlDialect::PostgreSQL) && !matches!(to, SqlDialect::PostgreSQL) {
            // This requires proper parsing to handle correctly
            // Simplified implementation
        }
        
        result
    }
    
    /// Translate function names
    fn translate_functions(&self, sql: &str, to: SqlDialect) -> String {
        let mut result = sql.to_string();
        
        for ((dialect, from_func), to_func) in &self.function_mappings {
            if *dialect == to {
                result = result.replace(from_func, to_func);
            }
        }
        
        result
    }
}

impl Default for DialectTranslator {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Dialect Detection
// ============================================================================

/// Detect SQL dialect from query syntax
///
/// # Arguments
///
/// * `sql` - SQL query to analyze
///
/// # Returns
///
/// Detected dialect or None if unable to determine
pub fn detect_dialect(sql: &str) -> Option<SqlDialect> {
    let sql_upper = sql.to_uppercase();
    
    // PostgreSQL indicators
    if sql.contains("$1") || sql.contains("$2") || sql_upper.contains("RETURNING") {
        return Some(SqlDialect::PostgreSQL);
    }
    
    if sql_upper.contains("ON CONFLICT") || sql.contains("::") {
        return Some(SqlDialect::PostgreSQL);
    }
    
    // MySQL indicators
    if sql.contains('`') || sql_upper.contains("ON DUPLICATE KEY UPDATE") {
        return Some(SqlDialect::MySQL);
    }
    
    if sql_upper.contains("AUTO_INCREMENT") {
        return Some(SqlDialect::MySQL);
    }
    
    // MSSQL indicators
    if sql.contains('[') && sql.contains(']') {
        return Some(SqlDialect::MSSQL);
    }
    
    if sql_upper.contains("TOP ") || sql_upper.contains("IDENTITY(") {
        return Some(SqlDialect::MSSQL);
    }
    
    if sql.contains("@param") || sql_upper.contains("GETDATE()") {
        return Some(SqlDialect::MSSQL);
    }
    
    // SQLite indicators
    if sql_upper.contains("AUTOINCREMENT") {
        return Some(SqlDialect::SQLite);
    }
    
    // Oracle indicators
    if sql.contains(":param") || sql_upper.contains("DUAL") {
        return Some(SqlDialect::Oracle);
    }
    
    None
}

// ============================================================================
// Compatibility Checking
// ============================================================================

/// Check query compatibility with target dialect
///
/// # Arguments
///
/// * `sql` - SQL query to check
/// * `target_dialect` - Target dialect to validate against
///
/// # Returns
///
/// List of compatibility issues found
pub fn check_compatibility(sql: &str, target_dialect: SqlDialect) -> Vec<CompatibilityIssue> {
    let mut issues = Vec::new();
    let sql_upper = sql.to_uppercase();
    
    // Check RETURNING clause
    if sql_upper.contains("RETURNING") && !target_dialect.supports_feature(SqlFeature::ReturningClause) {
        issues.push(CompatibilityIssue {
            feature: SqlFeature::ReturningClause,
            location: None,
            message: format!("{} does not support RETURNING clause", target_dialect.name()),
            suggestion: Some("Use a separate SELECT query to retrieve inserted/updated values".to_string()),
        });
    }
    
    // Check ON CONFLICT
    if sql_upper.contains("ON CONFLICT") && !target_dialect.supports_feature(SqlFeature::OnConflict) {
        issues.push(CompatibilityIssue {
            feature: SqlFeature::OnConflict,
            location: None,
            message: format!("{} does not support ON CONFLICT clause", target_dialect.name()),
            suggestion: match target_dialect {
                SqlDialect::MySQL => Some("Use ON DUPLICATE KEY UPDATE instead".to_string()),
                SqlDialect::MSSQL => Some("Use MERGE statement instead".to_string()),
                _ => None,
            },
        });
    }
    
    // Check ON DUPLICATE KEY UPDATE
    if sql_upper.contains("ON DUPLICATE KEY UPDATE") && !target_dialect.supports_feature(SqlFeature::OnDuplicateKeyUpdate) {
        issues.push(CompatibilityIssue {
            feature: SqlFeature::OnDuplicateKeyUpdate,
            location: None,
            message: format!("{} does not support ON DUPLICATE KEY UPDATE", target_dialect.name()),
            suggestion: match target_dialect {
                SqlDialect::PostgreSQL | SqlDialect::SQLite => Some("Use ON CONFLICT DO UPDATE instead".to_string()),
                _ => None,
            },
        });
    }
    
    // Check array types
    if (sql_upper.contains("ARRAY[") || sql_upper.contains("ARRAY_")) 
        && !target_dialect.supports_feature(SqlFeature::ArrayTypes) {
        issues.push(CompatibilityIssue {
            feature: SqlFeature::ArrayTypes,
            location: None,
            message: format!("{} does not support array types", target_dialect.name()),
            suggestion: Some("Use separate tables or JSON columns instead".to_string()),
        });
    }
    
    // Check JSON operators
    if (sql.contains("->") || sql.contains("->>")) 
        && !target_dialect.supports_feature(SqlFeature::JsonOperators) {
        issues.push(CompatibilityIssue {
            feature: SqlFeature::JsonOperators,
            location: None,
            message: format!("{} does not support JSON operators", target_dialect.name()),
            suggestion: Some("Use JSON_EXTRACT() or similar functions instead".to_string()),
        });
    }
    
    // Check window functions
    if sql_upper.contains(" OVER(") && !target_dialect.supports_feature(SqlFeature::WindowFunctions) {
        issues.push(CompatibilityIssue {
            feature: SqlFeature::WindowFunctions,
            location: None,
            message: format!("{} does not support window functions", target_dialect.name()),
            suggestion: Some("Use subqueries or self-joins instead".to_string()),
        });
    }
    
    issues
}

// ============================================================================
// Function Mapping
// ============================================================================

/// Get dialect-specific function name
///
/// # Arguments
///
/// * `dialect` - Target dialect
/// * `standard_function` - Standard SQL function name
///
/// # Returns
///
/// Dialect-specific function name
pub fn map_function(dialect: SqlDialect, standard_function: &str) -> String {
    let translator = DialectTranslator::new();
    
    if let Some(mapped) = translator.function_mappings.get(&(dialect, standard_function.to_uppercase())) {
        mapped.clone()
    } else {
        standard_function.to_string()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dialect_from_database_type() {
        assert_eq!(SqlDialect::from_database_type(DatabaseType::PostgreSQL), SqlDialect::PostgreSQL);
        assert_eq!(SqlDialect::from_database_type(DatabaseType::MySQL), SqlDialect::MySQL);
        assert_eq!(SqlDialect::from_database_type(DatabaseType::SQLite), SqlDialect::SQLite);
        assert_eq!(SqlDialect::from_database_type(DatabaseType::MSSQL), SqlDialect::MSSQL);
    }

    #[test]
    fn test_feature_support() {
        assert!(SqlDialect::PostgreSQL.supports_feature(SqlFeature::ReturningClause));
        assert!(SqlDialect::PostgreSQL.supports_feature(SqlFeature::OnConflict));
        assert!(!SqlDialect::MySQL.supports_feature(SqlFeature::OnConflict));
        assert!(SqlDialect::MySQL.supports_feature(SqlFeature::OnDuplicateKeyUpdate));
        assert!(SqlDialect::SQLite.supports_feature(SqlFeature::OnConflict));
        assert!(!SqlDialect::MSSQL.supports_feature(SqlFeature::ReturningClause));
    }

    #[test]
    fn test_parameter_placeholder() {
        assert_eq!(SqlDialect::PostgreSQL.parameter_placeholder(1), "$1");
        assert_eq!(SqlDialect::PostgreSQL.parameter_placeholder(2), "$2");
        assert_eq!(SqlDialect::MySQL.parameter_placeholder(1), "?");
        assert_eq!(SqlDialect::MSSQL.parameter_placeholder(1), "@param1");
        assert_eq!(SqlDialect::Oracle.parameter_placeholder(1), ":param1");
    }

    #[test]
    fn test_identifier_quote_char() {
        assert_eq!(SqlDialect::PostgreSQL.identifier_quote_char(), '"');
        assert_eq!(SqlDialect::MySQL.identifier_quote_char(), '`');
        assert_eq!(SqlDialect::MSSQL.identifier_quote_char(), '[');
        assert_eq!(SqlDialect::SQLite.identifier_quote_char(), '"');
    }

    #[test]
    fn test_quote_identifier() {
        assert_eq!(SqlDialect::PostgreSQL.quote_identifier("users"), "\"users\"");
        assert_eq!(SqlDialect::MySQL.quote_identifier("users"), "`users`");
        assert_eq!(SqlDialect::MSSQL.quote_identifier("users"), "[users]");
    }

    #[test]
    fn test_detect_dialect() {
        assert_eq!(detect_dialect("SELECT * FROM users WHERE id = $1"), Some(SqlDialect::PostgreSQL));
        assert_eq!(detect_dialect("SELECT * FROM `users` WHERE id = ?"), Some(SqlDialect::MySQL));
        assert_eq!(detect_dialect("SELECT * FROM [users] WHERE id = @param1"), Some(SqlDialect::MSSQL));
        assert_eq!(detect_dialect("INSERT INTO users VALUES (1) RETURNING id"), Some(SqlDialect::PostgreSQL));
        assert_eq!(detect_dialect("INSERT INTO users VALUES (1) ON DUPLICATE KEY UPDATE name = 'test'"), Some(SqlDialect::MySQL));
    }

    #[test]
    fn test_compatibility_checking() {
        let sql = "INSERT INTO users (name) VALUES ('test') RETURNING id";
        let issues = check_compatibility(sql, SqlDialect::MySQL);
        assert!(!issues.is_empty());
        assert_eq!(issues[0].feature, SqlFeature::ReturningClause);

        let sql = "INSERT INTO users (name) VALUES ('test') ON CONFLICT DO NOTHING";
        let issues = check_compatibility(sql, SqlDialect::MySQL);
        assert!(!issues.is_empty());
        assert_eq!(issues[0].feature, SqlFeature::OnConflict);
    }

    #[test]
    fn test_translator_parameters() {
        let translator = DialectTranslator::new();
        let sql = "SELECT * FROM users WHERE id = $1 AND name = $2";
        let result = translator.translate(sql, SqlDialect::PostgreSQL, SqlDialect::MySQL).unwrap();
        assert!(result.contains("?"));
        assert!(!result.contains("$1"));
    }

    #[test]
    fn test_translator_same_dialect() {
        let translator = DialectTranslator::new();
        let sql = "SELECT * FROM users";
        let result = translator.translate(sql, SqlDialect::PostgreSQL, SqlDialect::PostgreSQL).unwrap();
        assert_eq!(result, sql);
    }

    #[test]
    fn test_dialect_name() {
        assert_eq!(SqlDialect::PostgreSQL.name(), "PostgreSQL");
        assert_eq!(SqlDialect::MySQL.name(), "MySQL");
        assert_eq!(SqlDialect::SQLite.name(), "SQLite");
        assert_eq!(SqlDialect::MSSQL.name(), "MSSQL");
    }

    #[test]
    fn test_all_features() {
        // Test that we can iterate over features
        let features = [
            SqlFeature::ReturningClause,
            SqlFeature::OnConflict,
            SqlFeature::OnDuplicateKeyUpdate,
            SqlFeature::Upsert,
            SqlFeature::CommonTableExpressions,
            SqlFeature::RecursiveCTE,
            SqlFeature::WindowFunctions,
            SqlFeature::JsonOperators,
            SqlFeature::ArrayTypes,
            SqlFeature::FullTextSearch,
            SqlFeature::TransactionalDDL,
            SqlFeature::Savepoints,
            SqlFeature::NamedParameters,
            SqlFeature::PositionalParameters,
            SqlFeature::LimitOffset,
            SqlFeature::TopN,
            SqlFeature::FetchFirst,
        ];

        for feature in &features {
            // Just verify we can check support for all features
            let _ = SqlDialect::PostgreSQL.supports_feature(*feature);
        }
    }

    #[test]
    fn test_compatibility_issue_creation() {
        let issue = CompatibilityIssue {
            feature: SqlFeature::ReturningClause,
            location: Some(SourceLocation {
                line: 1,
                column: 10,
                offset: 10,
            }),
            message: "Test message".to_string(),
            suggestion: Some("Test suggestion".to_string()),
        };

        assert_eq!(issue.feature, SqlFeature::ReturningClause);
        assert!(issue.location.is_some());
        assert_eq!(issue.message, "Test message");
        assert_eq!(issue.suggestion, Some("Test suggestion".to_string()));
    }
}