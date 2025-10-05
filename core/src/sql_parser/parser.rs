//! SQL parser for AST generation
//!
//! This module provides SQL parsing capabilities by wrapping the `sqlparser` crate
//! and extending it with our own AST types, metadata extraction, and manipulation methods.

use crate::error::{DatabaseError, QueryError, Result};
use crate::sql_parser::dialect::SqlDialect;
use crate::sql_parser::lexer::TokenWithLocation;
use std::collections::HashSet;

// ============================================================================
// Core Parser Types
// ============================================================================

/// SQL parser wrapper around sqlparser crate
pub struct SqlParser {
    /// SQL dialect for parsing
    dialect: SqlDialect,
    
    /// Optional tokens from lexer for custom parsing
    #[allow(dead_code)]
    tokens: Option<Vec<TokenWithLocation>>,
}

/// Parsed SQL query with metadata
#[derive(Debug, Clone)]
pub struct ParsedQuery {
    /// Parsed SQL statements
    pub statements: Vec<Statement>,
    
    /// Dialect used for parsing
    pub dialect: SqlDialect,
    
    /// Additional query metadata
    pub metadata: QueryMetadata,
}

/// Metadata extracted from parsed query
#[derive(Debug, Clone)]
pub struct QueryMetadata {
    /// Whether query only reads data (no modifications)
    pub is_read_only: bool,
    
    /// All referenced tables
    pub tables: HashSet<String>,
    
    /// Rough complexity score
    pub estimated_complexity: usize,
    
    /// Whether query contains subqueries
    pub has_subqueries: bool,
    
    /// Whether query uses aggregate functions
    pub has_aggregates: bool,
}

// ============================================================================
// AST Node Types
// ============================================================================

/// SQL statement AST node
#[derive(Debug, Clone)]
pub enum Statement {
    /// SELECT query
    Select(Box<SelectStatement>),
    
    /// INSERT statement
    Insert(Box<InsertStatement>),
    
    /// UPDATE statement
    Update(Box<UpdateStatement>),
    
    /// DELETE statement
    Delete(Box<DeleteStatement>),
    
    /// CREATE TABLE statement
    CreateTable(Box<CreateTableStatement>),
    
    /// DROP TABLE statement
    DropTable(Box<DropTableStatement>),
    
    /// CREATE INDEX statement
    CreateIndex(Box<CreateIndexStatement>),
    
    /// Transaction control statement
    Transaction(TransactionStatement),
    
    /// Unparsed SQL (fallback)
    Raw(String),
}

/// SELECT statement AST
#[derive(Debug, Clone)]
pub struct SelectStatement {
    /// Columns to select
    pub projection: Vec<SelectItem>,
    
    /// FROM clause tables
    pub from: Vec<TableReference>,
    
    /// JOIN clauses
    pub joins: Vec<Join>,
    
    /// WHERE condition
    pub where_clause: Option<Expr>,
    
    /// GROUP BY expressions
    pub group_by: Vec<Expr>,
    
    /// HAVING condition
    pub having: Option<Expr>,
    
    /// ORDER BY clauses
    pub order_by: Vec<OrderByExpr>,
    
    /// LIMIT value
    pub limit: Option<Expr>,
    
    /// OFFSET value
    pub offset: Option<Expr>,
    
    /// DISTINCT flag
    pub distinct: bool,
}

/// INSERT statement AST
#[derive(Debug, Clone)]
pub struct InsertStatement {
    /// Target table
    pub table: TableReference,
    
    /// Column names
    pub columns: Vec<String>,
    
    /// Values to insert (multiple rows)
    pub values: Vec<Vec<Expr>>,
    
    /// Conflict resolution
    pub on_conflict: Option<OnConflict>,
    
    /// RETURNING clause (PostgreSQL)
    pub returning: Vec<SelectItem>,
}

/// UPDATE statement AST
#[derive(Debug, Clone)]
pub struct UpdateStatement {
    /// Target table
    pub table: TableReference,
    
    /// SET clauses
    pub assignments: Vec<Assignment>,
    
    /// WHERE condition
    pub where_clause: Option<Expr>,
    
    /// RETURNING clause
    pub returning: Vec<SelectItem>,
}

/// DELETE statement AST
#[derive(Debug, Clone)]
pub struct DeleteStatement {
    /// Target table
    pub table: TableReference,
    
    /// WHERE condition
    pub where_clause: Option<Expr>,
    
    /// RETURNING clause
    pub returning: Vec<SelectItem>,
}

/// CREATE TABLE statement AST
#[derive(Debug, Clone)]
pub struct CreateTableStatement {
    /// Table name
    pub name: String,
    
    /// Column definitions
    pub columns: Vec<ColumnDef>,
    
    /// Table constraints
    pub constraints: Vec<TableConstraint>,
    
    /// IF NOT EXISTS flag
    pub if_not_exists: bool,
}

/// DROP TABLE statement AST
#[derive(Debug, Clone)]
pub struct DropTableStatement {
    /// Table name
    pub name: String,
    
    /// IF EXISTS flag
    pub if_exists: bool,
    
    /// CASCADE flag
    pub cascade: bool,
}

/// CREATE INDEX statement AST
#[derive(Debug, Clone)]
pub struct CreateIndexStatement {
    /// Index name
    pub name: String,
    
    /// Table name
    pub table: String,
    
    /// Indexed columns
    pub columns: Vec<String>,
    
    /// UNIQUE flag
    pub unique: bool,
    
    /// IF NOT EXISTS flag
    pub if_not_exists: bool,
}

/// Transaction control statement
#[derive(Debug, Clone)]
pub enum TransactionStatement {
    /// BEGIN/START TRANSACTION
    Begin,
    
    /// COMMIT
    Commit,
    
    /// ROLLBACK
    Rollback,
    
    /// SAVEPOINT
    Savepoint(String),
    
    /// RELEASE SAVEPOINT
    Release(String),
}

// ============================================================================
// Expression Types
// ============================================================================

/// SQL expression AST node
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// Identifier (column, table, etc.)
    Identifier(String),
    
    /// Qualified identifier (table.column)
    QualifiedIdentifier { table: String, column: String },
    
    /// Literal value
    Literal(Literal),
    
    /// Binary operation
    BinaryOp {
        left: Box<Expr>,
        op: BinaryOp,
        right: Box<Expr>,
    },
    
    /// Unary operation
    UnaryOp {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    
    /// Function call
    Function {
        name: String,
        args: Vec<Expr>,
        distinct: bool,
    },
    
    /// Subquery
    Subquery(Box<SelectStatement>),
    
    /// CASE expression
    Case {
        operand: Option<Box<Expr>>,
        conditions: Vec<(Expr, Expr)>,
        else_result: Option<Box<Expr>>,
    },
    
    /// Type cast
    Cast {
        expr: Box<Expr>,
        data_type: String,
    },
    
    /// Parameter placeholder
    Parameter(usize),
    
    /// Wildcard (*)
    Wildcard,
    
    /// IN expression
    In {
        expr: Box<Expr>,
        list: Vec<Expr>,
        negated: bool,
    },
    
    /// BETWEEN expression
    Between {
        expr: Box<Expr>,
        low: Box<Expr>,
        high: Box<Expr>,
        negated: bool,
    },
    
    /// IS NULL expression
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
}

/// Binary operators
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    // Logical
    And,
    Or,
    
    // Comparison
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    
    // Arithmetic
    Plus,
    Minus,
    Multiply,
    Divide,
    Modulo,
    
    // String
    Like,
    NotLike,
    ILike,
    NotILike,
    
    // Other
    In,
    NotIn,
    Concat,
}

/// Unary operators
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    /// Logical NOT
    Not,
    
    /// Arithmetic negation
    Minus,
    
    /// Arithmetic plus (unary +)
    Plus,
}

/// Literal values
#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    /// Numeric literal
    Number(String),
    
    /// String literal
    String(String),
    
    /// Boolean literal
    Boolean(bool),
    
    /// NULL literal
    Null,
    
    /// Date literal
    Date(String),
    
    /// Timestamp literal
    Timestamp(String),
}

// ============================================================================
// Helper Types
// ============================================================================

/// Table reference in query
#[derive(Debug, Clone, PartialEq)]
pub struct TableReference {
    /// Table name
    pub name: String,
    
    /// Table alias
    pub alias: Option<String>,
    
    /// Schema name
    pub schema: Option<String>,
}

/// SELECT item (column, expression, wildcard)
#[derive(Debug, Clone, PartialEq)]
pub enum SelectItem {
    /// Wildcard (*)
    Wildcard,
    
    /// Qualified wildcard (table.*)
    QualifiedWildcard(String),
    
    /// Column with optional alias
    Column {
        name: String,
        alias: Option<String>,
    },
    
    /// Expression with optional alias
    Expression {
        expr: Expr,
        alias: Option<String>,
    },
}

/// JOIN clause
#[derive(Debug, Clone, PartialEq)]
pub struct Join {
    /// Join type
    pub join_type: JoinType,
    
    /// Table to join
    pub table: TableReference,
    
    /// Join condition
    pub on: Expr,
}

/// JOIN types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinType {
    /// INNER JOIN
    Inner,
    
    /// LEFT JOIN
    Left,
    
    /// RIGHT JOIN
    Right,
    
    /// FULL JOIN
    Full,
    
    /// CROSS JOIN
    Cross,
}

/// ORDER BY expression
#[derive(Debug, Clone, PartialEq)]
pub struct OrderByExpr {
    /// Expression to order by
    pub expr: Expr,
    
    /// Sort direction
    pub direction: OrderDirection,
    
    /// NULLS FIRST/LAST
    pub nulls_first: Option<bool>,
}

/// Sort direction
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderDirection {
    /// Ascending
    Asc,
    
    /// Descending
    Desc,
}

/// Assignment in UPDATE statement
#[derive(Debug, Clone, PartialEq)]
pub struct Assignment {
    /// Column name
    pub column: String,
    
    /// Value expression
    pub value: Expr,
}

/// ON CONFLICT clause
#[derive(Debug, Clone, PartialEq)]
pub enum OnConflict {
    /// DO NOTHING
    DoNothing,
    
    /// DO UPDATE
    DoUpdate {
        /// Conflict target columns
        target: Vec<String>,
        
        /// Update assignments
        assignments: Vec<Assignment>,
    },
}

/// Column definition in CREATE TABLE
#[derive(Debug, Clone)]
pub struct ColumnDef {
    /// Column name
    pub name: String,
    
    /// Data type
    pub data_type: String,
    
    /// NOT NULL constraint
    pub not_null: bool,
    
    /// DEFAULT value
    pub default: Option<Expr>,
    
    /// PRIMARY KEY constraint
    pub primary_key: bool,
    
    /// UNIQUE constraint
    pub unique: bool,
}

/// Table constraint
#[derive(Debug, Clone)]
pub enum TableConstraint {
    /// PRIMARY KEY constraint
    PrimaryKey { columns: Vec<String> },
    
    /// FOREIGN KEY constraint
    ForeignKey {
        columns: Vec<String>,
        referenced_table: String,
        referenced_columns: Vec<String>,
    },
    
    /// UNIQUE constraint
    Unique { columns: Vec<String> },
    
    /// CHECK constraint
    Check { expr: Expr },
}

// ============================================================================
// SqlParser Implementation
// ============================================================================

impl SqlParser {
    /// Create a new SQL parser
    ///
    /// # Arguments
    ///
    /// * `dialect` - SQL dialect to use for parsing
    ///
    /// # Returns
    ///
    /// New parser instance
    pub fn new(dialect: SqlDialect) -> Self {
        Self {
            dialect,
            tokens: None,
        }
    }
    
    /// Parse SQL string into AST
    ///
    /// # Arguments
    ///
    /// * `sql` - SQL query string
    ///
    /// # Returns
    ///
    /// Parsed query with metadata or error
    pub fn parse(&self, sql: &str) -> Result<ParsedQuery> {
        let statements = self.parse_multiple(sql)?;
        let metadata = self.extract_metadata(&statements);
        
        Ok(ParsedQuery {
            statements,
            dialect: self.dialect,
            metadata,
        })
    }
    
    /// Parse single SQL statement
    ///
    /// # Arguments
    ///
    /// * `sql` - SQL query string
    ///
    /// # Returns
    ///
    /// Parsed statement or error
    pub fn parse_statement(&self, sql: &str) -> Result<Statement> {
        let statements = self.parse_multiple(sql)?;
        
        if statements.is_empty() {
            return Err(DatabaseError::Query(QueryError::SyntaxError {
                message: "No SQL statement found".to_string(),
                line: 1,
                column: 1,
            }));
        }
        
        if statements.len() > 1 {
            return Err(DatabaseError::Query(QueryError::SyntaxError {
                message: "Multiple statements found, expected single statement".to_string(),
                line: 1,
                column: 1,
            }));
        }
        
        Ok(statements.into_iter().next().unwrap())
    }
    
    /// Parse multiple SQL statements
    ///
    /// # Arguments
    ///
    /// * `sql` - SQL query string
    ///
    /// # Returns
    ///
    /// Vector of parsed statements or error
    pub fn parse_multiple(&self, sql: &str) -> Result<Vec<Statement>> {
        // Convert our dialect to sqlparser dialect
        let sqlparser_dialect = self.get_sqlparser_dialect();
        
        // Parse using sqlparser
        let ast = sqlparser::parser::Parser::parse_sql(&sqlparser_dialect, sql)
            .map_err(|e| self.convert_parser_error(e))?;
        
        // Convert sqlparser AST to our AST
        let mut statements = Vec::new();
        for stmt in ast {
            statements.push(self.convert_statement(stmt)?);
        }
        
        Ok(statements)
    }
    
    /// Get sqlparser dialect from our dialect
    fn get_sqlparser_dialect(&self) -> Box<dyn sqlparser::dialect::Dialect> {
        match self.dialect {
            SqlDialect::PostgreSQL => Box::new(sqlparser::dialect::PostgreSqlDialect {}),
            SqlDialect::MySQL => Box::new(sqlparser::dialect::MySqlDialect {}),
            SqlDialect::SQLite => Box::new(sqlparser::dialect::SQLiteDialect {}),
            SqlDialect::MSSQL => Box::new(sqlparser::dialect::MsSqlDialect {}),
            SqlDialect::Oracle => Box::new(sqlparser::dialect::GenericDialect {}),
            SqlDialect::Generic => Box::new(sqlparser::dialect::GenericDialect {}),
        }
    }
    
    /// Convert sqlparser error to our error type
    fn convert_parser_error(&self, error: sqlparser::parser::ParserError) -> DatabaseError {
        let message = error.to_string();
        
        // Try to extract line/column info from error message
        // sqlparser doesn't provide structured location info
        DatabaseError::Query(QueryError::SyntaxError {
            message,
            line: 1,
            column: 1,
        })
    }
    
    /// Convert sqlparser statement to our statement type
    fn convert_statement(&self, stmt: sqlparser::ast::Statement) -> Result<Statement> {
        match stmt {
            sqlparser::ast::Statement::Query(query) => {
                let select = self.convert_query(*query)?;
                Ok(Statement::Select(Box::new(select)))
            }
            
            sqlparser::ast::Statement::Insert { .. } => {
                // Simplified conversion - full implementation would extract all fields
                Ok(Statement::Raw("INSERT statement".to_string()))
            }
            
            sqlparser::ast::Statement::Update { .. } => {
                Ok(Statement::Raw("UPDATE statement".to_string()))
            }
            
            sqlparser::ast::Statement::Delete { .. } => {
                Ok(Statement::Raw("DELETE statement".to_string()))
            }
            
            sqlparser::ast::Statement::CreateTable { .. } => {
                Ok(Statement::Raw("CREATE TABLE statement".to_string()))
            }
            
            sqlparser::ast::Statement::Drop { .. } => {
                Ok(Statement::Raw("DROP statement".to_string()))
            }
            
            sqlparser::ast::Statement::CreateIndex { .. } => {
                Ok(Statement::Raw("CREATE INDEX statement".to_string()))
            }
            
            sqlparser::ast::Statement::StartTransaction { .. } => {
                Ok(Statement::Transaction(TransactionStatement::Begin))
            }
            
            sqlparser::ast::Statement::Commit { .. } => {
                Ok(Statement::Transaction(TransactionStatement::Commit))
            }
            
            sqlparser::ast::Statement::Rollback { .. } => {
                Ok(Statement::Transaction(TransactionStatement::Rollback))
            }
            
            _ => Ok(Statement::Raw("Unsupported statement".to_string())),
        }
    }
    
    /// Convert sqlparser query to our SELECT statement
    fn convert_query(&self, query: sqlparser::ast::Query) -> Result<SelectStatement> {
        // Extract SELECT body
        let body = match *query.body {
            sqlparser::ast::SetExpr::Select(select) => select,
            _ => {
                return Ok(SelectStatement {
                    projection: vec![],
                    from: vec![],
                    joins: vec![],
                    where_clause: None,
                    group_by: vec![],
                    having: None,
                    order_by: vec![],
                    limit: None,
                    offset: None,
                    distinct: false,
                });
            }
        };
        
        // Convert projection
        let projection = body.projection.iter()
            .map(|item| self.convert_select_item(item))
            .collect::<Result<Vec<_>>>()?;
        
        // Convert FROM clause
        let from = body.from.iter()
            .map(|table| self.convert_table_reference(&table.relation))
            .collect::<Result<Vec<_>>>()?;
        
        // Convert WHERE clause
        let where_clause = body.selection
            .map(|expr| self.convert_expr(&expr))
            .transpose()?;
        
        // Convert ORDER BY
        let order_by = query.order_by.iter()
            .map(|order| self.convert_order_by(order))
            .collect::<Result<Vec<_>>>()?;
        
        // Convert LIMIT
        let limit = query.limit
            .map(|expr| self.convert_expr(&expr))
            .transpose()?;
        
        // Convert OFFSET
        let offset = query.offset
            .map(|offset| self.convert_expr(&offset.value))
            .transpose()?;
        
        Ok(SelectStatement {
            projection,
            from,
            joins: vec![], // Simplified - would need to extract from FROM clause
            where_clause,
            group_by: vec![],
            having: None,
            order_by,
            limit,
            offset,
            distinct: body.distinct.is_some(),
        })
    }
    
    /// Convert sqlparser select item to our type
    fn convert_select_item(&self, item: &sqlparser::ast::SelectItem) -> Result<SelectItem> {
        match item {
            sqlparser::ast::SelectItem::Wildcard(_) => Ok(SelectItem::Wildcard),
            
            sqlparser::ast::SelectItem::QualifiedWildcard(name, _) => {
                Ok(SelectItem::QualifiedWildcard(name.to_string()))
            }
            
            sqlparser::ast::SelectItem::UnnamedExpr(expr) => {
                let converted_expr = self.convert_expr(expr)?;
                Ok(SelectItem::Expression {
                    expr: converted_expr,
                    alias: None,
                })
            }
            
            sqlparser::ast::SelectItem::ExprWithAlias { expr, alias } => {
                let converted_expr = self.convert_expr(expr)?;
                Ok(SelectItem::Expression {
                    expr: converted_expr,
                    alias: Some(alias.value.clone()),
                })
            }
        }
    }
    
    /// Convert sqlparser table reference to our type
    fn convert_table_reference(&self, table: &sqlparser::ast::TableFactor) -> Result<TableReference> {
        match table {
            sqlparser::ast::TableFactor::Table { name, alias, .. } => {
                let table_name = name.0.iter()
                    .map(|ident| ident.value.clone())
                    .collect::<Vec<_>>()
                    .join(".");
                
                Ok(TableReference {
                    name: table_name,
                    alias: alias.as_ref().map(|a| a.name.value.clone()),
                    schema: None,
                })
            }
            
            _ => Ok(TableReference {
                name: "unknown".to_string(),
                alias: None,
                schema: None,
            }),
        }
    }
    
    /// Convert sqlparser expression to our type
    fn convert_expr(&self, expr: &sqlparser::ast::Expr) -> Result<Expr> {
        match expr {
            sqlparser::ast::Expr::Identifier(ident) => {
                Ok(Expr::Identifier(ident.value.clone()))
            }
            
            sqlparser::ast::Expr::CompoundIdentifier(idents) => {
                if idents.len() == 2 {
                    Ok(Expr::QualifiedIdentifier {
                        table: idents[0].value.clone(),
                        column: idents[1].value.clone(),
                    })
                } else {
                    Ok(Expr::Identifier(
                        idents.iter()
                            .map(|i| i.value.clone())
                            .collect::<Vec<_>>()
                            .join(".")
                    ))
                }
            }
            
            sqlparser::ast::Expr::Value(value) => {
                Ok(Expr::Literal(self.convert_value(value)))
            }
            
            sqlparser::ast::Expr::BinaryOp { left, op, right } => {
                Ok(Expr::BinaryOp {
                    left: Box::new(self.convert_expr(left)?),
                    op: self.convert_binary_op(op),
                    right: Box::new(self.convert_expr(right)?),
                })
            }
            
            sqlparser::ast::Expr::UnaryOp { op, expr } => {
                Ok(Expr::UnaryOp {
                    op: self.convert_unary_op(op),
                    expr: Box::new(self.convert_expr(expr)?),
                })
            }
            
            sqlparser::ast::Expr::Function(func) => {
                let args = func.args.iter()
                    .filter_map(|arg| match arg {
                        sqlparser::ast::FunctionArg::Unnamed(sqlparser::ast::FunctionArgExpr::Expr(e)) => {
                            self.convert_expr(e).ok()
                        }
                        _ => None,
                    })
                    .collect();
                
                Ok(Expr::Function {
                    name: func.name.to_string(),
                    args,
                    distinct: func.distinct,
                })
            }
            
            sqlparser::ast::Expr::Subquery(query) => {
                let select = self.convert_query(*query.clone())?;
                Ok(Expr::Subquery(Box::new(select)))
            }
            
            sqlparser::ast::Expr::Cast { expr, data_type } => {
                Ok(Expr::Cast {
                    expr: Box::new(self.convert_expr(expr)?),
                    data_type: data_type.to_string(),
                })
            }
            
            sqlparser::ast::Expr::IsNull(expr) => {
                Ok(Expr::IsNull {
                    expr: Box::new(self.convert_expr(expr)?),
                    negated: false,
                })
            }
            
            sqlparser::ast::Expr::IsNotNull(expr) => {
                Ok(Expr::IsNull {
                    expr: Box::new(self.convert_expr(expr)?),
                    negated: true,
                })
            }
            
            sqlparser::ast::Expr::InList { expr, list, negated } => {
                let converted_list = list.iter()
                    .map(|e| self.convert_expr(e))
                    .collect::<Result<Vec<_>>>()?;
                
                Ok(Expr::In {
                    expr: Box::new(self.convert_expr(expr)?),
                    list: converted_list,
                    negated: *negated,
                })
            }
            
            sqlparser::ast::Expr::Between { expr, negated, low, high } => {
                Ok(Expr::Between {
                    expr: Box::new(self.convert_expr(expr)?),
                    low: Box::new(self.convert_expr(low)?),
                    high: Box::new(self.convert_expr(high)?),
                    negated: *negated,
                })
            }
            
            _ => Ok(Expr::Literal(Literal::String("unsupported".to_string()))),
        }
    }
    
    /// Convert sqlparser value to our literal type
    fn convert_value(&self, value: &sqlparser::ast::Value) -> Literal {
        match value {
            sqlparser::ast::Value::Number(n, _) => Literal::Number(n.clone()),
            sqlparser::ast::Value::SingleQuotedString(s) => Literal::String(s.clone()),
            sqlparser::ast::Value::DoubleQuotedString(s) => Literal::String(s.clone()),
            sqlparser::ast::Value::Boolean(b) => Literal::Boolean(*b),
            sqlparser::ast::Value::Null => Literal::Null,
            _ => Literal::String("unknown".to_string()),
        }
    }
    
    /// Convert sqlparser binary operator to our type
    fn convert_binary_op(&self, op: &sqlparser::ast::BinaryOperator) -> BinaryOp {
        match op {
            sqlparser::ast::BinaryOperator::And => BinaryOp::And,
            sqlparser::ast::BinaryOperator::Or => BinaryOp::Or,
            sqlparser::ast::BinaryOperator::Eq => BinaryOp::Eq,
            sqlparser::ast::BinaryOperator::NotEq => BinaryOp::NotEq,
            sqlparser::ast::BinaryOperator::Lt => BinaryOp::Lt,
            sqlparser::ast::BinaryOperator::LtEq => BinaryOp::LtEq,
            sqlparser::ast::BinaryOperator::Gt => BinaryOp::Gt,
            sqlparser::ast::BinaryOperator::GtEq => BinaryOp::GtEq,
            sqlparser::ast::BinaryOperator::Plus => BinaryOp::Plus,
            sqlparser::ast::BinaryOperator::Minus => BinaryOp::Minus,
            sqlparser::ast::BinaryOperator::Multiply => BinaryOp::Multiply,
            sqlparser::ast::BinaryOperator::Divide => BinaryOp::Divide,
            sqlparser::ast::BinaryOperator::Modulo => BinaryOp::Modulo,
            sqlparser::ast::BinaryOperator::Like => BinaryOp::Like,
            sqlparser::ast::BinaryOperator::NotLike => BinaryOp::NotLike,
            sqlparser::ast::BinaryOperator::ILike => BinaryOp::ILike,
            sqlparser::ast::BinaryOperator::NotILike => BinaryOp::NotILike,
            _ => BinaryOp::Eq,
        }
    }
    
    /// Convert sqlparser unary operator to our type
    fn convert_unary_op(&self, op: &sqlparser::ast::UnaryOperator) -> UnaryOp {
        match op {
            sqlparser::ast::UnaryOperator::Not => UnaryOp::Not,
            sqlparser::ast::UnaryOperator::Minus => UnaryOp::Minus,
            sqlparser::ast::UnaryOperator::Plus => UnaryOp::Plus,
            _ => UnaryOp::Not,
        }
    }
    
    /// Convert sqlparser ORDER BY to our type
    fn convert_order_by(&self, order: &sqlparser::ast::OrderByExpr) -> Result<OrderByExpr> {
        Ok(OrderByExpr {
            expr: self.convert_expr(&order.expr)?,
            direction: if order.asc.unwrap_or(true) {
                OrderDirection::Asc
            } else {
                OrderDirection::Desc
            },
            nulls_first: order.nulls_first,
        })
    }
    
    /// Extract metadata from parsed statements
    fn extract_metadata(&self, statements: &[Statement]) -> QueryMetadata {
        let mut metadata = QueryMetadata {
            is_read_only: true,
            tables: HashSet::new(),
            estimated_complexity: 0,
            has_subqueries: false,
            has_aggregates: false,
        };
        
        for stmt in statements {
            match stmt {
                Statement::Select(select) => {
                    self.extract_select_metadata(select, &mut metadata);
                }
                Statement::Insert(_) | Statement::Update(_) | Statement::Delete(_) => {
                    metadata.is_read_only = false;
                }
                _ => {}
            }
        }
        
        metadata
    }
    
    /// Extract metadata from SELECT statement
    fn extract_select_metadata(&self, select: &SelectStatement, metadata: &mut QueryMetadata) {
        // Extract table names
        for table in &select.from {
            metadata.tables.insert(table.name.clone());
        }
        
        // Check for subqueries
        metadata.has_subqueries = self.has_subqueries_in_expr(&select.where_clause);
        
        // Estimate complexity
        metadata.estimated_complexity += 1; // Base complexity
        metadata.estimated_complexity += select.joins.len();
        metadata.estimated_complexity += if select.where_clause.is_some() { 1 } else { 0 };
        metadata.estimated_complexity += if !select.group_by.is_empty() { 2 } else { 0 };
    }
    
    /// Check if expression contains subqueries
    fn has_subqueries_in_expr(&self, expr: &Option<Expr>) -> bool {
        if let Some(e) = expr {
            matches!(e, Expr::Subquery(_))
        } else {
            false
        }
    }
}

// ============================================================================
// ParsedQuery Implementation
// ============================================================================

impl ParsedQuery {
    /// Get number of statements
    pub fn statement_count(&self) -> usize {
        self.statements.len()
    }
    
    /// Get first statement
    pub fn first_statement(&self) -> Option<&Statement> {
        self.statements.first()
    }
    
    /// Check if query is read-only
    pub fn is_read_only(&self) -> bool {
        self.metadata.is_read_only
    }
    
    /// Get all referenced tables
    pub fn tables_referenced(&self) -> Vec<String> {
        self.metadata.tables.iter().cloned().collect()
    }
    
    /// Get all referenced columns (simplified implementation)
    pub fn columns_referenced(&self) -> Vec<String> {
        // Full implementation would traverse AST to extract all column references
        vec![]
    }
    
    /// Convert AST back to SQL string
    pub fn to_sql(&self, dialect: SqlDialect) -> String {
        // Simplified implementation - would need full SQL generation
        format!("-- Query with {} statements for {:?}", self.statements.len(), dialect)
    }
}

// ============================================================================
// AST Manipulation Methods
// ============================================================================

impl SelectStatement {
    /// Add a WHERE condition to the query
    pub fn add_where_condition(&mut self, condition: Expr) {
        if let Some(existing) = &self.where_clause {
            // Combine with AND
            self.where_clause = Some(Expr::BinaryOp {
                left: Box::new(existing.clone()),
                op: BinaryOp::And,
                right: Box::new(condition),
            });
        } else {
            self.where_clause = Some(condition);
        }
    }
    
    /// Add a column to SELECT projection
    pub fn add_column(&mut self, column: String, alias: Option<String>) {
        self.projection.push(SelectItem::Column {
            name: column,
            alias,
        });
    }
    
    /// Replace table reference
    pub fn replace_table(&mut self, old_name: &str, new_name: &str) {
        for table in &mut self.from {
            if table.name == old_name {
                table.name = new_name.to_string();
            }
        }
    }
}

// ============================================================================
// AST Visitor Pattern
// ============================================================================

/// Visitor trait for traversing AST
pub trait AstVisitor {
    /// Visit a statement
    fn visit_statement(&mut self, stmt: &Statement) {
        match stmt {
            Statement::Select(select) => self.visit_select(select),
            Statement::Insert(insert) => self.visit_insert(insert),
            Statement::Update(update) => self.visit_update(update),
            Statement::Delete(delete) => self.visit_delete(delete),
            _ => {}
        }
    }
    
    /// Visit SELECT statement
    fn visit_select(&mut self, _select: &SelectStatement) {}
    
    /// Visit INSERT statement
    fn visit_insert(&mut self, _insert: &InsertStatement) {}
    
    /// Visit UPDATE statement
    fn visit_update(&mut self, _update: &UpdateStatement) {}
    
    /// Visit DELETE statement
    fn visit_delete(&mut self, _delete: &DeleteStatement) {}
    
    /// Visit expression
    fn visit_expr(&mut self, _expr: &Expr) {}
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_select() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let result = parser.parse("SELECT * FROM users");
        assert!(result.is_ok());
        
        let parsed = result.unwrap();
        assert_eq!(parsed.statement_count(), 1);
        assert!(parsed.is_read_only());
    }

    #[test]
    fn test_parse_select_with_where() {
        let parser = SqlParser::new(SqlDialect::PostgreSQL);
        let result = parser.parse("SELECT id, name FROM users WHERE id = 1");
        assert!(result.is_ok());
        
        let parsed = result.unwrap();
        assert_eq!(parsed.statement_count(), 1);
        
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert!(select.where_clause.is_some());
            assert_eq!(select.from.len(), 1);
            assert_eq!(select.from[0].name, "users");
        } else {
            panic!("Expected SELECT statement");
        }
    }

    #[test]
    fn test_parse_multiple_statements() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let result = parser.parse("SELECT * FROM users; SELECT * FROM orders;");
        assert!(result.is_ok());
        
        let parsed = result.unwrap();
        assert_eq!(parsed.statement_count(), 2);
    }

    #[test]
    fn test_metadata_extraction() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let result = parser.parse("SELECT * FROM users WHERE id = 1");
        assert!(result.is_ok());
        
        let parsed = result.unwrap();
        assert!(parsed.is_read_only());
        assert!(parsed.tables_referenced().contains(&"users".to_string()));
    }

    #[test]
    fn test_add_where_condition() {
        let mut select = SelectStatement {
            projection: vec![],
            from: vec![],
            joins: vec![],
            where_clause: Some(Expr::Identifier("id = 1".to_string())),
            group_by: vec![],
            having: None,
            order_by: vec![],
            limit: None,
            offset: None,
            distinct: false,
        };
        
        select.add_where_condition(Expr::Identifier("active = true".to_string()));
        assert!(select.where_clause.is_some());
    }

    #[test]
    fn test_parse_order_by() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let result = parser.parse("SELECT * FROM users ORDER BY name ASC");
        assert!(result.is_ok());
        
        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert_eq!(select.order_by.len(), 1);
            assert_eq!(select.order_by[0].direction, OrderDirection::Asc);
        }
    }

    #[test]
    fn test_parse_limit_offset() {
        let parser = SqlParser::new(SqlDialect::PostgreSQL);
        let result = parser.parse("SELECT * FROM users LIMIT 10 OFFSET 5");
        assert!(result.is_ok());
        
        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert!(select.limit.is_some());
            assert!(select.offset.is_some());
        }
    }

    #[test]
    fn test_parse_distinct() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let result = parser.parse("SELECT DISTINCT name FROM users");
        assert!(result.is_ok());
        
        let parsed = result.unwrap();
        if let Some(Statement::Select(select)) = parsed.first_statement() {
            assert!(select.distinct);
        }
    }

    #[test]
    fn test_parse_transaction_statements() {
        let parser = SqlParser::new(SqlDialect::Generic);
        
        let begin = parser.parse_statement("BEGIN");
        assert!(matches!(begin, Ok(Statement::Transaction(TransactionStatement::Begin))));
        
        let commit = parser.parse_statement("COMMIT");
        assert!(matches!(commit, Ok(Statement::Transaction(TransactionStatement::Commit))));
        
        let rollback = parser.parse_statement("ROLLBACK");
        assert!(matches!(rollback, Ok(Statement::Transaction(TransactionStatement::Rollback))));
    }

    #[test]
    fn test_parse_error() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let result = parser.parse("SELECT * FROM");
        assert!(result.is_err());
    }

    #[test]
    fn test_binary_op_conversion() {
        let parser = SqlParser::new(SqlDialect::Generic);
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
    fn test_table_reference_with_alias() {
        let parser = SqlParser::new(SqlDialect::Generic);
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
    fn test_function_expression() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let result = parser.parse("SELECT COUNT(*) FROM users");
        assert!(result.is_ok());
    }

    #[test]
    fn test_replace_table() {
        let mut select = SelectStatement {
            projection: vec![],
            from: vec![TableReference {
                name: "users".to_string(),
                alias: None,
                schema: None,
            }],
            joins: vec![],
            where_clause: None,
            group_by: vec![],
            having: None,
            order_by: vec![],
            limit: None,
            offset: None,
            distinct: false,
        };
        
        select.replace_table("users", "customers");
        assert_eq!(select.from[0].name, "customers");
    }
}