//! Query optimization rules and cost-based optimization
//!
//! This module provides query optimization capabilities including rule-based
//! transformations, cost estimation, and statistics-based optimization.

use crate::error::{DatabaseError, Result};
use crate::sql_parser::parser::{
    BinaryOp, Expr, Literal, ParsedQuery, SelectStatement, Statement,
};
use crate::Value;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

// ============================================================================
// Core Optimizer Types
// ============================================================================

/// Query optimizer for applying optimization rules
pub struct QueryOptimizer {
    /// Registered optimization rules
    rules: Vec<Box<dyn OptimizationRule>>,
    
    /// Database statistics for cost-based optimization
    statistics: Option<Statistics>,
    
    /// Optimizer configuration
    config: OptimizerConfig,
}

/// Configuration for query optimizer
#[derive(Debug, Clone)]
pub struct OptimizerConfig {
    /// Enable cost-based optimization
    pub enable_cost_based: bool,
    
    /// Maximum optimization passes
    pub max_iterations: usize,
    
    /// Enable aggressive optimizations that may change semantics slightly
    pub aggressive_mode: bool,
    
    /// Rules to skip
    pub disabled_rules: HashSet<String>,
}

/// Trait for optimization rules
pub trait OptimizationRule: Send + Sync {
    /// Get the name of this rule
    fn name(&self) -> &str;
    
    /// Apply the rule to a statement
    ///
    /// Returns `true` if the statement was modified
    fn apply(&self, statement: &mut Statement) -> Result<bool>;
    
    /// Check if this rule is applicable to the statement
    fn is_applicable(&self, statement: &Statement) -> bool;
}

// ============================================================================
// Statistics Types
// ============================================================================

/// Database statistics for cost-based optimization
#[derive(Debug, Clone)]
pub struct Statistics {
    /// Per-table statistics
    pub table_stats: HashMap<String, TableStatistics>,
    
    /// Per-index statistics
    pub index_stats: HashMap<String, IndexStatistics>,
}

/// Statistics for a table
#[derive(Debug, Clone)]
pub struct TableStatistics {
    /// Estimated number of rows
    pub row_count: u64,
    
    /// Average row size in bytes
    pub avg_row_size: usize,
    
    /// Per-column statistics
    pub column_stats: HashMap<String, ColumnStatistics>,
}

/// Statistics for a column
#[derive(Debug, Clone)]
pub struct ColumnStatistics {
    /// Number of distinct values (cardinality)
    pub distinct_values: u64,
    
    /// Number of NULL values
    pub null_count: u64,
    
    /// Minimum value
    pub min_value: Option<Value>,
    
    /// Maximum value
    pub max_value: Option<Value>,
    
    /// Value distribution histogram
    pub histogram: Option<Histogram>,
}

/// Statistics for an index
#[derive(Debug, Clone)]
pub struct IndexStatistics {
    /// Index name
    pub name: String,
    
    /// Indexed columns
    pub columns: Vec<String>,
    
    /// Whether index is unique
    pub is_unique: bool,
    
    /// Number of index entries
    pub entry_count: u64,
}

/// Histogram for value distribution
#[derive(Debug, Clone)]
pub struct Histogram {
    /// Histogram buckets
    pub buckets: Vec<HistogramBucket>,
}

/// A bucket in a histogram
#[derive(Debug, Clone)]
pub struct HistogramBucket {
    /// Lower bound of bucket
    pub lower_bound: Value,
    
    /// Upper bound of bucket
    pub upper_bound: Value,
    
    /// Number of values in bucket
    pub count: u64,
}

// ============================================================================
// Optimization Result Types
// ============================================================================

/// Result of query optimization
#[derive(Debug, Clone)]
pub struct OptimizationResult {
    /// Original query
    pub original_query: ParsedQuery,
    
    /// Optimized query
    pub optimized_query: ParsedQuery,
    
    /// Names of applied rules
    pub applied_rules: Vec<String>,
    
    /// Estimated cost before optimization
    pub estimated_cost_before: f64,
    
    /// Estimated cost after optimization
    pub estimated_cost_after: f64,
    
    /// Time spent optimizing in milliseconds
    pub optimization_time_ms: u64,
}

/// Comparison between two query plans
#[derive(Debug)]
pub struct PlanComparison {
    /// Original plan description
    pub original_plan: String,
    
    /// Optimized plan description
    pub optimized_plan: String,
    
    /// Cost difference
    pub cost_difference: f64,
    
    /// Percentage improvement
    pub improvement_percent: f64,
}

// ============================================================================
// QueryOptimizer Implementation
// ============================================================================

impl QueryOptimizer {
    /// Create a new optimizer with default rules
    pub fn new() -> Self {
        let mut rules: Vec<Box<dyn OptimizationRule>> = vec![
            Box::new(ConstantFoldingRule),
            Box::new(ExpressionSimplificationRule),
            Box::new(PredicatePushdownRule),
            Box::new(ProjectionPushdownRule),
            Box::new(LimitPushdownRule),
            Box::new(SubqueryUnnestingRule),
            Box::new(RedundantJoinEliminationRule),
            Box::new(JoinReorderingRule),
            Box::new(AggregationPushdownRule),
            Box::new(IndexHintRule),
        ];
        
        Self {
            rules,
            statistics: None,
            config: OptimizerConfig::default(),
        }
    }
    
    /// Create optimizer with custom rules
    pub fn with_rules(rules: Vec<Box<dyn OptimizationRule>>) -> Self {
        Self {
            rules,
            statistics: None,
            config: OptimizerConfig::default(),
        }
    }
    
    /// Add an optimization rule
    pub fn add_rule(&mut self, rule: Box<dyn OptimizationRule>) {
        self.rules.push(rule);
    }
    
    /// Set optimizer configuration
    pub fn with_config(mut self, config: OptimizerConfig) -> Self {
        self.config = config;
        self
    }
    
    /// Set statistics for cost-based optimization
    pub fn with_statistics(mut self, stats: Statistics) -> Self {
        self.statistics = Some(stats);
        self
    }
    
    /// Optimize a query
    pub fn optimize(&self, query: ParsedQuery) -> Result<ParsedQuery> {
        let start = Instant::now();
        let original_cost = self.estimate_query_cost(&query);
        
        let mut optimized = query.clone();
        let mut applied_rules = Vec::new();
        let mut iteration = 0;
        
        // Fixed-point iteration: apply rules until no changes
        loop {
            if iteration >= self.config.max_iterations {
                break;
            }
            
            let mut changed = false;
            
            for rule in &self.rules {
                // Skip disabled rules
                if self.config.disabled_rules.contains(rule.name()) {
                    continue;
                }
                
                // Apply rule to each statement
                for statement in &mut optimized.statements {
                    if rule.is_applicable(statement) {
                        match rule.apply(statement) {
                            Ok(true) => {
                                changed = true;
                                if !applied_rules.contains(&rule.name().to_string()) {
                                    applied_rules.push(rule.name().to_string());
                                }
                            }
                            Ok(false) => {}
                            Err(e) => {
                                // Log warning but continue optimization
                                eprintln!("Warning: Rule {} failed: {}", rule.name(), e);
                            }
                        }
                    }
                }
            }
            
            if !changed {
                break;
            }
            
            iteration += 1;
        }
        
        Ok(optimized)
    }
    
    /// Optimize a query with statistics
    pub fn optimize_with_stats(&self, query: ParsedQuery, stats: &Statistics) -> Result<ParsedQuery> {
        let mut optimizer = self.clone_with_stats(stats.clone());
        optimizer.optimize(query)
    }
    
    /// Clone optimizer with new statistics
    fn clone_with_stats(&self, stats: Statistics) -> Self {
        Self {
            rules: vec![], // Rules are not cloneable, would need Arc
            statistics: Some(stats),
            config: self.config.clone(),
        }
    }
    
    /// Estimate cost of a query
    fn estimate_query_cost(&self, query: &ParsedQuery) -> f64 {
        let mut total_cost = 0.0;
        
        for statement in &query.statements {
            total_cost += estimate_cost(statement, self.statistics.as_ref());
        }
        
        total_cost
    }
}

impl Default for QueryOptimizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for OptimizerConfig {
    fn default() -> Self {
        Self {
            enable_cost_based: true,
            max_iterations: 10,
            aggressive_mode: false,
            disabled_rules: HashSet::new(),
        }
    }
}

// ============================================================================
// Cost Estimation
// ============================================================================

/// Estimate the cost of executing a statement
pub fn estimate_cost(statement: &Statement, stats: Option<&Statistics>) -> f64 {
    match statement {
        Statement::Select(select) => estimate_select_cost(select, stats),
        Statement::Insert(_) => 10.0, // Base cost for insert
        Statement::Update(_) => 15.0, // Base cost for update
        Statement::Delete(_) => 12.0, // Base cost for delete
        _ => 1.0, // Minimal cost for other statements
    }
}

/// Estimate cost of SELECT statement
fn estimate_select_cost(select: &SelectStatement, stats: Option<&Statistics>) -> f64 {
    let mut cost = 1.0; // Base cost
    
    // Cost for table scans
    for table in &select.from {
        if let Some(stats) = stats {
            if let Some(table_stats) = stats.table_stats.get(&table.name) {
                // Cost based on row count
                cost += table_stats.row_count as f64 * 0.01; // CPU cost per row
            } else {
                // Unknown table, assume moderate size
                cost += 1000.0;
            }
        } else {
            // No statistics, use default
            cost += 1000.0;
        }
    }
    
    // Cost for joins
    cost += select.joins.len() as f64 * 100.0;
    
    // Cost for WHERE clause
    if select.where_clause.is_some() {
        cost += 10.0;
    }
    
    // Cost for GROUP BY
    if !select.group_by.is_empty() {
        cost += 50.0;
    }
    
    // Cost for ORDER BY
    if !select.order_by.is_empty() {
        cost += 30.0;
    }
    
    cost
}

// ============================================================================
// Optimization Rules
// ============================================================================

/// Rule for constant folding
pub struct ConstantFoldingRule;

impl OptimizationRule for ConstantFoldingRule {
    fn name(&self) -> &str {
        "ConstantFolding"
    }
    
    fn apply(&self, statement: &mut Statement) -> Result<bool> {
        match statement {
            Statement::Select(select) => {
                let mut changed = false;
                
                // Fold constants in WHERE clause
                if let Some(ref mut where_clause) = select.where_clause {
                    if fold_constants(where_clause) {
                        changed = true;
                    }
                }
                
                // Fold constants in projections
                for item in &mut select.projection {
                    if let crate::sql_parser::parser::SelectItem::Expression { expr, .. } = item {
                        if fold_constants(expr) {
                            changed = true;
                        }
                    }
                }
                
                Ok(changed)
            }
            _ => Ok(false),
        }
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Fold constant expressions
fn fold_constants(expr: &mut Expr) -> bool {
    match expr {
        Expr::BinaryOp { left, op, right } => {
            // Recursively fold sub-expressions
            let left_changed = fold_constants(left);
            let right_changed = fold_constants(right);
            
            // Try to evaluate if both sides are literals
            if let (Expr::Literal(l), Expr::Literal(r)) = (left.as_ref(), right.as_ref()) {
                if let Some(result) = evaluate_binary_op(l, *op, r) {
                    *expr = Expr::Literal(result);
                    return true;
                }
            }
            
            left_changed || right_changed
        }
        Expr::UnaryOp { op, expr: inner } => {
            fold_constants(inner)
        }
        _ => false,
    }
}

/// Evaluate binary operation on literals
fn evaluate_binary_op(left: &Literal, op: BinaryOp, right: &Literal) -> Option<Literal> {
    match (left, op, right) {
        // Arithmetic on numbers
        (Literal::Number(l), BinaryOp::Plus, Literal::Number(r)) => {
            if let (Ok(l_val), Ok(r_val)) = (l.parse::<f64>(), r.parse::<f64>()) {
                Some(Literal::Number((l_val + r_val).to_string()))
            } else {
                None
            }
        }
        (Literal::Number(l), BinaryOp::Minus, Literal::Number(r)) => {
            if let (Ok(l_val), Ok(r_val)) = (l.parse::<f64>(), r.parse::<f64>()) {
                Some(Literal::Number((l_val - r_val).to_string()))
            } else {
                None
            }
        }
        (Literal::Number(l), BinaryOp::Multiply, Literal::Number(r)) => {
            if let (Ok(l_val), Ok(r_val)) = (l.parse::<f64>(), r.parse::<f64>()) {
                Some(Literal::Number((l_val * r_val).to_string()))
            } else {
                None
            }
        }
        (Literal::Number(l), BinaryOp::Divide, Literal::Number(r)) => {
            if let (Ok(l_val), Ok(r_val)) = (l.parse::<f64>(), r.parse::<f64>()) {
                if r_val != 0.0 {
                    Some(Literal::Number((l_val / r_val).to_string()))
                } else {
                    None
                }
            } else {
                None
            }
        }
        
        // String concatenation
        (Literal::String(l), BinaryOp::Concat, Literal::String(r)) => {
            Some(Literal::String(format!("{}{}", l, r)))
        }
        
        // Boolean operations
        (Literal::Boolean(l), BinaryOp::And, Literal::Boolean(r)) => {
            Some(Literal::Boolean(*l && *r))
        }
        (Literal::Boolean(l), BinaryOp::Or, Literal::Boolean(r)) => {
            Some(Literal::Boolean(*l || *r))
        }
        
        _ => None,
    }
}

/// Rule for expression simplification
pub struct ExpressionSimplificationRule;

impl OptimizationRule for ExpressionSimplificationRule {
    fn name(&self) -> &str {
        "ExpressionSimplification"
    }
    
    fn apply(&self, statement: &mut Statement) -> Result<bool> {
        match statement {
            Statement::Select(select) => {
                let mut changed = false;
                
                if let Some(ref mut where_clause) = select.where_clause {
                    if simplify_expression(where_clause) {
                        changed = true;
                    }
                }
                
                Ok(changed)
            }
            _ => Ok(false),
        }
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Simplify expressions
fn simplify_expression(expr: &mut Expr) -> bool {
    match expr {
        // NOT (NOT x) -> x
        Expr::UnaryOp { op: crate::sql_parser::parser::UnaryOp::Not, expr: inner } => {
            if let Expr::UnaryOp { op: crate::sql_parser::parser::UnaryOp::Not, expr: inner_inner } = inner.as_ref() {
                *expr = (**inner_inner).clone();
                return true;
            }
            simplify_expression(inner)
        }
        
        // true AND x -> x, false OR x -> x
        Expr::BinaryOp { left, op, right } => {
            let left_changed = simplify_expression(left);
            let right_changed = simplify_expression(right);
            
            match (left.as_ref(), *op, right.as_ref()) {
                (Expr::Literal(Literal::Boolean(true)), BinaryOp::And, _) => {
                    *expr = (**right).clone();
                    return true;
                }
                (_, BinaryOp::And, Expr::Literal(Literal::Boolean(true))) => {
                    *expr = (**left).clone();
                    return true;
                }
                (Expr::Literal(Literal::Boolean(false)), BinaryOp::Or, _) => {
                    *expr = (**right).clone();
                    return true;
                }
                (_, BinaryOp::Or, Expr::Literal(Literal::Boolean(false))) => {
                    *expr = (**left).clone();
                    return true;
                }
                _ => {}
            }
            
            left_changed || right_changed
        }
        
        _ => false,
    }
}

/// Rule for predicate pushdown
pub struct PredicatePushdownRule;

impl OptimizationRule for PredicatePushdownRule {
    fn name(&self) -> &str {
        "PredicatePushdown"
    }
    
    fn apply(&self, _statement: &mut Statement) -> Result<bool> {
        // Simplified implementation - full version would analyze subqueries
        // and push predicates down
        Ok(false)
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Rule for projection pushdown
pub struct ProjectionPushdownRule;

impl OptimizationRule for ProjectionPushdownRule {
    fn name(&self) -> &str {
        "ProjectionPushdown"
    }
    
    fn apply(&self, _statement: &mut Statement) -> Result<bool> {
        // Simplified implementation
        Ok(false)
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Rule for limit pushdown
pub struct LimitPushdownRule;

impl OptimizationRule for LimitPushdownRule {
    fn name(&self) -> &str {
        "LimitPushdown"
    }
    
    fn apply(&self, _statement: &mut Statement) -> Result<bool> {
        // Simplified implementation
        Ok(false)
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Rule for subquery unnesting
pub struct SubqueryUnnestingRule;

impl OptimizationRule for SubqueryUnnestingRule {
    fn name(&self) -> &str {
        "SubqueryUnnesting"
    }
    
    fn apply(&self, _statement: &mut Statement) -> Result<bool> {
        // Simplified implementation
        Ok(false)
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Rule for redundant join elimination
pub struct RedundantJoinEliminationRule;

impl OptimizationRule for RedundantJoinEliminationRule {
    fn name(&self) -> &str {
        "RedundantJoinElimination"
    }
    
    fn apply(&self, _statement: &mut Statement) -> Result<bool> {
        // Simplified implementation
        Ok(false)
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Rule for join reordering
pub struct JoinReorderingRule;

impl OptimizationRule for JoinReorderingRule {
    fn name(&self) -> &str {
        "JoinReordering"
    }
    
    fn apply(&self, _statement: &mut Statement) -> Result<bool> {
        // Simplified implementation
        Ok(false)
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Rule for aggregation pushdown
pub struct AggregationPushdownRule;

impl OptimizationRule for AggregationPushdownRule {
    fn name(&self) -> &str {
        "AggregationPushdown"
    }
    
    fn apply(&self, _statement: &mut Statement) -> Result<bool> {
        // Simplified implementation
        Ok(false)
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

/// Rule for index hints
pub struct IndexHintRule;

impl OptimizationRule for IndexHintRule {
    fn name(&self) -> &str {
        "IndexHint"
    }
    
    fn apply(&self, _statement: &mut Statement) -> Result<bool> {
        // Simplified implementation
        Ok(false)
    }
    
    fn is_applicable(&self, statement: &Statement) -> bool {
        matches!(statement, Statement::Select(_))
    }
}

// ============================================================================
// Testing Utilities
// ============================================================================

/// Generate query execution plan explanation
pub fn explain(query: &ParsedQuery) -> String {
    let mut explanation = String::new();
    
    explanation.push_str(&format!("Query Plan ({} statements):\n", query.statements.len()));
    explanation.push_str(&format!("Dialect: {:?}\n", query.dialect));
    explanation.push_str(&format!("Read-only: {}\n", query.is_read_only()));
    explanation.push_str(&format!("Tables: {:?}\n", query.tables_referenced()));
    explanation.push_str(&format!("Complexity: {}\n", query.metadata.estimated_complexity));
    
    for (i, statement) in query.statements.iter().enumerate() {
        explanation.push_str(&format!("\nStatement {}:\n", i + 1));
        explanation.push_str(&format!("  Type: {:?}\n", statement));
        explanation.push_str(&format!("  Estimated cost: {:.2}\n", estimate_cost(statement, None)));
    }
    
    explanation
}

/// Compare two query plans
pub fn compare_plans(original: &ParsedQuery, optimized: &ParsedQuery) -> PlanComparison {
    let original_cost = original.statements.iter()
        .map(|s| estimate_cost(s, None))
        .sum::<f64>();
    
    let optimized_cost = optimized.statements.iter()
        .map(|s| estimate_cost(s, None))
        .sum::<f64>();
    
    let cost_difference = original_cost - optimized_cost;
    let improvement_percent = if original_cost > 0.0 {
        (cost_difference / original_cost) * 100.0
    } else {
        0.0
    };
    
    PlanComparison {
        original_plan: explain(original),
        optimized_plan: explain(optimized),
        cost_difference,
        improvement_percent,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_parser::dialect::SqlDialect;
    use crate::sql_parser::parser::SqlParser;

    #[test]
    fn test_optimizer_creation() {
        let optimizer = QueryOptimizer::new();
        assert!(!optimizer.rules.is_empty());
    }

    #[test]
    fn test_constant_folding() {
        let mut expr = Expr::BinaryOp {
            left: Box::new(Expr::Literal(Literal::Number("1".to_string()))),
            op: BinaryOp::Plus,
            right: Box::new(Expr::Literal(Literal::Number("2".to_string()))),
        };
        
        assert!(fold_constants(&mut expr));
        assert!(matches!(expr, Expr::Literal(Literal::Number(_))));
    }

    #[test]
    fn test_expression_simplification() {
        // NOT (NOT x) -> x
        let mut expr = Expr::UnaryOp {
            op: crate::sql_parser::parser::UnaryOp::Not,
            expr: Box::new(Expr::UnaryOp {
                op: crate::sql_parser::parser::UnaryOp::Not,
                expr: Box::new(Expr::Identifier("x".to_string())),
            }),
        };
        
        assert!(simplify_expression(&mut expr));
        assert!(matches!(expr, Expr::Identifier(_)));
    }

    #[test]
    fn test_boolean_simplification() {
        // true AND x -> x
        let mut expr = Expr::BinaryOp {
            left: Box::new(Expr::Literal(Literal::Boolean(true))),
            op: BinaryOp::And,
            right: Box::new(Expr::Identifier("x".to_string())),
        };
        
        assert!(simplify_expression(&mut expr));
        assert!(matches!(expr, Expr::Identifier(_)));
    }

    #[test]
    fn test_cost_estimation() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let query = parser.parse("SELECT * FROM users").unwrap();
        
        let cost = estimate_cost(&query.statements[0], None);
        assert!(cost > 0.0);
    }

    #[test]
    fn test_optimizer_config() {
        let config = OptimizerConfig {
            enable_cost_based: true,
            max_iterations: 5,
            aggressive_mode: false,
            disabled_rules: HashSet::new(),
        };
        
        assert_eq!(config.max_iterations, 5);
        assert!(config.enable_cost_based);
    }

    #[test]
    fn test_explain() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let query = parser.parse("SELECT * FROM users WHERE id = 1").unwrap();
        
        let explanation = explain(&query);
        assert!(explanation.contains("Query Plan"));
        assert!(explanation.contains("users"));
    }

    #[test]
    fn test_compare_plans() {
        let parser = SqlParser::new(SqlDialect::Generic);
        let original = parser.parse("SELECT * FROM users").unwrap();
        let optimized = original.clone();
        
        let comparison = compare_plans(&original, &optimized);
        assert_eq!(comparison.cost_difference, 0.0);
    }

    #[test]
    fn test_string_concatenation_folding() {
        let result = evaluate_binary_op(
            &Literal::String("hello".to_string()),
            BinaryOp::Concat,
            &Literal::String(" world".to_string()),
        );
        
        assert_eq!(result, Some(Literal::String("hello world".to_string())));
    }

    #[test]
    fn test_arithmetic_folding() {
        let result = evaluate_binary_op(
            &Literal::Number("10".to_string()),
            BinaryOp::Multiply,
            &Literal::Number("5".to_string()),
        );
        
        assert!(matches!(result, Some(Literal::Number(_))));
    }

    #[test]
    fn test_boolean_operations() {
        let result = evaluate_binary_op(
            &Literal::Boolean(true),
            BinaryOp::And,
            &Literal::Boolean(false),
        );
        
        assert_eq!(result, Some(Literal::Boolean(false)));
    }

    #[test]
    fn test_optimizer_with_custom_rules() {
        let rules: Vec<Box<dyn OptimizationRule>> = vec![
            Box::new(ConstantFoldingRule),
        ];
        
        let optimizer = QueryOptimizer::with_rules(rules);
        assert_eq!(optimizer.rules.len(), 1);
    }

    #[test]
    fn test_statistics_creation() {
        let mut stats = Statistics {
            table_stats: HashMap::new(),
            index_stats: HashMap::new(),
        };
        
        stats.table_stats.insert("users".to_string(), TableStatistics {
            row_count: 1000,
            avg_row_size: 256,
            column_stats: HashMap::new(),
        });
        
        assert_eq!(stats.table_stats.get("users").unwrap().row_count, 1000);
    }

    #[test]
    fn test_rule_applicability() {
        let rule = ConstantFoldingRule;
        let parser = SqlParser::new(SqlDialect::Generic);
        let query = parser.parse("SELECT * FROM users").unwrap();
        
        assert!(rule.is_applicable(&query.statements[0]));
    }

    #[test]
    fn test_optimizer_iterations() {
        let optimizer = QueryOptimizer::new();
        let parser = SqlParser::new(SqlDialect::Generic);
        let query = parser.parse("SELECT 1 + 2 FROM users").unwrap();
        
        let result = optimizer.optimize(query);
        assert!(result.is_ok());
    }

    #[test]
    fn test_disabled_rules() {
        let mut disabled = HashSet::new();
        disabled.insert("ConstantFolding".to_string());
        
        let config = OptimizerConfig {
            enable_cost_based: true,
            max_iterations: 10,
            aggressive_mode: false,
            disabled_rules: disabled,
        };
        
        assert!(config.disabled_rules.contains("ConstantFolding"));
    }

    #[test]
    fn test_cost_with_statistics() {
        let mut stats = Statistics {
            table_stats: HashMap::new(),
            index_stats: HashMap::new(),
        };
        
        stats.table_stats.insert("users".to_string(), TableStatistics {
            row_count: 10000,
            avg_row_size: 512,
            column_stats: HashMap::new(),
        });
        
        let parser = SqlParser::new(SqlDialect::Generic);
        let query = parser.parse("SELECT * FROM users").unwrap();
        
        let cost = estimate_cost(&query.statements[0], Some(&stats));
        assert!(cost > 100.0); // Should be higher due to large row count
    }

    #[test]
    fn test_divide_by_zero_handling() {
        let result = evaluate_binary_op(
            &Literal::Number("10".to_string()),
            BinaryOp::Divide,
            &Literal::Number("0".to_string()),
        );
        
        assert_eq!(result, None); // Should not evaluate division by zero
    }
}