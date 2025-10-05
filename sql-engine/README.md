# SQL Query Engine

[![Crates.io](https://img.shields.io/crates/v/universal-db-sql-engine.svg)](https://crates.io/crates/universal-db-sql-engine)
[![Documentation](https://docs.rs/universal-db-sql-engine/badge.svg)](https://docs.rs/universal-db-sql-engine)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](../LICENSE-MIT)

## Purpose

The SQL Query Engine provides advanced SQL parsing, planning, optimization, and execution capabilities supporting multiple SQL dialects. This crate serves as the core query processing component of the Universal Database Abstraction Layer, enabling sophisticated query optimization and efficient execution across different database backends.

**Key Capabilities:**
- **Multi-dialect SQL parsing** with support for PostgreSQL, MySQL, SQLite, MSSQL, and Oracle syntax
- **Advanced query optimization** using both cost-based and rule-based techniques
- **High-performance execution engine** with vectorized and parallel processing
- **Comprehensive statistics and cost estimation** for optimal query planning
- **Extensible architecture** allowing custom operators and optimization rules

## Architecture Overview

The SQL Engine follows a classic database query processing pipeline with modern optimizations:

```
SQL Query → Parser → AST → Planner → Logical Plan → Optimizer → Physical Plan → Executor → Results
                                                          ↑
                                                      Catalog & Statistics
```

### Core Components

1. **SQL Parser**: Transforms SQL text into an Abstract Syntax Tree (AST)
2. **Query Planner**: Converts AST into logical and physical query plans
3. **Query Optimizer**: Applies transformations to improve query performance
4. **Execution Engine**: Executes physical plans and produces results
5. **Catalog**: Maintains schema metadata and statistics for optimization

### Design Principles

- **Dialect Agnostic**: Support multiple SQL dialects with a unified internal representation
- **Cost-Based Optimization**: Use statistics to make informed optimization decisions
- **Vectorized Execution**: Process data in batches for CPU efficiency
- **Parallel Processing**: Leverage multi-core systems for query execution
- **Extensibility**: Allow custom operators, optimization rules, and execution strategies

## Planned Directory Structure

```
sql-engine/
├── src/
│   ├── lib.rs                    # SQL engine entry point and public API
│   ├── parser/
│   │   ├── mod.rs                # Parser module entry
│   │   ├── lexer.rs              # SQL tokenization
│   │   ├── ast.rs                # Abstract Syntax Tree definitions
│   │   ├── postgres.rs           # PostgreSQL dialect parser
│   │   ├── mysql.rs              # MySQL dialect parser
│   │   ├── sqlite.rs             # SQLite dialect parser
│   │   ├── mssql.rs              # Microsoft SQL Server dialect parser
│   │   └── oracle.rs             # Oracle dialect parser
│   ├── planner.rs                # Query planning and logical plan generation
│   ├── logical_plan/
│   │   ├── mod.rs                # Logical plan definitions
│   │   ├── nodes.rs              # Logical plan node types
│   │   ├── expressions.rs        # Expression representations
│   │   └── builder.rs            # Logical plan builder utilities
│   ├── physical_plan/
│   │   ├── mod.rs                # Physical plan definitions
│   │   ├── nodes.rs              # Physical plan node types
│   │   └── transforms.rs         # Logical to physical transformations
│   ├── executor.rs               # Query execution engine coordinator
│   ├── operators/
│   │   ├── mod.rs                # Operator module entry
│   │   ├── scan.rs               # Table scan operators
│   │   ├── filter.rs             # Filter/predicate operators
│   │   ├── project.rs            # Projection operators
│   │   ├── join.rs               # Join operators (hash, merge, nested loop)
│   │   ├── aggregate.rs          # Aggregation operators
│   │   ├── sort.rs               # Sort operators
│   │   ├── limit.rs              # Limit/offset operators
│   │   └── union.rs              # Set operation operators
│   ├── optimizer/
│   │   ├── mod.rs                # Optimizer module entry
│   │   ├── cost_model.rs         # Cost estimation models
│   │   ├── statistics.rs         # Statistics-based optimization
│   │   ├── rules/
│   │   │   ├── mod.rs            # Optimization rules registry
│   │   │   ├── predicate_pushdown.rs  # Push predicates closer to data
│   │   │   ├── projection_pushdown.rs # Push projections down
│   │   │   ├── join_reorder.rs   # Reorder joins for efficiency
│   │   │   ├── constant_folding.rs    # Evaluate constant expressions
│   │   │   ├── eliminate_subquery.rs  # Subquery elimination
│   │   │   └── index_selection.rs     # Choose optimal indexes
│   │   └── passes.rs             # Multi-pass optimization strategies
│   ├── catalog.rs                # Schema catalog and metadata management
│   ├── statistics/
│   │   ├── mod.rs                # Statistics module entry
│   │   ├── collector.rs          # Statistics collection
│   │   ├── histogram.rs          # Column value histograms
│   │   └── cardinality.rs        # Cardinality estimation
│   ├── types.rs                  # SQL type system
│   ├── expressions/
│   │   ├── mod.rs                # Expression evaluation
│   │   ├── scalar.rs             # Scalar expressions
│   │   ├── aggregate.rs          # Aggregate functions
│   │   └── window.rs             # Window functions
│   ├── error.rs                  # Error types and handling
│   └── utils/
│       ├── mod.rs                # Utility functions
│       ├── visualizer.rs         # Query plan visualization
│       └── validator.rs          # Semantic validation
├── tests/
│   ├── parser_tests.rs           # Parser correctness tests
│   ├── optimizer_tests.rs        # Optimization rule tests
│   ├── executor_tests.rs         # Execution correctness tests
│   └── integration_tests.rs      # End-to-end query tests
├── benches/
│   ├── parser_bench.rs           # Parser performance benchmarks
│   ├── optimizer_bench.rs        # Optimizer performance benchmarks
│   └── executor_bench.rs         # Execution performance benchmarks
├── examples/
│   ├── basic_query.rs            # Simple query execution example
│   ├── complex_optimization.rs   # Advanced optimization example
│   └── custom_operator.rs        # Custom operator implementation
├── Cargo.toml
└── README.md
```

## SQL Parser

The SQL parser transforms SQL text into a structured Abstract Syntax Tree (AST) that can be analyzed and optimized.

### Multi-Dialect Support

The parser supports multiple SQL dialects with dialect-specific extensions:

- **PostgreSQL**: Arrays, JSONB, CTEs, window functions, LATERAL joins, DISTINCT ON
- **MySQL**: Backtick identifiers, LIMIT syntax, MySQL-specific functions
- **SQLite**: Simplified type system, AUTOINCREMENT, WITHOUT ROWID
- **MSSQL**: Square bracket identifiers, TOP clause, OUTPUT clause
- **Oracle**: DUAL table, CONNECT BY, ROWNUM, PL/SQL constructs

**Dialect Detection**: Automatically detect dialect from connection or explicitly specify

### AST Generation

The parser produces a rich AST with the following node types:

- **Statements**: SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP
- **Expressions**: Binary operations, function calls, subqueries, CASE expressions
- **Clauses**: FROM, WHERE, GROUP BY, HAVING, ORDER BY, LIMIT
- **Data Types**: Numeric, string, date/time, binary, JSON, arrays
- **Constraints**: PRIMARY KEY, FOREIGN KEY, UNIQUE, CHECK, NOT NULL

**AST Features**:
- Preserves source location information for error reporting
- Maintains comments and formatting hints for query reconstruction
- Supports complex nested structures (subqueries, CTEs, derived tables)

### Validation

Semantic validation ensures queries are well-formed:

- **Type Checking**: Verify expression types match expected types
- **Schema Validation**: Ensure referenced tables and columns exist
- **Constraint Validation**: Check constraint satisfaction
- **Scope Resolution**: Resolve column references in nested contexts
- **Aggregate Validation**: Verify proper use of aggregate functions

### Error Reporting

Detailed error messages with context:

```
Error: Column 'user_id' is ambiguous
  --> query.sql:3:8
   |
 3 |   WHERE user_id = 123
   |         ^^^^^^^ could refer to 'users.user_id' or 'orders.user_id'
   |
Help: Qualify the column name with a table alias
```

**Error Categories**:
- Syntax errors with expected tokens
- Semantic errors with resolution suggestions
- Type mismatch errors with conversion hints
- Performance warnings for potentially slow queries

## Query Planner

The query planner converts the AST into executable query plans through multiple stages.

### Logical Plan

The logical plan represents the query's semantics without implementation details:

**Logical Operators**:
- **Scan**: Read data from a table or index
- **Filter**: Apply predicates to filter rows
- **Project**: Select specific columns
- **Join**: Combine data from multiple sources
- **Aggregate**: Group and aggregate data
- **Sort**: Order results
- **Limit**: Restrict result set size
- **Union/Intersect/Except**: Set operations

**Logical Plan Properties**:
- Database-agnostic representation
- Preserves query semantics
- Suitable for optimization transformations
- Contains metadata for cost estimation

### Physical Plan

The physical plan specifies concrete execution strategies:

**Physical Operators**:
- **Sequential Scan**: Full table scan
- **Index Scan**: Use index for efficient access
- **Hash Join**: Build hash table for join
- **Merge Join**: Sort-merge join algorithm
- **Nested Loop Join**: Nested iteration join
- **Hash Aggregate**: Hash-based aggregation
- **Sort Aggregate**: Sort-based aggregation
- **External Sort**: Disk-based sorting for large datasets

**Physical Plan Features**:
- Specifies exact algorithms and data structures
- Includes memory and resource estimates
- Supports parallel execution strategies
- Contains runtime configuration parameters

### Plan Visualization

Generate human-readable query plan diagrams:

```
HashAggregate (cost=1250.00..1275.00 rows=100)
  Group By: customer_id
  Aggregates: SUM(amount), COUNT(*)
  └─ HashJoin (cost=1000.00..1200.00 rows=5000)
       Join Condition: orders.customer_id = customers.id
       ├─ SeqScan on orders (cost=0.00..500.00 rows=10000)
       │    Filter: order_date >= '2024-01-01'
       └─ IndexScan on customers using idx_customers_id (cost=0.00..100.00 rows=1000)
```

**Visualization Formats**:
- Text-based tree representation
- JSON format for programmatic analysis
- GraphViz DOT format for graphical rendering
- HTML format with interactive exploration

## Query Optimizer

The optimizer transforms query plans to improve performance using multiple strategies.

### Cost-Based Optimization

Use statistics to estimate query costs and choose optimal plans:

**Cost Model Components**:
- **I/O Cost**: Disk reads and writes
- **CPU Cost**: Processing and computation
- **Memory Cost**: Memory allocation and usage
- **Network Cost**: Data transfer for distributed queries

**Cost Estimation**:
- Estimate cardinality (number of rows) at each operator
- Calculate selectivity of predicates
- Model join costs for different algorithms
- Consider index availability and effectiveness

**Statistics Used**:
- Table row counts
- Column cardinality (distinct values)
- Value distributions (histograms)
- Index statistics (height, leaf pages)
- Correlation between columns

### Rule-Based Optimization

Apply transformation rules to improve query plans:

**Optimization Rules**:

1. **Predicate Pushdown**: Move filters closer to data sources
   - Reduces data volume early in the pipeline
   - Enables index usage
   - Minimizes data transfer

2. **Projection Pushdown**: Eliminate unnecessary columns early
   - Reduces memory usage
   - Improves cache efficiency
   - Minimizes I/O

3. **Join Reordering**: Optimize join order
   - Use dynamic programming or greedy algorithms
   - Consider join selectivity
   - Minimize intermediate result sizes

4. **Constant Folding**: Evaluate constant expressions at compile time
   - Reduces runtime computation
   - Simplifies predicates

5. **Subquery Elimination**: Convert subqueries to joins
   - Enables better optimization opportunities
   - Reduces query nesting

6. **Common Subexpression Elimination**: Reuse computed values
   - Avoid redundant computation
   - Share intermediate results

7. **Partition Pruning**: Skip irrelevant partitions
   - Reduces data scanned
   - Improves query performance

### Index Selection

Automatically choose optimal indexes:

**Index Selection Criteria**:
- Predicate selectivity
- Index coverage (covering indexes)
- Index scan vs. sequential scan cost
- Multi-column index prefix matching
- Index-only scans when possible

**Index Types Supported**:
- B-tree indexes for range queries
- Hash indexes for equality lookups
- GiST/GIN indexes for complex types
- Partial indexes for filtered data
- Expression indexes for computed columns

### Join Optimization

Choose optimal join algorithms and order:

**Join Algorithms**:

1. **Hash Join**: Best for large equi-joins
   - Build hash table on smaller relation
   - Probe with larger relation
   - O(n + m) complexity

2. **Merge Join**: Efficient for sorted inputs
   - Requires sorted inputs
   - Good for large sorted datasets
   - O(n + m) complexity

3. **Nested Loop Join**: Simple, good for small datasets
   - Outer loop over one relation
   - Inner loop over other relation
   - O(n * m) complexity, but efficient with indexes

**Join Ordering**:
- Consider all join orders for small queries
- Use heuristics for large queries (many joins)
- Prefer joins that reduce intermediate result sizes
- Consider cross-product avoidance

## Execution Engine

The execution engine executes physical query plans and produces results.

### Operator Implementations

**Scan Operators**:
- **Sequential Scan**: Read all rows from a table
- **Index Scan**: Use index to access specific rows
- **Index-Only Scan**: Retrieve data entirely from index
- **Bitmap Scan**: Combine multiple indexes

**Filter Operators**:
- Evaluate predicates on input rows
- Support complex boolean expressions
- Short-circuit evaluation for efficiency

**Project Operators**:
- Select and compute output columns
- Evaluate scalar expressions
- Handle column aliasing

**Join Operators**:
- Implement hash, merge, and nested loop joins
- Support inner, left, right, and full outer joins
- Handle semi-joins and anti-joins

**Aggregate Operators**:
- Group data by key columns
- Compute aggregate functions (SUM, COUNT, AVG, MIN, MAX)
- Support HAVING clause filtering
- Handle DISTINCT aggregates

**Sort Operators**:
- In-memory sorting for small datasets
- External sorting for large datasets
- Support multiple sort keys and directions

### Vectorized Execution

Process data in batches for CPU efficiency:

**Vectorization Benefits**:
- Improved CPU cache utilization
- SIMD instruction usage
- Reduced function call overhead
- Better branch prediction

**Batch Processing**:
- Process rows in batches (e.g., 1024 rows)
- Columnar data layout for cache efficiency
- Minimize data copying
- Optimize for modern CPU architectures

### Parallel Execution

Leverage multi-core systems for query execution:

**Parallelization Strategies**:
- **Intra-operator parallelism**: Parallelize individual operators (parallel scan, parallel join)
- **Inter-operator parallelism**: Execute different operators concurrently (pipeline parallelism)
- **Partition-based parallelism**: Process different data partitions in parallel

**Parallel Operators**:
- Parallel sequential scan
- Parallel hash join
- Parallel aggregation
- Parallel sort

**Coordination**:
- Work stealing for load balancing
- Adaptive parallelism based on data size
- Thread pool management
- Memory budget enforcement

### Streaming

Support for streaming query results:

**Streaming Features**:
- Incremental result production
- Backpressure handling
- Memory-bounded execution
- Early termination for LIMIT queries

**Use Cases**:
- Large result sets
- Real-time data processing
- Memory-constrained environments
- Interactive query execution

## Statistics and Catalog

The catalog maintains schema metadata and statistics for query optimization.

### Table Statistics

**Row-Level Statistics**:
- **Row Count**: Total number of rows in table
- **Table Size**: Physical storage size
- **Last Updated**: Timestamp of last statistics update
- **Tuple Density**: Average tuples per page

**Update Strategies**:
- Automatic statistics collection on data changes
- Periodic background statistics refresh
- Manual statistics update commands
- Incremental statistics maintenance

### Column Statistics

**Basic Statistics**:
- **Cardinality**: Number of distinct values
- **Null Fraction**: Percentage of NULL values
- **Average Width**: Average column value size
- **Min/Max Values**: Range of values

**Advanced Statistics**:
- **Histograms**: Value distribution for selectivity estimation
- **Most Common Values (MCV)**: Frequently occurring values with frequencies
- **Correlation**: Physical storage correlation with logical order
- **Functional Dependencies**: Relationships between columns

### Index Metadata

**Index Properties**:
- **Index Type**: B-tree, hash, GiST, GIN, etc.
- **Indexed Columns**: Columns included in index
- **Index Size**: Physical storage size
- **Index Height**: B-tree height for cost estimation
- **Leaf Pages**: Number of leaf pages
- **Clustering Factor**: Physical ordering correlation

**Index Statistics**:
- Index scan cost estimates
- Index selectivity
- Index maintenance overhead
- Index usage frequency

### Schema Information

**Table Definitions**:
- Column names and types
- Primary keys and foreign keys
- Unique constraints
- Check constraints
- Default values

**Metadata Management**:
- Schema versioning
- Metadata caching
- Incremental metadata updates
- Cross-database schema mapping

### Statistics Collection

**Collection Methods**:
- **Full Scan**: Analyze entire table for accurate statistics
- **Sampling**: Analyze random sample for efficiency
- **Incremental**: Update statistics based on changes
- **Adaptive**: Adjust collection frequency based on data volatility

**Collection Triggers**:
- Automatic after bulk data loads
- Scheduled background collection
- Manual ANALYZE commands
- Threshold-based triggers (e.g., 10% data change)

## Testing Strategy

Comprehensive testing ensures correctness and performance of the SQL engine.

### SQL Parser Tests

**Dialect-Specific Tests**:
- Parse valid SQL for each supported dialect
- Verify dialect-specific syntax handling
- Test error recovery and reporting
- Validate AST structure and metadata

**Test Coverage**:
- All SQL statement types (SELECT, INSERT, UPDATE, DELETE, DDL)
- Complex expressions and subqueries
- Edge cases and corner cases
- Invalid SQL with expected error messages

**Test Data**:
- Real-world SQL queries from production systems
- Synthetic queries covering all language features
- Regression tests for previously found bugs

### Optimization Rule Tests

**Rule Correctness**:
- Verify each optimization rule produces semantically equivalent plans
- Test rule applicability conditions
- Validate rule ordering and interactions
- Ensure rules don't introduce errors

**Rule Effectiveness**:
- Measure cost reduction from each rule
- Compare optimized vs. unoptimized plan costs
- Validate statistics-based decisions
- Test rule combinations

**Test Scenarios**:
- Simple queries with single rules
- Complex queries with multiple rules
- Queries where rules should not apply
- Adversarial queries to test robustness

### Execution Correctness Tests

**Operator Tests**:
- Unit tests for each operator implementation
- Verify correct results for various inputs
- Test edge cases (empty inputs, single row, large datasets)
- Validate error handling

**Integration Tests**:
- End-to-end query execution tests
- Compare results against reference implementations
- Test complex query combinations
- Validate transaction semantics

**Data Validation**:
- Use known datasets with expected results
- Property-based testing with random data
- Differential testing against other databases
- Regression tests for bug fixes

### Performance Benchmarks

**Benchmark Suites**:
- **TPC-H**: Decision support benchmark
- **TPC-DS**: Complex analytical queries
- **Custom Benchmarks**: Domain-specific workloads

**Metrics**:
- Query execution time
- Memory usage
- CPU utilization
- I/O operations
- Cache hit rates

**Regression Detection**:
- Track performance over time
- Automated performance regression detection
- Bisection to identify performance regressions
- Performance budgets for critical queries

**Comparative Benchmarks**:
- Compare against raw database drivers
- Compare against other query engines
- Measure abstraction overhead
- Identify optimization opportunities

## Configuration

The SQL engine supports extensive configuration for different use cases:

```rust
// Example configuration structure (conceptual)
SqlEngineConfig {
    // Parser configuration
    default_dialect: SqlDialect::PostgreSQL,
    strict_mode: false,
    max_query_length: 1_000_000,
    
    // Optimizer configuration
    enable_cost_based_optimization: true,
    enable_rule_based_optimization: true,
    optimization_level: OptimizationLevel::Aggressive,
    max_join_reorder_size: 8,
    
    // Executor configuration
    batch_size: 1024,
    enable_vectorization: true,
    enable_parallel_execution: true,
    max_worker_threads: num_cpus::get(),
    memory_limit: 1_000_000_000, // 1GB
    
    // Statistics configuration
    auto_collect_statistics: true,
    statistics_sample_rate: 0.1,
    statistics_refresh_interval: Duration::from_secs(3600),
}
```

## Usage Examples

### Basic Query Execution

```rust
use universal_db_sql_engine::{SqlEngine, SqlDialect};

// Create SQL engine instance
let engine = SqlEngine::new(SqlEngineConfig::default());

// Parse SQL query
let query = "SELECT name, age FROM users WHERE age > 18 ORDER BY name";
let ast = engine.parse(query, SqlDialect::PostgreSQL)?;

// Generate and optimize query plan
let logical_plan = engine.plan(&ast)?;
let optimized_plan = engine.optimize(logical_plan)?;
let physical_plan = engine.generate_physical_plan(optimized_plan)?;

// Execute query
let results = engine.execute(physical_plan).await?;
```

### Custom Optimization Rule

```rust
use universal_db_sql_engine::optimizer::{OptimizationRule, LogicalPlan};

struct MyCustomRule;

impl OptimizationRule for MyCustomRule {
    fn apply(&self, plan: LogicalPlan) -> Result<LogicalPlan> {
        // Custom optimization logic
        Ok(plan)
    }
}

// Register custom rule
engine.register_optimization_rule(Box::new(MyCustomRule));
```

### Query Plan Visualization

```rust
// Visualize query plan
let plan_text = engine.visualize_plan(&physical_plan, VisualizationFormat::Text)?;
println!("{}", plan_text);

// Export to GraphViz
let dot = engine.visualize_plan(&physical_plan, VisualizationFormat::Dot)?;
std::fs::write("query_plan.dot", dot)?;
```

## Performance Characteristics

**Expected Performance**:
- **Parsing**: 1-10 microseconds for typical queries
- **Optimization**: 10-100 microseconds for simple queries, milliseconds for complex queries
- **Execution**: Comparable to native database performance with <5% overhead

**Scalability**:
- Handles queries with dozens of joins
- Supports tables with billions of rows
- Parallel execution scales with CPU cores
- Memory-bounded execution for large result sets

## Dependencies

Key dependencies used by the SQL engine:

- **sqlparser**: SQL parsing foundation
- **nom**: Parser combinator library for custom parsing
- **tokio**: Async runtime for query execution
- **rayon**: Data parallelism for parallel execution
- **arrow**: Columnar data format for vectorized execution
- **serde**: Serialization for plan persistence
- **tracing**: Instrumentation and logging

## Future Enhancements

**Planned Features**:
- Adaptive query execution with runtime re-optimization
- Machine learning-based cost estimation
- Query result caching
- Materialized view support
- Query compilation to native code (LLVM)
- Distributed query execution
- Advanced window function optimization
- Support for additional SQL dialects (Snowflake, BigQuery)

## Contributing

Contributions are welcome! Areas for contribution:

- Additional SQL dialect support
- New optimization rules
- Performance improvements
- Bug fixes and test coverage
- Documentation improvements

Please see the main project [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](../LICENSE-APACHE))
- MIT License ([LICENSE-MIT](../LICENSE-MIT))

at your option.