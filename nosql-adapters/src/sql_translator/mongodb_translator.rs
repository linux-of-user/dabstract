//! SQL-to-MongoDB query translation module
//!
//! This module provides translation of SQL queries to MongoDB operations,
//! converting SQL syntax to MongoDB's query language and aggregation pipeline.

use bson::{doc, Bson, Document};
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use universal_db_core::Value;

use crate::error::{NoSqlError, Result};

// ============================================================================
// MongoDB Operation Types
// ============================================================================

/// MongoDB operations that can be translated from SQL
#[derive(Debug, Clone, PartialEq)]
pub enum MongoOperation {
    /// Find operation (SELECT)
    Find {
        /// Collection name
        collection: String,
        /// Filter document
        filter: Document,
        /// Query options
        options: FindOptions,
    },
    
    /// Insert single document (INSERT with one row)
    InsertOne {
        /// Collection name
        collection: String,
        /// Document to insert
        document: Document,
    },
    
    /// Insert multiple documents (INSERT with multiple rows)
    InsertMany {
        /// Collection name
        collection: String,
        /// Documents to insert
        documents: Vec<Document>,
    },
    
    /// Update one document (UPDATE with LIMIT 1)
    UpdateOne {
        /// Collection name
        collection: String,
        /// Filter document
        filter: Document,
        /// Update document
        update: Document,
    },
    
    /// Update multiple documents (UPDATE)
    UpdateMany {
        /// Collection name
        collection: String,
        /// Filter document
        filter: Document,
        /// Update document
        update: Document,
    },
    
    /// Delete one document (DELETE with LIMIT 1)
    DeleteOne {
        /// Collection name
        collection: String,
        /// Filter document
        filter: Document,
    },
    
    /// Delete multiple documents (DELETE)
    DeleteMany {
        /// Collection name
        collection: String,
        /// Filter document
        filter: Document,
    },
    
    /// Aggregation pipeline (GROUP BY, complex queries)
    Aggregate {
        /// Collection name
        collection: String,
        /// Aggregation pipeline stages
        pipeline: Vec<Document>,
    },
}

/// Options for find operations
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FindOptions {
    /// Projection (field selection)
    pub projection: Option<Document>,
    /// Sort specification
    pub sort: Option<Document>,
    /// Limit number of results
    pub limit: Option<i64>,
    /// Skip number of results
    pub skip: Option<u64>,
}

// ============================================================================
// Filter Expression Types
// ============================================================================

/// Filter expression tree for WHERE clause translation
#[derive(Debug, Clone, PartialEq)]
pub enum FilterExpression {
    /// Equality comparison (=)
    Eq { field: String, value: Value },
    
    /// Not equal comparison (!=, <>)
    Ne { field: String, value: Value },
    
    /// Greater than (>)
    Gt { field: String, value: Value },
    
    /// Greater than or equal (>=)
    Gte { field: String, value: Value },
    
    /// Less than (<)
    Lt { field: String, value: Value },
    
    /// Less than or equal (<=)
    Lte { field: String, value: Value },
    
    /// IN operator
    In { field: String, values: Vec<Value> },
    
    /// NOT IN operator
    NotIn { field: String, values: Vec<Value> },
    
    /// LIKE operator (pattern matching)
    Like { field: String, pattern: String },
    
    /// NOT LIKE operator
    NotLike { field: String, pattern: String },
    
    /// IS NULL
    IsNull { field: String },
    
    /// IS NOT NULL
    IsNotNull { field: String },
    
    /// AND operator
    And(Vec<FilterExpression>),
    
    /// OR operator
    Or(Vec<FilterExpression>),
    
    /// NOT operator
    Not(Box<FilterExpression>),
}

/// Sort field specification
#[derive(Debug, Clone, PartialEq)]
pub struct SortField {
    /// Field name
    pub field: String,
    /// Sort direction
    pub direction: SortDirection,
}

/// Sort direction
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    /// Ascending order
    Ascending,
    /// Descending order
    Descending,
}

// ============================================================================
// Parsed Query Types
// ============================================================================

/// Parsed SELECT query
#[derive(Debug, Clone)]
pub struct SelectQuery {
    /// Selected columns (empty for SELECT *)
    pub columns: Vec<String>,
    /// Table/collection name
    pub table: String,
    /// WHERE clause filter
    pub filter: Option<FilterExpression>,
    /// ORDER BY specification
    pub order_by: Vec<SortField>,
    /// LIMIT clause
    pub limit: Option<i64>,
    /// OFFSET clause
    pub offset: Option<u64>,
    /// GROUP BY fields
    pub group_by: Vec<String>,
    /// HAVING clause
    pub having: Option<FilterExpression>,
    /// Aggregate functions
    pub aggregates: Vec<AggregateFunction>,
}

/// Parsed INSERT query
#[derive(Debug, Clone)]
pub struct InsertQuery {
    /// Table/collection name
    pub table: String,
    /// Column names
    pub columns: Vec<String>,
    /// Rows to insert (each row is a vector of values)
    pub rows: Vec<Vec<Value>>,
}

/// Parsed UPDATE query
#[derive(Debug, Clone)]
pub struct UpdateQuery {
    /// Table/collection name
    pub table: String,
    /// Field updates (field name -> new value)
    pub updates: HashMap<String, Value>,
    /// WHERE clause filter
    pub filter: Option<FilterExpression>,
    /// LIMIT clause
    pub limit: Option<i64>,
}

/// Parsed DELETE query
#[derive(Debug, Clone)]
pub struct DeleteQuery {
    /// Table/collection name
    pub table: String,
    /// WHERE clause filter
    pub filter: Option<FilterExpression>,
    /// LIMIT clause
    pub limit: Option<i64>,
}

/// Aggregate function
#[derive(Debug, Clone, PartialEq)]
pub enum AggregateFunction {
    /// COUNT(field) or COUNT(*)
    Count { field: Option<String>, alias: Option<String> },
    /// SUM(field)
    Sum { field: String, alias: Option<String> },
    /// AVG(field)
    Avg { field: String, alias: Option<String> },
    /// MIN(field)
    Min { field: String, alias: Option<String> },
    /// MAX(field)
    Max { field: String, alias: Option<String> },
}

// ============================================================================
// MongoDB Translator
// ============================================================================

/// SQL-to-MongoDB query translator
pub struct MongoTranslator;

impl MongoTranslator {
    /// Create a new MongoDB translator
    pub fn new() -> Self {
        Self
    }
    
    /// Translate a SELECT query to MongoDB find or aggregate operation
    pub fn translate_select(&self, query: &SelectQuery) -> Result<MongoOperation> {
        // Check for unsupported features
        if !query.group_by.is_empty() || !query.aggregates.is_empty() {
            return self.translate_select_with_aggregation(query);
        }
        
        // Build filter document
        let filter = if let Some(ref filter_expr) = query.filter {
            convert_where_to_filter(filter_expr)?
        } else {
            Document::new()
        };
        
        // Build projection
        let projection = if query.columns.is_empty() {
            None
        } else {
            Some(build_projection(&query.columns))
        };
        
        // Build sort
        let sort = if query.order_by.is_empty() {
            None
        } else {
            Some(build_sort(&query.order_by))
        };
        
        Ok(MongoOperation::Find {
            collection: query.table.clone(),
            filter,
            options: FindOptions {
                projection,
                sort,
                limit: query.limit,
                skip: query.offset,
            },
        })
    }
    
    /// Translate SELECT with GROUP BY to MongoDB aggregation pipeline
    fn translate_select_with_aggregation(&self, query: &SelectQuery) -> Result<MongoOperation> {
        let mut pipeline = Vec::new();
        
        // $match stage (WHERE clause)
        if let Some(ref filter_expr) = query.filter {
            let filter = convert_where_to_filter(filter_expr)?;
            if !filter.is_empty() {
                pipeline.push(doc! { "$match": filter });
            }
        }
        
        // $group stage
        if !query.group_by.is_empty() || !query.aggregates.is_empty() {
            let mut group_doc = Document::new();
            
            // Build _id for grouping
            if query.group_by.is_empty() {
                // No GROUP BY means aggregate all rows
                group_doc.insert("_id", Bson::Null);
            } else if query.group_by.len() == 1 {
                // Single field grouping
                group_doc.insert("_id", format!("${}", query.group_by[0]));
            } else {
                // Multiple field grouping
                let mut id_doc = Document::new();
                for field in &query.group_by {
                    id_doc.insert(field.clone(), format!("${}", field));
                }
                group_doc.insert("_id", id_doc);
            }
            
            // Add aggregate functions
            for agg in &query.aggregates {
                match agg {
                    AggregateFunction::Count { field, alias } => {
                        let field_name = alias.as_ref()
                            .or(field.as_ref())
                            .map(|s| s.as_str())
                            .unwrap_or("count");
                        group_doc.insert(field_name, doc! { "$sum": 1 });
                    }
                    AggregateFunction::Sum { field, alias } => {
                        let field_name = alias.as_ref().unwrap_or(field);
                        group_doc.insert(field_name, doc! { "$sum": format!("${}", field) });
                    }
                    AggregateFunction::Avg { field, alias } => {
                        let field_name = alias.as_ref().unwrap_or(field);
                        group_doc.insert(field_name, doc! { "$avg": format!("${}", field) });
                    }
                    AggregateFunction::Min { field, alias } => {
                        let field_name = alias.as_ref().unwrap_or(field);
                        group_doc.insert(field_name, doc! { "$min": format!("${}", field) });
                    }
                    AggregateFunction::Max { field, alias } => {
                        let field_name = alias.as_ref().unwrap_or(field);
                        group_doc.insert(field_name, doc! { "$max": format!("${}", field) });
                    }
                }
            }
            
            pipeline.push(doc! { "$group": group_doc });
        }
        
        // $match stage for HAVING clause
        if let Some(ref having_expr) = query.having {
            let having_filter = convert_where_to_filter(having_expr)?;
            if !having_filter.is_empty() {
                pipeline.push(doc! { "$match": having_filter });
            }
        }
        
        // $sort stage
        if !query.order_by.is_empty() {
            pipeline.push(doc! { "$sort": build_sort(&query.order_by) });
        }
        
        // $skip stage
        if let Some(skip) = query.offset {
            pipeline.push(doc! { "$skip": skip as i64 });
        }
        
        // $limit stage
        if let Some(limit) = query.limit {
            pipeline.push(doc! { "$limit": limit });
        }
        
        // $project stage for column selection
        if !query.columns.is_empty() && query.group_by.is_empty() {
            pipeline.push(doc! { "$project": build_projection(&query.columns) });
        }
        
        Ok(MongoOperation::Aggregate {
            collection: query.table.clone(),
            pipeline,
        })
    }
    
    /// Translate an INSERT query to MongoDB insert operation
    pub fn translate_insert(&self, query: &InsertQuery) -> Result<MongoOperation> {
        if query.rows.is_empty() {
            return Err(NoSqlError::InvalidQuery("INSERT query has no rows".to_string()));
        }
        
        if query.rows.len() == 1 {
            // Single row insert
            let document = build_document_from_row(&query.columns, &query.rows[0])?;
            Ok(MongoOperation::InsertOne {
                collection: query.table.clone(),
                document,
            })
        } else {
            // Multiple row insert
            let documents: Result<Vec<Document>> = query.rows.iter()
                .map(|row| build_document_from_row(&query.columns, row))
                .collect();
            
            Ok(MongoOperation::InsertMany {
                collection: query.table.clone(),
                documents: documents?,
            })
        }
    }
    
    /// Translate an UPDATE query to MongoDB update operation
    pub fn translate_update(&self, query: &UpdateQuery) -> Result<MongoOperation> {
        // Build filter document
        let filter = if let Some(ref filter_expr) = query.filter {
            convert_where_to_filter(filter_expr)?
        } else {
            Document::new()
        };
        
        // Build update document with $set operator
        let mut set_doc = Document::new();
        for (field, value) in &query.updates {
            set_doc.insert(field.clone(), convert_value_to_bson(value));
        }
        
        let update = doc! { "$set": set_doc };
        
        // Determine if we should use UpdateOne or UpdateMany
        if query.limit == Some(1) {
            Ok(MongoOperation::UpdateOne {
                collection: query.table.clone(),
                filter,
                update,
            })
        } else {
            Ok(MongoOperation::UpdateMany {
                collection: query.table.clone(),
                filter,
                update,
            })
        }
    }
    
    /// Translate a DELETE query to MongoDB delete operation
    pub fn translate_delete(&self, query: &DeleteQuery) -> Result<MongoOperation> {
        // Build filter document
        let filter = if let Some(ref filter_expr) = query.filter {
            convert_where_to_filter(filter_expr)?
        } else {
            Document::new()
        };
        
        // Determine if we should use DeleteOne or DeleteMany
        if query.limit == Some(1) {
            Ok(MongoOperation::DeleteOne {
                collection: query.table.clone(),
                filter,
            })
        } else {
            Ok(MongoOperation::DeleteMany {
                collection: query.table.clone(),
                filter,
            })
        }
    }
}

impl Default for MongoTranslator {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Convert a WHERE clause filter expression to a MongoDB filter document
pub fn convert_where_to_filter(expr: &FilterExpression) -> Result<Document> {
    match expr {
        FilterExpression::Eq { field, value } => {
            Ok(doc! { field: convert_value_to_bson(value) })
        }
        
        FilterExpression::Ne { field, value } => {
            Ok(doc! { field: { "$ne": convert_value_to_bson(value) } })
        }
        
        FilterExpression::Gt { field, value } => {
            Ok(doc! { field: { "$gt": convert_value_to_bson(value) } })
        }
        
        FilterExpression::Gte { field, value } => {
            Ok(doc! { field: { "$gte": convert_value_to_bson(value) } })
        }
        
        FilterExpression::Lt { field, value } => {
            Ok(doc! { field: { "$lt": convert_value_to_bson(value) } })
        }
        
        FilterExpression::Lte { field, value } => {
            Ok(doc! { field: { "$lte": convert_value_to_bson(value) } })
        }
        
        FilterExpression::In { field, values } => {
            let bson_values: Vec<Bson> = values.iter()
                .map(convert_value_to_bson)
                .collect();
            Ok(doc! { field: { "$in": bson_values } })
        }
        
        FilterExpression::NotIn { field, values } => {
            let bson_values: Vec<Bson> = values.iter()
                .map(convert_value_to_bson)
                .collect();
            Ok(doc! { field: { "$nin": bson_values } })
        }
        
        FilterExpression::Like { field, pattern } => {
            // Convert SQL LIKE pattern to MongoDB regex
            let regex_pattern = sql_like_to_regex(pattern);
            Ok(doc! { field: { "$regex": regex_pattern, "$options": "i" } })
        }
        
        FilterExpression::NotLike { field, pattern } => {
            let regex_pattern = sql_like_to_regex(pattern);
            Ok(doc! { field: { "$not": { "$regex": regex_pattern, "$options": "i" } } })
        }
        
        FilterExpression::IsNull { field } => {
            Ok(doc! { field: { "$eq": Bson::Null } })
        }
        
        FilterExpression::IsNotNull { field } => {
            Ok(doc! { field: { "$ne": Bson::Null } })
        }
        
        FilterExpression::And(conditions) => {
            if conditions.is_empty() {
                return Ok(Document::new());
            }
            
            if conditions.len() == 1 {
                return convert_where_to_filter(&conditions[0]);
            }
            
            let filters: Result<Vec<Document>> = conditions.iter()
                .map(convert_where_to_filter)
                .collect();
            
            Ok(doc! { "$and": filters? })
        }
        
        FilterExpression::Or(conditions) => {
            if conditions.is_empty() {
                return Ok(Document::new());
            }
            
            if conditions.len() == 1 {
                return convert_where_to_filter(&conditions[0]);
            }
            
            let filters: Result<Vec<Document>> = conditions.iter()
                .map(convert_where_to_filter)
                .collect();
            
            Ok(doc! { "$or": filters? })
        }
        
        FilterExpression::Not(condition) => {
            let inner_filter = convert_where_to_filter(condition)?;
            Ok(doc! { "$nor": [inner_filter] })
        }
    }
}

/// Convert a core Value to BSON
pub fn convert_value_to_bson(value: &Value) -> Bson {
    match value {
        Value::Null => Bson::Null,
        Value::Bool(b) => Bson::Boolean(*b),
        Value::I32(i) => Bson::Int32(*i),
        Value::I64(i) => Bson::Int64(*i),
        Value::F32(f) => Bson::Double(*f as f64),
        Value::F64(f) => Bson::Double(*f),
        Value::String(s) => Bson::String(s.clone()),
        Value::Bytes(b) => Bson::Binary(bson::Binary {
            subtype: bson::spec::BinarySubtype::Generic,
            bytes: b.clone(),
        }),
        Value::Timestamp(dt) => Bson::DateTime(bson::DateTime::from_chrono(*dt)),
        Value::Uuid(uuid) => Bson::String(uuid.to_string()),
    }
}

/// Build a projection document from column names
pub fn build_projection(columns: &[String]) -> Document {
    let mut projection = Document::new();
    
    for column in columns {
        projection.insert(column.clone(), 1);
    }
    
    // Exclude _id by default unless explicitly requested
    if !columns.iter().any(|c| c == "_id" || c == "*") {
        projection.insert("_id", 0);
    }
    
    projection
}

/// Build a sort document from sort fields
pub fn build_sort(sort_fields: &[SortField]) -> Document {
    let mut sort = Document::new();
    
    for field in sort_fields {
        let direction = match field.direction {
            SortDirection::Ascending => 1,
            SortDirection::Descending => -1,
        };
        sort.insert(field.field.clone(), direction);
    }
    
    sort
}

/// Build a document from column names and values
fn build_document_from_row(columns: &[String], values: &[Value]) -> Result<Document> {
    if columns.len() != values.len() {
        return Err(NoSqlError::InvalidQuery(
            format!("Column count ({}) does not match value count ({})", 
                    columns.len(), values.len())
        ));
    }
    
    let mut document = Document::new();
    
    for (column, value) in columns.iter().zip(values.iter()) {
        document.insert(column.clone(), convert_value_to_bson(value));
    }
    
    Ok(document)
}

/// Convert SQL LIKE pattern to MongoDB regex pattern
fn sql_like_to_regex(pattern: &str) -> String {
    let mut regex = String::new();
    regex.push('^');
    
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '%' => regex.push_str(".*"),
            '_' => regex.push('.'),
            '\\' => {
                // Escape sequence
                if let Some(next_ch) = chars.next() {
                    regex.push('\\');
                    regex.push(next_ch);
                }
            }
            // Escape regex special characters
            '.' | '*' | '+' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' => {
                regex.push('\\');
                regex.push(ch);
            }
            _ => regex.push(ch),
        }
    }
    
    regex.push('$');
    regex
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_convert_value_to_bson() {
        assert_eq!(convert_value_to_bson(&Value::Null), Bson::Null);
        assert_eq!(convert_value_to_bson(&Value::Bool(true)), Bson::Boolean(true));
        assert_eq!(convert_value_to_bson(&Value::I32(42)), Bson::Int32(42));
        assert_eq!(convert_value_to_bson(&Value::I64(100)), Bson::Int64(100));
        assert_eq!(convert_value_to_bson(&Value::String("test".to_string())), 
                   Bson::String("test".to_string()));
    }

    #[test]
    fn test_build_projection() {
        let columns = vec!["name".to_string(), "age".to_string()];
        let projection = build_projection(&columns);
        
        assert_eq!(projection.get_i32("name"), Ok(1));
        assert_eq!(projection.get_i32("age"), Ok(1));
        assert_eq!(projection.get_i32("_id"), Ok(0));
    }

    #[test]
    fn test_build_sort() {
        let sort_fields = vec![
            SortField {
                field: "name".to_string(),
                direction: SortDirection::Ascending,
            },
            SortField {
                field: "age".to_string(),
                direction: SortDirection::Descending,
            },
        ];
        
        let sort = build_sort(&sort_fields);
        assert_eq!(sort.get_i32("name"), Ok(1));
        assert_eq!(sort.get_i32("age"), Ok(-1));
    }

    #[test]
    fn test_sql_like_to_regex() {
        assert_eq!(sql_like_to_regex("test%"), "^test.*$");
        assert_eq!(sql_like_to_regex("%test"), "^.*test$");
        assert_eq!(sql_like_to_regex("te_t"), "^te.t$");
        assert_eq!(sql_like_to_regex("%test%"), "^.*test.*$");
    }

    #[test]
    fn test_convert_where_eq() {
        let expr = FilterExpression::Eq {
            field: "name".to_string(),
            value: Value::String("Alice".to_string()),
        };
        
        let filter = convert_where_to_filter(&expr).unwrap();
        assert_eq!(filter.get_str("name"), Ok("Alice"));
    }

    #[test]
    fn test_convert_where_gt() {
        let expr = FilterExpression::Gt {
            field: "age".to_string(),
            value: Value::I32(25),
        };
        
        let filter = convert_where_to_filter(&expr).unwrap();
        let age_doc = filter.get_document("age").unwrap();
        assert_eq!(age_doc.get_i32("$gt"), Ok(25));
    }

    #[test]
    fn test_convert_where_in() {
        let expr = FilterExpression::In {
            field: "status".to_string(),
            values: vec![
                Value::String("active".to_string()),
                Value::String("pending".to_string()),
            ],
        };
        
        let filter = convert_where_to_filter(&expr).unwrap();
        let status_doc = filter.get_document("status").unwrap();
        let in_array = status_doc.get_array("$in").unwrap();
        assert_eq!(in_array.len(), 2);
    }

    #[test]
    fn test_convert_where_and() {
        let expr = FilterExpression::And(vec![
            FilterExpression::Eq {
                field: "status".to_string(),
                value: Value::String("active".to_string()),
            },
            FilterExpression::Gt {
                field: "age".to_string(),
                value: Value::I32(18),
            },
        ]);
        
        let filter = convert_where_to_filter(&expr).unwrap();
        let and_array = filter.get_array("$and").unwrap();
        assert_eq!(and_array.len(), 2);
    }

    #[test]
    fn test_translate_select_simple() {
        let translator = MongoTranslator::new();
        let query = SelectQuery {
            columns: vec!["name".to_string(), "age".to_string()],
            table: "users".to_string(),
            filter: Some(FilterExpression::Eq {
                field: "status".to_string(),
                value: Value::String("active".to_string()),
            }),
            order_by: vec![],
            limit: None,
            offset: None,
            group_by: vec![],
            having: None,
            aggregates: vec![],
        };
        
        let result = translator.translate_select(&query).unwrap();
        
        match result {
            MongoOperation::Find { collection, filter, options } => {
                assert_eq!(collection, "users");
                assert!(filter.contains_key("status"));
                assert!(options.projection.is_some());
            }
            _ => panic!("Expected Find operation"),
        }
    }

    #[test]
    fn test_translate_insert_single() {
        let translator = MongoTranslator::new();
        let query = InsertQuery {
            table: "users".to_string(),
            columns: vec!["name".to_string(), "age".to_string()],
            rows: vec![vec![
                Value::String("Alice".to_string()),
                Value::I32(30),
            ]],
        };
        
        let result = translator.translate_insert(&query).unwrap();
        
        match result {
            MongoOperation::InsertOne { collection, document } => {
                assert_eq!(collection, "users");
                assert_eq!(document.get_str("name"), Ok("Alice"));
                assert_eq!(document.get_i32("age"), Ok(30));
            }
            _ => panic!("Expected InsertOne operation"),
        }
    }

    #[test]
    fn test_translate_insert_multiple() {
        let translator = MongoTranslator::new();
        let query = InsertQuery {
            table: "users".to_string(),
            columns: vec!["name".to_string()],
            rows: vec![
                vec![Value::String("Alice".to_string())],
                vec![Value::String("Bob".to_string())],
            ],
        };
        
        let result = translator.translate_insert(&query).unwrap();
        
        match result {
            MongoOperation::InsertMany { collection, documents } => {
                assert_eq!(collection, "users");
                assert_eq!(documents.len(), 2);
            }
            _ => panic!("Expected InsertMany operation"),
        }
    }

    #[test]
    fn test_translate_update() {
        let translator = MongoTranslator::new();
        let mut updates = HashMap::new();
        updates.insert("age".to_string(), Value::I32(31));
        
        let query = UpdateQuery {
            table: "users".to_string(),
            updates,
            filter: Some(FilterExpression::Eq {
                field: "name".to_string(),
                value: Value::String("Alice".to_string()),
            }),
            limit: None,
        };
        
        let result = translator.translate_update(&query).unwrap();
        
        match result {
            MongoOperation::UpdateMany { collection, filter, update } => {
                assert_eq!(collection, "users");
                assert!(filter.contains_key("name"));
                assert!(update.contains_key("$set"));
            }
            _ => panic!("Expected UpdateMany operation"),
        }
    }

    #[test]
    fn test_translate_delete() {
        let translator = MongoTranslator::new();
        let query = DeleteQuery {
            table: "users".to_string(),
            filter: Some(FilterExpression::Lt {
                field: "age".to_string(),
                value: Value::I32(18),
            }),
            limit: None,
        };
        
        let result = translator.translate_delete(&query).unwrap();
        
        match result {
            MongoOperation::DeleteMany { collection, filter } => {
                assert_eq!(collection, "users");
                assert!(filter.contains_key("age"));
            }
            _ => panic!("Expected DeleteMany operation"),
        }
    }
}