//! Document store abstraction layer for NoSQL databases
//!
//! This module provides a unified interface for document-oriented databases like MongoDB,
//! CouchDB, and others. It defines common types and operations for working with documents,
//! including filtering, updating, sorting, and aggregation.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json;

use universal_db_core::{
    abstraction::result_set::{ColumnMetadata, ResultSet, ResultSetBuilder, Row, SqlType},
    DatabaseError, Result, Value,
};

// ============================================================================
// Type Aliases
// ============================================================================

/// Document type representing a JSON document
pub type Document = serde_json::Value;

// ============================================================================
// Filter Types
// ============================================================================

/// Represents query filters for document operations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Filter {
    /// Map of field names to filter conditions
    conditions: HashMap<String, FilterCondition>,
}

impl Filter {
    /// Create a new empty filter
    pub fn new() -> Self {
        Self {
            conditions: HashMap::new(),
        }
    }

    /// Add a filter condition for a field
    pub fn add_condition(&mut self, field: String, condition: FilterCondition) -> &mut Self {
        self.conditions.insert(field, condition);
        self
    }

    /// Combine this filter with another using AND logic
    pub fn and(&self, other: &Filter) -> Self {
        let mut combined = self.clone();
        for (field, condition) in &other.conditions {
            combined.conditions.insert(field.clone(), condition.clone());
        }
        combined
    }

    /// Combine this filter with another using OR logic
    /// Note: This creates a complex filter structure that may need special handling
    pub fn or(&self, other: &Filter) -> Self {
        // For OR logic, we need to represent it differently
        // This is a simplified implementation - real implementations would need
        // to handle OR at the query level
        let mut combined = self.clone();
        for (field, condition) in &other.conditions {
            if !combined.conditions.contains_key(field) {
                combined.conditions.insert(field.clone(), condition.clone());
            }
        }
        combined
    }

    /// Convert filter to JSON representation
    pub fn to_json(&self) -> Result<serde_json::Value> {
        let mut map = serde_json::Map::new();
        
        for (field, condition) in &self.conditions {
            let condition_json = condition.to_json()?;
            map.insert(field.clone(), condition_json);
        }
        
        Ok(serde_json::Value::Object(map))
    }

    /// Get the conditions map
    pub fn conditions(&self) -> &HashMap<String, FilterCondition> {
        &self.conditions
    }

    /// Check if filter is empty
    pub fn is_empty(&self) -> bool {
        self.conditions.is_empty()
    }
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

/// Filter condition operators
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FilterCondition {
    /// Equality: field = value
    Eq(Value),
    
    /// Not equal: field != value
    Ne(Value),
    
    /// Greater than: field > value
    Gt(Value),
    
    /// Less than: field < value
    Lt(Value),
    
    /// Greater than or equal: field >= value
    Gte(Value),
    
    /// Less than or equal: field <= value
    Lte(Value),
    
    /// In array: field IN (values)
    In(Vec<Value>),
    
    /// Regular expression match
    Regex(String),
    
    /// Field exists or not
    Exists(bool),
}

impl FilterCondition {
    /// Convert filter condition to JSON representation
    pub fn to_json(&self) -> Result<serde_json::Value> {
        match self {
            FilterCondition::Eq(val) => value_to_json(val),
            FilterCondition::Ne(val) => {
                let mut map = serde_json::Map::new();
                map.insert("$ne".to_string(), value_to_json(val)?);
                Ok(serde_json::Value::Object(map))
            }
            FilterCondition::Gt(val) => {
                let mut map = serde_json::Map::new();
                map.insert("$gt".to_string(), value_to_json(val)?);
                Ok(serde_json::Value::Object(map))
            }
            FilterCondition::Lt(val) => {
                let mut map = serde_json::Map::new();
                map.insert("$lt".to_string(), value_to_json(val)?);
                Ok(serde_json::Value::Object(map))
            }
            FilterCondition::Gte(val) => {
                let mut map = serde_json::Map::new();
                map.insert("$gte".to_string(), value_to_json(val)?);
                Ok(serde_json::Value::Object(map))
            }
            FilterCondition::Lte(val) => {
                let mut map = serde_json::Map::new();
                map.insert("$lte".to_string(), value_to_json(val)?);
                Ok(serde_json::Value::Object(map))
            }
            FilterCondition::In(vals) => {
                let mut map = serde_json::Map::new();
                let json_vals: Result<Vec<_>> = vals.iter().map(value_to_json).collect();
                map.insert("$in".to_string(), serde_json::Value::Array(json_vals?));
                Ok(serde_json::Value::Object(map))
            }
            FilterCondition::Regex(pattern) => {
                let mut map = serde_json::Map::new();
                map.insert("$regex".to_string(), serde_json::Value::String(pattern.clone()));
                Ok(serde_json::Value::Object(map))
            }
            FilterCondition::Exists(exists) => {
                let mut map = serde_json::Map::new();
                map.insert("$exists".to_string(), serde_json::Value::Bool(*exists));
                Ok(serde_json::Value::Object(map))
            }
        }
    }
}

// ============================================================================
// Update Types
// ============================================================================

/// Represents update operations for documents
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Update {
    /// Map of field names to update operations
    operations: HashMap<String, UpdateOperation>,
}

impl Update {
    /// Create a new empty update
    pub fn new() -> Self {
        Self {
            operations: HashMap::new(),
        }
    }

    /// Set a field to a value
    pub fn set(&mut self, field: String, value: Value) -> &mut Self {
        self.operations.insert(field, UpdateOperation::Set(value));
        self
    }

    /// Unset (remove) a field
    pub fn unset(&mut self, field: String) -> &mut Self {
        self.operations.insert(field, UpdateOperation::Unset);
        self
    }

    /// Increment a numeric field
    pub fn inc(&mut self, field: String, delta: i64) -> &mut Self {
        self.operations.insert(field, UpdateOperation::Inc(delta));
        self
    }

    /// Push a value to an array field
    pub fn push(&mut self, field: String, value: Value) -> &mut Self {
        self.operations.insert(field, UpdateOperation::Push(value));
        self
    }

    /// Pull (remove) a value from an array field
    pub fn pull(&mut self, field: String, value: Value) -> &mut Self {
        self.operations.insert(field, UpdateOperation::Pull(value));
        self
    }

    /// Get the operations map
    pub fn operations(&self) -> &HashMap<String, UpdateOperation> {
        &self.operations
    }

    /// Check if update is empty
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    /// Convert update to JSON representation
    pub fn to_json(&self) -> Result<serde_json::Value> {
        let mut result = serde_json::Map::new();
        let mut set_ops = serde_json::Map::new();
        let mut unset_ops = serde_json::Map::new();
        let mut inc_ops = serde_json::Map::new();
        let mut push_ops = serde_json::Map::new();
        let mut pull_ops = serde_json::Map::new();

        for (field, operation) in &self.operations {
            match operation {
                UpdateOperation::Set(val) => {
                    set_ops.insert(field.clone(), value_to_json(val)?);
                }
                UpdateOperation::Unset => {
                    unset_ops.insert(field.clone(), serde_json::Value::String("".to_string()));
                }
                UpdateOperation::Inc(delta) => {
                    inc_ops.insert(field.clone(), serde_json::Value::Number((*delta).into()));
                }
                UpdateOperation::Push(val) => {
                    push_ops.insert(field.clone(), value_to_json(val)?);
                }
                UpdateOperation::Pull(val) => {
                    pull_ops.insert(field.clone(), value_to_json(val)?);
                }
            }
        }

        if !set_ops.is_empty() {
            result.insert("$set".to_string(), serde_json::Value::Object(set_ops));
        }
        if !unset_ops.is_empty() {
            result.insert("$unset".to_string(), serde_json::Value::Object(unset_ops));
        }
        if !inc_ops.is_empty() {
            result.insert("$inc".to_string(), serde_json::Value::Object(inc_ops));
        }
        if !push_ops.is_empty() {
            result.insert("$push".to_string(), serde_json::Value::Object(push_ops));
        }
        if !pull_ops.is_empty() {
            result.insert("$pull".to_string(), serde_json::Value::Object(pull_ops));
        }

        Ok(serde_json::Value::Object(result))
    }
}

impl Default for Update {
    fn default() -> Self {
        Self::new()
    }
}

/// Update operation types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum UpdateOperation {
    /// Set field to value
    Set(Value),
    
    /// Remove field
    Unset,
    
    /// Increment numeric field
    Inc(i64),
    
    /// Push value to array
    Push(Value),
    
    /// Pull (remove) value from array
    Pull(Value),
}

// ============================================================================
// Query Options
// ============================================================================

/// Options for find operations
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindOptions {
    /// Fields to include/exclude in results (projection)
    pub projection: Option<Vec<String>>,
    
    /// Sort specification
    pub sort: Option<Vec<SortField>>,
    
    /// Maximum number of documents to return
    pub limit: Option<u64>,
    
    /// Number of documents to skip
    pub skip: Option<u64>,
}

impl FindOptions {
    /// Create new empty find options
    pub fn new() -> Self {
        Self::default()
    }

    /// Set projection fields
    pub fn projection(mut self, fields: Vec<String>) -> Self {
        self.projection = Some(fields);
        self
    }

    /// Set sort order
    pub fn sort(mut self, sort: Vec<SortField>) -> Self {
        self.sort = Some(sort);
        self
    }

    /// Set limit
    pub fn limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set skip
    pub fn skip(mut self, skip: u64) -> Self {
        self.skip = Some(skip);
        self
    }
}

/// Sort field specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SortField {
    /// Field name to sort by
    pub field: String,
    
    /// Sort direction
    pub direction: SortDirection,
}

impl SortField {
    /// Create a new sort field
    pub fn new(field: String, direction: SortDirection) -> Self {
        Self { field, direction }
    }

    /// Create ascending sort field
    pub fn ascending(field: String) -> Self {
        Self::new(field, SortDirection::Ascending)
    }

    /// Create descending sort field
    pub fn descending(field: String) -> Self {
        Self::new(field, SortDirection::Descending)
    }
}

/// Sort direction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortDirection {
    /// Ascending order (A-Z, 0-9)
    Ascending,
    
    /// Descending order (Z-A, 9-0)
    Descending,
}

// ============================================================================
// Aggregation Types
// ============================================================================

/// Aggregation pipeline stage
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AggregationStage {
    /// Filter documents (equivalent to WHERE)
    Match(Filter),
    
    /// Group documents and compute aggregates
    Group {
        /// Field to group by (or expression)
        id: String,
        /// Aggregation operations to perform
        fields: HashMap<String, AggregateOp>,
    },
    
    /// Sort documents
    Sort(Vec<SortField>),
    
    /// Limit number of documents
    Limit(u64),
    
    /// Skip documents
    Skip(u64),
    
    /// Project (select) specific fields
    Project(Vec<String>),
}

impl AggregationStage {
    /// Convert aggregation stage to JSON representation
    pub fn to_json(&self) -> Result<serde_json::Value> {
        match self {
            AggregationStage::Match(filter) => {
                let mut map = serde_json::Map::new();
                map.insert("$match".to_string(), filter.to_json()?);
                Ok(serde_json::Value::Object(map))
            }
            AggregationStage::Group { id, fields } => {
                let mut map = serde_json::Map::new();
                let mut group_map = serde_json::Map::new();
                
                group_map.insert("_id".to_string(), serde_json::Value::String(format!("${}", id)));
                
                for (field, op) in fields {
                    group_map.insert(field.clone(), op.to_json()?);
                }
                
                map.insert("$group".to_string(), serde_json::Value::Object(group_map));
                Ok(serde_json::Value::Object(map))
            }
            AggregationStage::Sort(sort_fields) => {
                let mut map = serde_json::Map::new();
                let mut sort_map = serde_json::Map::new();
                
                for sort_field in sort_fields {
                    let direction = match sort_field.direction {
                        SortDirection::Ascending => 1,
                        SortDirection::Descending => -1,
                    };
                    sort_map.insert(sort_field.field.clone(), serde_json::Value::Number(direction.into()));
                }
                
                map.insert("$sort".to_string(), serde_json::Value::Object(sort_map));
                Ok(serde_json::Value::Object(map))
            }
            AggregationStage::Limit(limit) => {
                let mut map = serde_json::Map::new();
                map.insert("$limit".to_string(), serde_json::Value::Number((*limit).into()));
                Ok(serde_json::Value::Object(map))
            }
            AggregationStage::Skip(skip) => {
                let mut map = serde_json::Map::new();
                map.insert("$skip".to_string(), serde_json::Value::Number((*skip).into()));
                Ok(serde_json::Value::Object(map))
            }
            AggregationStage::Project(fields) => {
                let mut map = serde_json::Map::new();
                let mut project_map = serde_json::Map::new();
                
                for field in fields {
                    project_map.insert(field.clone(), serde_json::Value::Number(1.into()));
                }
                
                map.insert("$project".to_string(), serde_json::Value::Object(project_map));
                Ok(serde_json::Value::Object(map))
            }
        }
    }
}

/// Aggregation operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AggregateOp {
    /// Sum of values
    Sum(String),
    
    /// Average of values
    Avg(String),
    
    /// Minimum value
    Min(String),
    
    /// Maximum value
    Max(String),
    
    /// Count of documents
    Count,
}

impl AggregateOp {
    /// Convert aggregate operation to JSON representation
    pub fn to_json(&self) -> Result<serde_json::Value> {
        let mut map = serde_json::Map::new();
        
        match self {
            AggregateOp::Sum(field) => {
                map.insert("$sum".to_string(), serde_json::Value::String(format!("${}", field)));
            }
            AggregateOp::Avg(field) => {
                map.insert("$avg".to_string(), serde_json::Value::String(format!("${}", field)));
            }
            AggregateOp::Min(field) => {
                map.insert("$min".to_string(), serde_json::Value::String(format!("${}", field)));
            }
            AggregateOp::Max(field) => {
                map.insert("$max".to_string(), serde_json::Value::String(format!("${}", field)));
            }
            AggregateOp::Count => {
                map.insert("$sum".to_string(), serde_json::Value::Number(1.into()));
            }
        }
        
        Ok(serde_json::Value::Object(map))
    }
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Parse filter from JSON
pub fn filter_from_json(json: &serde_json::Value) -> Result<Filter> {
    let mut filter = Filter::new();
    
    if let serde_json::Value::Object(map) = json {
        for (field, value) in map {
            let condition = parse_filter_condition(value)?;
            filter.add_condition(field.clone(), condition);
        }
    } else {
        return Err(DatabaseError::Serialization(
            "Filter must be a JSON object".to_string(),
        ));
    }
    
    Ok(filter)
}

/// Parse a single filter condition from JSON
fn parse_filter_condition(json: &serde_json::Value) -> Result<FilterCondition> {
    match json {
        serde_json::Value::Object(map) => {
            // Check for operator keys
            if let Some(val) = map.get("$eq") {
                Ok(FilterCondition::Eq(json_to_value(val)?))
            } else if let Some(val) = map.get("$ne") {
                Ok(FilterCondition::Ne(json_to_value(val)?))
            } else if let Some(val) = map.get("$gt") {
                Ok(FilterCondition::Gt(json_to_value(val)?))
            } else if let Some(val) = map.get("$lt") {
                Ok(FilterCondition::Lt(json_to_value(val)?))
            } else if let Some(val) = map.get("$gte") {
                Ok(FilterCondition::Gte(json_to_value(val)?))
            } else if let Some(val) = map.get("$lte") {
                Ok(FilterCondition::Lte(json_to_value(val)?))
            } else if let Some(serde_json::Value::Array(arr)) = map.get("$in") {
                let values: Result<Vec<_>> = arr.iter().map(json_to_value).collect();
                Ok(FilterCondition::In(values?))
            } else if let Some(serde_json::Value::String(pattern)) = map.get("$regex") {
                Ok(FilterCondition::Regex(pattern.clone()))
            } else if let Some(serde_json::Value::Bool(exists)) = map.get("$exists") {
                Ok(FilterCondition::Exists(*exists))
            } else {
                Err(DatabaseError::Serialization(
                    "Unknown filter operator".to_string(),
                ))
            }
        }
        // Direct value means equality
        _ => Ok(FilterCondition::Eq(json_to_value(json)?)),
    }
}

/// Parse update from JSON
pub fn update_from_json(json: &serde_json::Value) -> Result<Update> {
    let mut update = Update::new();
    
    if let serde_json::Value::Object(map) = json {
        // Handle $set operator
        if let Some(serde_json::Value::Object(set_map)) = map.get("$set") {
            for (field, value) in set_map {
                update.set(field.clone(), json_to_value(value)?);
            }
        }
        
        // Handle $unset operator
        if let Some(serde_json::Value::Object(unset_map)) = map.get("$unset") {
            for field in unset_map.keys() {
                update.unset(field.clone());
            }
        }
        
        // Handle $inc operator
        if let Some(serde_json::Value::Object(inc_map)) = map.get("$inc") {
            for (field, value) in inc_map {
                if let serde_json::Value::Number(num) = value {
                    if let Some(delta) = num.as_i64() {
                        update.inc(field.clone(), delta);
                    }
                }
            }
        }
        
        // Handle $push operator
        if let Some(serde_json::Value::Object(push_map)) = map.get("$push") {
            for (field, value) in push_map {
                update.push(field.clone(), json_to_value(value)?);
            }
        }
        
        // Handle $pull operator
        if let Some(serde_json::Value::Object(pull_map)) = map.get("$pull") {
            for (field, value) in pull_map {
                update.pull(field.clone(), json_to_value(value)?);
            }
        }
    } else {
        return Err(DatabaseError::Serialization(
            "Update must be a JSON object".to_string(),
        ));
    }
    
    Ok(update)
}

/// Convert a document to a Row for ResultSet
pub fn document_to_row(doc: &Document) -> Result<Row> {
    let mut row = Row::new();
    
    if let serde_json::Value::Object(map) = doc {
        for (index, (key, value)) in map.iter().enumerate() {
            let core_value = json_to_value(value)?;
            row.insert(key.clone(), core_value, index);
        }
    } else {
        return Err(DatabaseError::Serialization(
            "Document must be a JSON object".to_string(),
        ));
    }
    
    Ok(row)
}

/// Convert documents to ResultSet
pub fn documents_to_result_set(docs: Vec<Document>) -> Result<ResultSet> {
    if docs.is_empty() {
        return Ok(ResultSet::new(vec![], 0));
    }
    
    // Extract column names from first document
    let mut column_names = Vec::new();
    if let serde_json::Value::Object(map) = &docs[0] {
        column_names = map.keys().cloned().collect::<Vec<_>>();
        column_names.sort(); // Ensure consistent ordering
    }
    
    // Create column metadata
    let columns: Vec<ColumnMetadata> = column_names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            ColumnMetadata::new(
                name.clone(),
                SqlType::Json, // Documents are JSON
                true,          // Nullable
                index,
            )
        })
        .collect();
    
    // Build result set
    let mut builder = ResultSetBuilder::new();
    builder.add_columns(columns);
    
    for doc in docs {
        let row = document_to_row(&doc)?;
        builder.add_row(row)?;
    }
    
    builder.rows_affected(builder.rows.len() as u64);
    
    Ok(builder.build())
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Convert core Value to JSON
fn value_to_json(value: &Value) -> Result<serde_json::Value> {
    let json_val = match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::I32(i) => serde_json::Value::Number((*i).into()),
        Value::I64(i) => serde_json::Value::Number((*i).into()),
        Value::F32(f) => {
            serde_json::Number::from_f64(f64::from(*f))
                .map(serde_json::Value::Number)
                .ok_or_else(|| {
                    DatabaseError::Serialization(format!("Invalid f32 value: {}", f))
                })?
        }
        Value::F64(f) => {
            serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .ok_or_else(|| {
                    DatabaseError::Serialization(format!("Invalid f64 value: {}", f))
                })?
        }
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Bytes(b) => {
            // Encode bytes as base64 string
            serde_json::Value::String(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                b,
            ))
        }
        Value::Timestamp(dt) => serde_json::Value::String(dt.to_rfc3339()),
        Value::Uuid(u) => serde_json::Value::String(u.to_string()),
    };
    
    Ok(json_val)
}

/// Convert JSON to core Value
fn json_to_value(json: &serde_json::Value) -> Result<Value> {
    let value = match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i >= i32::MIN as i64 && i <= i32::MAX as i64 {
                    Value::I32(i as i32)
                } else {
                    Value::I64(i)
                }
            } else if let Some(f) = n.as_f64() {
                Value::F64(f)
            } else {
                return Err(DatabaseError::Serialization(
                    "Invalid number format".to_string(),
                ));
            }
        }
        serde_json::Value::String(s) => {
            // Try to parse as UUID
            if let Ok(uuid) = uuid::Uuid::parse_str(s) {
                Value::Uuid(uuid)
            } else if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
                // Try to parse as timestamp
                Value::Timestamp(dt.with_timezone(&chrono::Utc))
            } else {
                Value::String(s.clone())
            }
        }
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            // For complex types, serialize to JSON string
            Value::String(json.to_string())
        }
    };
    
    Ok(value)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_creation() {
        let mut filter = Filter::new();
        filter.add_condition("age".to_string(), FilterCondition::Gt(Value::I32(18)));
        filter.add_condition("status".to_string(), FilterCondition::Eq(Value::String("active".to_string())));
        
        assert_eq!(filter.conditions().len(), 2);
        assert!(!filter.is_empty());
    }

    #[test]
    fn test_filter_to_json() {
        let mut filter = Filter::new();
        filter.add_condition("age".to_string(), FilterCondition::Gte(Value::I32(18)));
        
        let json = filter.to_json().unwrap();
        assert!(json.is_object());
    }

    #[test]
    fn test_filter_and() {
        let mut filter1 = Filter::new();
        filter1.add_condition("age".to_string(), FilterCondition::Gt(Value::I32(18)));
        
        let mut filter2 = Filter::new();
        filter2.add_condition("status".to_string(), FilterCondition::Eq(Value::String("active".to_string())));
        
        let combined = filter1.and(&filter2);
        assert_eq!(combined.conditions().len(), 2);
    }

    #[test]
    fn test_update_operations() {
        let mut update = Update::new();
        update.set("name".to_string(), Value::String("Alice".to_string()));
        update.inc("age".to_string(), 1);
        update.unset("temp".to_string());
        
        assert_eq!(update.operations().len(), 3);
        assert!(!update.is_empty());
    }

    #[test]
    fn test_update_to_json() {
        let mut update = Update::new();
        update.set("name".to_string(), Value::String("Alice".to_string()));
        update.inc("age".to_string(), 1);
        
        let json = update.to_json().unwrap();
        assert!(json.is_object());
        assert!(json.get("$set").is_some());
        assert!(json.get("$inc").is_some());
    }

    #[test]
    fn test_find_options() {
        let options = FindOptions::new()
            .projection(vec!["name".to_string(), "age".to_string()])
            .sort(vec![SortField::ascending("name".to_string())])
            .limit(10)
            .skip(5);
        
        assert!(options.projection.is_some());
        assert!(options.sort.is_some());
        assert_eq!(options.limit, Some(10));
        assert_eq!(options.skip, Some(5));
    }

    #[test]
    fn test_sort_field() {
        let asc = SortField::ascending("name".to_string());
        assert_eq!(asc.direction, SortDirection::Ascending);
        
        let desc = SortField::descending("age".to_string());
        assert_eq!(desc.direction, SortDirection::Descending);
    }

    #[test]
    fn test_aggregation_stage_to_json() {
        let mut filter = Filter::new();
        filter.add_condition("age".to_string(), FilterCondition::Gt(Value::I32(18)));
        
        let stage = AggregationStage::Match(filter);
        let json = stage.to_json().unwrap();
        assert!(json.is_object());
        assert!(json.get("$match").is_some());
    }

    #[test]
    fn test_aggregate_op_to_json() {
        let op = AggregateOp::Sum("amount".to_string());
        let json = op.to_json().unwrap();
        assert!(json.is_object());
        assert!(json.get("$sum").is_some());
        
        let count_op = AggregateOp::Count;
        let count_json = count_op.to_json().unwrap();
        assert!(count_json.get("$sum").is_some());
    }

    #[test]
    fn test_filter_from_json() {
        let json = serde_json::json!({
            "age": { "$gte": 18 },
            "status": "active"
        });
        
        let filter = filter_from_json(&json).unwrap();
        assert_eq!(filter.conditions().len(), 2);
    }

    #[test]
    fn test_update_from_json() {
        let json = serde_json::json!({
            "$set": { "name": "Alice" },
            "$inc": { "age": 1 }
        });
        
        let update = update_from_json(&json).unwrap();
        assert_eq!(update.operations().len(), 2);
    }

    #[test]
    fn test_document_to_row() {
        let doc = serde_json::json!({
            "id": 1,
            "name": "Alice",
            "age": 30
        });
        
        let row = document_to_row(&doc).unwrap();
        assert_eq!(row.len(), 3);
        assert!(row.contains("id"));
        assert!(row.contains("name"));
        assert!(row.contains("age"));
    }

    #[test]
    fn test_documents_to_result_set() {
        let docs = vec![
            serde_json::json!({ "id": 1, "name": "Alice" }),
            serde_json::json!({ "id": 2, "name": "Bob" }),
        ];
        
        let result_set = documents_to_result_set(docs).unwrap();
        assert_eq!(result_set.len(), 2);
        assert_eq!(result_set.columns().len(), 2);
    }

    #[test]
    fn test_value_to_json_conversion() {
        let value = Value::I32(42);
        let json = value_to_json(&value).unwrap();
        assert_eq!(json, serde_json::json!(42));
        
        let value = Value::String("hello".to_string());
        let json = value_to_json(&value).unwrap();
        assert_eq!(json, serde_json::json!("hello"));
        
        let value = Value::Bool(true);
        let json = value_to_json(&value).unwrap();
        assert_eq!(json, serde_json::json!(true));
    }

    #[test]
    fn test_json_to_value_conversion() {
        let json = serde_json::json!(42);
        let value = json_to_value(&json).unwrap();
        assert_eq!(value, Value::I32(42));
        
        let json = serde_json::json!("hello");
        let value = json_to_value(&json).unwrap();
        assert_eq!(value, Value::String("hello".to_string()));
        
        let json = serde_json::json!(true);
        let value = json_to_value(&json).unwrap();
        assert_eq!(value, Value::Bool(true));
    }

    #[test]
    fn test_empty_filter() {
        let filter = Filter::new();
        assert!(filter.is_empty());
        assert_eq!(filter.conditions().len(), 0);
    }

    #[test]
    fn test_empty_update() {
        let update = Update::new();
        assert!(update.is_empty());
        assert_eq!(update.operations().len(), 0);
    }

    #[test]
    fn test_filter_condition_in() {
        let condition = FilterCondition::In(vec![
            Value::I32(1),
            Value::I32(2),
            Value::I32(3),
        ]);
        
        let json = condition.to_json().unwrap();
        assert!(json.is_object());
        assert!(json.get("$in").is_some());
    }

    #[test]
    fn test_filter_condition_regex() {
        let condition = FilterCondition::Regex("^test.*".to_string());
        let json = condition.to_json().unwrap();
        assert!(json.is_object());
        assert!(json.get("$regex").is_some());
    }

    #[test]
    fn test_filter_condition_exists() {
        let condition = FilterCondition::Exists(true);
        let json = condition.to_json().unwrap();
        assert!(json.is_object());
        assert!(json.get("$exists").is_some());
    }
}