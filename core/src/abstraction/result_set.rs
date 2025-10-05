//! Result set handling for database query results
//!
//! This module provides a unified interface for handling query results across
//! different database backends, with support for type-safe value extraction,
//! iteration, and serde deserialization.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{QueryError, Result};
use crate::Value;

// ============================================================================
// ResultSet
// ============================================================================

/// A database-agnostic container for query results
///
/// `ResultSet` holds the rows returned from a query along with metadata about
/// the columns. It provides methods for iteration, indexing, and deserialization.
#[derive(Debug)]
pub struct ResultSet {
    /// Collection of result rows
    rows: Vec<Row>,
    
    /// Column metadata information
    columns: Arc<Vec<ColumnMetadata>>,
    
    /// Number of rows affected by the query (for INSERT/UPDATE/DELETE)
    rows_affected: u64,
}

impl ResultSet {
    /// Create a new empty result set
    pub fn new(columns: Vec<ColumnMetadata>, rows_affected: u64) -> Self {
        Self {
            rows: Vec::new(),
            columns: Arc::new(columns),
            rows_affected,
        }
    }

    /// Create a result set with rows
    pub fn with_rows(columns: Vec<ColumnMetadata>, rows: Vec<Row>, rows_affected: u64) -> Self {
        Self {
            rows,
            columns: Arc::new(columns),
            rows_affected,
        }
    }

    /// Get the number of rows in the result set
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Check if the result set is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Get the number of rows affected by the query
    #[must_use]
    pub fn rows_affected(&self) -> u64 {
        self.rows_affected
    }

    /// Iterate over rows by reference
    pub fn iter(&self) -> RowIterator {
        RowIterator {
            result_set: self,
            index: 0,
        }
    }

    /// Get a row by index
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Row> {
        self.rows.get(index)
    }

    /// Get the first row
    #[must_use]
    pub fn first(&self) -> Option<&Row> {
        self.rows.first()
    }

    /// Get column metadata
    #[must_use]
    pub fn columns(&self) -> &[ColumnMetadata] {
        &self.columns
    }

    /// Deserialize all rows to a vector of type T
    ///
    /// # Errors
    ///
    /// Returns an error if deserialization fails for any row
    pub fn deserialize<T: DeserializeOwned>(&self) -> Result<Vec<T>> {
        self.rows
            .iter()
            .map(|row| row.deserialize())
            .collect::<Result<Vec<T>>>()
    }

    /// Deserialize the first row to type T
    ///
    /// # Errors
    ///
    /// Returns an error if deserialization fails
    pub fn deserialize_first<T: DeserializeOwned>(&self) -> Result<Option<T>> {
        match self.first() {
            Some(row) => row.deserialize().map(Some),
            None => Ok(None),
        }
    }

    /// Add a row to the result set (used by builders)
    pub(crate) fn push_row(&mut self, row: Row) {
        self.rows.push(row);
    }
}

impl IntoIterator for ResultSet {
    type Item = Row;
    type IntoIter = IntoRowIterator;

    fn into_iter(self) -> Self::IntoIter {
        IntoRowIterator {
            rows: self.rows.into_iter(),
        }
    }
}

// ============================================================================
// Row
// ============================================================================

/// A single row from a query result
///
/// `Row` provides type-safe access to column values by name or index.
#[derive(Debug, Clone)]
pub struct Row {
    /// Column name to value mapping
    values: HashMap<String, Value>,
    
    /// Column index to name mapping for positional access
    index_map: HashMap<usize, String>,
}

impl Row {
    /// Create a new empty row
    pub fn new() -> Self {
        Self {
            values: HashMap::new(),
            index_map: HashMap::new(),
        }
    }

    /// Get a typed value by column name
    ///
    /// # Errors
    ///
    /// Returns `QueryError::ColumnNotFound` if the column doesn't exist,
    /// or `QueryError::TypeMismatch` if the value cannot be converted to type T
    pub fn get<T: FromValue>(&self, column: &str) -> Result<T> {
        let value = self.values.get(column).ok_or_else(|| {
            QueryError::ColumnNotFound(column.to_string())
        })?;
        
        T::from_value(value)
    }

    /// Get a typed value by column index
    ///
    /// # Errors
    ///
    /// Returns `QueryError::ColumnNotFound` if the index is out of bounds,
    /// or `QueryError::TypeMismatch` if the value cannot be converted to type T
    pub fn get_by_index<T: FromValue>(&self, index: usize) -> Result<T> {
        let column_name = self.index_map.get(&index).ok_or_else(|| {
            QueryError::ColumnNotFound(format!("index {}", index))
        })?;
        
        self.get(column_name)
    }

    /// Try to get an optional typed value by column name
    ///
    /// Returns `Ok(None)` if the column contains NULL, or if the column doesn't exist.
    ///
    /// # Errors
    ///
    /// Returns `QueryError::TypeMismatch` if the value cannot be converted to type T
    pub fn try_get<T: FromValue>(&self, column: &str) -> Result<Option<T>> {
        match self.values.get(column) {
            Some(Value::Null) => Ok(None),
            Some(value) => T::from_value(value).map(Some),
            None => Ok(None),
        }
    }

    /// Check if a column exists in the row
    #[must_use]
    pub fn contains(&self, column: &str) -> bool {
        self.values.contains_key(column)
    }

    /// Get all column names
    #[must_use]
    pub fn column_names(&self) -> Vec<&str> {
        self.values.keys().map(String::as_str).collect()
    }

    /// Get the number of columns
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Check if the row is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Check if a column value is NULL
    #[must_use]
    pub fn is_null(&self, column: &str) -> bool {
        matches!(self.values.get(column), Some(Value::Null))
    }

    /// Insert a value into the row (used by builders)
    pub(crate) fn insert(&mut self, column: String, value: Value, index: usize) {
        self.values.insert(column.clone(), value);
        self.index_map.insert(index, column);
    }

    /// Deserialize the row to type T using serde
    ///
    /// # Errors
    ///
    /// Returns an error if deserialization fails
    pub fn deserialize<T: DeserializeOwned>(&self) -> Result<T> {
        // Convert Row to serde_json::Value
        let json_value = self.to_json_value()?;
        
        // Deserialize from JSON value
        serde_json::from_value(json_value).map_err(|e| {
            crate::DatabaseError::Serialization(format!("Failed to deserialize row: {}", e))
        })
    }

    /// Convert the row to a serde_json::Value
    fn to_json_value(&self) -> Result<serde_json::Value> {
        let mut map = serde_json::Map::new();
        
        for (column, value) in &self.values {
            let json_val = value_to_json(value)?;
            map.insert(column.clone(), json_val);
        }
        
        Ok(serde_json::Value::Object(map))
    }
}

impl Default for Row {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// ColumnMetadata
// ============================================================================

/// Metadata about a result set column
#[derive(Debug, Clone)]
pub struct ColumnMetadata {
    /// Column name
    pub name: String,
    
    /// SQL data type
    pub data_type: SqlType,
    
    /// Whether the column can contain NULL values
    pub nullable: bool,
    
    /// Column position (0-indexed)
    pub ordinal: usize,
}

impl ColumnMetadata {
    /// Create new column metadata
    pub fn new(name: String, data_type: SqlType, nullable: bool, ordinal: usize) -> Self {
        Self {
            name,
            data_type,
            nullable,
            ordinal,
        }
    }
}

// ============================================================================
// SqlType
// ============================================================================

/// SQL data type enumeration
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlType {
    /// Boolean type
    Boolean,
    
    /// Small integer (typically 16-bit)
    SmallInt,
    
    /// Integer (typically 32-bit)
    Integer,
    
    /// Big integer (typically 64-bit)
    BigInt,
    
    /// Single-precision floating point
    Real,
    
    /// Double-precision floating point
    Double,
    
    /// Fixed-precision decimal
    Decimal,
    
    /// Fixed-length character string
    Char,
    
    /// Variable-length character string
    VarChar,
    
    /// Text (unlimited length string)
    Text,
    
    /// Fixed-length binary data
    Binary,
    
    /// Variable-length binary data
    VarBinary,
    
    /// Binary large object
    Blob,
    
    /// Date (without time)
    Date,
    
    /// Time (without date)
    Time,
    
    /// Timestamp (date and time)
    Timestamp,
    
    /// UUID/GUID
    Uuid,
    
    /// JSON data
    Json,
    
    /// XML data
    Xml,
    
    /// Array type
    Array,
    
    /// Custom/database-specific type
    Custom(String),
}

// ============================================================================
// FromValue Trait
// ============================================================================

/// Trait for converting `Value` to Rust types
pub trait FromValue: Sized {
    /// Convert a `Value` reference to Self
    ///
    /// # Errors
    ///
    /// Returns `QueryError::TypeMismatch` if the conversion is not possible
    fn from_value(value: &Value) -> Result<Self>;
}

// Implement FromValue for primitive types

impl FromValue for bool {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::Bool(b) => Ok(*b),
            Value::I32(i) => Ok(*i != 0),
            Value::I64(i) => Ok(*i != 0),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "bool".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "bool".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for i32 {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::I32(i) => Ok(*i),
            Value::I64(i) => i32::try_from(*i).map_err(|_| {
                QueryError::TypeMismatch {
                    expected: "i32".to_string(),
                    actual: format!("i64 value {} out of range", i),
                }.into()
            }),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "i32".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "i32".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for i64 {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::I64(i) => Ok(*i),
            Value::I32(i) => Ok(i64::from(*i)),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "i64".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "i64".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for f32 {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::F32(f) => Ok(*f),
            Value::F64(f) => Ok(*f as f32),
            Value::I32(i) => Ok(*i as f32),
            Value::I64(i) => Ok(*i as f32),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "f32".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "f32".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for f64 {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::F64(f) => Ok(*f),
            Value::F32(f) => Ok(f64::from(*f)),
            Value::I32(i) => Ok(f64::from(*i)),
            Value::I64(i) => Ok(*i as f64),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "f64".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "f64".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for String {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::String(s) => Ok(s.clone()),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "String".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "String".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for Vec<u8> {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::Bytes(b) => Ok(b.clone()),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "Vec<u8>".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "Vec<u8>".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for DateTime<Utc> {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::Timestamp(dt) => Ok(*dt),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "DateTime<Utc>".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "DateTime<Utc>".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for uuid::Uuid {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::Uuid(u) => Ok(*u),
            Value::String(s) => uuid::Uuid::parse_str(s).map_err(|e| {
                QueryError::TypeMismatch {
                    expected: "Uuid".to_string(),
                    actual: format!("Invalid UUID string: {}", e),
                }.into()
            }),
            Value::Null => Err(QueryError::TypeMismatch {
                expected: "Uuid".to_string(),
                actual: "NULL".to_string(),
            }.into()),
            _ => Err(QueryError::TypeMismatch {
                expected: "Uuid".to_string(),
                actual: format!("{:?}", value),
            }.into()),
        }
    }
}

impl FromValue for serde_json::Value {
    fn from_value(value: &Value) -> Result<Self> {
        value_to_json(value)
    }
}

// Implement FromValue for Option<T>

impl<T: FromValue> FromValue for Option<T> {
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::Null => Ok(None),
            _ => T::from_value(value).map(Some),
        }
    }
}

// ============================================================================
// Iterators
// ============================================================================

/// Iterator over result set rows by reference
pub struct RowIterator<'a> {
    result_set: &'a ResultSet,
    index: usize,
}

impl<'a> Iterator for RowIterator<'a> {
    type Item = &'a Row;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index < self.result_set.rows.len() {
            let row = &self.result_set.rows[self.index];
            self.index += 1;
            Some(row)
        } else {
            None
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.result_set.rows.len() - self.index;
        (remaining, Some(remaining))
    }
}

impl<'a> ExactSizeIterator for RowIterator<'a> {
    fn len(&self) -> usize {
        self.result_set.rows.len() - self.index
    }
}

impl<'a> DoubleEndedIterator for RowIterator<'a> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.index < self.result_set.rows.len() {
            let row = &self.result_set.rows[self.result_set.rows.len() - 1];
            Some(row)
        } else {
            None
        }
    }
}

/// Consuming iterator over result set rows
pub struct IntoRowIterator {
    rows: std::vec::IntoIter<Row>,
}

impl Iterator for IntoRowIterator {
    type Item = Row;

    fn next(&mut self) -> Option<Self::Item> {
        self.rows.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.rows.size_hint()
    }
}

impl ExactSizeIterator for IntoRowIterator {
    fn len(&self) -> usize {
        self.rows.len()
    }
}

impl DoubleEndedIterator for IntoRowIterator {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.rows.next_back()
    }
}

// ============================================================================
// ResultSetBuilder
// ============================================================================

/// Builder for constructing result sets
///
/// Used internally by database adapters to build result sets from query results.
pub struct ResultSetBuilder {
    columns: Vec<ColumnMetadata>,
    rows: Vec<Row>,
    rows_affected: u64,
}

impl ResultSetBuilder {
    /// Create a new result set builder
    pub fn new() -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_affected: 0,
        }
    }

    /// Add a column to the result set
    pub fn add_column(&mut self, column: ColumnMetadata) -> &mut Self {
        self.columns.push(column);
        self
    }

    /// Add multiple columns to the result set
    pub fn add_columns(&mut self, columns: Vec<ColumnMetadata>) -> &mut Self {
        self.columns.extend(columns);
        self
    }

    /// Add a row to the result set
    ///
    /// # Errors
    ///
    /// Returns an error if the row doesn't have values for all columns
    pub fn add_row(&mut self, row: Row) -> Result<&mut Self> {
        // Validate that the row has the correct number of columns
        if row.len() != self.columns.len() {
            return Err(QueryError::TypeMismatch {
                expected: format!("{} columns", self.columns.len()),
                actual: format!("{} columns in row", row.len()),
            }.into());
        }

        // Validate that all expected columns exist in the row
        for column in &self.columns {
            if !row.contains(&column.name) {
                return Err(QueryError::ColumnNotFound(column.name.clone()).into());
            }
        }

        self.rows.push(row);
        Ok(self)
    }

    /// Set the number of rows affected
    pub fn rows_affected(&mut self, count: u64) -> &mut Self {
        self.rows_affected = count;
        self
    }

    /// Build the final result set
    pub fn build(self) -> ResultSet {
        ResultSet::with_rows(self.columns, self.rows, self.rows_affected)
    }
}

impl Default for ResultSetBuilder {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Convert a Value to serde_json::Value
fn value_to_json(value: &Value) -> Result<serde_json::Value> {
    let json_val = match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::I32(i) => serde_json::Value::Number((*i).into()),
        Value::I64(i) => serde_json::Value::Number((*i).into()),
        Value::F32(f) => {
            serde_json::Number::from_f64(f64::from(*f))
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null)
        }
        Value::F64(f) => {
            serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null)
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

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_row() -> Row {
        let mut row = Row::new();
        row.insert("id".to_string(), Value::I32(1), 0);
        row.insert("name".to_string(), Value::String("Alice".to_string()), 1);
        row.insert("age".to_string(), Value::I32(30), 2);
        row.insert("active".to_string(), Value::Bool(true), 3);
        row.insert("score".to_string(), Value::F64(95.5), 4);
        row
    }

    #[test]
    fn test_row_get_by_name() {
        let row = create_test_row();
        
        let id: i32 = row.get("id").unwrap();
        assert_eq!(id, 1);
        
        let name: String = row.get("name").unwrap();
        assert_eq!(name, "Alice");
        
        let age: i32 = row.get("age").unwrap();
        assert_eq!(age, 30);
    }

    #[test]
    fn test_row_get_by_index() {
        let row = create_test_row();
        
        let id: i32 = row.get_by_index(0).unwrap();
        assert_eq!(id, 1);
        
        let name: String = row.get_by_index(1).unwrap();
        assert_eq!(name, "Alice");
    }

    #[test]
    fn test_row_try_get() {
        let mut row = Row::new();
        row.insert("value".to_string(), Value::Null, 0);
        
        let result: Option<i32> = row.try_get("value").unwrap();
        assert_eq!(result, None);
        
        let result: Option<i32> = row.try_get("nonexistent").unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn test_row_contains() {
        let row = create_test_row();
        
        assert!(row.contains("id"));
        assert!(row.contains("name"));
        assert!(!row.contains("nonexistent"));
    }

    #[test]
    fn test_row_is_null() {
        let mut row = Row::new();
        row.insert("null_col".to_string(), Value::Null, 0);
        row.insert("value_col".to_string(), Value::I32(42), 1);
        
        assert!(row.is_null("null_col"));
        assert!(!row.is_null("value_col"));
    }

    #[test]
    fn test_result_set_iteration() {
        let columns = vec![
            ColumnMetadata::new("id".to_string(), SqlType::Integer, false, 0),
            ColumnMetadata::new("name".to_string(), SqlType::VarChar, false, 1),
        ];
        
        let mut rows = Vec::new();
        for i in 0..3 {
            let mut row = Row::new();
            row.insert("id".to_string(), Value::I32(i), 0);
            row.insert("name".to_string(), Value::String(format!("User{}", i)), 1);
            rows.push(row);
        }
        
        let result_set = ResultSet::with_rows(columns, rows, 3);
        
        assert_eq!(result_set.len(), 3);
        assert!(!result_set.is_empty());
        
        let mut count = 0;
        for row in result_set.iter() {
            let id: i32 = row.get("id").unwrap();
            assert_eq!(id, count);
            count += 1;
        }
        assert_eq!(count, 3);
    }

    #[test]
    fn test_result_set_get() {
        let columns = vec![
            ColumnMetadata::new("id".to_string(), SqlType::Integer, false, 0),
        ];
        
        let mut row = Row::new();
        row.insert("id".to_string(), Value::I32(42), 0);
        
        let result_set = ResultSet::with_rows(columns, vec![row], 1);
        
        let first = result_set.first().unwrap();
        let id: i32 = first.get("id").unwrap();
        assert_eq!(id, 42);
        
        let by_index = result_set.get(0).unwrap();
        let id: i32 = by_index.get("id").unwrap();
        assert_eq!(id, 42);
        
        assert!(result_set.get(1).is_none());
    }

    #[test]
    fn test_from_value_conversions() {
        // Test i32
        let value = Value::I32(42);
        let result: i32 = FromValue::from_value(&value).unwrap();
        assert_eq!(result, 42);
        
        // Test i64 to i32 conversion
        let value = Value::I64(100);
        let result: i32 = FromValue::from_value(&value).unwrap();
        assert_eq!(result, 100);
        
        // Test bool
        let value = Value::Bool(true);
        let result: bool = FromValue::from_value(&value).unwrap();
        assert!(result);
        
        // Test String
        let value = Value::String("hello".to_string());
        let result: String = FromValue::from_value(&value).unwrap();
        assert_eq!(result, "hello");
        
        // Test Option with NULL
        let value = Value::Null;
        let result: Option<i32> = FromValue::from_value(&value).unwrap();
        assert_eq!(result, None);
        
        // Test Option with value
        let value = Value::I32(42);
        let result: Option<i32> = FromValue::from_value(&value).unwrap();
        assert_eq!(result, Some(42));
    }

    #[test]
    fn test_from_value_errors() {
        // Test NULL to non-Option type
        let value = Value::Null;
        let result: Result<i32> = FromValue::from_value(&value);
        assert!(result.is_err());
        
        // Test type mismatch
        let value = Value::String("not a number".to_string());
        let result: Result<i32> = FromValue::from_value(&value);
        assert!(result.is_err());
    }

    #[test]
    fn test_result_set_builder() {
        let mut builder = ResultSetBuilder::new();
        
        builder.add_column(ColumnMetadata::new(
            "id".to_string(),
            SqlType::Integer,
            false,
            0,
        ));
        builder.add_column(ColumnMetadata::new(
            "name".to_string(),
            SqlType::VarChar,
            false,
            1,
        ));
        
        let mut row = Row::new();
        row.insert("id".to_string(), Value::I32(1), 0);
        row.insert("name".to_string(), Value::String("Alice".to_string()), 1);
        
        builder.add_row(row).unwrap();
        builder.rows_affected(1);
        
        let result_set = builder.build();
        
        assert_eq!(result_set.len(), 1);
        assert_eq!(result_set.rows_affected(), 1);
        assert_eq!(result_set.columns().len(), 2);
    }

    #[test]
    fn test_result_set_builder_validation() {
        let mut builder = ResultSetBuilder::new();
        
        builder.add_column(ColumnMetadata::new(
            "id".to_string(),
            SqlType::Integer,
            false,
            0,
        ));
        
        // Try to add row with wrong number of columns
        let mut row = Row::new();
        row.insert("id".to_string(), Value::I32(1), 0);
        row.insert("extra".to_string(), Value::String("oops".to_string()), 1);
        
        let result = builder.add_row(row);
        assert!(result.is_err());
    }

    #[test]
    fn test_sql_type_equality() {
        assert_eq!(SqlType::Integer, SqlType::Integer);
        assert_ne!(SqlType::Integer, SqlType::BigInt);
        assert_eq!(SqlType::Custom("MyType".to_string()), SqlType::Custom("MyType".to_string()));
    }
}