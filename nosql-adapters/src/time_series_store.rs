//! Time-series store abstraction layer
//!
//! This module provides a unified interface for time-series databases like InfluxDB,
//! TimescaleDB, and Prometheus. It defines common types and operations for working
//! with time-series data, including data points, aggregations, and retention policies.

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use universal_db_core::{
    ColumnMetadata, DatabaseError, Result, ResultSet, ResultSetBuilder, Row, SqlType, Value,
};

// ============================================================================
// Core Types
// ============================================================================

/// Type alias for tags (indexed metadata)
pub type Tags = HashMap<String, String>;

/// Type alias for fields (measured values)
pub type Fields = HashMap<String, FieldValue>;

// ============================================================================
// DataPoint
// ============================================================================

/// Represents a time-series data point
///
/// A data point consists of:
/// - Measurement: The name of the time series (e.g., "temperature", "cpu_usage")
/// - Tags: Indexed metadata for filtering and grouping (e.g., location, sensor_id)
/// - Fields: The actual measured values (e.g., value, humidity)
/// - Timestamp: When the measurement was taken
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataPoint {
    /// Measurement name (e.g., "temperature", "cpu_usage")
    pub measurement: String,

    /// Tags for indexing and filtering
    pub tags: Tags,

    /// Field values (the actual measurements)
    pub fields: Fields,

    /// Timestamp of the measurement
    pub timestamp: DateTime<Utc>,
}

impl DataPoint {
    /// Create a new data point
    ///
    /// # Arguments
    ///
    /// * `measurement` - The measurement name
    /// * `timestamp` - The timestamp of the measurement
    ///
    /// # Example
    ///
    /// ```ignore
    /// let point = DataPoint::new("temperature", Utc::now());
    /// ```
    pub fn new(measurement: impl Into<String>, timestamp: DateTime<Utc>) -> Self {
        Self {
            measurement: measurement.into(),
            tags: HashMap::new(),
            fields: HashMap::new(),
            timestamp,
        }
    }

    /// Add a tag to the data point
    ///
    /// Tags are indexed metadata used for filtering and grouping.
    ///
    /// # Example
    ///
    /// ```ignore
    /// point.add_tag("location", "room1");
    /// point.add_tag("sensor", "sensor1");
    /// ```
    pub fn add_tag(&mut self, key: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.tags.insert(key.into(), value.into());
        self
    }

    /// Add a field to the data point
    ///
    /// Fields are the actual measured values.
    ///
    /// # Example
    ///
    /// ```ignore
    /// point.add_field("value", FieldValue::Float(22.5));
    /// point.add_field("humidity", FieldValue::Float(45.0));
    /// ```
    pub fn add_field(&mut self, key: impl Into<String>, value: FieldValue) -> &mut Self {
        self.fields.insert(key.into(), value);
        self
    }

    /// Builder-style method to add a tag
    pub fn with_tag(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.add_tag(key, value);
        self
    }

    /// Builder-style method to add a field
    pub fn with_field(mut self, key: impl Into<String>, value: FieldValue) -> Self {
        self.add_field(key, value);
        self
    }
}

// ============================================================================
// FieldValue
// ============================================================================

/// Field value types for time-series data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FieldValue {
    /// Floating-point value
    Float(f64),

    /// Integer value
    Integer(i64),

    /// String value
    String(String),

    /// Boolean value
    Boolean(bool),
}

impl From<f64> for FieldValue {
    fn from(value: f64) -> Self {
        FieldValue::Float(value)
    }
}

impl From<f32> for FieldValue {
    fn from(value: f32) -> Self {
        FieldValue::Float(f64::from(value))
    }
}

impl From<i64> for FieldValue {
    fn from(value: i64) -> Self {
        FieldValue::Integer(value)
    }
}

impl From<i32> for FieldValue {
    fn from(value: i32) -> Self {
        FieldValue::Integer(i64::from(value))
    }
}

impl From<String> for FieldValue {
    fn from(value: String) -> Self {
        FieldValue::String(value)
    }
}

impl From<&str> for FieldValue {
    fn from(value: &str) -> Self {
        FieldValue::String(value.to_string())
    }
}

impl From<bool> for FieldValue {
    fn from(value: bool) -> Self {
        FieldValue::Boolean(value)
    }
}

impl FieldValue {
    /// Convert field value to f64 if possible
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            FieldValue::Float(f) => Some(*f),
            FieldValue::Integer(i) => Some(*i as f64),
            FieldValue::Boolean(b) => Some(if *b { 1.0 } else { 0.0 }),
            FieldValue::String(_) => None,
        }
    }

    /// Convert field value to i64 if possible
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            FieldValue::Integer(i) => Some(*i),
            FieldValue::Float(f) => Some(*f as i64),
            FieldValue::Boolean(b) => Some(if *b { 1 } else { 0 }),
            FieldValue::String(_) => None,
        }
    }

    /// Convert field value to string
    pub fn as_string(&self) -> String {
        match self {
            FieldValue::Float(f) => f.to_string(),
            FieldValue::Integer(i) => i.to_string(),
            FieldValue::String(s) => s.clone(),
            FieldValue::Boolean(b) => b.to_string(),
        }
    }
}

// ============================================================================
// TimeRange
// ============================================================================

/// Time range for querying time-series data
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TimeRange {
    /// Start of the time range (inclusive)
    pub start: DateTime<Utc>,

    /// End of the time range (inclusive)
    pub end: DateTime<Utc>,
}

impl TimeRange {
    /// Create a new time range
    ///
    /// # Arguments
    ///
    /// * `start` - Start of the time range
    /// * `end` - End of the time range
    pub fn new(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        Self { start, end }
    }

    /// Create a time range for the last hour
    pub fn last_hour() -> Self {
        let end = Utc::now();
        let start = end - chrono::Duration::hours(1);
        Self { start, end }
    }

    /// Create a time range for the last day
    pub fn last_day() -> Self {
        let end = Utc::now();
        let start = end - chrono::Duration::days(1);
        Self { start, end }
    }

    /// Create a time range for the last week
    pub fn last_week() -> Self {
        let end = Utc::now();
        let start = end - chrono::Duration::weeks(1);
        Self { start, end }
    }

    /// Create a custom time range from a duration
    ///
    /// # Arguments
    ///
    /// * `duration` - Duration to go back from now
    pub fn custom(duration: Duration) -> Self {
        let end = Utc::now();
        let start = end - chrono::Duration::from_std(duration).unwrap_or(chrono::Duration::zero());
        Self { start, end }
    }

    /// Get the duration of the time range
    pub fn duration(&self) -> chrono::Duration {
        self.end - self.start
    }

    /// Check if a timestamp is within this time range
    pub fn contains(&self, timestamp: DateTime<Utc>) -> bool {
        timestamp >= self.start && timestamp <= self.end
    }
}

// ============================================================================
// Aggregation
// ============================================================================

/// Aggregation functions for time-series data
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Aggregation {
    /// Mean (average) value
    Mean,

    /// Sum of values
    Sum,

    /// Count of values
    Count,

    /// Minimum value
    Min,

    /// Maximum value
    Max,

    /// First value in the time window
    First,

    /// Last value in the time window
    Last,

    /// Median value
    Median,

    /// Percentile (0.0 to 100.0)
    Percentile(u8),

    /// Standard deviation
    StdDev,
}

impl Aggregation {
    /// Get the string representation for InfluxDB
    pub fn to_influx_string(&self) -> String {
        match self {
            Aggregation::Mean => "MEAN".to_string(),
            Aggregation::Sum => "SUM".to_string(),
            Aggregation::Count => "COUNT".to_string(),
            Aggregation::Min => "MIN".to_string(),
            Aggregation::Max => "MAX".to_string(),
            Aggregation::First => "FIRST".to_string(),
            Aggregation::Last => "LAST".to_string(),
            Aggregation::Median => "MEDIAN".to_string(),
            Aggregation::Percentile(p) => format!("PERCENTILE({}.0)", p),
            Aggregation::StdDev => "STDDEV".to_string(),
        }
    }
}

// ============================================================================
// AggregatedPoint
// ============================================================================

/// Aggregated data point
///
/// Represents the result of an aggregation operation over a time window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedPoint {
    /// Timestamp of the aggregated point (typically the start of the window)
    pub timestamp: DateTime<Utc>,

    /// Aggregated values (field name -> aggregated value)
    pub values: HashMap<String, f64>,
}

impl AggregatedPoint {
    /// Create a new aggregated point
    pub fn new(timestamp: DateTime<Utc>) -> Self {
        Self {
            timestamp,
            values: HashMap::new(),
        }
    }

    /// Add an aggregated value
    pub fn add_value(&mut self, field: impl Into<String>, value: f64) -> &mut Self {
        self.values.insert(field.into(), value);
        self
    }

    /// Builder-style method to add a value
    pub fn with_value(mut self, field: impl Into<String>, value: f64) -> Self {
        self.add_value(field, value);
        self
    }
}

// ============================================================================
// RetentionPolicy
// ============================================================================

/// Data retention policy
///
/// Defines how long data should be kept and how many replicas to maintain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Policy name
    pub name: String,

    /// How long to retain data
    pub duration: Duration,

    /// Number of replicas
    pub replication: u32,

    /// Whether this is the default policy
    pub default: bool,
}

impl RetentionPolicy {
    /// Create a new retention policy
    pub fn new(
        name: impl Into<String>,
        duration: Duration,
        replication: u32,
        default: bool,
    ) -> Self {
        Self {
            name: name.into(),
            duration,
            replication,
            default,
        }
    }
}

// ============================================================================
// ContinuousQuery
// ============================================================================

/// Continuous query definition
///
/// A continuous query automatically computes aggregations in the background.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContinuousQuery {
    /// Query name
    pub name: String,

    /// Query string
    pub query: String,

    /// Execution interval
    pub interval: Duration,
}

impl ContinuousQuery {
    /// Create a new continuous query
    pub fn new(name: impl Into<String>, query: impl Into<String>, interval: Duration) -> Self {
        Self {
            name: name.into(),
            query: query.into(),
            interval,
        }
    }
}

// ============================================================================
// FillStrategy
// ============================================================================

/// Strategy for filling gaps in time-series data
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum FillStrategy {
    /// Don't fill gaps (leave them empty)
    None,

    /// Fill with NULL values
    Null,

    /// Fill with the previous value (forward fill)
    Previous,

    /// Fill with linear interpolation
    Linear,

    /// Fill with zero
    Zero,
}

impl FillStrategy {
    /// Get the string representation for InfluxDB
    pub fn to_influx_string(&self) -> String {
        match self {
            FillStrategy::None => "none".to_string(),
            FillStrategy::Null => "null".to_string(),
            FillStrategy::Previous => "previous".to_string(),
            FillStrategy::Linear => "linear".to_string(),
            FillStrategy::Zero => "0".to_string(),
        }
    }
}

// ============================================================================
// TimeSeriesStore Trait
// ============================================================================

/// Unified interface for time-series databases
///
/// This trait provides a common abstraction for working with time-series data
/// across different database backends like InfluxDB, TimescaleDB, and Prometheus.
#[async_trait]
pub trait TimeSeriesStore: Send + Sync {
    /// Write a single data point
    ///
    /// # Arguments
    ///
    /// * `measurement` - The measurement name
    /// * `point` - The data point to write
    ///
    /// # Errors
    ///
    /// Returns an error if the write operation fails
    async fn write_point(&self, measurement: &str, point: DataPoint) -> Result<()>;

    /// Write multiple data points in a batch
    ///
    /// # Arguments
    ///
    /// * `points` - Vector of data points to write
    ///
    /// # Errors
    ///
    /// Returns an error if the write operation fails
    async fn write_points(&self, points: Vec<DataPoint>) -> Result<()>;

    /// Query data points within a time range
    ///
    /// # Arguments
    ///
    /// * `measurement` - The measurement name
    /// * `time_range` - The time range to query
    /// * `filters` - Additional tag filters
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails
    async fn query(
        &self,
        measurement: &str,
        time_range: TimeRange,
        filters: HashMap<String, String>,
    ) -> Result<Vec<DataPoint>>;

    /// Aggregate data over time windows
    ///
    /// # Arguments
    ///
    /// * `measurement` - The measurement name
    /// * `time_range` - The time range to aggregate
    /// * `aggregation` - The aggregation function to apply
    /// * `window` - The time window size
    ///
    /// # Errors
    ///
    /// Returns an error if the aggregation fails
    async fn aggregate(
        &self,
        measurement: &str,
        time_range: TimeRange,
        aggregation: Aggregation,
        window: Duration,
    ) -> Result<Vec<AggregatedPoint>>;

    /// Downsample data to a lower resolution
    ///
    /// # Arguments
    ///
    /// * `measurement` - The measurement name
    /// * `time_range` - The time range to downsample
    /// * `window` - The downsampling window size
    /// * `aggregation` - The aggregation function to apply
    ///
    /// # Errors
    ///
    /// Returns an error if the downsampling fails
    async fn downsample(
        &self,
        measurement: &str,
        time_range: TimeRange,
        window: Duration,
        aggregation: Aggregation,
    ) -> Result<Vec<AggregatedPoint>> {
        // Default implementation delegates to aggregate
        self.aggregate(measurement, time_range, aggregation, window)
            .await
    }

    /// Query with gap filling strategy
    ///
    /// # Arguments
    ///
    /// * `measurement` - The measurement name
    /// * `time_range` - The time range to query
    /// * `fill` - The fill strategy for gaps
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails
    async fn query_with_fill(
        &self,
        measurement: &str,
        time_range: TimeRange,
        fill: FillStrategy,
    ) -> Result<Vec<DataPoint>>;

    /// Create a retention policy
    ///
    /// # Arguments
    ///
    /// * `name` - Policy name
    /// * `duration` - How long to retain data
    /// * `replication` - Number of replicas
    ///
    /// # Errors
    ///
    /// Returns an error if the policy creation fails
    async fn create_retention_policy(
        &self,
        name: &str,
        duration: Duration,
        replication: u32,
    ) -> Result<()>;

    /// Create a continuous query
    ///
    /// # Arguments
    ///
    /// * `name` - Query name
    /// * `query` - Query string
    ///
    /// # Errors
    ///
    /// Returns an error if the query creation fails
    async fn create_continuous_query(&self, name: &str, query: &str) -> Result<()>;

    /// Delete time series data
    ///
    /// # Arguments
    ///
    /// * `measurement` - The measurement name
    /// * `time_range` - The time range to delete
    ///
    /// # Errors
    ///
    /// Returns an error if the deletion fails
    async fn delete_series(&self, measurement: &str, time_range: TimeRange) -> Result<u64>;
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Convert a data point to a Row for ResultSet
///
/// # Arguments
///
/// * `point` - The data point to convert
///
/// # Returns
///
/// A Row containing the data point's fields
pub fn data_point_to_row(point: &DataPoint) -> Row {
    let mut row = Row::new();
    let mut index = 0;

    // Add timestamp
    row.insert(
        "timestamp".to_string(),
        Value::Timestamp(point.timestamp),
        index,
    );
    index += 1;

    // Add measurement
    row.insert(
        "measurement".to_string(),
        Value::String(point.measurement.clone()),
        index,
    );
    index += 1;

    // Add tags
    for (key, value) in &point.tags {
        row.insert(
            format!("tag_{}", key),
            Value::String(value.clone()),
            index,
        );
        index += 1;
    }

    // Add fields
    for (key, value) in &point.fields {
        let db_value = match value {
            FieldValue::Float(f) => Value::F64(*f),
            FieldValue::Integer(i) => Value::I64(*i),
            FieldValue::String(s) => Value::String(s.clone()),
            FieldValue::Boolean(b) => Value::Bool(*b),
        };
        row.insert(format!("field_{}", key), db_value, index);
        index += 1;
    }

    row
}

/// Convert a vector of data points to a ResultSet
///
/// # Arguments
///
/// * `points` - Vector of data points to convert
///
/// # Returns
///
/// A ResultSet containing all data points
///
/// # Errors
///
/// Returns an error if the conversion fails
pub fn data_points_to_result_set(points: Vec<DataPoint>) -> Result<ResultSet> {
    if points.is_empty() {
        return Ok(ResultSet::new(vec![], 0));
    }

    // Build column metadata from the first point
    let first_point = &points[0];
    let mut columns = Vec::new();
    let mut ordinal = 0;

    // Timestamp column
    columns.push(ColumnMetadata::new(
        "timestamp".to_string(),
        SqlType::Timestamp,
        false,
        ordinal,
    ));
    ordinal += 1;

    // Measurement column
    columns.push(ColumnMetadata::new(
        "measurement".to_string(),
        SqlType::VarChar,
        false,
        ordinal,
    ));
    ordinal += 1;

    // Tag columns
    for key in first_point.tags.keys() {
        columns.push(ColumnMetadata::new(
            format!("tag_{}", key),
            SqlType::VarChar,
            true,
            ordinal,
        ));
        ordinal += 1;
    }

    // Field columns
    for (key, value) in &first_point.fields {
        let sql_type = match value {
            FieldValue::Float(_) => SqlType::Double,
            FieldValue::Integer(_) => SqlType::BigInt,
            FieldValue::String(_) => SqlType::VarChar,
            FieldValue::Boolean(_) => SqlType::Boolean,
        };
        columns.push(ColumnMetadata::new(
            format!("field_{}", key),
            sql_type,
            true,
            ordinal,
        ));
        ordinal += 1;
    }

    // Build result set
    let mut builder = ResultSetBuilder::new();
    builder.add_columns(columns);

    for point in points {
        let row = data_point_to_row(&point);
        builder.add_row(row)?;
    }

    Ok(builder.build())
}

/// Convert an aggregated point to a Row for ResultSet
///
/// # Arguments
///
/// * `point` - The aggregated point to convert
///
/// # Returns
///
/// A Row containing the aggregated values
pub fn aggregated_point_to_row(point: &AggregatedPoint) -> Row {
    let mut row = Row::new();
    let mut index = 0;

    // Add timestamp
    row.insert(
        "timestamp".to_string(),
        Value::Timestamp(point.timestamp),
        index,
    );
    index += 1;

    // Add aggregated values
    for (key, value) in &point.values {
        row.insert(key.clone(), Value::F64(*value), index);
        index += 1;
    }

    row
}

/// Parse InfluxDB line protocol
///
/// Format: `measurement[,tag=value...] field=value[,field=value...] [timestamp]`
///
/// # Arguments
///
/// * `line` - The line protocol string to parse
///
/// # Returns
///
/// A DataPoint parsed from the line protocol
///
/// # Errors
///
/// Returns an error if the line protocol is invalid
pub fn parse_influx_line_protocol(line: &str) -> Result<DataPoint> {
    let line = line.trim();
    if line.is_empty() {
        return Err(DatabaseError::Query(
            "Empty line protocol".to_string(),
        ));
    }

    // Split by spaces: measurement+tags fields [timestamp]
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(DatabaseError::Query(
            "Invalid line protocol format".to_string(),
        ));
    }

    // Parse measurement and tags
    let measurement_part = parts[0];
    let (measurement, tags) = parse_measurement_and_tags(measurement_part)?;

    // Parse fields
    let fields_part = parts[1];
    let fields = parse_fields(fields_part)?;

    // Parse timestamp (optional)
    let timestamp = if parts.len() > 2 {
        parse_timestamp(parts[2])?
    } else {
        Utc::now()
    };

    Ok(DataPoint {
        measurement,
        tags,
        fields,
        timestamp,
    })
}

/// Format a data point as InfluxDB line protocol
///
/// # Arguments
///
/// * `point` - The data point to format
///
/// # Returns
///
/// A string in InfluxDB line protocol format
pub fn format_influx_line_protocol(point: &DataPoint) -> String {
    let mut result = escape_measurement(&point.measurement);

    // Add tags
    if !point.tags.is_empty() {
        let mut tag_pairs: Vec<_> = point.tags.iter().collect();
        tag_pairs.sort_by_key(|(k, _)| *k); // Sort tags by key
        for (key, value) in tag_pairs {
            result.push(',');
            result.push_str(&escape_tag_key(key));
            result.push('=');
            result.push_str(&escape_tag_value(value));
        }
    }

    result.push(' ');

    // Add fields
    let mut field_pairs: Vec<_> = point.fields.iter().collect();
    field_pairs.sort_by_key(|(k, _)| *k); // Sort fields by key
    for (i, (key, value)) in field_pairs.iter().enumerate() {
        if i > 0 {
            result.push(',');
        }
        result.push_str(&escape_field_key(key));
        result.push('=');
        result.push_str(&format_field_value(value));
    }

    // Add timestamp (nanoseconds)
    result.push(' ');
    result.push_str(&point.timestamp.timestamp_nanos_opt().unwrap_or(0).to_string());

    result
}

// ============================================================================
// Helper Functions for Line Protocol
// ============================================================================

fn parse_measurement_and_tags(part: &str) -> Result<(String, Tags)> {
    let mut tags = HashMap::new();
    let parts: Vec<&str> = part.split(',').collect();

    let measurement = unescape_measurement(parts[0]);

    for tag_part in &parts[1..] {
        let kv: Vec<&str> = tag_part.splitn(2, '=').collect();
        if kv.len() != 2 {
            return Err(DatabaseError::Query(
                format!("Invalid tag format: {}", tag_part),
            ));
        }
        tags.insert(unescape_tag_key(kv[0]), unescape_tag_value(kv[1]));
    }

    Ok((measurement, tags))
}

fn parse_fields(part: &str) -> Result<Fields> {
    let mut fields = HashMap::new();
    let parts: Vec<&str> = part.split(',').collect();

    for field_part in parts {
        let kv: Vec<&str> = field_part.splitn(2, '=').collect();
        if kv.len() != 2 {
            return Err(DatabaseError::Query(
                format!("Invalid field format: {}", field_part),
            ));
        }

        let key = unescape_field_key(kv[0]);
        let value = parse_field_value(kv[1])?;
        fields.insert(key, value);
    }

    Ok(fields)
}

fn parse_field_value(value: &str) -> Result<FieldValue> {
    // String values are quoted
    if value.starts_with('"') && value.ends_with('"') {
        let s = value[1..value.len() - 1].to_string();
        return Ok(FieldValue::String(unescape_string(&s)));
    }

    // Boolean values
    if value == "t" || value == "T" || value == "true" || value == "True" || value == "TRUE" {
        return Ok(FieldValue::Boolean(true));
    }
    if value == "f" || value == "F" || value == "false" || value == "False" || value == "FALSE" {
        return Ok(FieldValue::Boolean(false));
    }

    // Integer values end with 'i'
    if value.ends_with('i') {
        let int_str = &value[..value.len() - 1];
        return int_str
            .parse::<i64>()
            .map(FieldValue::Integer)
            .map_err(|e| DatabaseError::Query(format!("Invalid integer: {}", e)));
    }

    // Float values
    value
        .parse::<f64>()
        .map(FieldValue::Float)
        .map_err(|e| DatabaseError::Query(format!("Invalid float: {}", e)))
}

fn parse_timestamp(ts: &str) -> Result<DateTime<Utc>> {
    let nanos = ts
        .parse::<i64>()
        .map_err(|e| DatabaseError::Query(format!("Invalid timestamp: {}", e)))?;

    DateTime::from_timestamp(nanos / 1_000_000_000, (nanos % 1_000_000_000) as u32)
        .ok_or_else(|| DatabaseError::Query("Invalid timestamp value".to_string()))
}

fn escape_measurement(s: &str) -> String {
    s.replace(',', "\\,").replace(' ', "\\ ")
}

fn unescape_measurement(s: &str) -> String {
    s.replace("\\,", ",").replace("\\ ", " ")
}

fn escape_tag_key(s: &str) -> String {
    s.replace(',', "\\,")
        .replace('=', "\\=")
        .replace(' ', "\\ ")
}

fn unescape_tag_key(s: &str) -> String {
    s.replace("\\,", ",")
        .replace("\\=", "=")
        .replace("\\ ", " ")
}

fn escape_tag_value(s: &str) -> String {
    s.replace(',', "\\,")
        .replace('=', "\\=")
        .replace(' ', "\\ ")
}

fn unescape_tag_value(s: &str) -> String {
    s.replace("\\,", ",")
        .replace("\\=", "=")
        .replace("\\ ", " ")
}

fn escape_field_key(s: &str) -> String {
    s.replace(',', "\\,")
        .replace('=', "\\=")
        .replace(' ', "\\ ")
}

fn unescape_field_key(s: &str) -> String {
    s.replace("\\,", ",")
        .replace("\\=", "=")
        .replace("\\ ", " ")
}

fn format_field_value(value: &FieldValue) -> String {
    match value {
        FieldValue::Float(f) => f.to_string(),
        FieldValue::Integer(i) => format!("{}i", i),
        FieldValue::String(s) => format!("\"{}\"", escape_string(s)),
        FieldValue::Boolean(b) => b.to_string(),
    }
}

fn escape_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn unescape_string(s: &str) -> String {
    s.replace("\\\"", "\"").replace("\\\\", "\\")
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_data_point_creation() {
        let mut point = DataPoint::new("temperature", Utc::now());
        point.add_tag("location", "room1");
        point.add_tag("sensor", "sensor1");
        point.add_field("value", FieldValue::Float(22.5));
        point.add_field("humidity", FieldValue::Float(45.0));

        assert_eq!(point.measurement, "temperature");
        assert_eq!(point.tags.len(), 2);
        assert_eq!(point.fields.len(), 2);
    }

    #[test]
    fn test_data_point_builder() {
        let point = DataPoint::new("cpu", Utc::now())
            .with_tag("host", "server1")
            .with_field("usage", FieldValue::Float(75.5));

        assert_eq!(point.measurement, "cpu");
        assert_eq!(point.tags.get("host"), Some(&"server1".to_string()));
    }

    #[test]
    fn test_field_value_conversions() {
        let float_val = FieldValue::Float(42.5);
        assert_eq!(float_val.as_f64(), Some(42.5));
        assert_eq!(float_val.as_i64(), Some(42));

        let int_val = FieldValue::Integer(100);
        assert_eq!(int_val.as_f64(), Some(100.0));
        assert_eq!(int_val.as_i64(), Some(100));

        let bool_val = FieldValue::Boolean(true);
        assert_eq!(bool_val.as_f64(), Some(1.0));
        assert_eq!(bool_val.as_i64(), Some(1));
    }

    #[test]
    fn test_time_range_creation() {
        let range = TimeRange::last_hour();
        assert!(range.duration().num_hours() <= 1);

        let range = TimeRange::last_day();
        assert!(range.duration().num_days() <= 1);

        let range = TimeRange::last_week();
        assert!(range.duration().num_weeks() <= 1);
    }

    #[test]
    fn test_time_range_contains() {
        let now = Utc::now();
        let range = TimeRange::new(
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
        );

        assert!(range.contains(now));
        assert!(!range.contains(now - chrono::Duration::hours(2)));
        assert!(!range.contains(now + chrono::Duration::hours(2)));
    }

    #[test]
    fn test_aggregation_to_influx_string() {
        assert_eq!(Aggregation::Mean.to_influx_string(), "MEAN");
        assert_eq!(Aggregation::Sum.to_influx_string(), "SUM");
        assert_eq!(Aggregation::Count.to_influx_string(), "COUNT");
        assert_eq!(Aggregation::Percentile(95).to_influx_string(), "PERCENTILE(95.0)");
    }

    #[test]
    fn test_fill_strategy_to_influx_string() {
        assert_eq!(FillStrategy::None.to_influx_string(), "none");
        assert_eq!(FillStrategy::Null.to_influx_string(), "null");
        assert_eq!(FillStrategy::Previous.to_influx_string(), "previous");
        assert_eq!(FillStrategy::Linear.to_influx_string(), "linear");
        assert_eq!(FillStrategy::Zero.to_influx_string(), "0");
    }

    #[test]
    fn test_parse_influx_line_protocol() {
        let line = "temperature,location=room1,sensor=sensor1 value=22.5,humidity=45.0 1609459200000000000";
        let point = parse_influx_line_protocol(line).unwrap();

        assert_eq!(point.measurement, "temperature");
        assert_eq!(point.tags.get("location"), Some(&"room1".to_string()));
        assert_eq!(point.tags.get("sensor"), Some(&"sensor1".to_string()));
        assert_eq!(point.fields.len(), 2);
    }

    #[test]
    fn test_format_influx_line_protocol() {
        let mut point = DataPoint::new("temperature", DateTime::from_timestamp(1609459200, 0).unwrap());
        point.add_tag("location", "room1");
        point.add_field("value", FieldValue::Float(22.5));

        let line = format_influx_line_protocol(&point);
        assert!(line.contains("temperature"));
        assert!(line.contains("location=room1"));
        assert!(line.contains("value=22.5"));
    }

    #[test]
    fn test_parse_field_values() {
        assert!(matches!(
            parse_field_value("42.5").unwrap(),
            FieldValue::Float(_)
        ));
        assert!(matches!(
            parse_field_value("42i").unwrap(),
            FieldValue::Integer(42)
        ));
        assert!(matches!(
            parse_field_value("\"hello\"").unwrap(),
            FieldValue::String(_)
        ));
        assert!(matches!(
            parse_field_value("true").unwrap(),
            FieldValue::Boolean(true)
        ));
    }

    #[test]
    fn test_data_point_to_row() {
        let mut point = DataPoint::new("temperature", Utc::now());
        point.add_tag("location", "room1");
        point.add_field("value", FieldValue::Float(22.5));

        let row = data_point_to_row(&point);
        assert!(row.contains("timestamp"));
        assert!(row.contains("measurement"));
        assert!(row.contains("tag_location"));
        assert!(row.contains("field_value"));
    }

    #[test]
    fn test_data_points_to_result_set() {
        let mut points = Vec::new();
        for i in 0..3 {
            let mut point = DataPoint::new("temperature", Utc::now());
            point.add_tag("location", "room1");
            point.add_field("value", FieldValue::Float(20.0 + i as f64));
            points.push(point);
        }

        let result_set = data_points_to_result_set(points).unwrap();
        assert_eq!(result_set.len(), 3);
        assert!(!result_set.is_empty());
    }

    #[test]
    fn test_aggregated_point_to_row() {
        let mut point = AggregatedPoint::new(Utc::now());
        point.add_value("avg_temp", 22.5);
        point.add_value("max_temp", 25.0);

        let row = aggregated_point_to_row(&point);
        assert!(row.contains("timestamp"));
        assert!(row.contains("avg_temp"));
        assert!(row.contains("max_temp"));
    }
}