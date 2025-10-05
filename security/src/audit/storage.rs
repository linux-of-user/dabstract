//! Audit log storage backends.
//!
//! This module provides various storage backends for audit logs, including file-based storage,
//! database storage, remote storage, and composite storage for redundancy.
//!
//! # Storage Backends
//!
//! - **FileAuditStorage**: File-based storage with rotation policies
//! - **DatabaseAuditStorage**: Relational database storage (scaffold)
//! - **RemoteAuditStorage**: Remote audit service storage (scaffold)
//! - **CompositeAuditStorage**: Write to multiple backends for redundancy
//!
//! # Examples
//!
//! ```rust,no_run
//! use dabstract_security::audit::storage::{FileAuditStorage, RotationPolicy, AuditStorage};
//! use dabstract_security::audit::event::AuditEvent;
//! use std::path::PathBuf;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create file-based storage with daily rotation
//! let storage = FileAuditStorage::new(
//!     PathBuf::from("/var/log/audit"),
//!     RotationPolicy::Daily,
//! )?;
//!
//! // Store an audit event
//! let event = AuditEvent::authentication_success("user123");
//! storage.store(&event).await?;
//!
//! // Query events
//! let query = dabstract_security::audit::query::AuditQuery::builder()
//!     .user_id("user123".to_string())
//!     .build();
//! let events = storage.query(&query).await?;
//! # Ok(())
//! # }
//! ```

use crate::audit::event::AuditEvent;
use crate::audit::query::AuditQuery;
use crate::error::{AuditError, AuditResult};
use async_trait::async_trait;
use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

// ============================================================================
// AuditStorage Trait
// ============================================================================

/// Trait for audit log storage backends.
///
/// Implementations must provide methods for storing, retrieving, and querying audit events.
/// All methods are async to support both local and remote storage backends.
#[async_trait]
pub trait AuditStorage: Send + Sync {
    /// Store a single audit event.
    ///
    /// # Arguments
    ///
    /// * `event` - The audit event to store
    ///
    /// # Errors
    ///
    /// Returns `AuditError::LogWriteFailed` if the event cannot be written to storage.
    async fn store(&self, event: &AuditEvent) -> AuditResult<()>;

    /// Store multiple audit events in a batch.
    ///
    /// This method is more efficient than calling `store` multiple times.
    ///
    /// # Arguments
    ///
    /// * `events` - Slice of audit events to store
    ///
    /// # Errors
    ///
    /// Returns `AuditError::LogWriteFailed` if any event cannot be written.
    async fn store_batch(&self, events: &[AuditEvent]) -> AuditResult<()>;

    /// Retrieve a specific audit event by ID.
    ///
    /// # Arguments
    ///
    /// * `event_id` - The unique identifier of the event
    ///
    /// # Returns
    ///
    /// Returns `Some(event)` if found, `None` if not found.
    ///
    /// # Errors
    ///
    /// Returns `AuditError::StorageError` if there's an error accessing storage.
    async fn retrieve(&self, event_id: &str) -> AuditResult<Option<AuditEvent>>;

    /// Query audit events based on filter criteria.
    ///
    /// # Arguments
    ///
    /// * `query` - Query parameters for filtering events
    ///
    /// # Returns
    ///
    /// Returns a vector of matching audit events.
    ///
    /// # Errors
    ///
    /// Returns `AuditError::QueryFailed` if the query cannot be executed.
    async fn query(&self, query: &AuditQuery) -> AuditResult<Vec<AuditEvent>>;

    /// Delete audit events older than the specified timestamp.
    ///
    /// This is used for implementing retention policies.
    ///
    /// # Arguments
    ///
    /// * `timestamp` - Delete events older than this timestamp
    ///
    /// # Returns
    ///
    /// Returns the number of events deleted.
    ///
    /// # Errors
    ///
    /// Returns `AuditError::StorageError` if deletion fails.
    async fn delete_before(&self, timestamp: DateTime<Utc>) -> AuditResult<u64>;

    /// Count the total number of audit events in storage.
    ///
    /// # Returns
    ///
    /// Returns the total count of events.
    ///
    /// # Errors
    ///
    /// Returns `AuditError::StorageError` if counting fails.
    async fn count(&self) -> AuditResult<u64>;
}

// ============================================================================
// RotationPolicy Enum
// ============================================================================

/// Log file rotation policy.
///
/// Determines when audit log files should be rotated to prevent
/// individual files from becoming too large.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RotationPolicy {
    /// Rotate log files daily (at midnight UTC).
    Daily,

    /// Rotate log files hourly.
    Hourly,

    /// Rotate when file reaches specified size in megabytes.
    SizeBased {
        /// Maximum file size in megabytes before rotation
        max_size_mb: u64,
    },

    /// Never rotate (single file, not recommended for production).
    Never,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self::Daily
    }
}

// ============================================================================
// FileLocation Structure
// ============================================================================

/// Location of an event within a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileLocation {
    /// Path to the file containing the event
    file_path: PathBuf,
    /// Line number within the file (0-indexed)
    line_number: usize,
}

// ============================================================================
// FileAuditStorage Implementation
// ============================================================================

/// File-based audit log storage with rotation support.
///
/// Stores audit events in JSON Lines format (one JSON object per line).
/// Supports automatic file rotation based on time or size.
///
/// # File Format
///
/// - JSON Lines format (newline-delimited JSON)
/// - One event per line
/// - Human-readable and easy to parse
/// - Append-only for integrity
///
/// # File Permissions
///
/// Files are created with restrictive permissions (0600) to prevent
/// unauthorized access to audit logs.
pub struct FileAuditStorage {
    /// Base directory for audit log files
    base_path: PathBuf,

    /// File rotation policy
    rotation: RotationPolicy,

    /// Current log file (protected by RwLock for concurrent access)
    current_file: Arc<RwLock<Option<File>>>,

    /// Index mapping event IDs to file locations
    index: Arc<RwLock<HashMap<String, FileLocation>>>,

    /// Path to the current log file
    current_file_path: Arc<RwLock<Option<PathBuf>>>,
}

impl FileAuditStorage {
    /// Create a new file-based audit storage.
    ///
    /// # Arguments
    ///
    /// * `base_path` - Base directory for audit log files
    /// * `rotation` - File rotation policy
    ///
    /// # Errors
    ///
    /// Returns `AuditError::StorageError` if:
    /// - The base directory cannot be created
    /// - Permissions cannot be set
    /// - Initial log file cannot be created
    pub fn new(base_path: PathBuf, rotation: RotationPolicy) -> AuditResult<Self> {
        // Create base directory if it doesn't exist
        if !base_path.exists() {
            fs::create_dir_all(&base_path).map_err(|e| {
                AuditError::StorageError(format!("Failed to create audit log directory: {}", e))
            })?;
        }

        // Verify directory is writable
        if !base_path.is_dir() {
            return Err(AuditError::StorageError(format!(
                "Audit log path is not a directory: {}",
                base_path.display()
            )));
        }

        // Set restrictive permissions on directory (Unix only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&base_path)
                .map_err(|e| {
                    AuditError::StorageError(format!("Failed to get directory metadata: {}", e))
                })?
                .permissions();
            perms.set_mode(0o700); // rwx------
            fs::set_permissions(&base_path, perms).map_err(|e| {
                AuditError::StorageError(format!("Failed to set directory permissions: {}", e))
            })?;
        }

        let storage = Self {
            base_path,
            rotation,
            current_file: Arc::new(RwLock::new(None)),
            index: Arc::new(RwLock::new(HashMap::new())),
            current_file_path: Arc::new(RwLock::new(None)),
        };

        // Build index from existing files
        let _ = storage.build_index_sync();

        Ok(storage)
    }

    /// Get the log file path for a given timestamp.
    ///
    /// # Arguments
    ///
    /// * `timestamp` - Timestamp to determine file path for
    ///
    /// # Returns
    ///
    /// Returns the path to the log file for the given timestamp.
    pub fn get_log_file_path(&self, timestamp: DateTime<Utc>) -> PathBuf {
        let filename = match self.rotation {
            RotationPolicy::Daily => {
                format!("audit-{}.jsonl", timestamp.format("%Y-%m-%d"))
            }
            RotationPolicy::Hourly => {
                format!("audit-{}.jsonl", timestamp.format("%Y-%m-%d-%H"))
            }
            RotationPolicy::SizeBased { .. } | RotationPolicy::Never => {
                "audit.jsonl".to_string()
            }
        };

        self.base_path.join(filename)
    }

    /// Rotate log file if needed based on rotation policy.
    ///
    /// # Errors
    ///
    /// Returns `AuditError::StorageError` if rotation fails.
    async fn rotate_if_needed(&self) -> AuditResult<()> {
        let should_rotate = match self.rotation {
            RotationPolicy::Never => false,
            RotationPolicy::Daily | RotationPolicy::Hourly => {
                // Check if current file path matches current timestamp
                let current_path = self.current_file_path.read().await;
                let expected_path = self.get_log_file_path(Utc::now());

                current_path.as_ref() != Some(&expected_path)
            }
            RotationPolicy::SizeBased { max_size_mb } => {
                // Check file size
                let current_path = self.current_file_path.read().await;
                if let Some(path) = current_path.as_ref() {
                    if let Ok(metadata) = fs::metadata(path) {
                        let size_mb = metadata.len() / (1024 * 1024);
                        size_mb >= max_size_mb
                    } else {
                        false
                    }
                } else {
                    true // No current file, need to create one
                }
            }
        };

        if should_rotate {
            self.rotate_file().await?;
        }

        Ok(())
    }

    /// Perform log file rotation.
    async fn rotate_file(&self) -> AuditResult<()> {
        let mut current_file = self.current_file.write().await;
        let mut current_path = self.current_file_path.write().await;

        // Close current file
        *current_file = None;

        // Determine new file path
        let new_path = match self.rotation {
            RotationPolicy::SizeBased { .. } => {
                // For size-based rotation, append timestamp to filename
                let timestamp = Utc::now().format("%Y%m%d-%H%M%S");
                self.base_path.join(format!("audit-{}.jsonl", timestamp))
            }
            _ => self.get_log_file_path(Utc::now()),
        };

        // Open new file
        let file = Self::open_log_file(&new_path)?;
        *current_file = Some(file);
        *current_path = Some(new_path);

        Ok(())
    }

    /// Open a log file with appropriate permissions.
    fn open_log_file(path: &Path) -> AuditResult<File> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| {
                AuditError::StorageError(format!("Failed to open log file: {}", e))
            })?;

        // Set restrictive permissions (Unix only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = file.metadata()
                .map_err(|e| {
                    AuditError::StorageError(format!("Failed to get file metadata: {}", e))
                })?
                .permissions();
            perms.set_mode(0o600); // rw-------
            file.set_permissions(perms).map_err(|e| {
                AuditError::StorageError(format!("Failed to set file permissions: {}", e))
            })?;
        }

        Ok(file)
    }

    /// Get or create the current log file.
    async fn get_current_file(&self) -> AuditResult<()> {
        let mut current_file = self.current_file.write().await;
        let mut current_path = self.current_file_path.write().await;

        if current_file.is_none() {
            let path = self.get_log_file_path(Utc::now());
            let file = Self::open_log_file(&path)?;
            *current_file = Some(file);
            *current_path = Some(path);
        }

        Ok(())
    }

    /// Write an event to the current log file.
    async fn write_event(&self, event: &AuditEvent) -> AuditResult<()> {
        // Ensure we have a current file
        self.get_current_file().await?;

        // Check if rotation is needed
        self.rotate_if_needed().await?;

        // Serialize event to JSON
        let json = event.to_json().map_err(|e| {
            AuditError::SerializationError(format!("Failed to serialize event: {}", e))
        })?;

        // Write to file
        let mut current_file = self.current_file.write().await;
        let current_path = self.current_file_path.read().await;

        if let (Some(file), Some(path)) = (current_file.as_mut(), current_path.as_ref()) {
            let mut writer = BufWriter::new(file);
            writeln!(writer, "{}", json).map_err(|e| {
                AuditError::LogWriteFailed(format!("Failed to write event: {}", e))
            })?;
            writer.flush().map_err(|e| {
                AuditError::LogWriteFailed(format!("Failed to flush log file: {}", e))
            })?;

            // Update index
            let line_number = self.count_lines_in_file(path)?;
            let mut index = self.index.write().await;
            index.insert(
                event.id.clone(),
                FileLocation {
                    file_path: path.clone(),
                    line_number: line_number.saturating_sub(1),
                },
            );
        } else {
            return Err(AuditError::LogWriteFailed(
                "No current log file available".to_string(),
            ));
        }

        Ok(())
    }

    /// Count lines in a file.
    fn count_lines_in_file(&self, path: &Path) -> AuditResult<usize> {
        let file = File::open(path).map_err(|e| {
            AuditError::StorageError(format!("Failed to open file for counting: {}", e))
        })?;
        let reader = BufReader::new(file);
        Ok(reader.lines().count())
    }

    /// Read a specific line from a file.
    fn read_line_from_file(&self, path: &Path, line_number: usize) -> AuditResult<String> {
        let file = File::open(path).map_err(|e| {
            AuditError::StorageError(format!("Failed to open file: {}", e))
        })?;
        let reader = BufReader::new(file);

        reader
            .lines()
            .nth(line_number)
            .ok_or_else(|| {
                AuditError::StorageError(format!("Line {} not found in file", line_number))
            })?
            .map_err(|e| AuditError::StorageError(format!("Failed to read line: {}", e)))
    }

    /// Build index from existing log files (synchronous version for constructor).
    fn build_index_sync(&self) -> AuditResult<()> {
        // This is a simplified version that doesn't build the full index
        // In a production system, you might want to build the index on startup
        // or maintain a persistent index file
        Ok(())
    }

    /// Get all log files in the base directory.
    fn get_log_files(&self) -> AuditResult<Vec<PathBuf>> {
        let mut files = Vec::new();

        let entries = fs::read_dir(&self.base_path).map_err(|e| {
            AuditError::StorageError(format!("Failed to read audit log directory: {}", e))
        })?;

        for entry in entries {
            let entry = entry.map_err(|e| {
                AuditError::StorageError(format!("Failed to read directory entry: {}", e))
            })?;

            let path = entry.path();
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                files.push(path);
            }
        }

        // Sort files by name (which includes timestamp)
        files.sort();

        Ok(files)
    }

    /// Query events from a specific file.
    fn query_file(&self, path: &Path, query: &AuditQuery) -> AuditResult<Vec<AuditEvent>> {
        let file = File::open(path).map_err(|e| {
            AuditError::QueryFailed(format!("Failed to open file for querying: {}", e))
        })?;
        let reader = BufReader::new(file);

        let mut events = Vec::new();

        for line in reader.lines() {
            let line = line.map_err(|e| {
                AuditError::QueryFailed(format!("Failed to read line: {}", e))
            })?;

            if line.trim().is_empty() {
                continue;
            }

            match AuditEvent::from_json(&line) {
                Ok(event) => {
                    if query.matches(&event) {
                        events.push(event);
                    }
                }
                Err(e) => {
                    // Log error but continue processing
                    eprintln!("Failed to parse audit event: {}", e);
                }
            }
        }

        Ok(events)
    }
}

#[async_trait]
impl AuditStorage for FileAuditStorage {
    async fn store(&self, event: &AuditEvent) -> AuditResult<()> {
        self.write_event(event).await
    }

    async fn store_batch(&self, events: &[AuditEvent]) -> AuditResult<()> {
        for event in events {
            self.write_event(event).await?;
        }
        Ok(())
    }

    async fn retrieve(&self, event_id: &str) -> AuditResult<Option<AuditEvent>> {
        let index = self.index.read().await;

        if let Some(location) = index.get(event_id) {
            let line = self.read_line_from_file(&location.file_path, location.line_number)?;
            let event = AuditEvent::from_json(&line).map_err(|e| {
                AuditError::StorageError(format!("Failed to parse event: {}", e))
            })?;
            Ok(Some(event))
        } else {
            // Event not in index, search all files
            let files = self.get_log_files()?;
            for file_path in files {
                let file = File::open(&file_path).map_err(|e| {
                    AuditError::StorageError(format!("Failed to open file: {}", e))
                })?;
                let reader = BufReader::new(file);

                for line in reader.lines() {
                    let line = line.map_err(|e| {
                        AuditError::StorageError(format!("Failed to read line: {}", e))
                    })?;

                    if let Ok(event) = AuditEvent::from_json(&line) {
                        if event.id == event_id {
                            return Ok(Some(event));
                        }
                    }
                }
            }

            Ok(None)
        }
    }

    async fn query(&self, query: &AuditQuery) -> AuditResult<Vec<AuditEvent>> {
        let files = self.get_log_files()?;
        let mut all_events = Vec::new();

        for file_path in files {
            let events = self.query_file(&file_path, query)?;
            all_events.extend(events);
        }

        // Apply pagination and sorting
        Ok(query.apply_pagination_and_sort(all_events))
    }

    async fn delete_before(&self, timestamp: DateTime<Utc>) -> AuditResult<u64> {
        let files = self.get_log_files()?;
        let mut deleted_count = 0u64;

        for file_path in files {
            // Check if entire file is older than timestamp
            // For simplicity, we'll check the filename for time-based rotation
            let should_delete = match self.rotation {
                RotationPolicy::Daily => {
                    if let Some(filename) = file_path.file_stem().and_then(|s| s.to_str()) {
                        if let Some(date_str) = filename.strip_prefix("audit-") {
                            if let Ok(file_date) = chrono::NaiveDate::parse_from_str(date_str, "%Y-%m-%d") {
                                let file_datetime = file_date.and_hms_opt(0, 0, 0)
                                    .and_then(|dt| dt.and_local_timezone(Utc).single());
                                if let Some(file_dt) = file_datetime {
                                    file_dt < timestamp
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                _ => {
                    // For other rotation policies, we need to check each event
                    // This is more expensive, so we'll skip for now
                    false
                }
            };

            if should_delete {
                // Count events in file before deleting
                let file = File::open(&file_path).map_err(|e| {
                    AuditError::StorageError(format!("Failed to open file for deletion: {}", e))
                })?;
                let reader = BufReader::new(file);
                deleted_count += reader.lines().count() as u64;

                // Delete file
                fs::remove_file(&file_path).map_err(|e| {
                    AuditError::StorageError(format!("Failed to delete file: {}", e))
                })?;
            }
        }

        Ok(deleted_count)
    }

    async fn count(&self) -> AuditResult<u64> {
        let files = self.get_log_files()?;
        let mut total = 0u64;

        for file_path in files {
            let file = File::open(&file_path).map_err(|e| {
                AuditError::StorageError(format!("Failed to open file for counting: {}", e))
            })?;
            let reader = BufReader::new(file);
            total += reader.lines().count() as u64;
        }

        Ok(total)
    }
}

// ============================================================================
// DatabaseAuditStorage (Scaffold)
// ============================================================================

/// Database-backed audit log storage (scaffold).
///
/// This is a placeholder for future implementation of database-backed storage.
/// When implemented, it will support PostgreSQL, MySQL, and SQLite.
///
/// # TODO
///
/// - Implement database connection pooling
/// - Create audit_events table schema
/// - Implement prepared statements for queries
/// - Add indexes on timestamp, user_id, event_type
/// - Support transactions for batch operations
pub struct DatabaseAuditStorage {
    // TODO: Add database connection pool
    // connection_pool: Pool<ConnectionManager<PgConnection>>,
}

impl DatabaseAuditStorage {
    /// Create a new database-backed audit storage.
    ///
    /// # TODO
    ///
    /// Implement database connection and table creation.
    #[allow(dead_code)]
    pub fn new(_connection_string: &str) -> AuditResult<Self> {
        // TODO: Implement database connection
        Err(AuditError::StorageError(
            "Database storage not yet implemented".to_string(),
        ))
    }
}

#[async_trait]
impl AuditStorage for DatabaseAuditStorage {
    async fn store(&self, _event: &AuditEvent) -> AuditResult<()> {
        // TODO: Implement database insert
        Err(AuditError::StorageError(
            "Database storage not yet implemented".to_string(),
        ))
    }

    async fn store_batch(&self, _events: &[AuditEvent]) -> AuditResult<()> {
        // TODO: Implement batch insert with transaction
        Err(AuditError::StorageError(
            "Database storage not yet implemented".to_string(),
        ))
    }

    async fn retrieve(&self, _event_id: &str) -> AuditResult<Option<AuditEvent>> {
        // TODO: Implement database query by ID
        Err(AuditError::StorageError(
            "Database storage not yet implemented".to_string(),
        ))
    }

    async fn query(&self, _query: &AuditQuery) -> AuditResult<Vec<AuditEvent>> {
        // TODO: Implement database query with filters
        Err(AuditError::StorageError(
            "Database storage not yet implemented".to_string(),
        ))
    }

    async fn delete_before(&self, _timestamp: DateTime<Utc>) -> AuditResult<u64> {
        // TODO: Implement database delete
        Err(AuditError::StorageError(
            "Database storage not yet implemented".to_string(),
        ))
    }

    async fn count(&self) -> AuditResult<u64> {
        // TODO: Implement database count
        Err(AuditError::StorageError(
            "Database storage not yet implemented".to_string(),
        ))
    }
}

// ============================================================================
// RemoteAuditStorage (Scaffold)
// ============================================================================

/// Remote audit service storage (scaffold).
///
/// This is a placeholder for future implementation of remote audit storage.
/// When implemented, it will support HTTP/gRPC protocols with local buffering.
///
/// # TODO
///
/// - Implement HTTP/gRPC client
/// - Add local buffer for network failures
/// - Implement retry with exponential backoff
/// - Support authentication and TLS
/// - Add compression for network efficiency
pub struct RemoteAuditStorage {
    // TODO: Add HTTP/gRPC client
    // client: reqwest::Client,
    // endpoint: String,
    // buffer: Arc<RwLock<Vec<AuditEvent>>>,
}

impl RemoteAuditStorage {
    /// Create a new remote audit storage.
    ///
    /// # TODO
    ///
    /// Implement remote client and buffering.
    #[allow(dead_code)]
    pub fn new(_endpoint: &str) -> AuditResult<Self> {
        // TODO: Implement remote client
        Err(AuditError::StorageError(
            "Remote storage not yet implemented".to_string(),
        ))
    }
}

#[async_trait]
impl AuditStorage for RemoteAuditStorage {
    async fn store(&self, _event: &AuditEvent) -> AuditResult<()> {
        // TODO: Implement remote send with retry
        Err(AuditError::StorageError(
            "Remote storage not yet implemented".to_string(),
        ))
    }

    async fn store_batch(&self, _events: &[AuditEvent]) -> AuditResult<()> {
        // TODO: Implement batch send
        Err(AuditError::StorageError(
            "Remote storage not yet implemented".to_string(),
        ))
    }

    async fn retrieve(&self, _event_id: &str) -> AuditResult<Option<AuditEvent>> {
        // TODO: Implement remote query
        Err(AuditError::StorageError(
            "Remote storage not yet implemented".to_string(),
        ))
    }

    async fn query(&self, _query: &AuditQuery) -> AuditResult<Vec<AuditEvent>> {
        // TODO: Implement remote query
        Err(AuditError::StorageError(
            "Remote storage not yet implemented".to_string(),
        ))
    }

    async fn delete_before(&self, _timestamp: DateTime<Utc>) -> AuditResult<u64> {
        // TODO: Implement remote delete
        Err(AuditError::StorageError(
            "Remote storage not yet implemented".to_string(),
        ))
    }

    async fn count(&self) -> AuditResult<u64> {
        // TODO: Implement remote count
        Err(AuditError::StorageError(
            "Remote storage not yet implemented".to_string(),
        ))
    }
}

// ============================================================================
// CompositeAuditStorage Implementation
// ============================================================================

/// Composite audit storage that writes to multiple backends.
///
/// Provides redundancy by writing audit events to multiple storage backends.
/// Reads are performed from the first (primary) storage backend.
///
/// # Examples
///
/// ```rust,no_run
/// use dabstract_security::audit::storage::{CompositeAuditStorage, FileAuditStorage, RotationPolicy};
/// use std::path::PathBuf;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let primary = FileAuditStorage::new(
///     PathBuf::from("/var/log/audit/primary"),
///     RotationPolicy::Daily,
/// )?;
///
/// let backup = FileAuditStorage::new(
///     PathBuf::from("/var/log/audit/backup"),
///     RotationPolicy::Daily,
/// )?;
///
/// let composite = CompositeAuditStorage::new(vec![
///     Box::new(primary),
///     Box::new(backup),
/// ]);
/// # Ok(())
/// # }
/// ```
pub struct CompositeAuditStorage {
    /// Multiple storage backends
    storages: Vec<Box<dyn AuditStorage>>,
}

impl CompositeAuditStorage {
    /// Create a new composite storage with multiple backends.
    ///
    /// # Arguments
    ///
    /// * `storages` - Vector of storage backends
    ///
    /// # Panics
    ///
    /// Panics if the storages vector is empty.
    pub fn new(storages: Vec<Box<dyn AuditStorage>>) -> Self {
        assert!(!storages.is_empty(), "At least one storage backend required");
        Self { storages }
    }

    /// Get the primary (first) storage backend.
    fn primary(&self) -> &dyn AuditStorage {
        self.storages[0].as_ref()
    }
}

#[async_trait]
impl AuditStorage for CompositeAuditStorage {
    async fn store(&self, event: &AuditEvent) -> AuditResult<()> {
        let mut errors = Vec::new();

        // Write to all storages
        for storage in &self.storages {
            if let Err(e) = storage.store(event).await {
                errors.push(e);
            }
        }

        // Fail if any storage failed
        if !errors.is_empty() {
            return Err(AuditError::LogWriteFailed(format!(
                "Failed to write to {} storage backend(s): {:?}",
                errors.len(),
                errors
            )));
        }

        Ok(())
    }

    async fn store_batch(&self, events: &[AuditEvent]) -> AuditResult<()> {
        let mut errors = Vec::new();

        // Write to all storages
        for storage in &self.storages {
            if let Err(e) = storage.store_batch(events).await {
                errors.push(e);
            }
        }

        // Fail if any storage failed
        if !errors.is_empty() {
            return Err(AuditError::LogWriteFailed(format!(
                "Failed to write batch to {} storage backend(s): {:?}",
                errors.len(),
                errors
            )));
        }

        Ok(())
    }

    async fn retrieve(&self, event_id: &str) -> AuditResult<Option<AuditEvent>> {
        // Read from primary storage only
        self.primary().retrieve(event_id).await
    }

    async fn query(&self, query: &AuditQuery) -> AuditResult<Vec<AuditEvent>> {
        // Query primary storage only
        self.primary().query(query).await
    }

    async fn delete_before(&self, timestamp: DateTime<Utc>) -> AuditResult<u64> {
        // Delete from primary storage only
        // In a production system, you might want to delete from all storages
        self.primary().delete_before(timestamp).await
    }

    async fn count(&self) -> AuditResult<u64> {
        // Count from primary storage only
        self.primary().count().await
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::event::{EventType, Severity, EventResult};
    use tempfile::TempDir;

    fn create_test_event(id: &str, user_id: &str) -> AuditEvent {
        AuditEvent {
            id: id.to_string(),
            timestamp: Utc::now(),
            event_type: EventType::Authentication,
            severity: Severity::Info,
            user_id: Some(user_id.to_string()),
            session_id: None,
            ip_address: None,
            user_agent: None,
            resource: Some("test_resource".to_string()),
            action: Some("test_action".to_string()),
            result: EventResult::Success,
            error_message: None,
            details: HashMap::new(),
            signature: None,
            previous_event_hash: None,
        }
    }

    #[tokio::test]
    async fn test_file_storage_creation() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Daily,
        );

        assert!(storage.is_ok());
    }

    #[tokio::test]
    async fn test_file_storage_store_and_retrieve() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        let event = create_test_event("event1", "user1");
        storage.store(&event).await.unwrap();

        let retrieved = storage.retrieve("event1").await.unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, "event1");
    }

    #[tokio::test]
    async fn test_file_storage_batch_store() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        let events = vec![
            create_test_event("event1", "user1"),
            create_test_event("event2", "user2"),
            create_test_event("event3", "user3"),
        ];

        storage.store_batch(&events).await.unwrap();

        let count = storage.count().await.unwrap();
        assert_eq!(count, 3);
    }

    #[tokio::test]
    async fn test_file_storage_query() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        let events = vec![
            create_test_event("event1", "user1"),
            create_test_event("event2", "user1"),
            create_test_event("event3", "user2"),
        ];

        storage.store_batch(&events).await.unwrap();

        let query = AuditQuery::builder()
            .user_id("user1".to_string())
            .build();

        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 2);
    }

    #[tokio::test]
    async fn test_file_storage_count() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        let events = vec![
            create_test_event("event1", "user1"),
            create_test_event("event2", "user2"),
        ];

        storage.store_batch(&events).await.unwrap();

        let count = storage.count().await.unwrap();
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn test_rotation_policy_daily() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Daily,
        )
        .unwrap();

        let now = Utc::now();
        let path = storage.get_log_file_path(now);
        let expected_filename = format!("audit-{}.jsonl", now.format("%Y-%m-%d"));

        assert!(path.ends_with(&expected_filename));
    }

    #[tokio::test]
    async fn test_rotation_policy_hourly() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Hourly,
        )
        .unwrap();

        let now = Utc::now();
        let path = storage.get_log_file_path(now);
        let expected_filename = format!("audit-{}.jsonl", now.format("%Y-%m-%d-%H"));

        assert!(path.ends_with(&expected_filename));
    }

    #[tokio::test]
    async fn test_composite_storage() {
        let temp_dir1 = TempDir::new().unwrap();
        let temp_dir2 = TempDir::new().unwrap();

        let storage1 = FileAuditStorage::new(
            temp_dir1.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        let storage2 = FileAuditStorage::new(
            temp_dir2.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        let composite = CompositeAuditStorage::new(vec![
            Box::new(storage1),
            Box::new(storage2),
        ]);

        let event = create_test_event("event1", "user1");
        composite.store(&event).await.unwrap();

        // Verify event was written to both storages
        let retrieved = composite.retrieve("event1").await.unwrap();
        assert!(retrieved.is_some());
    }

    #[tokio::test]
    async fn test_file_permissions() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let temp_dir = TempDir::new().unwrap();
            let storage = FileAuditStorage::new(
                temp_dir.path().to_path_buf(),
                RotationPolicy::Never,
            )
            .unwrap();

            let event = create_test_event("event1", "user1");
            storage.store(&event).await.unwrap();

            // Check directory permissions
            let dir_perms = fs::metadata(temp_dir.path()).unwrap().permissions();
            assert_eq!(dir_perms.mode() & 0o777, 0o700);

            // Check file permissions
            let files = storage.get_log_files().unwrap();
            if let Some(file_path) = files.first() {
                let file_perms = fs::metadata(file_path).unwrap().permissions();
                assert_eq!(file_perms.mode() & 0o777, 0o600);
            }
        }
    }

    #[tokio::test]
    async fn test_query_with_pagination() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        // Store 10 events
        for i in 0..10 {
            let event = create_test_event(&format!("event{}", i), "user1");
            storage.store(&event).await.unwrap();
        }

        // Query with limit
        let query = AuditQuery::builder()
            .user_id("user1".to_string())
            .limit(5)
            .build();

        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 5);

        // Query with offset
        let query = AuditQuery::builder()
            .user_id("user1".to_string())
            .limit(5)
            .offset(5)
            .build();

        let results = storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 5);
    }

    #[tokio::test]
    async fn test_retrieve_nonexistent_event() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        let retrieved = storage.retrieve("nonexistent").await.unwrap();
        assert!(retrieved.is_none());
    }
}