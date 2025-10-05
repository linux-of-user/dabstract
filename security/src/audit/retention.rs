//! Audit log retention policies and archival.
//!
//! This module provides comprehensive retention policy management for audit logs,
//! including time-based retention, archival to long-term storage, legal hold support,
//! and compliance-based retention presets.
//!
//! # Features
//!
//! - **Time-based Retention**: Automatically delete or archive logs after a specified period
//! - **Archival Storage**: Move old logs to compressed archive storage
//! - **Legal Hold**: Prevent deletion of logs under legal hold
//! - **Compliance Presets**: Pre-configured policies for GDPR, HIPAA, PCI-DSS, SOX
//! - **Background Scheduler**: Automated retention policy application
//!
//! # Examples
//!
//! ```rust,no_run
//! use dabstract_security::audit::retention::{RetentionPolicy, DeletionPolicy};
//! use dabstract_security::audit::storage::FileAuditStorage;
//! use chrono::Duration;
//! use std::path::PathBuf;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create a retention policy
//! let policy = RetentionPolicy::new(Duration::days(365))
//!     .with_archive_after(Duration::days(90))
//!     .with_deletion_policy(DeletionPolicy::Gradual { batch_size: 1000 });
//!
//! // Apply policy to storage
//! let storage = FileAuditStorage::new(
//!     PathBuf::from("/var/log/audit"),
//!     dabstract_security::audit::storage::RotationPolicy::Daily,
//! )?;
//!
//! let stats = policy.apply(&storage).await?;
//! println!("Archived: {}, Deleted: {}", stats.events_archived, stats.events_deleted);
//! # Ok(())
//! # }
//! ```

use crate::audit::event::AuditEvent;
use crate::audit::query::AuditQuery;
use crate::audit::storage::AuditStorage;
use crate::error::{AuditError, AuditResult};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use flate2::write::GzEncoder;
use flate2::read::GzDecoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time;

// ============================================================================
// DeletionPolicy Enum
// ============================================================================

/// Policy for deleting audit logs after retention period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeletionPolicy {
    /// Delete immediately after retention period expires.
    Immediate,

    /// Delete in batches to reduce system load.
    Gradual {
        /// Number of events to delete per batch
        batch_size: usize,
    },

    /// Require manual deletion (automatic deletion disabled).
    Manual,
}

impl Default for DeletionPolicy {
    fn default() -> Self {
        Self::Gradual { batch_size: 1000 }
    }
}

// ============================================================================
// RetentionStats Structure
// ============================================================================

/// Statistics from applying a retention policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RetentionStats {
    /// Number of events archived.
    pub events_archived: u64,

    /// Number of events deleted.
    pub events_deleted: u64,

    /// Storage space freed in bytes.
    pub bytes_freed: u64,

    /// Time taken to apply the policy.
    pub duration: std::time::Duration,
}

impl RetentionStats {
    /// Create new empty statistics.
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge another stats instance into this one.
    pub fn merge(&mut self, other: &RetentionStats) {
        self.events_archived += other.events_archived;
        self.events_deleted += other.events_deleted;
        self.bytes_freed += other.bytes_freed;
        self.duration += other.duration;
    }
}

// ============================================================================
// ArchiveStorage Trait
// ============================================================================

/// Trait for archive storage backends.
///
/// Archive storage is used for long-term retention of audit logs that are
/// no longer actively queried but must be retained for compliance.
#[async_trait]
pub trait ArchiveStorage: Send + Sync {
    /// Archive a batch of audit events.
    ///
    /// # Arguments
    ///
    /// * `events` - Slice of events to archive
    ///
    /// # Errors
    ///
    /// Returns `AuditError::StorageError` if archival fails.
    async fn archive(&self, events: &[AuditEvent]) -> AuditResult<()>;

    /// Retrieve an archived event by ID.
    ///
    /// # Arguments
    ///
    /// * `event_id` - Unique identifier of the event
    ///
    /// # Returns
    ///
    /// Returns `Some(event)` if found, `None` if not found.
    ///
    /// # Errors
    ///
    /// Returns `AuditError::StorageError` if retrieval fails.
    async fn retrieve(&self, event_id: &str) -> AuditResult<Option<AuditEvent>>;

    /// Query archived events.
    ///
    /// # Arguments
    ///
    /// * `query` - Query parameters for filtering events
    ///
    /// # Returns
    ///
    /// Returns a vector of matching archived events.
    ///
    /// # Errors
    ///
    /// Returns `AuditError::QueryFailed` if the query cannot be executed.
    async fn query(&self, query: &AuditQuery) -> AuditResult<Vec<AuditEvent>>;
}

// ============================================================================
// FileArchiveStorage Implementation
// ============================================================================

/// File-based archive storage with compression.
///
/// Archives audit logs to compressed files for long-term storage.
/// Uses gzip compression to reduce storage space.
pub struct FileArchiveStorage {
    /// Base directory for archive files
    archive_path: PathBuf,

    /// Index mapping event IDs to archive files
    index: Arc<RwLock<HashMap<String, PathBuf>>>,
}

impl FileArchiveStorage {
    /// Create a new file-based archive storage.
    ///
    /// # Arguments
    ///
    /// * `archive_path` - Base directory for archive files
    ///
    /// # Errors
    ///
    /// Returns `AuditError::StorageError` if the directory cannot be created.
    pub fn new(archive_path: PathBuf) -> AuditResult<Self> {
        // Create archive directory if it doesn't exist
        if !archive_path.exists() {
            fs::create_dir_all(&archive_path).map_err(|e| {
                AuditError::StorageError(format!("Failed to create archive directory: {}", e))
            })?;
        }

        // Set restrictive permissions (Unix only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&archive_path)
                .map_err(|e| {
                    AuditError::StorageError(format!("Failed to get directory metadata: {}", e))
                })?
                .permissions();
            perms.set_mode(0o700); // rwx------
            fs::set_permissions(&archive_path, perms).map_err(|e| {
                AuditError::StorageError(format!("Failed to set directory permissions: {}", e))
            })?;
        }

        Ok(Self {
            archive_path,
            index: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Get the archive file path for a given timestamp.
    fn get_archive_file_path(&self, timestamp: DateTime<Utc>) -> PathBuf {
        let filename = format!("archive-{}.jsonl.gz", timestamp.format("%Y-%m"));
        self.archive_path.join(filename)
    }

    /// Compress and write events to archive file.
    fn write_compressed_events(&self, path: &Path, events: &[AuditEvent]) -> AuditResult<u64> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| {
                AuditError::StorageError(format!("Failed to open archive file: {}", e))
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

        let mut encoder = GzEncoder::new(BufWriter::new(file), Compression::default());
        let mut bytes_written = 0u64;

        for event in events {
            let json = event.to_json().map_err(|e| {
                AuditError::SerializationError(format!("Failed to serialize event: {}", e))
            })?;
            
            let line = format!("{}\n", json);
            bytes_written += line.len() as u64;
            
            encoder.write_all(line.as_bytes()).map_err(|e| {
                AuditError::StorageError(format!("Failed to write to archive: {}", e))
            })?;
        }

        encoder.finish().map_err(|e| {
            AuditError::StorageError(format!("Failed to finalize archive: {}", e))
        })?;

        Ok(bytes_written)
    }

    /// Read and decompress events from archive file.
    fn read_compressed_events(&self, path: &Path) -> AuditResult<Vec<AuditEvent>> {
        let file = File::open(path).map_err(|e| {
            AuditError::StorageError(format!("Failed to open archive file: {}", e))
        })?;

        let decoder = GzDecoder::new(BufReader::new(file));
        let reader = BufReader::new(decoder);

        let mut events = Vec::new();
        let mut buffer = String::new();

        for byte in reader.bytes() {
            let byte = byte.map_err(|e| {
                AuditError::StorageError(format!("Failed to read archive: {}", e))
            })?;

            if byte == b'\n' {
                if !buffer.trim().is_empty() {
                    match AuditEvent::from_json(&buffer) {
                        Ok(event) => events.push(event),
                        Err(e) => {
                            eprintln!("Failed to parse archived event: {}", e);
                        }
                    }
                }
                buffer.clear();
            } else {
                buffer.push(byte as char);
            }
        }

        Ok(events)
    }

    /// Get all archive files in the archive directory.
    fn get_archive_files(&self) -> AuditResult<Vec<PathBuf>> {
        let mut files = Vec::new();

        let entries = fs::read_dir(&self.archive_path).map_err(|e| {
            AuditError::StorageError(format!("Failed to read archive directory: {}", e))
        })?;

        for entry in entries {
            let entry = entry.map_err(|e| {
                AuditError::StorageError(format!("Failed to read directory entry: {}", e))
            })?;

            let path = entry.path();
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("gz") {
                files.push(path);
            }
        }

        files.sort();
        Ok(files)
    }
}

#[async_trait]
impl ArchiveStorage for FileArchiveStorage {
    async fn archive(&self, events: &[AuditEvent]) -> AuditResult<()> {
        if events.is_empty() {
            return Ok(());
        }

        // Group events by month for archival
        let mut events_by_month: HashMap<String, Vec<&AuditEvent>> = HashMap::new();
        
        for event in events {
            let month_key = event.timestamp.format("%Y-%m").to_string();
            events_by_month.entry(month_key).or_insert_with(Vec::new).push(event);
        }

        // Archive each month's events
        for (_, month_events) in events_by_month {
            if let Some(first_event) = month_events.first() {
                let archive_path = self.get_archive_file_path(first_event.timestamp);
                
                // Convert references to owned events
                let owned_events: Vec<AuditEvent> = month_events.iter()
                    .map(|&e| e.clone())
                    .collect();
                
                self.write_compressed_events(&archive_path, &owned_events)?;

                // Update index
                let mut index = self.index.write().await;
                for event in &owned_events {
                    index.insert(event.id.clone(), archive_path.clone());
                }
            }
        }

        Ok(())
    }

    async fn retrieve(&self, event_id: &str) -> AuditResult<Option<AuditEvent>> {
        let index = self.index.read().await;

        if let Some(archive_path) = index.get(event_id) {
            let events = self.read_compressed_events(archive_path)?;
            Ok(events.into_iter().find(|e| e.id == event_id))
        } else {
            // Search all archive files
            let files = self.get_archive_files()?;
            for file_path in files {
                let events = self.read_compressed_events(&file_path)?;
                if let Some(event) = events.into_iter().find(|e| e.id == event_id) {
                    return Ok(Some(event));
                }
            }
            Ok(None)
        }
    }

    async fn query(&self, query: &AuditQuery) -> AuditResult<Vec<AuditEvent>> {
        let files = self.get_archive_files()?;
        let mut all_events = Vec::new();

        for file_path in files {
            let events = self.read_compressed_events(&file_path)?;
            for event in events {
                if query.matches(&event) {
                    all_events.push(event);
                }
            }
        }

        Ok(query.apply_pagination_and_sort(all_events))
    }
}

// ============================================================================
// GlacierArchiveStorage (Scaffold)
// ============================================================================

/// AWS S3 Glacier archive storage (scaffold).
///
/// This is a placeholder for future implementation of AWS S3 Glacier integration.
/// When implemented, it will provide cost-effective long-term storage with
/// retrieval delays.
///
/// # TODO
///
/// - Implement AWS SDK integration
/// - Add S3 Glacier upload with compression and encryption
/// - Implement retrieval with expedited/standard/bulk options
/// - Add lifecycle policies for automatic transition
/// - Support cross-region replication
pub struct GlacierArchiveStorage {
    // TODO: Add AWS SDK client
    // glacier_client: aws_sdk_glacier::Client,
    // vault_name: String,
}

impl GlacierArchiveStorage {
    /// Create a new Glacier archive storage.
    ///
    /// # TODO
    ///
    /// Implement AWS Glacier client initialization.
    #[allow(dead_code)]
    pub fn new(_vault_name: &str, _region: &str) -> AuditResult<Self> {
        // TODO: Implement Glacier client
        Err(AuditError::StorageError(
            "Glacier storage not yet implemented".to_string(),
        ))
    }
}

#[async_trait]
impl ArchiveStorage for GlacierArchiveStorage {
    async fn archive(&self, _events: &[AuditEvent]) -> AuditResult<()> {
        // TODO: Implement Glacier upload
        Err(AuditError::StorageError(
            "Glacier storage not yet implemented".to_string(),
        ))
    }

    async fn retrieve(&self, _event_id: &str) -> AuditResult<Option<AuditEvent>> {
        // TODO: Implement Glacier retrieval
        Err(AuditError::StorageError(
            "Glacier storage not yet implemented".to_string(),
        ))
    }

    async fn query(&self, _query: &AuditQuery) -> AuditResult<Vec<AuditEvent>> {
        // TODO: Implement Glacier query
        Err(AuditError::StorageError(
            "Glacier storage not yet implemented".to_string(),
        ))
    }
}

// ============================================================================
// LegalHold Structure
// ============================================================================

/// Legal hold information for audit logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegalHold {
    /// Unique identifier for the legal hold
    pub id: String,

    /// Description of the legal matter
    pub description: String,

    /// Start time of the hold
    pub start_time: DateTime<Utc>,

    /// End time of the hold (if released)
    pub end_time: Option<DateTime<Utc>>,

    /// Event IDs under hold
    pub event_ids: Vec<String>,

    /// Time range under hold (alternative to specific event IDs)
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,

    /// User who placed the hold
    pub placed_by: String,

    /// Timestamp when hold was placed
    pub placed_at: DateTime<Utc>,
}

impl LegalHold {
    /// Create a new legal hold.
    pub fn new(id: String, description: String, placed_by: String) -> Self {
        Self {
            id,
            description,
            start_time: Utc::now(),
            end_time: None,
            event_ids: Vec::new(),
            time_range: None,
            placed_by,
            placed_at: Utc::now(),
        }
    }

    /// Add event IDs to the hold.
    pub fn with_event_ids(mut self, event_ids: Vec<String>) -> Self {
        self.event_ids = event_ids;
        self
    }

    /// Set time range for the hold.
    pub fn with_time_range(mut self, start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        self.time_range = Some((start, end));
        self
    }

    /// Check if an event is under this hold.
    pub fn covers_event(&self, event: &AuditEvent) -> bool {
        // Check specific event IDs
        if self.event_ids.contains(&event.id) {
            return true;
        }

        // Check time range
        if let Some((start, end)) = self.time_range {
            if event.timestamp >= start && event.timestamp <= end {
                return true;
            }
        }

        false
    }

    /// Release the legal hold.
    pub fn release(&mut self) {
        self.end_time = Some(Utc::now());
    }

    /// Check if the hold is active.
    pub fn is_active(&self) -> bool {
        self.end_time.is_none()
    }
}

// ============================================================================
// RetentionPolicy Structure
// ============================================================================

/// Audit log retention policy.
///
/// Defines how long audit logs should be retained, when they should be archived,
/// and how they should be deleted.
pub struct RetentionPolicy {
    /// How long to keep logs before deletion
    retention_period: Duration,

    /// When to archive logs (optional)
    archive_after: Option<Duration>,

    /// Archive storage backend (optional)
    archive_storage: Option<Box<dyn ArchiveStorage>>,

    /// How to delete logs
    deletion_policy: DeletionPolicy,

    /// Prevent deletion (for legal reasons)
    legal_hold: bool,

    /// Active legal holds
    legal_holds: Arc<RwLock<Vec<LegalHold>>>,
}

impl RetentionPolicy {
    /// Create a new retention policy.
    ///
    /// # Arguments
    ///
    /// * `retention_period` - How long to keep logs
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::audit::retention::RetentionPolicy;
    /// use chrono::Duration;
    ///
    /// let policy = RetentionPolicy::new(Duration::days(365));
    /// ```
    pub fn new(retention_period: Duration) -> Self {
        Self {
            retention_period,
            archive_after: None,
            archive_storage: None,
            deletion_policy: DeletionPolicy::default(),
            legal_hold: false,
            legal_holds: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Set when to archive logs (builder pattern).
    pub fn with_archive_after(mut self, archive_after: Duration) -> Self {
        self.archive_after = Some(archive_after);
        self
    }

    /// Set archive storage backend (builder pattern).
    pub fn with_archive_storage(mut self, storage: Box<dyn ArchiveStorage>) -> Self {
        self.archive_storage = Some(storage);
        self
    }

    /// Set deletion policy (builder pattern).
    pub fn with_deletion_policy(mut self, policy: DeletionPolicy) -> Self {
        self.deletion_policy = policy;
        self
    }

    /// Enable legal hold (builder pattern).
    pub fn with_legal_hold(mut self, enabled: bool) -> Self {
        self.legal_hold = enabled;
        self
    }

    /// Check if an event should be archived.
    ///
    /// # Arguments
    ///
    /// * `event` - The audit event to check
    ///
    /// # Returns
    ///
    /// Returns `true` if the event should be archived.
    pub fn should_archive(&self, event: &AuditEvent) -> bool {
        if let Some(archive_after) = self.archive_after {
            let age = Utc::now() - event.timestamp;
            age >= archive_after
        } else {
            false
        }
    }

    /// Check if an event should be deleted.
    ///
    /// # Arguments
    ///
    /// * `event` - The audit event to check
    ///
    /// # Returns
    ///
    /// Returns `true` if the event should be deleted.
    pub async fn should_delete(&self, event: &AuditEvent) -> bool {
        // Never delete if under legal hold
        if self.legal_hold {
            let holds = self.legal_holds.read().await;
            for hold in holds.iter() {
                if hold.is_active() && hold.covers_event(event) {
                    return false;
                }
            }
        }

        // Check retention period
        let age = Utc::now() - event.timestamp;
        age >= self.retention_period
    }

    /// Apply retention policy to storage.
    ///
    /// # Arguments
    ///
    /// * `storage` - The audit storage to apply the policy to
    ///
    /// # Returns
    ///
    /// Returns statistics about the retention policy application.
    ///
    /// # Errors
    ///
    /// Returns `AuditError` if the policy cannot be applied.
    pub async fn apply(&self, storage: &dyn AuditStorage) -> AuditResult<RetentionStats> {
        let start_time = std::time::Instant::now();
        let mut stats = RetentionStats::new();

        // Query all events
        let query = AuditQuery::new();
        let events = storage.query(&query).await?;

        // Separate events into archive and delete lists
        let mut to_archive = Vec::new();
        let mut to_delete = Vec::new();

        for event in events {
            if self.should_archive(&event) && self.archive_storage.is_some() {
                to_archive.push(event.clone());
            } else if self.should_delete(&event).await {
                to_delete.push(event);
            }
        }

        // Archive events
        if !to_archive.is_empty() {
            if let Some(ref archive_storage) = self.archive_storage {
                archive_storage.archive(&to_archive).await?;
                stats.events_archived = to_archive.len() as u64;
            }
        }

        // Delete events based on deletion policy
        match self.deletion_policy {
            DeletionPolicy::Immediate => {
                if !to_delete.is_empty() {
                    let oldest_timestamp = to_delete.iter()
                        .map(|e| e.timestamp)
                        .min()
                        .unwrap_or_else(Utc::now);
                    
                    stats.events_deleted = storage.delete_before(oldest_timestamp).await?;
                }
            }
            DeletionPolicy::Gradual { batch_size } => {
                for chunk in to_delete.chunks(batch_size) {
                    if let Some(oldest) = chunk.iter().map(|e| e.timestamp).min() {
                        let deleted = storage.delete_before(oldest).await?;
                        stats.events_deleted += deleted;
                    }
                }
            }
            DeletionPolicy::Manual => {
                // Don't delete automatically
            }
        }

        stats.duration = start_time.elapsed();
        Ok(stats)
    }

    /// Add a legal hold.
    pub async fn add_legal_hold(&self, hold: LegalHold) -> AuditResult<()> {
        let mut holds = self.legal_holds.write().await;
        holds.push(hold);
        Ok(())
    }

    /// Release a legal hold by ID.
    pub async fn release_legal_hold(&self, hold_id: &str) -> AuditResult<()> {
        let mut holds = self.legal_holds.write().await;
        
        if let Some(hold) = holds.iter_mut().find(|h| h.id == hold_id) {
            hold.release();
            Ok(())
        } else {
            Err(AuditError::StorageError(format!(
                "Legal hold not found: {}",
                hold_id
            )))
        }
    }

    /// Get all active legal holds.
    pub async fn get_active_legal_holds(&self) -> Vec<LegalHold> {
        let holds = self.legal_holds.read().await;
        holds.iter()
            .filter(|h| h.is_active())
            .cloned()
            .collect()
    }

    // Compliance-based retention presets

    /// GDPR retention policy.
    ///
    /// GDPR doesn't specify exact retention periods, but requires that data
    /// not be kept longer than necessary. This provides a reasonable default.
    pub fn gdpr() -> Self {
        Self::new(Duration::days(365 * 2)) // 2 years
            .with_archive_after(Duration::days(90))
            .with_deletion_policy(DeletionPolicy::Gradual { batch_size: 1000 })
    }

    /// HIPAA retention policy.
    ///
    /// HIPAA requires audit logs to be retained for 6 years.
    pub fn hipaa() -> Self {
        Self::new(Duration::days(365 * 6)) // 6 years
            .with_archive_after(Duration::days(365)) // Archive after 1 year
            .with_deletion_policy(DeletionPolicy::Gradual { batch_size: 1000 })
    }

    /// PCI-DSS retention policy.
    ///
    /// PCI-DSS requires audit logs to be retained for at least 1 year,
    /// with at least 3 months immediately available.
    pub fn pci_dss() -> Self {
        Self::new(Duration::days(365)) // 1 year minimum
            .with_archive_after(Duration::days(90)) // Keep 3 months immediately available
            .with_deletion_policy(DeletionPolicy::Gradual { batch_size: 1000 })
    }

    /// SOX retention policy.
    ///
    /// SOX requires audit logs to be retained for 7 years.
    pub fn sox() -> Self {
        Self::new(Duration::days(365 * 7)) // 7 years
            .with_archive_after(Duration::days(365)) // Archive after 1 year
            .with_deletion_policy(DeletionPolicy::Gradual { batch_size: 1000 })
    }
}

// ============================================================================
// RetentionScheduler Structure
// ============================================================================

/// Background scheduler for automatic retention policy application.
pub struct RetentionScheduler {
    /// Retention policy to apply
    policy: Arc<RetentionPolicy>,

    /// Audit storage to apply policy to
    storage: Arc<dyn AuditStorage>,

    /// Schedule interval
    interval: std::time::Duration,

    /// Whether the scheduler is running
    running: Arc<RwLock<bool>>,
}

impl RetentionScheduler {
    /// Create a new retention scheduler.
    ///
    /// # Arguments
    ///
    /// * `policy` - Retention policy to apply
    /// * `storage` - Audit storage to apply policy to
    /// * `interval` - How often to run the policy (e.g., daily, weekly)
    pub fn new(
        policy: Arc<RetentionPolicy>,
        storage: Arc<dyn AuditStorage>,
        interval: std::time::Duration,
    ) -> Self {
        Self {
            policy,
            storage,
            interval,
            running: Arc::new(RwLock::new(false)),
        }
    }

    /// Start the scheduler.
    ///
    /// Runs the retention policy at the configured interval.
    pub async fn start(&self) -> AuditResult<()> {
        let mut running = self.running.write().await;
        if *running {
            return Err(AuditError::StorageError(
                "Scheduler already running".to_string(),
            ));
        }
        *running = true;
        drop(running);

        let policy = Arc::clone(&self.policy);
        let storage = Arc::clone(&self.storage);
        let interval = self.interval;
        let running = Arc::clone(&self.running);

        tokio::spawn(async move {
            let mut interval_timer = time::interval(interval);

            loop {
                interval_timer.tick().await;

                let is_running = *running.read().await;
                if !is_running {
                    break;
                }

                // Apply retention policy
                match policy.apply(storage.as_ref()).await {
                    Ok(stats) => {
                        println!(
                            "Retention policy applied: archived={}, deleted={}, duration={:?}",
                            stats.events_archived, stats.events_deleted, stats.duration
                        );
                    }
                    Err(e) => {
                        eprintln!("Failed to apply retention policy: {}", e);
                    }
                }
            }
        });

        Ok(())
    }

    /// Stop the scheduler.
    pub async fn stop(&self) {
        let mut running = self.running.write().await;
        *running = false;
    }

    /// Check if the scheduler is running.
    pub async fn is_running(&self) -> bool {
        *self.running.read().await
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::event::{EventType, Severity, EventResult};
    use crate::audit::storage::{FileAuditStorage, RotationPolicy};
    use tempfile::TempDir;

    fn create_test_event(id: &str, days_old: i64) -> AuditEvent {
        AuditEvent {
            id: id.to_string(),
            timestamp: Utc::now() - Duration::days(days_old),
            event_type: EventType::Authentication,
            severity: Severity::Info,
            user_id: Some("user1".to_string()),
            session_id: None,
            ip_address: None,
            user_agent: None,
            resource: Some("test_resource".to_string()),
            action: Some("test_action".to_string()),
            result: EventResult::Success,
            error_message: None,
            details: std::collections::HashMap::new(),
            signature: None,
            previous_event_hash: None,
        }
    }

    #[test]
    fn test_retention_policy_creation() {
        let policy = RetentionPolicy::new(Duration::days(365));
        assert_eq!(policy.retention_period, Duration::days(365));
        assert_eq!(policy.deletion_policy, DeletionPolicy::default());
    }

    #[test]
    fn test_retention_policy_builder() {
        let policy = RetentionPolicy::new(Duration::days(365))
            .with_archive_after(Duration::days(90))
            .with_deletion_policy(DeletionPolicy::Immediate)
            .with_legal_hold(true);

        assert_eq!(policy.archive_after, Some(Duration::days(90)));
        assert_eq!(policy.deletion_policy, DeletionPolicy::Immediate);
        assert!(policy.legal_hold);
    }

    #[test]
    fn test_should_archive() {
        let policy = RetentionPolicy::new(Duration::days(365))
            .with_archive_after(Duration::days(90));

        let old_event = create_test_event("event1", 100);
        let new_event = create_test_event("event2", 50);

        assert!(policy.should_archive(&old_event));
        assert!(!policy.should_archive(&new_event));
    }

    #[tokio::test]
    async fn test_should_delete() {
        let policy = RetentionPolicy::new(Duration::days(365));

        let old_event = create_test_event("event1", 400);
        let new_event = create_test_event("event2", 300);

        assert!(policy.should_delete(&old_event).await);
        assert!(!policy.should_delete(&new_event).await);
    }

    #[tokio::test]
    async fn test_legal_hold() {
        let policy = RetentionPolicy::new(Duration::days(365))
            .with_legal_hold(true);

        let event = create_test_event("event1", 400);

        // Add legal hold covering this event
        let hold = LegalHold::new(
            "hold1".to_string(),
            "Legal matter".to_string(),
            "admin".to_string(),
        )
        .with_event_ids(vec!["event1".to_string()]);

        policy.add_legal_hold(hold).await.unwrap();

        // Event should not be deleted due to legal hold
        assert!(!policy.should_delete(&event).await);
    }

    #[tokio::test]
    async fn test_legal_hold_release() {
        let policy = RetentionPolicy::new(Duration::days(365))
            .with_legal_hold(true);

        let hold = LegalHold::new(
            "hold1".to_string(),
            "Legal matter".to_string(),
            "admin".to_string(),
        );

        policy.add_legal_hold(hold).await.unwrap();

        let active_holds = policy.get_active_legal_holds().await;
        assert_eq!(active_holds.len(), 1);

        policy.release_legal_hold("hold1").await.unwrap();

        let active_holds = policy.get_active_legal_holds().await;
        assert_eq!(active_holds.len(), 0);
    }

    #[test]
    fn test_legal_hold_covers_event() {
        let hold = LegalHold::new(
            "hold1".to_string(),
            "Legal matter".to_string(),
            "admin".to_string(),
        )
        .with_event_ids(vec!["event1".to_string(), "event2".to_string()]);

        let event1 = create_test_event("event1", 100);
        let event3 = create_test_event("event3", 100);

        assert!(hold.covers_event(&event1));
        assert!(!hold.covers_event(&event3));
    }

    #[test]
    fn test_legal_hold_time_range() {
        let start = Utc::now() - Duration::days(200);
        let end = Utc::now() - Duration::days(100);

        let hold = LegalHold::new(
            "hold1".to_string(),
            "Legal matter".to_string(),
            "admin".to_string(),
        )
        .with_time_range(start, end);

        let event_in_range = create_test_event("event1", 150);
        let event_out_of_range = create_test_event("event2", 50);

        assert!(hold.covers_event(&event_in_range));
        assert!(!hold.covers_event(&event_out_of_range));
    }

    #[tokio::test]
    async fn test_file_archive_storage() {
        let temp_dir = TempDir::new().unwrap();
        let archive_storage = FileArchiveStorage::new(temp_dir.path().to_path_buf()).unwrap();

        let events = vec![
            create_test_event("event1", 100),
            create_test_event("event2", 100),
        ];

        archive_storage.archive(&events).await.unwrap();

        let retrieved = archive_storage.retrieve("event1").await.unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, "event1");
    }

    #[tokio::test]
    async fn test_file_archive_query() {
        let temp_dir = TempDir::new().unwrap();
        let archive_storage = FileArchiveStorage::new(temp_dir.path().to_path_buf()).unwrap();

        let events = vec![
            create_test_event("event1", 100),
            create_test_event("event2", 100),
        ];

        archive_storage.archive(&events).await.unwrap();

        let query = AuditQuery::builder()
            .user_id("user1".to_string())
            .build();

        let results = archive_storage.query(&query).await.unwrap();
        assert_eq!(results.len(), 2);
    }

    #[tokio::test]
    async fn test_retention_policy_apply() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileAuditStorage::new(
            temp_dir.path().to_path_buf(),
            RotationPolicy::Never,
        )
        .unwrap();

        // Store some old events
        let events = vec![
            create_test_event("event1", 400),
            create_test_event("event2", 300),
            create_test_event("event3", 50),
        ];

        for event in &events {
            storage.store(event).await.unwrap();
        }

        let policy = RetentionPolicy::new(Duration::days(365))
            .with_deletion_policy(DeletionPolicy::Immediate);

        let stats = policy.apply(&storage).await.unwrap();
        assert!(stats.events_deleted > 0);
    }

    #[test]
    fn test_compliance_presets() {
        let gdpr = RetentionPolicy::gdpr();
        assert_eq!(gdpr.retention_period, Duration::days(365 * 2));

        let hipaa = RetentionPolicy::hipaa();
        assert_eq!(hipaa.retention_period, Duration::days(365 * 6));

        let pci_dss = RetentionPolicy::pci_dss();
        assert_eq!(pci_dss.retention_period, Duration::days(365));

        let sox = RetentionPolicy::sox();
        assert_eq!(sox.retention_period, Duration::days(365 * 7));
    }

    #[test]
    fn test_deletion_policy() {
        assert_eq!(
            DeletionPolicy::default(),
            DeletionPolicy::Gradual { batch_size: 1000 }
        );
    }

    #[tokio::test]
    async fn test_retention_scheduler() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(
            FileAuditStorage::new(temp_dir.path().to_path_buf(), RotationPolicy::Never).unwrap(),
        );

        let policy = Arc::new(RetentionPolicy::new(Duration::days(365)));

        let scheduler = RetentionScheduler::new(
            policy,
            storage,
            std::time::Duration::from_secs(1),
        );

        assert!(!scheduler.is_running().await);

        scheduler.start().await.unwrap();
        assert!(scheduler.is_running().await);

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        scheduler.stop().await;
        assert!(!scheduler.is_running().await);
    }

    #[test]
    fn test_retention_stats() {
        let mut stats1 = RetentionStats {
            events_archived: 10,
            events_deleted: 5,
            bytes_freed: 1000,
            duration: std::time::Duration::from_secs(1),
        };

        let stats2 = RetentionStats {
            events_archived: 20,
            events_deleted: 10,
            bytes_freed: 2000,
            duration: std::time::Duration::from_secs(2),
        };

        stats1.merge(&stats2);

        assert_eq!(stats1.events_archived, 30);
        assert_eq!(stats1.events_deleted, 15);
        assert_eq!(stats1.bytes_freed, 3000);
        assert_eq!(stats1.duration, std::time::Duration::from_secs(3));
    }
}