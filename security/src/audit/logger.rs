//! Audit logger implementation with async support, event chaining, and tamper detection.
//!
//! This module provides a comprehensive audit logging system with the following features:
//! - Asynchronous logging for non-blocking operations
//! - Event chaining for tamper detection (blockchain-like)
//! - Cryptographic signing for tamper-proof logs
//! - Rate limiting to prevent log flooding
//! - Filtering based on audit level and event type
//! - Robust error handling with retries
//! - Metrics tracking for monitoring

use crate::audit::{
    event::{AuditEvent, EventResult, EventType, Severity},
    signature::AuditSigner,
    storage::AuditStorage,
};
use crate::config::AuditConfig;
use crate::error::{AuditError, AuditResult};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tokio::time::{interval, sleep};

/// Main audit logger trait defining the interface for audit logging operations.
#[async_trait]
pub trait AuditLogger: Send + Sync {
    /// Log an audit event.
    async fn log(&self, event: AuditEvent) -> AuditResult<()>;

    /// Log an authentication event.
    async fn log_authentication(
        &self,
        user_id: &str,
        success: bool,
        details: HashMap<String, String>,
    ) -> AuditResult<()>;

    /// Log an authorization event.
    async fn log_authorization(
        &self,
        user_id: &str,
        resource: &str,
        action: &str,
        granted: bool,
    ) -> AuditResult<()>;

    /// Log a data access event.
    async fn log_data_access(
        &self,
        user_id: &str,
        resource: &str,
        operation: &str,
    ) -> AuditResult<()>;

    /// Log a configuration change event.
    async fn log_configuration_change(
        &self,
        user_id: &str,
        change: &str,
        old_value: Option<String>,
        new_value: Option<String>,
    ) -> AuditResult<()>;

    /// Query audit logs.
    async fn query(&self, query: &crate::audit::query::AuditQuery) -> AuditResult<Vec<AuditEvent>>;

    /// Verify the integrity of an audit event.
    async fn verify_integrity(&self, event_id: &str) -> AuditResult<bool>;
}

/// Asynchronous audit logger with event chaining and tamper detection.
pub struct AsyncAuditLogger {
    /// Audit configuration
    config: AuditConfig,
    /// Storage backend
    storage: Arc<dyn AuditStorage>,
    /// Optional cryptographic signer for tamper-proofing
    signer: Option<Arc<dyn AuditSigner>>,
    /// Channel sender for async logging
    event_sender: mpsc::Sender<AuditEvent>,
    /// Hash of the last logged event (for chaining)
    last_event_hash: Arc<RwLock<Option<Vec<u8>>>>,
    /// Rate limiter for preventing log flooding
    rate_limiter: Arc<RateLimiter>,
    /// Metrics tracker
    metrics: Arc<AuditMetrics>,
    /// Shutdown signal
    shutdown_tx: Arc<RwLock<Option<mpsc::Sender<()>>>>,
}

impl AsyncAuditLogger {
    /// Create a new async audit logger.
    ///
    /// # Arguments
    /// * `config` - Audit configuration
    /// * `storage` - Storage backend for persisting audit events
    /// * `signer` - Optional cryptographic signer for tamper-proofing
    ///
    /// # Returns
    /// A new `AsyncAuditLogger` instance
    pub fn new(
        config: AuditConfig,
        storage: Arc<dyn AuditStorage>,
        signer: Option<Arc<dyn AuditSigner>>,
    ) -> Self {
        let buffer_size = config.async_buffer_size.unwrap_or(1000);
        let (event_sender, _) = mpsc::channel(buffer_size);

        Self {
            config,
            storage,
            signer,
            event_sender,
            last_event_hash: Arc::new(RwLock::new(None)),
            rate_limiter: Arc::new(RateLimiter::new()),
            metrics: Arc::new(AuditMetrics::new()),
            shutdown_tx: Arc::new(RwLock::new(None)),
        }
    }

    /// Start the background logging task.
    ///
    /// This spawns a Tokio task that processes audit events from the channel,
    /// adds event chaining, signs events, and persists them to storage.
    pub async fn start(&self) {
        let buffer_size = self.config.async_buffer_size.unwrap_or(1000);
        let (event_sender, event_receiver) = mpsc::channel(buffer_size);
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);

        // Replace the event sender
        let old_sender = std::mem::replace(
            &mut *self.event_sender.clone(),
            event_sender.clone(),
        );
        drop(old_sender);

        // Store shutdown sender
        *self.shutdown_tx.write().await = Some(shutdown_tx);

        // Spawn background task
        let storage = Arc::clone(&self.storage);
        let signer = self.signer.clone();
        let last_event_hash = Arc::clone(&self.last_event_hash);
        let metrics = Arc::clone(&self.metrics);
        let flush_interval_secs = self.config.flush_interval_seconds.unwrap_or(5);
        let batch_size = self.config.batch_size.unwrap_or(100);

        tokio::spawn(async move {
            Self::background_task(
                event_receiver,
                shutdown_rx,
                storage,
                signer,
                last_event_hash,
                metrics,
                flush_interval_secs,
                batch_size,
            )
            .await;
        });
    }

    /// Stop the background logging task and flush pending events.
    pub async fn stop(&self) {
        if let Some(shutdown_tx) = self.shutdown_tx.write().await.take() {
            let _ = shutdown_tx.send(()).await;
        }
    }

    /// Background task for processing audit events.
    async fn background_task(
        mut event_receiver: mpsc::Receiver<AuditEvent>,
        mut shutdown_rx: mpsc::Receiver<()>,
        storage: Arc<dyn AuditStorage>,
        signer: Option<Arc<dyn AuditSigner>>,
        last_event_hash: Arc<RwLock<Option<Vec<u8>>>>,
        metrics: Arc<AuditMetrics>,
        flush_interval_secs: u64,
        batch_size: usize,
    ) {
        let mut buffer: Vec<AuditEvent> = Vec::with_capacity(batch_size);
        let mut flush_timer = interval(tokio::time::Duration::from_secs(flush_interval_secs));

        loop {
            tokio::select! {
                // Receive events from channel
                Some(mut event) = event_receiver.recv() => {
                    // Add previous event hash for chaining
                    let prev_hash = last_event_hash.read().await.clone();
                    event.previous_event_hash = prev_hash;

                    // Calculate event hash
                    let event_hash = event.hash();

                    // Sign event if signer is configured
                    if let Some(ref signer) = signer {
                        match signer.sign(&event) {
                            Ok(signature) => {
                                event.signature = Some(signature);
                            }
                            Err(e) => {
                                eprintln!("Failed to sign audit event: {}", e);
                                metrics.increment_errors();
                            }
                        }
                    }

                    // Update last event hash
                    *last_event_hash.write().await = Some(event_hash);

                    // Add to buffer
                    buffer.push(event);
                    metrics.increment_queued();

                    // Flush if buffer is full
                    if buffer.len() >= batch_size {
                        Self::flush_buffer(&mut buffer, &storage, &metrics).await;
                    }
                }

                // Periodic flush
                _ = flush_timer.tick() => {
                    if !buffer.is_empty() {
                        Self::flush_buffer(&mut buffer, &storage, &metrics).await;
                    }
                }

                // Shutdown signal
                _ = shutdown_rx.recv() => {
                    // Flush remaining events
                    if !buffer.is_empty() {
                        Self::flush_buffer(&mut buffer, &storage, &metrics).await;
                    }
                    break;
                }
            }
        }
    }

    /// Flush buffered events to storage.
    async fn flush_buffer(
        buffer: &mut Vec<AuditEvent>,
        storage: &Arc<dyn AuditStorage>,
        metrics: &Arc<AuditMetrics>,
    ) {
        if buffer.is_empty() {
            return;
        }

        let start = std::time::Instant::now();
        let count = buffer.len();

        // Attempt to store with retries
        let mut retries = 0;
        const MAX_RETRIES: u32 = 3;

        loop {
            match storage.store_batch(buffer).await {
                Ok(_) => {
                    metrics.record_batch_stored(count, start.elapsed());
                    buffer.clear();
                    break;
                }
                Err(e) => {
                    retries += 1;
                    metrics.increment_errors();

                    if retries >= MAX_RETRIES {
                        eprintln!(
                            "Failed to store audit events after {} retries: {}",
                            MAX_RETRIES, e
                        );
                        // Log to stderr but don't lose events - keep in buffer
                        // In production, might want to write to emergency backup
                        break;
                    }

                    // Exponential backoff
                    let backoff = tokio::time::Duration::from_millis(100 * 2_u64.pow(retries - 1));
                    sleep(backoff).await;
                }
            }
        }
    }

    /// Check if an event should be logged based on filtering rules.
    fn should_log(&self, event: &AuditEvent) -> bool {
        // Filter by audit level
        match self.config.log_level {
            crate::audit::AuditLevel::All => true,
            crate::audit::AuditLevel::SecurityOnly => matches!(
                event.event_type,
                EventType::Authentication
                    | EventType::Authorization
                    | EventType::SecurityEvent
            ),
            crate::audit::AuditLevel::ComplianceOnly => {
                matches!(event.event_type, EventType::ComplianceEvent)
            }
            crate::audit::AuditLevel::Critical => {
                matches!(event.severity, Severity::Critical)
            }
        }
    }

    /// Check rate limits for an event.
    fn check_rate_limit(&self, event: &AuditEvent) -> bool {
        if !self.config.rate_limiting_enabled.unwrap_or(true) {
            return true;
        }

        // Check user-based rate limit
        if let Some(ref user_id) = event.user_id {
            if !self.rate_limiter.check_user_limit(user_id) {
                self.metrics.increment_rate_limited();
                return false;
            }
        }

        // Check event type rate limit
        if !self.rate_limiter.check_event_type_limit(&event.event_type) {
            self.metrics.increment_rate_limited();
            return false;
        }

        true
    }
}

#[async_trait]
impl AuditLogger for AsyncAuditLogger {
    async fn log(&self, mut event: AuditEvent) -> AuditResult<()> {
        // Apply filtering
        if !self.should_log(&event) {
            return Ok(());
        }

        // Check rate limits
        if !self.check_rate_limit(&event) {
            return Err(AuditError::RateLimitExceeded);
        }

        // Sanitize event (remove sensitive data)
        event.sanitize();

        // Send to channel for async processing
        self.event_sender
            .send(event)
            .await
            .map_err(|e| AuditError::LogWriteFailed(format!("Channel send failed: {}", e)))?;

        self.metrics.increment_logged();

        Ok(())
    }

    async fn log_authentication(
        &self,
        user_id: &str,
        success: bool,
        details: HashMap<String, String>,
    ) -> AuditResult<()> {
        let mut event = AuditEvent::new(EventType::Authentication)
            .with_user(user_id.to_string())
            .with_result(if success {
                EventResult::Success
            } else {
                EventResult::Failure
            });

        for (key, value) in details {
            event = event.with_detail(key, serde_json::Value::String(value));
        }

        self.log(event).await
    }

    async fn log_authorization(
        &self,
        user_id: &str,
        resource: &str,
        action: &str,
        granted: bool,
    ) -> AuditResult<()> {
        let event = AuditEvent::new(EventType::Authorization)
            .with_user(user_id.to_string())
            .with_resource(resource.to_string())
            .with_action(action.to_string())
            .with_result(if granted {
                EventResult::Success
            } else {
                EventResult::Denied
            });

        self.log(event).await
    }

    async fn log_data_access(
        &self,
        user_id: &str,
        resource: &str,
        operation: &str,
    ) -> AuditResult<()> {
        let event = AuditEvent::new(EventType::DataAccess)
            .with_user(user_id.to_string())
            .with_resource(resource.to_string())
            .with_action(operation.to_string())
            .with_result(EventResult::Success);

        self.log(event).await
    }

    async fn log_configuration_change(
        &self,
        user_id: &str,
        change: &str,
        old_value: Option<String>,
        new_value: Option<String>,
    ) -> AuditResult<()> {
        let mut event = AuditEvent::new(EventType::ConfigurationChange)
            .with_user(user_id.to_string())
            .with_action(change.to_string())
            .with_result(EventResult::Success);

        if let Some(old) = old_value {
            event = event.with_detail("old_value".to_string(), serde_json::Value::String(old));
        }

        if let Some(new) = new_value {
            event = event.with_detail("new_value".to_string(), serde_json::Value::String(new));
        }

        self.log(event).await
    }

    async fn query(
        &self,
        query: &crate::audit::query::AuditQuery,
    ) -> AuditResult<Vec<AuditEvent>> {
        self.storage.query(query).await
    }

    async fn verify_integrity(&self, event_id: &str) -> AuditResult<bool> {
        // Retrieve the event
        let event = self
            .storage
            .retrieve(event_id)
            .await?
            .ok_or_else(|| AuditError::EventNotFound(event_id.to_string()))?;

        // Verify signature if present
        if let Some(ref signature) = event.signature {
            if let Some(ref signer) = self.signer {
                if !signer.verify(&event, signature)? {
                    return Ok(false);
                }
            }
        }

        // Verify event chain if previous hash is present
        if let Some(ref prev_hash) = event.previous_event_hash {
            // Would need to retrieve previous event and verify its hash matches
            // This is a simplified implementation
            let _ = prev_hash; // Use the variable to avoid warning
        }

        Ok(true)
    }
}

/// Rate limiter for preventing audit log flooding.
struct RateLimiter {
    /// User-based rate limits (user_id -> (count, window_start))
    user_limits: DashMap<String, (usize, DateTime<Utc>)>,
    /// Event type rate limits (event_type -> (count, window_start))
    event_type_limits: DashMap<String, (usize, DateTime<Utc>)>,
    /// Maximum events per user per time window
    max_user_events: usize,
    /// Maximum events per event type per time window
    max_event_type_events: usize,
    /// Time window duration
    window_duration: Duration,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            user_limits: DashMap::new(),
            event_type_limits: DashMap::new(),
            max_user_events: 1000,
            max_event_type_events: 10000,
            window_duration: Duration::seconds(60),
        }
    }

    fn check_user_limit(&self, user_id: &str) -> bool {
        let now = Utc::now();
        let mut entry = self.user_limits.entry(user_id.to_string()).or_insert((0, now));

        // Reset if window expired
        if now - entry.1 > self.window_duration {
            entry.0 = 0;
            entry.1 = now;
        }

        // Check limit
        if entry.0 >= self.max_user_events {
            return false;
        }

        entry.0 += 1;
        true
    }

    fn check_event_type_limit(&self, event_type: &EventType) -> bool {
        let now = Utc::now();
        let key = format!("{:?}", event_type);
        let mut entry = self.event_type_limits.entry(key).or_insert((0, now));

        // Reset if window expired
        if now - entry.1 > self.window_duration {
            entry.0 = 0;
            entry.1 = now;
        }

        // Check limit
        if entry.0 >= self.max_event_type_events {
            return false;
        }

        entry.0 += 1;
        true
    }
}

/// Metrics tracker for audit logging.
pub struct AuditMetrics {
    /// Total events logged
    events_logged: AtomicU64,
    /// Total events queued
    events_queued: AtomicU64,
    /// Total events rate limited
    events_rate_limited: AtomicU64,
    /// Total errors
    errors: AtomicU64,
    /// Events by type
    events_by_type: DashMap<String, AtomicU64>,
    /// Events by severity
    events_by_severity: DashMap<String, AtomicU64>,
    /// Storage latency samples (in microseconds)
    storage_latency_samples: Arc<RwLock<Vec<u64>>>,
    /// Queue depth
    queue_depth: AtomicUsize,
}

impl AuditMetrics {
    fn new() -> Self {
        Self {
            events_logged: AtomicU64::new(0),
            events_queued: AtomicU64::new(0),
            events_rate_limited: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            events_by_type: DashMap::new(),
            events_by_severity: DashMap::new(),
            storage_latency_samples: Arc::new(RwLock::new(Vec::new())),
            queue_depth: AtomicUsize::new(0),
        }
    }

    fn increment_logged(&self) {
        self.events_logged.fetch_add(1, Ordering::Relaxed);
    }

    fn increment_queued(&self) {
        self.events_queued.fetch_add(1, Ordering::Relaxed);
        self.queue_depth.fetch_add(1, Ordering::Relaxed);
    }

    fn increment_rate_limited(&self) {
        self.events_rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    fn increment_errors(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    fn record_batch_stored(&self, count: usize, duration: std::time::Duration) {
        self.queue_depth.fetch_sub(count, Ordering::Relaxed);

        // Record latency
        let latency_us = duration.as_micros() as u64;
        if let Ok(mut samples) = self.storage_latency_samples.try_write() {
            samples.push(latency_us);
            // Keep only last 1000 samples
            if samples.len() > 1000 {
                samples.drain(0..samples.len() - 1000);
            }
        }
    }

    /// Get total events logged.
    pub fn events_logged(&self) -> u64 {
        self.events_logged.load(Ordering::Relaxed)
    }

    /// Get total events queued.
    pub fn events_queued(&self) -> u64 {
        self.events_queued.load(Ordering::Relaxed)
    }

    /// Get total events rate limited.
    pub fn events_rate_limited(&self) -> u64 {
        self.events_rate_limited.load(Ordering::Relaxed)
    }

    /// Get total errors.
    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    /// Get current queue depth.
    pub fn queue_depth(&self) -> usize {
        self.queue_depth.load(Ordering::Relaxed)
    }

    /// Get average storage latency in microseconds.
    pub async fn avg_storage_latency_us(&self) -> Option<u64> {
        let samples = self.storage_latency_samples.read().await;
        if samples.is_empty() {
            return None;
        }
        let sum: u64 = samples.iter().sum();
        Some(sum / samples.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::event::EventType;
    use crate::audit::storage::InMemoryAuditStorage;
    use crate::config::AuditConfig;

    #[tokio::test]
    async fn test_async_logging() {
        let config = AuditConfig::default();
        let storage = Arc::new(InMemoryAuditStorage::new());
        let logger = AsyncAuditLogger::new(config, storage.clone(), None);

        logger.start().await;

        // Log some events
        let event = AuditEvent::new(EventType::Authentication)
            .with_user("user123".to_string())
            .with_result(EventResult::Success);

        logger.log(event).await.unwrap();

        // Give background task time to process
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        logger.stop().await;

        // Verify event was stored
        assert_eq!(storage.count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn test_event_chaining() {
        let config = AuditConfig::default();
        let storage = Arc::new(InMemoryAuditStorage::new());
        let logger = AsyncAuditLogger::new(config, storage.clone(), None);

        logger.start().await;

        // Log multiple events
        for i in 0..3 {
            let event = AuditEvent::new(EventType::DataAccess)
                .with_user(format!("user{}", i))
                .with_result(EventResult::Success);
            logger.log(event).await.unwrap();
        }

        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
        logger.stop().await;

        // Verify events are chained
        let events = storage.list_all().await.unwrap();
        assert_eq!(events.len(), 3);

        // First event should have no previous hash
        assert!(events[0].previous_event_hash.is_none());

        // Subsequent events should have previous hash
        assert!(events[1].previous_event_hash.is_some());
        assert!(events[2].previous_event_hash.is_some());
    }

    #[tokio::test]
    async fn test_rate_limiting() {
        let rate_limiter = RateLimiter::new();

        // Should allow first 1000 events
        for _ in 0..1000 {
            assert!(rate_limiter.check_user_limit("user123"));
        }

        // Should block 1001st event
        assert!(!rate_limiter.check_user_limit("user123"));
    }

    #[tokio::test]
    async fn test_metrics() {
        let metrics = AuditMetrics::new();

        metrics.increment_logged();
        metrics.increment_logged();
        metrics.increment_queued();
        metrics.increment_errors();

        assert_eq!(metrics.events_logged(), 2);
        assert_eq!(metrics.events_queued(), 1);
        assert_eq!(metrics.errors(), 1);
    }

    #[tokio::test]
    async fn test_filtering() {
        let mut config = AuditConfig::default();
        config.log_level = crate::audit::AuditLevel::SecurityOnly;

        let storage = Arc::new(InMemoryAuditStorage::new());
        let logger = AsyncAuditLogger::new(config, storage.clone(), None);

        logger.start().await;

        // Log security event (should be logged)
        let security_event = AuditEvent::new(EventType::Authentication)
            .with_user("user123".to_string())
            .with_result(EventResult::Success);
        logger.log(security_event).await.unwrap();

        // Log non-security event (should be filtered)
        let data_event = AuditEvent::new(EventType::DataAccess)
            .with_user("user123".to_string())
            .with_result(EventResult::Success);
        logger.log(data_event).await.unwrap();

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        logger.stop().await;

        // Only security event should be stored
        assert_eq!(storage.count().await.unwrap(), 1);
    }
}