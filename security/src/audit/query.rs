//! Audit log querying and analysis module.
//!
//! This module provides comprehensive querying capabilities for audit logs,
//! including filtering, aggregation, compliance reporting, and anomaly detection.
//!
//! # Examples
//!
//! ```rust,no_run
//! use dabstract_security::audit::query::{AuditQuery, OrderBy};
//! use dabstract_security::audit::event::{EventType, Severity};
//! use chrono::{Utc, Duration};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Build a query using the fluent builder API
//! let query = AuditQuery::builder()
//!     .time_range(Utc::now() - Duration::days(7), Utc::now())
//!     .user_id("user123".to_string())
//!     .event_type(EventType::Authentication)
//!     .severity(Severity::Critical)
//!     .limit(100)
//!     .order_by(OrderBy::TimestampDesc)
//!     .build();
//!
//! // Execute query (requires storage implementation)
//! // let events = storage.query(&query).await?;
//! # Ok(())
//! # }
//! ```

use crate::audit::event::{AuditEvent, EventType, Severity, EventResult};
use crate::error::{AuditResult, AuditError};
use chrono::{DateTime, Utc, Duration};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Sort order for query results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrderBy {
    /// Sort by timestamp, oldest first.
    TimestampAsc,
    /// Sort by timestamp, newest first (default).
    TimestampDesc,
    /// Sort by severity, highest first.
    SeverityDesc,
}

impl Default for OrderBy {
    fn default() -> Self {
        Self::TimestampDesc
    }
}

/// Audit log query structure with comprehensive filtering options.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditQuery {
    /// Query start time (inclusive).
    pub start_time: Option<DateTime<Utc>>,
    /// Query end time (inclusive).
    pub end_time: Option<DateTime<Utc>>,
    /// Filter by user IDs.
    pub user_ids: Option<Vec<String>>,
    /// Filter by event types.
    pub event_types: Option<Vec<EventType>>,
    /// Filter by severity levels.
    pub severities: Option<Vec<Severity>>,
    /// Filter by resources.
    pub resources: Option<Vec<String>>,
    /// Filter by actions.
    pub actions: Option<Vec<String>>,
    /// Filter by event results.
    pub results: Option<Vec<EventResult>>,
    /// Full-text search in event details.
    pub search_text: Option<String>,
    /// Maximum number of results to return.
    pub limit: Option<usize>,
    /// Result offset for pagination.
    pub offset: Option<usize>,
    /// Sort order for results.
    pub order_by: OrderBy,
}

impl AuditQuery {
    /// Create a new empty query.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a new query builder.
    pub fn builder() -> AuditQueryBuilder {
        AuditQueryBuilder::new()
    }

    /// Check if an event matches this query's filters.
    pub fn matches(&self, event: &AuditEvent) -> bool {
        // Check time range
        if let Some(start) = self.start_time {
            if event.timestamp < start {
                return false;
            }
        }
        if let Some(end) = self.end_time {
            if event.timestamp > end {
                return false;
            }
        }

        // Check user ID
        if let Some(ref user_ids) = self.user_ids {
            if let Some(ref event_user) = event.user_id {
                if !user_ids.contains(event_user) {
                    return false;
                }
            } else {
                return false;
            }
        }

        // Check event type
        if let Some(ref types) = self.event_types {
            if !types.contains(&event.event_type) {
                return false;
            }
        }

        // Check severity
        if let Some(ref severities) = self.severities {
            if !severities.contains(&event.severity) {
                return false;
            }
        }

        // Check resource
        if let Some(ref resources) = self.resources {
            if let Some(ref event_resource) = event.resource {
                if !resources.contains(event_resource) {
                    return false;
                }
            } else {
                return false;
            }
        }

        // Check action
        if let Some(ref actions) = self.actions {
            if let Some(ref event_action) = event.action {
                if !actions.contains(event_action) {
                    return false;
                }
            } else {
                return false;
            }
        }

        // Check result
        if let Some(ref results) = self.results {
            if !results.contains(&event.result) {
                return false;
            }
        }

        // Check search text (simple case-insensitive search)
        if let Some(ref search) = self.search_text {
            let search_lower = search.to_lowercase();
            let matches_search = 
                event.resource.as_ref().map_or(false, |r| r.to_lowercase().contains(&search_lower))
                || event.action.as_ref().map_or(false, |a| a.to_lowercase().contains(&search_lower))
                || event.error_message.as_ref().map_or(false, |e| e.to_lowercase().contains(&search_lower))
                || event.details.values().any(|v| {
                    v.to_string().to_lowercase().contains(&search_lower)
                });
            
            if !matches_search {
                return false;
            }
        }

        true
    }

    /// Apply pagination and sorting to a list of events.
    pub fn apply_pagination_and_sort(&self, mut events: Vec<AuditEvent>) -> Vec<AuditEvent> {
        // Sort events
        match self.order_by {
            OrderBy::TimestampAsc => {
                events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
            }
            OrderBy::TimestampDesc => {
                events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
            }
            OrderBy::SeverityDesc => {
                events.sort_by(|a, b| {
                    let severity_order = |s: &Severity| match s {
                        Severity::Critical => 0,
                        Severity::Error => 1,
                        Severity::Warning => 2,
                        Severity::Info => 3,
                    };
                    severity_order(&b.severity).cmp(&severity_order(&a.severity))
                });
            }
        }

        // Apply offset
        let offset = self.offset.unwrap_or(0);
        let events: Vec<_> = events.into_iter().skip(offset).collect();

        // Apply limit
        if let Some(limit) = self.limit {
            events.into_iter().take(limit).collect()
        } else {
            events
        }
    }
}

/// Fluent builder for constructing audit queries.
#[derive(Debug, Default)]
pub struct AuditQueryBuilder {
    query: AuditQuery,
}

impl AuditQueryBuilder {
    /// Create a new query builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the time range for the query.
    pub fn time_range(mut self, start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        self.query.start_time = Some(start);
        self.query.end_time = Some(end);
        self
    }

    /// Set the start time for the query.
    pub fn start_time(mut self, start: DateTime<Utc>) -> Self {
        self.query.start_time = Some(start);
        self
    }

    /// Set the end time for the query.
    pub fn end_time(mut self, end: DateTime<Utc>) -> Self {
        self.query.end_time = Some(end);
        self
    }

    /// Add a user ID filter.
    pub fn user_id(mut self, user_id: String) -> Self {
        self.query.user_ids.get_or_insert_with(Vec::new).push(user_id);
        self
    }

    /// Set multiple user ID filters.
    pub fn user_ids(mut self, user_ids: Vec<String>) -> Self {
        self.query.user_ids = Some(user_ids);
        self
    }

    /// Add an event type filter.
    pub fn event_type(mut self, event_type: EventType) -> Self {
        self.query.event_types.get_or_insert_with(Vec::new).push(event_type);
        self
    }

    /// Set multiple event type filters.
    pub fn event_types(mut self, event_types: Vec<EventType>) -> Self {
        self.query.event_types = Some(event_types);
        self
    }

    /// Add a severity filter.
    pub fn severity(mut self, severity: Severity) -> Self {
        self.query.severities.get_or_insert_with(Vec::new).push(severity);
        self
    }

    /// Set multiple severity filters.
    pub fn severities(mut self, severities: Vec<Severity>) -> Self {
        self.query.severities = Some(severities);
        self
    }

    /// Add a resource filter.
    pub fn resource(mut self, resource: String) -> Self {
        self.query.resources.get_or_insert_with(Vec::new).push(resource);
        self
    }

    /// Set multiple resource filters.
    pub fn resources(mut self, resources: Vec<String>) -> Self {
        self.query.resources = Some(resources);
        self
    }

    /// Add an action filter.
    pub fn action(mut self, action: String) -> Self {
        self.query.actions.get_or_insert_with(Vec::new).push(action);
        self
    }

    /// Set multiple action filters.
    pub fn actions(mut self, actions: Vec<String>) -> Self {
        self.query.actions = Some(actions);
        self
    }

    /// Add a result filter.
    pub fn result(mut self, result: EventResult) -> Self {
        self.query.results.get_or_insert_with(Vec::new).push(result);
        self
    }

    /// Set multiple result filters.
    pub fn results(mut self, results: Vec<EventResult>) -> Self {
        self.query.results = Some(results);
        self
    }

    /// Set full-text search.
    pub fn search(mut self, text: String) -> Self {
        self.query.search_text = Some(text);
        self
    }

    /// Set the maximum number of results.
    pub fn limit(mut self, limit: usize) -> Self {
        self.query.limit = Some(limit);
        self
    }

    /// Set the result offset for pagination.
    pub fn offset(mut self, offset: usize) -> Self {
        self.query.offset = Some(offset);
        self
    }

    /// Set the sort order.
    pub fn order_by(mut self, order: OrderBy) -> Self {
        self.query.order_by = order;
        self
    }

    /// Build the query.
    pub fn build(self) -> AuditQuery {
        self.query
    }
}

/// Aggregation functions for audit log analysis.
pub struct AuditAggregation;

impl AuditAggregation {
    /// Count events by user ID.
    pub fn count_by_user(events: &[AuditEvent]) -> HashMap<String, u64> {
        let mut counts = HashMap::new();
        for event in events {
            if let Some(ref user_id) = event.user_id {
                *counts.entry(user_id.clone()).or_insert(0) += 1;
            }
        }
        counts
    }

    /// Count events by event type.
    pub fn count_by_event_type(events: &[AuditEvent]) -> HashMap<EventType, u64> {
        let mut counts = HashMap::new();
        for event in events {
            *counts.entry(event.event_type.clone()).or_insert(0) += 1;
        }
        counts
    }

    /// Count events by severity.
    pub fn count_by_severity(events: &[AuditEvent]) -> HashMap<Severity, u64> {
        let mut counts = HashMap::new();
        for event in events {
            *counts.entry(event.severity).or_insert(0) += 1;
        }
        counts
    }

    /// Generate event timeline with specified interval.
    pub fn timeline(events: &[AuditEvent], interval: Duration) -> Vec<(DateTime<Utc>, u64)> {
        if events.is_empty() {
            return Vec::new();
        }

        let mut timeline = HashMap::new();
        
        for event in events {
            // Round timestamp down to interval boundary
            let bucket = Self::round_to_interval(event.timestamp, interval);
            *timeline.entry(bucket).or_insert(0) += 1;
        }

        let mut result: Vec<_> = timeline.into_iter().collect();
        result.sort_by_key(|(timestamp, _)| *timestamp);
        result
    }

    /// Round timestamp down to interval boundary.
    fn round_to_interval(timestamp: DateTime<Utc>, interval: Duration) -> DateTime<Utc> {
        let interval_secs = interval.num_seconds();
        if interval_secs <= 0 {
            return timestamp;
        }
        
        let timestamp_secs = timestamp.timestamp();
        let rounded_secs = (timestamp_secs / interval_secs) * interval_secs;
        DateTime::from_timestamp(rounded_secs, 0).unwrap_or(timestamp)
    }
}

/// User access report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessReport {
    /// User ID.
    pub user_id: String,
    /// Report start time.
    pub start_time: DateTime<Utc>,
    /// Report end time.
    pub end_time: DateTime<Utc>,
    /// Total number of access events.
    pub total_accesses: u64,
    /// Successful accesses.
    pub successful_accesses: u64,
    /// Failed accesses.
    pub failed_accesses: u64,
    /// Resources accessed.
    pub resources_accessed: Vec<String>,
    /// Actions performed.
    pub actions_performed: HashMap<String, u64>,
    /// Access by time of day (hour -> count).
    pub access_by_hour: HashMap<u32, u64>,
}

/// Resource change report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeReport {
    /// Resource identifier.
    pub resource: String,
    /// Report start time.
    pub start_time: DateTime<Utc>,
    /// Report end time.
    pub end_time: DateTime<Utc>,
    /// Total number of changes.
    pub total_changes: u64,
    /// Changes by user.
    pub changes_by_user: HashMap<String, u64>,
    /// Changes by action type.
    pub changes_by_action: HashMap<String, u64>,
    /// Timeline of changes.
    pub timeline: Vec<(DateTime<Utc>, u64)>,
}

/// Security incident report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    /// Report start time.
    pub start_time: DateTime<Utc>,
    /// Report end time.
    pub end_time: DateTime<Utc>,
    /// Total security incidents.
    pub total_incidents: u64,
    /// Critical incidents.
    pub critical_incidents: u64,
    /// Failed authentication attempts.
    pub failed_authentications: u64,
    /// Authorization denials.
    pub authorization_denials: u64,
    /// Incidents by type.
    pub incidents_by_type: HashMap<EventType, u64>,
    /// Top users with incidents.
    pub top_users: Vec<(String, u64)>,
    /// Suspicious IP addresses.
    pub suspicious_ips: Vec<String>,
}

/// Compliance summary report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceSummary {
    /// Report start time.
    pub start_time: DateTime<Utc>,
    /// Report end time.
    pub end_time: DateTime<Utc>,
    /// Total audit events.
    pub total_events: u64,
    /// Events by type.
    pub events_by_type: HashMap<EventType, u64>,
    /// Events by severity.
    pub events_by_severity: HashMap<Severity, u64>,
    /// Data access events.
    pub data_access_events: u64,
    /// Configuration changes.
    pub configuration_changes: u64,
    /// Administrative actions.
    pub admin_actions: u64,
    /// Compliance violations detected.
    pub violations: Vec<String>,
}

/// Report generator for compliance and analysis.
pub struct ReportGenerator;

impl ReportGenerator {
    /// Generate user access report.
    pub fn generate_access_report(
        user_id: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        events: &[AuditEvent],
    ) -> AccessReport {
        let user_events: Vec<_> = events.iter()
            .filter(|e| e.user_id.as_ref().map_or(false, |u| u == user_id))
            .collect();

        let total_accesses = user_events.len() as u64;
        let successful_accesses = user_events.iter()
            .filter(|e| e.result == EventResult::Success)
            .count() as u64;
        let failed_accesses = total_accesses - successful_accesses;

        let mut resources_accessed = Vec::new();
        let mut actions_performed = HashMap::new();
        let mut access_by_hour = HashMap::new();

        for event in user_events {
            if let Some(ref resource) = event.resource {
                if !resources_accessed.contains(resource) {
                    resources_accessed.push(resource.clone());
                }
            }
            if let Some(ref action) = event.action {
                *actions_performed.entry(action.clone()).or_insert(0) += 1;
            }
            let hour = event.timestamp.hour();
            *access_by_hour.entry(hour).or_insert(0) += 1;
        }

        AccessReport {
            user_id: user_id.to_string(),
            start_time: start,
            end_time: end,
            total_accesses,
            successful_accesses,
            failed_accesses,
            resources_accessed,
            actions_performed,
            access_by_hour,
        }
    }

    /// Generate resource change report.
    pub fn generate_change_report(
        resource: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        events: &[AuditEvent],
    ) -> ChangeReport {
        let resource_events: Vec<_> = events.iter()
            .filter(|e| e.resource.as_ref().map_or(false, |r| r == resource))
            .filter(|e| matches!(e.event_type, EventType::DataModification | EventType::ConfigurationChange))
            .collect();

        let total_changes = resource_events.len() as u64;

        let mut changes_by_user = HashMap::new();
        let mut changes_by_action = HashMap::new();

        for event in &resource_events {
            if let Some(ref user_id) = event.user_id {
                *changes_by_user.entry(user_id.clone()).or_insert(0) += 1;
            }
            if let Some(ref action) = event.action {
                *changes_by_action.entry(action.clone()).or_insert(0) += 1;
            }
        }

        let timeline = AuditAggregation::timeline(
            &resource_events.into_iter().cloned().collect::<Vec<_>>(),
            Duration::hours(1),
        );

        ChangeReport {
            resource: resource.to_string(),
            start_time: start,
            end_time: end,
            total_changes,
            changes_by_user,
            changes_by_action,
            timeline,
        }
    }

    /// Generate security incident report.
    pub fn generate_security_incident_report(
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        events: &[AuditEvent],
    ) -> SecurityReport {
        let security_events: Vec<_> = events.iter()
            .filter(|e| matches!(e.event_type, EventType::SecurityEvent) 
                || e.severity == Severity::Critical 
                || e.severity == Severity::Error)
            .collect();

        let total_incidents = security_events.len() as u64;
        let critical_incidents = security_events.iter()
            .filter(|e| e.severity == Severity::Critical)
            .count() as u64;

        let failed_authentications = events.iter()
            .filter(|e| e.event_type == EventType::Authentication && e.result == EventResult::Failure)
            .count() as u64;

        let authorization_denials = events.iter()
            .filter(|e| e.event_type == EventType::Authorization && e.result == EventResult::Denied)
            .count() as u64;

        let incidents_by_type = AuditAggregation::count_by_event_type(
            &security_events.into_iter().cloned().collect::<Vec<_>>()
        );

        let mut user_incidents = HashMap::new();
        for event in events {
            if event.severity == Severity::Critical || event.severity == Severity::Error {
                if let Some(ref user_id) = event.user_id {
                    *user_incidents.entry(user_id.clone()).or_insert(0) += 1;
                }
            }
        }

        let mut top_users: Vec<_> = user_incidents.into_iter().collect();
        top_users.sort_by(|a, b| b.1.cmp(&a.1));
        top_users.truncate(10);

        // Detect suspicious IPs (multiple failed authentications)
        let mut ip_failures = HashMap::new();
        for event in events {
            if event.event_type == EventType::Authentication && event.result == EventResult::Failure {
                if let Some(ip) = event.ip_address {
                    *ip_failures.entry(ip).or_insert(0) += 1;
                }
            }
        }
        let suspicious_ips: Vec<_> = ip_failures.into_iter()
            .filter(|(_, count)| *count >= 5)
            .map(|(ip, _)| ip.to_string())
            .collect();

        SecurityReport {
            start_time: start,
            end_time: end,
            total_incidents,
            critical_incidents,
            failed_authentications,
            authorization_denials,
            incidents_by_type,
            top_users,
            suspicious_ips,
        }
    }

    /// Generate compliance summary.
    pub fn generate_compliance_summary(
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        events: &[AuditEvent],
    ) -> ComplianceSummary {
        let total_events = events.len() as u64;
        let events_by_type = AuditAggregation::count_by_event_type(events);
        let events_by_severity = AuditAggregation::count_by_severity(events);

        let data_access_events = events.iter()
            .filter(|e| e.event_type == EventType::DataAccess)
            .count() as u64;

        let configuration_changes = events.iter()
            .filter(|e| e.event_type == EventType::ConfigurationChange)
            .count() as u64;

        let admin_actions = events.iter()
            .filter(|e| e.event_type == EventType::AdminAction)
            .count() as u64;

        let mut violations = Vec::new();
        
        // Check for potential violations
        if events.iter().any(|e| e.signature.is_none()) {
            violations.push("Some events are not cryptographically signed".to_string());
        }

        ComplianceSummary {
            start_time: start,
            end_time: end,
            total_events,
            events_by_type,
            events_by_severity,
            data_access_events,
            configuration_changes,
            admin_actions,
            violations,
        }
    }
}

/// Anomaly detection for audit logs.
pub struct AnomalyDetector;

impl AnomalyDetector {
    /// Detect unusual access patterns.
    pub fn detect_unusual_access_patterns(events: &[AuditEvent]) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();

        // Detect users with unusually high access rates
        let access_by_user = AuditAggregation::count_by_user(events);
        let avg_access = if access_by_user.is_empty() {
            0.0
        } else {
            access_by_user.values().sum::<u64>() as f64 / access_by_user.len() as f64
        };

        for (user_id, count) in access_by_user {
            if count as f64 > avg_access * 3.0 && count > 100 {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::UnusualAccessVolume,
                    description: format!("User {} has {} accesses (avg: {:.0})", user_id, count, avg_access),
                    severity: Severity::Warning,
                    user_id: Some(user_id),
                    timestamp: Utc::now(),
                });
            }
        }

        anomalies
    }

    /// Detect failed authentication spikes.
    pub fn detect_failed_authentication_spikes(events: &[AuditEvent]) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();

        let failed_auth_events: Vec<_> = events.iter()
            .filter(|e| e.event_type == EventType::Authentication && e.result == EventResult::Failure)
            .collect();

        // Group by hour
        let mut failures_by_hour = HashMap::new();
        for event in &failed_auth_events {
            let hour = event.timestamp.format("%Y-%m-%d %H:00").to_string();
            *failures_by_hour.entry(hour).or_insert(0) += 1;
        }

        // Detect spikes (more than 10 failures per hour)
        for (hour, count) in failures_by_hour {
            if count > 10 {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::FailedAuthenticationSpike,
                    description: format!("Detected {} failed authentication attempts in hour {}", count, hour),
                    severity: Severity::Error,
                    user_id: None,
                    timestamp: Utc::now(),
                });
            }
        }

        anomalies
    }

    /// Detect access from unusual locations.
    pub fn detect_unusual_locations(events: &[AuditEvent]) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();

        // Track IPs per user
        let mut user_ips: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for event in events {
            if let (Some(ref user_id), Some(ip)) = (&event.user_id, event.ip_address) {
                user_ips.entry(user_id.clone()).or_insert_with(Vec::new).push(ip);
            }
        }

        // Detect users accessing from multiple IPs
        for (user_id, ips) in user_ips {
            let unique_ips: std::collections::HashSet<_> = ips.into_iter().collect();
            if unique_ips.len() > 5 {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::UnusualLocation,
                    description: format!("User {} accessed from {} different IP addresses", user_id, unique_ips.len()),
                    severity: Severity::Warning,
                    user_id: Some(user_id),
                    timestamp: Utc::now(),
                });
            }
        }

        anomalies
    }

    /// Detect unusual data access volumes.
    pub fn detect_unusual_data_access(events: &[AuditEvent]) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();

        let data_access_events: Vec<_> = events.iter()
            .filter(|e| e.event_type == EventType::DataAccess)
            .collect();

        let access_by_user = AuditAggregation::count_by_user(&data_access_events.into_iter().cloned().collect::<Vec<_>>());
        let avg_access = if access_by_user.is_empty() {
            0.0
        } else {
            access_by_user.values().sum::<u64>() as f64 / access_by_user.len() as f64
        };

        for (user_id, count) in access_by_user {
            if count as f64 > avg_access * 5.0 && count > 50 {
                anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::UnusualDataAccessVolume,
                    description: format!("User {} accessed data {} times (avg: {:.0})", user_id, count, avg_access),
                    severity: Severity::Error,
                    user_id: Some(user_id),
                    timestamp: Utc::now(),
                });
            }
        }

        anomalies
    }

    /// Run all anomaly detection checks.
    pub fn detect_all_anomalies(events: &[AuditEvent]) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();
        anomalies.extend(Self::detect_unusual_access_patterns(events));
        anomalies.extend(Self::detect_failed_authentication_spikes(events));
        anomalies.extend(Self::detect_unusual_locations(events));
        anomalies.extend(Self::detect_unusual_data_access(events));
        anomalies
    }
}

/// Detected anomaly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    /// Type of anomaly.
    pub anomaly_type: AnomalyType,
    /// Description of the anomaly.
    pub description: String,
    /// Severity of the anomaly.
    pub severity: Severity,
    /// User ID associated with anomaly (if applicable).
    pub user_id: Option<String>,
    /// Timestamp when anomaly was detected.
    pub timestamp: DateTime<Utc>,
}

/// Type of anomaly detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnomalyType {
    /// Unusual access volume.
    UnusualAccessVolume,
    /// Failed authentication spike.
    FailedAuthenticationSpike,
    /// Access from unusual location.
    UnusualLocation,
    /// Unusual data access volume.
    UnusualDataAccessVolume,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_event(
        user_id: &str,
        event_type: EventType,
        severity: Severity,
        result: EventResult,
    ) -> AuditEvent {
        AuditEvent {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            event_type,
            severity,
            user_id: Some(user_id.to_string()),
            session_id: None,
            ip_address: None,
            user_agent: None,
            resource: Some("test_resource".to_string()),
            action: Some("test_action".to_string()),
            result,
            error_message: None,
            details: HashMap::new(),
            signature: None,
            previous_event_hash: None,
        }
    }

    #[test]
    fn test_query_builder() {
        let query = AuditQuery::builder()
            .user_id("user123".to_string())
            .event_type(EventType::Authentication)
            .severity(Severity::Critical)
            .limit(100)
            .offset(10)
            .order_by(OrderBy::TimestampDesc)
            .build();

        assert_eq!(query.user_ids, Some(vec!["user123".to_string()]));
        assert_eq!(query.event_types, Some(vec![EventType::Authentication]));
        assert_eq!(query.severities, Some(vec![Severity::Critical]));
        assert_eq!(query.limit, Some(100));
        assert_eq!(query.offset, Some(10));
        assert_eq!(query.order_by, OrderBy::TimestampDesc);
    }

    #[test]
    fn test_query_matches() {
        let query = AuditQuery::builder()
            .user_id("user123".to_string())
            .event_type(EventType::Authentication)
            .build();

        let matching_event = create_test_event(
            "user123",
            EventType::Authentication,
            Severity::Info,
            EventResult::Success,
        );

        let non_matching_event = create_test_event(
            "user456",
            EventType::Authentication,
            Severity::Info,
            EventResult::Success,
        );

        assert!(query.matches(&matching_event));
        assert!(!query.matches(&non_matching_event));
    }

    #[test]
    fn test_aggregation_count_by_user() {
        let events = vec![
            create_test_event("user1", EventType::Authentication, Severity::Info, EventResult::Success),
            create_test_event("user1", EventType::DataAccess, Severity::Info, EventResult::Success),
            create_test_event("user2", EventType::Authentication, Severity::Info, EventResult::Success),
        ];

        let counts = AuditAggregation::count_by_user(&events);
        assert_eq!(counts.get("user1"), Some(&2));
        assert_eq!(counts.get("user2"), Some(&1));
    }

    #[test]
    fn test_aggregation_count_by_event_type() {
        let events = vec![
            create_test_event("user1", EventType::Authentication, Severity::Info, EventResult::Success),
            create_test_event("user1", EventType::Authentication, Severity::Info, EventResult::Success),
            create_test_event("user2", EventType::DataAccess, Severity::Info, EventResult::Success),
        ];

        let counts = AuditAggregation::count_by_event_type(&events);
        assert_eq!(counts.get(&EventType::Authentication), Some(&2));
        assert_eq!(counts.get(&EventType::DataAccess), Some(&1));
    }

    #[test]
    fn test_pagination_and_sort() {
        let mut events = vec![
            create_test_event("user1", EventType::Authentication, Severity::Info, EventResult::Success),
            create_test_event("user2", EventType::Authentication, Severity::Critical, EventResult::Success),
            create_test_event("user3", EventType::Authentication, Severity::Warning, EventResult::Success),
        ];

        // Add small delays to ensure different timestamps
        std::thread::sleep(std::time::Duration::from_millis(10));
        events[1].timestamp = Utc::now();
        std::thread::sleep(std::time::Duration::from_millis(10));
        events[2].timestamp = Utc::now();

        let query = AuditQuery::builder()
            .limit(2)
            .order_by(OrderBy::SeverityDesc)
            .build();

        let result = query.apply_pagination_and_sort(events);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].severity, Severity::Critical);
    }

    #[test]
    fn test_anomaly_detection_failed_auth_spike() {
        let mut events = Vec::new();
        for _ in 0..15 {
            events.push(create_test_event(
                "user1",
                EventType::Authentication,
                Severity::Warning,
                EventResult::Failure,
            ));
        }

        let anomalies = AnomalyDetector::detect_failed_authentication_spikes(&events);
        assert!(!anomalies.is_empty());
        assert_eq!(anomalies[0].anomaly_type, AnomalyType::FailedAuthenticationSpike);
    }

    #[test]
    fn test_report_generation() {
        let events = vec![
            create_test_event("user1", EventType::DataAccess, Severity::Info, EventResult::Success),
            create_test_event("user1", EventType::DataAccess, Severity::Info, EventResult::Success),
            create_test_event("user1", EventType::DataAccess, Severity::Info, EventResult::Failure),
        ];

        let report = ReportGenerator::generate_access_report(
            "user1",
            Utc::now() - Duration::days(1),
            Utc::now(),
            &events,
        );

        assert_eq!(report.total_accesses, 3);
        assert_eq!(report.successful_accesses, 2);
        assert_eq!(report.failed_accesses, 1);
    }
}