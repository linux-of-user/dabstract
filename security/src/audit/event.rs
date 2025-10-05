//! Audit event definitions and builders.
//!
//! This module provides comprehensive audit event structures for logging security-relevant
//! events, compliance tracking, and forensic analysis. Events support cryptographic signing,
//! chaining for tamper detection, and flexible serialization formats.
//!
//! # Examples
//!
//! ```
//! use dabstract_security::audit::event::{AuditEvent, EventType, Severity, EventResult};
//!
//! // Create a simple audit event
//! let event = AuditEvent::new(EventType::Authentication)
//!     .with_user("user123".to_string())
//!     .with_result(EventResult::Success);
//!
//! // Use predefined builders for common events
//! let auth_event = AuditEvent::authentication_success("user123");
//! let access_event = AuditEvent::data_access("user123", "users_table", "SELECT");
//! ```

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use uuid::Uuid;

/// Comprehensive audit event structure.
///
/// Captures all relevant information about security events, data access, configuration changes,
/// and compliance-related activities. Supports cryptographic signing and event chaining for
/// tamper-proof audit trails.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unique event identifier (UUID v4)
    pub id: String,

    /// Event timestamp (UTC, nanosecond precision)
    pub timestamp: DateTime<Utc>,

    /// Type of event
    pub event_type: EventType,

    /// Event severity level
    pub severity: Severity,

    /// User who triggered the event (if applicable)
    pub user_id: Option<String>,

    /// Session identifier (if applicable)
    pub session_id: Option<String>,

    /// Client IP address (if applicable)
    pub ip_address: Option<IpAddr>,

    /// Client user agent (if applicable)
    pub user_agent: Option<String>,

    /// Resource accessed or modified (if applicable)
    pub resource: Option<String>,

    /// Action performed (if applicable)
    pub action: Option<String>,

    /// Event result (success/failure/denied/error)
    pub result: EventResult,

    /// Error message if the event failed
    pub error_message: Option<String>,

    /// Additional event details (flexible key-value pairs)
    pub details: HashMap<String, serde_json::Value>,

    /// Cryptographic signature for tamper-proofing (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<Vec<u8>>,

    /// Hash of the previous event in the chain (for tamper detection)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_event_hash: Option<Vec<u8>>,
}

impl AuditEvent {
    /// Create a new audit event with generated ID and current timestamp.
    ///
    /// # Arguments
    ///
    /// * `event_type` - The type of event being logged
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::audit::event::{AuditEvent, EventType};
    ///
    /// let event = AuditEvent::new(EventType::Authentication);
    /// ```
    pub fn new(event_type: EventType) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            event_type,
            severity: Severity::Info,
            user_id: None,
            session_id: None,
            ip_address: None,
            user_agent: None,
            resource: None,
            action: None,
            result: EventResult::Success,
            error_message: None,
            details: HashMap::new(),
            signature: None,
            previous_event_hash: None,
        }
    }

    /// Set the user ID (builder pattern).
    pub fn with_user(mut self, user_id: String) -> Self {
        self.user_id = Some(user_id);
        self
    }

    /// Set the session ID (builder pattern).
    pub fn with_session(mut self, session_id: String) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Set the IP address (builder pattern).
    pub fn with_ip_address(mut self, ip_address: IpAddr) -> Self {
        self.ip_address = Some(ip_address);
        self
    }

    /// Set the user agent (builder pattern).
    pub fn with_user_agent(mut self, user_agent: String) -> Self {
        self.user_agent = Some(user_agent);
        self
    }

    /// Set the resource (builder pattern).
    pub fn with_resource(mut self, resource: String) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Set the action (builder pattern).
    pub fn with_action(mut self, action: String) -> Self {
        self.action = Some(action);
        self
    }

    /// Set the event result (builder pattern).
    pub fn with_result(mut self, result: EventResult) -> Self {
        self.result = result;
        self
    }

    /// Set the severity level (builder pattern).
    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// Set the error message (builder pattern).
    pub fn with_error(mut self, error_message: String) -> Self {
        self.error_message = Some(error_message);
        self
    }

    /// Add a detail entry (builder pattern).
    ///
    /// # Arguments
    ///
    /// * `key` - Detail key
    /// * `value` - Detail value (any JSON-serializable value)
    pub fn with_detail(mut self, key: String, value: serde_json::Value) -> Self {
        self.details.insert(key, value);
        self
    }

    /// Add multiple details at once (builder pattern).
    pub fn with_details(mut self, details: HashMap<String, serde_json::Value>) -> Self {
        self.details.extend(details);
        self
    }

    /// Calculate the hash of this event for integrity verification.
    ///
    /// The hash is computed over the canonical representation of the event,
    /// excluding the signature and previous_event_hash fields to avoid circular dependencies.
    ///
    /// # Returns
    ///
    /// SHA-256 hash of the event as a byte vector
    pub fn hash(&self) -> Vec<u8> {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();

        // Hash event fields in a deterministic order
        hasher.update(self.id.as_bytes());
        hasher.update(self.timestamp.to_rfc3339().as_bytes());
        hasher.update(format!("{:?}", self.event_type).as_bytes());
        hasher.update(format!("{:?}", self.severity).as_bytes());

        if let Some(ref user_id) = self.user_id {
            hasher.update(user_id.as_bytes());
        }
        if let Some(ref session_id) = self.session_id {
            hasher.update(session_id.as_bytes());
        }
        if let Some(ref ip) = self.ip_address {
            hasher.update(ip.to_string().as_bytes());
        }
        if let Some(ref ua) = self.user_agent {
            hasher.update(ua.as_bytes());
        }
        if let Some(ref resource) = self.resource {
            hasher.update(resource.as_bytes());
        }
        if let Some(ref action) = self.action {
            hasher.update(action.as_bytes());
        }

        hasher.update(format!("{:?}", self.result).as_bytes());

        if let Some(ref error) = self.error_message {
            hasher.update(error.as_bytes());
        }

        // Hash details in sorted order for determinism
        let mut sorted_keys: Vec<_> = self.details.keys().collect();
        sorted_keys.sort();
        for key in sorted_keys {
            hasher.update(key.as_bytes());
            if let Ok(json_str) = serde_json::to_string(&self.details[key]) {
                hasher.update(json_str.as_bytes());
            }
        }

        hasher.finalize().to_vec()
    }

    /// Sanitize sensitive data from the event.
    ///
    /// Removes or masks sensitive information such as passwords, tokens, and PII
    /// to prevent accidental exposure in logs.
    pub fn sanitize(&mut self) {
        // List of sensitive keys to remove
        const SENSITIVE_KEYS: &[&str] = &[
            "password",
            "token",
            "secret",
            "api_key",
            "private_key",
            "credit_card",
            "ssn",
            "authorization",
        ];

        // Remove sensitive details
        self.details.retain(|key, _| {
            !SENSITIVE_KEYS
                .iter()
                .any(|sensitive| key.to_lowercase().contains(sensitive))
        });

        // Mask error messages that might contain sensitive data
        if let Some(ref mut error) = self.error_message {
            for sensitive in SENSITIVE_KEYS {
                if error.to_lowercase().contains(sensitive) {
                    *error = "[REDACTED - Contains sensitive information]".to_string();
                    break;
                }
            }
        }
    }

    /// Serialize the event to JSON format.
    ///
    /// # Returns
    ///
    /// JSON string representation of the event
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize the event to pretty-printed JSON format.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize an event from JSON format.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    // Predefined event builders for common scenarios

    /// Create an authentication success event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - ID of the user who authenticated successfully
    pub fn authentication_success(user_id: &str) -> Self {
        Self::new(EventType::Authentication)
            .with_user(user_id.to_string())
            .with_action("login".to_string())
            .with_result(EventResult::Success)
            .with_severity(Severity::Info)
    }

    /// Create an authentication failure event.
    ///
    /// # Arguments
    ///
    /// * `username` - Username that failed authentication (not user_id to avoid enumeration)
    /// * `reason` - Reason for failure (generic to prevent information leakage)
    pub fn authentication_failure(username: &str, reason: &str) -> Self {
        Self::new(EventType::Authentication)
            .with_action("login".to_string())
            .with_result(EventResult::Failure)
            .with_severity(Severity::Warning)
            .with_error(reason.to_string())
            .with_detail("username".to_string(), serde_json::json!(username))
    }

    /// Create an authorization denied event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - ID of the user who was denied access
    /// * `resource` - Resource that was accessed
    /// * `action` - Action that was attempted
    pub fn authorization_denied(user_id: &str, resource: &str, action: &str) -> Self {
        Self::new(EventType::Authorization)
            .with_user(user_id.to_string())
            .with_resource(resource.to_string())
            .with_action(action.to_string())
            .with_result(EventResult::Denied)
            .with_severity(Severity::Warning)
    }

    /// Create a data access event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - ID of the user accessing data
    /// * `resource` - Resource being accessed
    /// * `operation` - Operation performed (e.g., "SELECT", "READ")
    pub fn data_access(user_id: &str, resource: &str, operation: &str) -> Self {
        Self::new(EventType::DataAccess)
            .with_user(user_id.to_string())
            .with_resource(resource.to_string())
            .with_action(operation.to_string())
            .with_result(EventResult::Success)
            .with_severity(Severity::Info)
    }

    /// Create a data modification event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - ID of the user modifying data
    /// * `resource` - Resource being modified
    /// * `operation` - Operation performed (e.g., "INSERT", "UPDATE", "DELETE")
    pub fn data_modification(user_id: &str, resource: &str, operation: &str) -> Self {
        Self::new(EventType::DataModification)
            .with_user(user_id.to_string())
            .with_resource(resource.to_string())
            .with_action(operation.to_string())
            .with_result(EventResult::Success)
            .with_severity(Severity::Info)
    }

    /// Create a configuration change event.
    ///
    /// # Arguments
    ///
    /// * `user_id` - ID of the user making the change
    /// * `setting` - Configuration setting that was changed
    /// * `old_value` - Previous value
    /// * `new_value` - New value
    pub fn configuration_change(
        user_id: &str,
        setting: &str,
        old_value: &str,
        new_value: &str,
    ) -> Self {
        Self::new(EventType::ConfigurationChange)
            .with_user(user_id.to_string())
            .with_resource(setting.to_string())
            .with_action("update".to_string())
            .with_result(EventResult::Success)
            .with_severity(Severity::Warning)
            .with_detail("old_value".to_string(), serde_json::json!(old_value))
            .with_detail("new_value".to_string(), serde_json::json!(new_value))
    }

    /// Create a security event.
    ///
    /// # Arguments
    ///
    /// * `description` - Description of the security event
    /// * `severity` - Severity level of the event
    pub fn security_event(description: &str, severity: Severity) -> Self {
        Self::new(EventType::SecurityEvent)
            .with_severity(severity)
            .with_detail("description".to_string(), serde_json::json!(description))
    }
}

/// Type of audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventType {
    /// Authentication attempts (login, logout, token generation)
    Authentication,

    /// Authorization checks (permission checks, access control)
    Authorization,

    /// Data read operations
    DataAccess,

    /// Data write operations (insert, update, delete)
    DataModification,

    /// Configuration changes
    ConfigurationChange,

    /// Security-related events (intrusion attempts, anomalies)
    SecurityEvent,

    /// Administrative actions
    AdminAction,

    /// System-level events
    SystemEvent,

    /// Compliance-related events
    ComplianceEvent,

    /// Custom event type
    Custom(CustomEventType),
}

/// Custom event type wrapper for string-based event types.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CustomEventType(pub String);

/// Event severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    /// Informational events (normal operations)
    Info,

    /// Warning events (potential issues)
    Warning,

    /// Error events (operation failures)
    Error,

    /// Critical security events (security breaches, system compromise)
    Critical,
}

/// Event result status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventResult {
    /// Operation succeeded
    Success,

    /// Operation failed
    Failure,

    /// Access denied (authorization failure)
    Denied,

    /// Error occurred during operation
    Error,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_event_creation() {
        let event = AuditEvent::new(EventType::Authentication);

        assert!(!event.id.is_empty());
        assert_eq!(event.event_type, EventType::Authentication);
        assert_eq!(event.severity, Severity::Info);
        assert_eq!(event.result, EventResult::Success);
        assert!(event.user_id.is_none());
    }

    #[test]
    fn test_event_builder_pattern() {
        let event = AuditEvent::new(EventType::DataAccess)
            .with_user("user123".to_string())
            .with_resource("users_table".to_string())
            .with_action("SELECT".to_string())
            .with_result(EventResult::Success)
            .with_severity(Severity::Info);

        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.resource, Some("users_table".to_string()));
        assert_eq!(event.action, Some("SELECT".to_string()));
        assert_eq!(event.result, EventResult::Success);
        assert_eq!(event.severity, Severity::Info);
    }

    #[test]
    fn test_event_with_details() {
        let event = AuditEvent::new(EventType::Authentication)
            .with_detail("method".to_string(), serde_json::json!("password"))
            .with_detail("mfa_enabled".to_string(), serde_json::json!(true));

        assert_eq!(event.details.len(), 2);
        assert_eq!(event.details["method"], serde_json::json!("password"));
        assert_eq!(event.details["mfa_enabled"], serde_json::json!(true));
    }

    #[test]
    fn test_event_hash() {
        let event1 = AuditEvent::new(EventType::Authentication)
            .with_user("user123".to_string());

        let event2 = AuditEvent::new(EventType::Authentication)
            .with_user("user123".to_string());

        // Different events (different IDs and timestamps) should have different hashes
        assert_ne!(event1.hash(), event2.hash());

        // Same event should produce same hash
        let hash1 = event1.hash();
        let hash2 = event1.hash();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_authentication_success_builder() {
        let event = AuditEvent::authentication_success("user123");

        assert_eq!(event.event_type, EventType::Authentication);
        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.action, Some("login".to_string()));
        assert_eq!(event.result, EventResult::Success);
        assert_eq!(event.severity, Severity::Info);
    }

    #[test]
    fn test_authentication_failure_builder() {
        let event = AuditEvent::authentication_failure("user123", "Invalid credentials");

        assert_eq!(event.event_type, EventType::Authentication);
        assert_eq!(event.action, Some("login".to_string()));
        assert_eq!(event.result, EventResult::Failure);
        assert_eq!(event.severity, Severity::Warning);
        assert_eq!(
            event.error_message,
            Some("Invalid credentials".to_string())
        );
    }

    #[test]
    fn test_authorization_denied_builder() {
        let event = AuditEvent::authorization_denied("user123", "admin_panel", "access");

        assert_eq!(event.event_type, EventType::Authorization);
        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.resource, Some("admin_panel".to_string()));
        assert_eq!(event.action, Some("access".to_string()));
        assert_eq!(event.result, EventResult::Denied);
        assert_eq!(event.severity, Severity::Warning);
    }

    #[test]
    fn test_data_access_builder() {
        let event = AuditEvent::data_access("user123", "users_table", "SELECT");

        assert_eq!(event.event_type, EventType::DataAccess);
        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.resource, Some("users_table".to_string()));
        assert_eq!(event.action, Some("SELECT".to_string()));
        assert_eq!(event.result, EventResult::Success);
    }

    #[test]
    fn test_data_modification_builder() {
        let event = AuditEvent::data_modification("user123", "users_table", "UPDATE");

        assert_eq!(event.event_type, EventType::DataModification);
        assert_eq!(event.user_id, Some("user123".to_string()));
        assert_eq!(event.resource, Some("users_table".to_string()));
        assert_eq!(event.action, Some("UPDATE".to_string()));
    }

    #[test]
    fn test_configuration_change_builder() {
        let event =
            AuditEvent::configuration_change("admin", "max_connections", "100", "200");

        assert_eq!(event.event_type, EventType::ConfigurationChange);
        assert_eq!(event.user_id, Some("admin".to_string()));
        assert_eq!(event.resource, Some("max_connections".to_string()));
        assert_eq!(event.details["old_value"], serde_json::json!("100"));
        assert_eq!(event.details["new_value"], serde_json::json!("200"));
    }

    #[test]
    fn test_event_serialization_json() {
        let event = AuditEvent::new(EventType::Authentication)
            .with_user("user123".to_string())
            .with_result(EventResult::Success);

        let json = event.to_json().unwrap();
        assert!(json.contains("user123"));
        assert!(json.contains("Authentication"));

        let deserialized = AuditEvent::from_json(&json).unwrap();
        assert_eq!(deserialized.user_id, event.user_id);
        assert_eq!(deserialized.event_type, event.event_type);
    }

    #[test]
    fn test_event_sanitization() {
        let mut event = AuditEvent::new(EventType::Authentication)
            .with_detail("password".to_string(), serde_json::json!("secret123"))
            .with_detail("username".to_string(), serde_json::json!("user123"))
            .with_detail("token".to_string(), serde_json::json!("abc123"))
            .with_error("Invalid password provided".to_string());

        event.sanitize();

        // Sensitive keys should be removed
        assert!(!event.details.contains_key("password"));
        assert!(!event.details.contains_key("token"));

        // Non-sensitive keys should remain
        assert!(event.details.contains_key("username"));

        // Error message with sensitive keyword should be redacted
        assert_eq!(
            event.error_message,
            Some("[REDACTED - Contains sensitive information]".to_string())
        );
    }

    #[test]
    fn test_event_with_ip_and_user_agent() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let event = AuditEvent::new(EventType::Authentication)
            .with_ip_address(ip)
            .with_user_agent("Mozilla/5.0".to_string());

        assert_eq!(event.ip_address, Some(ip));
        assert_eq!(event.user_agent, Some("Mozilla/5.0".to_string()));
    }

    #[test]
    fn test_severity_ordering() {
        assert!(Severity::Info < Severity::Warning);
        assert!(Severity::Warning < Severity::Error);
        assert!(Severity::Error < Severity::Critical);
    }

    #[test]
    fn test_event_hash_determinism() {
        let event = AuditEvent::new(EventType::DataAccess)
            .with_user("user123".to_string())
            .with_resource("table1".to_string());

        // Multiple calls to hash should produce the same result
        let hash1 = event.hash();
        let hash2 = event.hash();
        let hash3 = event.hash();

        assert_eq!(hash1, hash2);
        assert_eq!(hash2, hash3);
    }

    #[test]
    fn test_event_hash_excludes_signature() {
        let mut event1 = AuditEvent::new(EventType::Authentication)
            .with_user("user123".to_string());

        let hash1 = event1.hash();

        // Adding a signature should not change the hash
        event1.signature = Some(vec![1, 2, 3, 4]);
        let hash2 = event1.hash();

        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_security_event_builder() {
        let event = AuditEvent::security_event("Suspicious login pattern detected", Severity::Critical);

        assert_eq!(event.event_type, EventType::SecurityEvent);
        assert_eq!(event.severity, Severity::Critical);
        assert!(event.details.contains_key("description"));
    }
}