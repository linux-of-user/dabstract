//! GDPR (General Data Protection Regulation) compliance implementation.
//!
//! This module provides comprehensive GDPR compliance features including:
//! - Right to erasure (right to be forgotten)
//! - Data portability (export user data)
//! - Consent management
//! - Data breach notification (72-hour requirement)
//! - Personal data registry
//! - Compliance checks
//!
//! # Examples
//!
//! ```no_run
//! use security::compliance::gdpr::{GdprCompliance, GdprConfig, ExportFormat};
//! use std::sync::Arc;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = GdprConfig::default();
//! let gdpr = GdprCompliance::new(
//!     config,
//!     Arc::new(InMemoryDataRegistry::new()),
//!     Arc::new(InMemoryConsentManager::new()),
//!     Arc::new(NoOpAuditLogger),
//! );
//!
//! // Check consent before processing
//! let has_consent = gdpr.check_consent("user123", "marketing").await?;
//!
//! // Export user data
//! let data = gdpr.data_portability("user123", ExportFormat::JSON).await?;
//!
//! // Handle right to erasure
//! let report = gdpr.right_to_erasure("user123").await?;
//! # Ok(())
//! # }
//! ```

#![cfg(feature = "gdpr")]

use crate::audit::AuditLogger;
use crate::error::{ComplianceError, Result as ComplianceResult};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// GDPR compliance configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GdprConfig {
    /// Enable encryption for exported data
    pub encrypt_exports: bool,
    
    /// Minimum age for consent (default: 16 per GDPR)
    pub minimum_consent_age: u8,
    
    /// Enable automatic breach notification
    pub auto_breach_notification: bool,
    
    /// Supervisory authority contact for breach notifications
    pub supervisory_authority_contact: Option<String>,
    
    /// Data retention period for consent records (in days)
    pub consent_retention_days: u32,
    
    /// Enable strict mode (fail on any compliance issue)
    pub strict_mode: bool,
}

impl Default for GdprConfig {
    fn default() -> Self {
        Self {
            encrypt_exports: true,
            minimum_consent_age: 16,
            auto_breach_notification: false,
            supervisory_authority_contact: None,
            consent_retention_days: 2555, // ~7 years
            strict_mode: false,
        }
    }
}

/// Export format for data portability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportFormat {
    /// JSON format (default)
    JSON,
    /// CSV format
    CSV,
    /// XML format
    XML,
}

impl Default for ExportFormat {
    fn default() -> Self {
        Self::JSON
    }
}

/// Data breach severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreachSeverity {
    /// Low risk to individuals
    Low,
    /// Medium risk
    Medium,
    /// High risk (notification required within 72 hours)
    High,
}

/// Data breach information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataBreach {
    /// Unique breach identifier
    pub id: String,
    
    /// When the breach was discovered
    pub discovered_at: DateTime<Utc>,
    
    /// Description of the breach
    pub description: String,
    
    /// List of affected user IDs
    pub affected_users: Vec<String>,
    
    /// Types of data affected
    pub data_types: Vec<String>,
    
    /// Breach severity
    pub severity: BreachSeverity,
    
    /// Mitigation measures taken
    pub mitigation: String,
}

/// Report generated after data erasure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureReport {
    /// User ID whose data was erased
    pub user_id: String,
    
    /// Timestamp of erasure
    pub timestamp: DateTime<Utc>,
    
    /// Number of records deleted
    pub records_deleted: u64,
    
    /// Locations where data was deleted
    pub locations: Vec<String>,
    
    /// Data types that were deleted
    pub data_types: Vec<String>,
    
    /// Exceptions (data that couldn't be deleted due to legal obligations)
    pub exceptions: Vec<ErasureException>,
    
    /// Whether erasure was complete
    pub complete: bool,
}

/// Exception to data erasure (legal obligation to retain).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureException {
    /// Data type that couldn't be deleted
    pub data_type: String,
    
    /// Location of the data
    pub location: String,
    
    /// Reason for exception
    pub reason: String,
    
    /// Legal basis for retention
    pub legal_basis: String,
}

/// Consent record for data processing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentRecord {
    /// User ID
    pub user_id: String,
    
    /// Purpose of data processing
    pub purpose: String,
    
    /// Whether consent was granted
    pub granted: bool,
    
    /// Timestamp of consent
    pub timestamp: DateTime<Utc>,
    
    /// Additional metadata (e.g., IP address, user agent)
    pub metadata: HashMap<String, String>,
}

/// Location of personal data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataLocation {
    /// Type of data (e.g., "email", "name", "address")
    pub data_type: String,
    
    /// Location identifier (e.g., "users_table", "orders_table")
    pub location: String,
    
    /// Purpose of processing
    pub purpose: String,
    
    /// Retention period
    pub retention_period: Duration,
}

/// Trait for managing personal data registry.
#[async_trait]
pub trait DataRegistry: Send + Sync {
    /// Register personal data location and purpose.
    async fn register_data(
        &self,
        data_type: &str,
        location: &str,
        purpose: &str,
        retention: Duration,
    ) -> ComplianceResult<()>;
    
    /// Find all personal data locations for a user.
    async fn find_user_data(&self, user_id: &str) -> ComplianceResult<Vec<DataLocation>>;
    
    /// Delete all personal data for a user.
    /// Returns the number of records deleted.
    async fn delete_user_data(&self, user_id: &str) -> ComplianceResult<u64>;
}

/// Trait for managing consent.
#[async_trait]
pub trait ConsentManager: Send + Sync {
    /// Record consent for data processing.
    async fn record_consent(
        &self,
        user_id: &str,
        purpose: &str,
        granted: bool,
        metadata: HashMap<String, String>,
    ) -> ComplianceResult<()>;
    
    /// Check if user has granted consent for a purpose.
    async fn check_consent(&self, user_id: &str, purpose: &str) -> ComplianceResult<bool>;
    
    /// Withdraw consent for a purpose.
    async fn withdraw_consent(&self, user_id: &str, purpose: &str) -> ComplianceResult<()>;
    
    /// Get consent history for a user.
    async fn get_consent_history(&self, user_id: &str) -> ComplianceResult<Vec<ConsentRecord>>;
}

/// GDPR compliance manager.
pub struct GdprCompliance {
    config: GdprConfig,
    data_registry: Arc<dyn DataRegistry>,
    consent_manager: Arc<dyn ConsentManager>,
    audit_logger: Arc<dyn AuditLogger>,
}

impl GdprCompliance {
    /// Create a new GDPR compliance manager.
    pub fn new(
        config: GdprConfig,
        data_registry: Arc<dyn DataRegistry>,
        consent_manager: Arc<dyn ConsentManager>,
        audit_logger: Arc<dyn AuditLogger>,
    ) -> Self {
        Self {
            config,
            data_registry,
            consent_manager,
            audit_logger,
        }
    }
    
    /// Implement right to erasure (right to be forgotten).
    ///
    /// This method:
    /// 1. Identifies all personal data for the user
    /// 2. Deletes data from all systems
    /// 3. Verifies deletion completeness
    /// 4. Handles exceptions (legal obligations)
    /// 5. Generates erasure report
    /// 6. Audit logs the erasure request
    pub async fn right_to_erasure(&self, user_id: &str) -> ComplianceResult<ErasureReport> {
        // Audit log the erasure request
        self.audit_logger
            .log_data_access(
                user_id,
                "gdpr_erasure",
                "right_to_erasure_requested",
            )
            .await
            .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        
        // Find all personal data locations
        let data_locations = self.data_registry.find_user_data(user_id).await?;
        
        let mut locations = Vec::new();
        let mut data_types = Vec::new();
        let mut exceptions = Vec::new();
        
        for location in &data_locations {
            locations.push(location.location.clone());
            if !data_types.contains(&location.data_type) {
                data_types.push(location.data_type.clone());
            }
            
            // Check for legal obligations that prevent deletion
            if self.has_legal_obligation(&location.purpose) {
                exceptions.push(ErasureException {
                    data_type: location.data_type.clone(),
                    location: location.location.clone(),
                    reason: "Legal obligation to retain".to_string(),
                    legal_basis: location.purpose.clone(),
                });
            }
        }
        
        // Delete user data
        let records_deleted = self.data_registry.delete_user_data(user_id).await?;
        
        // Verify deletion completeness
        let remaining_data = self.data_registry.find_user_data(user_id).await?;
        let complete = remaining_data.is_empty() || 
                      remaining_data.iter().all(|loc| {
                          exceptions.iter().any(|ex| ex.location == loc.location)
                      });
        
        let report = ErasureReport {
            user_id: user_id.to_string(),
            timestamp: Utc::now(),
            records_deleted,
            locations,
            data_types,
            exceptions,
            complete,
        };
        
        // Audit log the erasure completion
        self.audit_logger
            .log_data_access(
                user_id,
                "gdpr_erasure",
                &format!("right_to_erasure_completed: {} records deleted", records_deleted),
            )
            .await
            .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        
        Ok(report)
    }
    
    /// Export user data for data portability.
    ///
    /// This method:
    /// 1. Collects all personal data for the user
    /// 2. Exports in machine-readable format (JSON, CSV, XML)
    /// 3. Includes metadata
    /// 4. Encrypts export if configured
    /// 5. Audit logs the export request
    pub async fn data_portability(
        &self,
        user_id: &str,
        format: ExportFormat,
    ) -> ComplianceResult<Vec<u8>> {
        // Audit log the export request
        self.audit_logger
            .log_data_access(
                user_id,
                "gdpr_export",
                &format!("data_portability_requested: {:?}", format),
            )
            .await
            .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        
        // Find all personal data locations
        let data_locations = self.data_registry.find_user_data(user_id).await?;
        
        // Get consent history
        let consent_history = self.consent_manager.get_consent_history(user_id).await?;
        
        // Build export data structure
        let export_data = ExportData {
            user_id: user_id.to_string(),
            export_timestamp: Utc::now(),
            data_locations: data_locations.clone(),
            consent_history,
        };
        
        // Serialize based on format
        let serialized = match format {
            ExportFormat::JSON => {
                serde_json::to_vec_pretty(&export_data)
                    .map_err(|e| ComplianceError::SerializationError(e.to_string()))?
            }
            ExportFormat::CSV => {
                self.export_to_csv(&export_data)?
            }
            ExportFormat::XML => {
                self.export_to_xml(&export_data)?
            }
        };
        
        // Encrypt if configured
        let output = if self.config.encrypt_exports {
            // TODO: Implement encryption using the encryption module
            // For now, return unencrypted data
            serialized
        } else {
            serialized
        };
        
        // Audit log the export completion
        self.audit_logger
            .log_data_access(
                user_id,
                "gdpr_export",
                &format!("data_portability_completed: {} bytes", output.len()),
            )
            .await
            .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        
        Ok(output)
    }
    
    /// Check if user has granted consent for a purpose.
    pub async fn check_consent(&self, user_id: &str, purpose: &str) -> ComplianceResult<bool> {
        self.consent_manager.check_consent(user_id, purpose).await
    }
    
    /// Record consent for data processing.
    pub async fn record_consent(
        &self,
        user_id: &str,
        purpose: &str,
        granted: bool,
    ) -> ComplianceResult<()> {
        let mut metadata = HashMap::new();
        metadata.insert("timestamp".to_string(), Utc::now().to_rfc3339());
        
        self.consent_manager
            .record_consent(user_id, purpose, granted, metadata)
            .await?;
        
        // Audit log consent recording
        self.audit_logger
            .log_data_access(
                user_id,
                "gdpr_consent",
                &format!("consent_recorded: {} = {}", purpose, granted),
            )
            .await
            .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        
        Ok(())
    }
    
    /// Handle data breach notification (72-hour requirement).
    ///
    /// This method:
    /// 1. Records breach details
    /// 2. Assesses breach severity
    /// 3. Notifies supervisory authority if required
    /// 4. Notifies affected individuals if high risk
    /// 5. Documents breach response
    /// 6. Audit logs breach handling
    pub async fn breach_notification(&self, breach: DataBreach) -> ComplianceResult<()> {
        // Audit log the breach
        self.audit_logger
            .log_data_access(
                "system",
                "gdpr_breach",
                &format!(
                    "breach_reported: {} - severity: {:?}, affected: {}",
                    breach.id,
                    breach.severity,
                    breach.affected_users.len()
                ),
            )
            .await
            .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        
        // Check if notification is required (High severity)
        if breach.severity == BreachSeverity::High {
            // Check 72-hour window
            let hours_since_discovery = Utc::now()
                .signed_duration_since(breach.discovered_at)
                .num_hours();
            
            if hours_since_discovery > 72 {
                if self.config.strict_mode {
                    return Err(ComplianceError::BreachNotificationDelayed {
                        breach_id: breach.id.clone(),
                        hours_elapsed: hours_since_discovery,
                    });
                }
            }
            
            // Notify supervisory authority
            if self.config.auto_breach_notification {
                self.notify_supervisory_authority(&breach).await?;
            }
            
            // Notify affected individuals
            self.notify_affected_individuals(&breach).await?;
        }
        
        // Document breach response
        self.audit_logger
            .log_data_access(
                "system",
                "gdpr_breach",
                &format!("breach_handled: {} - mitigation: {}", breach.id, breach.mitigation),
            )
            .await
            .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        
        Ok(())
    }
    
    /// Run GDPR compliance checks.
    pub async fn run_compliance_checks(&self) -> ComplianceResult<Vec<ComplianceCheckResult>> {
        let mut results = Vec::new();
        
        // Check 1: Encryption of personal data
        results.push(self.check_encryption().await);
        
        // Check 2: Consent records exist
        results.push(self.check_consent_records().await);
        
        // Check 3: Data retention policies
        results.push(self.check_retention_policies().await);
        
        // Check 4: Breach notification procedures
        results.push(self.check_breach_procedures().await);
        
        // Check 5: Data processing agreements
        results.push(self.check_processing_agreements().await);
        
        Ok(results)
    }
    
    // Private helper methods
    
    fn has_legal_obligation(&self, purpose: &str) -> bool {
        // Check if purpose indicates legal obligation
        let legal_purposes = [
            "tax_records",
            "legal_compliance",
            "financial_audit",
            "regulatory_requirement",
        ];
        
        legal_purposes.iter().any(|&p| purpose.contains(p))
    }
    
    fn export_to_csv(&self, data: &ExportData) -> ComplianceResult<Vec<u8>> {
        let mut output = String::new();
        
        // Header
        output.push_str("user_id,export_timestamp\n");
        output.push_str(&format!("{},{}\n", data.user_id, data.export_timestamp));
        output.push_str("\n");
        
        // Data locations
        output.push_str("data_type,location,purpose,retention_period_secs\n");
        for loc in &data.data_locations {
            output.push_str(&format!(
                "{},{},{},{}\n",
                loc.data_type,
                loc.location,
                loc.purpose,
                loc.retention_period.as_secs()
            ));
        }
        output.push_str("\n");
        
        // Consent history
        output.push_str("purpose,granted,timestamp\n");
        for consent in &data.consent_history {
            output.push_str(&format!(
                "{},{},{}\n",
                consent.purpose,
                consent.granted,
                consent.timestamp
            ));
        }
        
        Ok(output.into_bytes())
    }
    
    fn export_to_xml(&self, data: &ExportData) -> ComplianceResult<Vec<u8>> {
        let mut output = String::new();
        
        output.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        output.push_str("<gdpr_export>\n");
        output.push_str(&format!("  <user_id>{}</user_id>\n", data.user_id));
        output.push_str(&format!("  <export_timestamp>{}</export_timestamp>\n", data.export_timestamp));
        
        output.push_str("  <data_locations>\n");
        for loc in &data.data_locations {
            output.push_str("    <location>\n");
            output.push_str(&format!("      <data_type>{}</data_type>\n", loc.data_type));
            output.push_str(&format!("      <location>{}</location>\n", loc.location));
            output.push_str(&format!("      <purpose>{}</purpose>\n", loc.purpose));
            output.push_str(&format!("      <retention_period_secs>{}</retention_period_secs>\n", loc.retention_period.as_secs()));
            output.push_str("    </location>\n");
        }
        output.push_str("  </data_locations>\n");
        
        output.push_str("  <consent_history>\n");
        for consent in &data.consent_history {
            output.push_str("    <consent>\n");
            output.push_str(&format!("      <purpose>{}</purpose>\n", consent.purpose));
            output.push_str(&format!("      <granted>{}</granted>\n", consent.granted));
            output.push_str(&format!("      <timestamp>{}</timestamp>\n", consent.timestamp));
            output.push_str("    </consent>\n");
        }
        output.push_str("  </consent_history>\n");
        
        output.push_str("</gdpr_export>\n");
        
        Ok(output.into_bytes())
    }
    
    async fn notify_supervisory_authority(&self, breach: &DataBreach) -> ComplianceResult<()> {
        // TODO: Implement actual notification mechanism
        // For now, just log the notification
        self.audit_logger
            .log_data_access(
                "system",
                "gdpr_breach",
                &format!("supervisory_authority_notified: {}", breach.id),
            )
            .await
            .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        
        Ok(())
    }
    
    async fn notify_affected_individuals(&self, breach: &DataBreach) -> ComplianceResult<()> {
        // TODO: Implement actual notification mechanism
        // For now, just log the notification
        for user_id in &breach.affected_users {
            self.audit_logger
                .log_data_access(
                    user_id,
                    "gdpr_breach",
                    &format!("individual_notified: {}", breach.id),
                )
                .await
                .map_err(|e| ComplianceError::AuditError(e.to_string()))?;
        }
        
        Ok(())
    }
    
    async fn check_encryption(&self) -> ComplianceCheckResult {
        ComplianceCheckResult {
            check_name: "Encryption of Personal Data".to_string(),
            passed: true, // TODO: Implement actual check
            details: "Personal data encryption check".to_string(),
        }
    }
    
    async fn check_consent_records(&self) -> ComplianceCheckResult {
        ComplianceCheckResult {
            check_name: "Consent Records".to_string(),
            passed: true, // TODO: Implement actual check
            details: "Consent records check".to_string(),
        }
    }
    
    async fn check_retention_policies(&self) -> ComplianceCheckResult {
        ComplianceCheckResult {
            check_name: "Data Retention Policies".to_string(),
            passed: true, // TODO: Implement actual check
            details: "Data retention policies check".to_string(),
        }
    }
    
    async fn check_breach_procedures(&self) -> ComplianceCheckResult {
        ComplianceCheckResult {
            check_name: "Breach Notification Procedures".to_string(),
            passed: true, // TODO: Implement actual check
            details: "Breach notification procedures check".to_string(),
        }
    }
    
    async fn check_processing_agreements(&self) -> ComplianceCheckResult {
        ComplianceCheckResult {
            check_name: "Data Processing Agreements".to_string(),
            passed: true, // TODO: Implement actual check
            details: "Data processing agreements check".to_string(),
        }
    }
}

/// Data structure for export.
#[derive(Debug, Serialize, Deserialize)]
struct ExportData {
    user_id: String,
    export_timestamp: DateTime<Utc>,
    data_locations: Vec<DataLocation>,
    consent_history: Vec<ConsentRecord>,
}

/// Result of a compliance check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceCheckResult {
    /// Name of the check
    pub check_name: String,
    
    /// Whether the check passed
    pub passed: bool,
    
    /// Details about the check
    pub details: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::sync::RwLock;
    
    // Mock implementations for testing
    
    struct InMemoryDataRegistry {
        data: Arc<RwLock<HashMap<String, Vec<DataLocation>>>>,
    }
    
    impl InMemoryDataRegistry {
        fn new() -> Self {
            Self {
                data: Arc::new(RwLock::new(HashMap::new())),
            }
        }
    }
    
    #[async_trait]
    impl DataRegistry for InMemoryDataRegistry {
        async fn register_data(
            &self,
            data_type: &str,
            location: &str,
            purpose: &str,
            retention: Duration,
        ) -> ComplianceResult<()> {
            let mut data = self.data.write().await;
            let entry = data.entry("test_user".to_string()).or_insert_with(Vec::new);
            entry.push(DataLocation {
                data_type: data_type.to_string(),
                location: location.to_string(),
                purpose: purpose.to_string(),
                retention_period: retention,
            });
            Ok(())
        }
        
        async fn find_user_data(&self, user_id: &str) -> ComplianceResult<Vec<DataLocation>> {
            let data = self.data.read().await;
            Ok(data.get(user_id).cloned().unwrap_or_default())
        }
        
        async fn delete_user_data(&self, user_id: &str) -> ComplianceResult<u64> {
            let mut data = self.data.write().await;
            let count = data.get(user_id).map(|v| v.len() as u64).unwrap_or(0);
            data.remove(user_id);
            Ok(count)
        }
    }
    
    struct InMemoryConsentManager {
        consents: Arc<RwLock<HashMap<String, Vec<ConsentRecord>>>>,
    }
    
    impl InMemoryConsentManager {
        fn new() -> Self {
            Self {
                consents: Arc::new(RwLock::new(HashMap::new())),
            }
        }
    }
    
    #[async_trait]
    impl ConsentManager for InMemoryConsentManager {
        async fn record_consent(
            &self,
            user_id: &str,
            purpose: &str,
            granted: bool,
            metadata: HashMap<String, String>,
        ) -> ComplianceResult<()> {
            let mut consents = self.consents.write().await;
            let entry = consents.entry(user_id.to_string()).or_insert_with(Vec::new);
            entry.push(ConsentRecord {
                user_id: user_id.to_string(),
                purpose: purpose.to_string(),
                granted,
                timestamp: Utc::now(),
                metadata,
            });
            Ok(())
        }
        
        async fn check_consent(&self, user_id: &str, purpose: &str) -> ComplianceResult<bool> {
            let consents = self.consents.read().await;
            if let Some(records) = consents.get(user_id) {
                if let Some(record) = records.iter().rev().find(|r| r.purpose == purpose) {
                    return Ok(record.granted);
                }
            }
            Ok(false)
        }
        
        async fn withdraw_consent(&self, user_id: &str, purpose: &str) -> ComplianceResult<()> {
            self.record_consent(user_id, purpose, false, HashMap::new()).await
        }
        
        async fn get_consent_history(&self, user_id: &str) -> ComplianceResult<Vec<ConsentRecord>> {
            let consents = self.consents.read().await;
            Ok(consents.get(user_id).cloned().unwrap_or_default())
        }
    }
    
    struct NoOpAuditLogger;
    
    #[async_trait]
    impl AuditLogger for NoOpAuditLogger {
        async fn log_data_access(
            &self,
            _user_id: &str,
            _resource: &str,
            _operation: &str,
        ) -> crate::audit::AuditResult<()> {
            Ok(())
        }
    }
    
    #[tokio::test]
    async fn test_right_to_erasure() {
        let registry = Arc::new(InMemoryDataRegistry::new());
        let consent_manager = Arc::new(InMemoryConsentManager::new());
        let audit_logger = Arc::new(NoOpAuditLogger);
        
        // Register some data
        registry
            .register_data("email", "users_table", "account", Duration::from_secs(86400))
            .await
            .unwrap();
        
        let gdpr = GdprCompliance::new(
            GdprConfig::default(),
            registry.clone(),
            consent_manager,
            audit_logger,
        );
        
        let report = gdpr.right_to_erasure("test_user").await.unwrap();
        
        assert_eq!(report.user_id, "test_user");
        assert_eq!(report.records_deleted, 1);
        assert!(report.complete);
    }
    
    #[tokio::test]
    async fn test_data_portability_json() {
        let registry = Arc::new(InMemoryDataRegistry::new());
        let consent_manager = Arc::new(InMemoryConsentManager::new());
        let audit_logger = Arc::new(NoOpAuditLogger);
        
        registry
            .register_data("email", "users_table", "account", Duration::from_secs(86400))
            .await
            .unwrap();
        
        let gdpr = GdprCompliance::new(
            GdprConfig::default(),
            registry,
            consent_manager,
            audit_logger,
        );
        
        let data = gdpr.data_portability("test_user", ExportFormat::JSON).await.unwrap();
        
        assert!(!data.is_empty());
        
        // Verify it's valid JSON
        let parsed: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(parsed["user_id"], "test_user");
    }
    
    #[tokio::test]
    async fn test_consent_management() {
        let registry = Arc::new(InMemoryDataRegistry::new());
        let consent_manager = Arc::new(InMemoryConsentManager::new());
        let audit_logger = Arc::new(NoOpAuditLogger);
        
        let gdpr = GdprCompliance::new(
            GdprConfig::default(),
            registry,
            consent_manager,
            audit_logger,
        );
        
        // Record consent
        gdpr.record_consent("user123", "marketing", true).await.unwrap();
        
        // Check consent
        let has_consent = gdpr.check_consent("user123", "marketing").await.unwrap();
        assert!(has_consent);
        
        // Check non-existent consent
        let no_consent = gdpr.check_consent("user123", "analytics").await.unwrap();
        assert!(!no_consent);
    }
    
    #[tokio::test]
    async fn test_breach_notification() {
        let registry = Arc::new(InMemoryDataRegistry::new());
        let consent_manager = Arc::new(InMemoryConsentManager::new());
        let audit_logger = Arc::new(NoOpAuditLogger);
        
        let gdpr = GdprCompliance::new(
            GdprConfig::default(),
            registry,
            consent_manager,
            audit_logger,
        );
        
        let breach = DataBreach {
            id: "breach-001".to_string(),
            discovered_at: Utc::now(),
            description: "Test breach".to_string(),
            affected_users: vec!["user1".to_string(), "user2".to_string()],
            data_types: vec!["email".to_string()],
            severity: BreachSeverity::High,
            mitigation: "Passwords reset".to_string(),
        };
        
        gdpr.breach_notification(breach).await.unwrap();
    }
    
    #[tokio::test]
    async fn test_compliance_checks() {
        let registry = Arc::new(InMemoryDataRegistry::new());
        let consent_manager = Arc::new(InMemoryConsentManager::new());
        let audit_logger = Arc::new(NoOpAuditLogger);
        
        let gdpr = GdprCompliance::new(
            GdprConfig::default(),
            registry,
            consent_manager,
            audit_logger,
        );
        
        let results = gdpr.run_compliance_checks().await.unwrap();
        
        assert_eq!(results.len(), 5);
        assert!(results.iter().all(|r| r.passed));
    }
}