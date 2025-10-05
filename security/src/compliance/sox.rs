//! SOX (Sarbanes-Oxley Act) Compliance Module
//!
//! This module provides compliance features for the Sarbanes-Oxley Act of 2002,
//! which establishes requirements for financial reporting, internal controls,
//! and audit trails for publicly traded companies.
//!
//! # Key SOX Requirements
//!
//! - **Section 302**: Corporate responsibility for financial reports
//! - **Section 404**: Management assessment of internal controls
//! - **Section 409**: Real-time disclosure of material changes
//! - **Section 802**: Criminal penalties for document destruction
//!
//! # Features
//!
//! - Immutable audit trails for financial data
//! - Change tracking with before/after values
//! - Segregation of duties enforcement
//! - Approval workflows for critical changes
//! - 7-year audit log retention
//! - Access control and periodic reviews
//! - IT general controls (ITGC)
//!
//! # Example
//!
//! ```rust,ignore
//! use dabstract_security::compliance::sox::{SoxCompliance, SoxConfig};
//!
//! let config = SoxConfig::default();
//! let sox = SoxCompliance::new(
//!     config,
//!     financial_data_registry,
//!     access_control,
//!     audit_logger,
//!     change_management,
//! );
//!
//! // Track financial data change
//! sox.track_financial_change(
//!     "user123",
//!     "revenue_2024_q1",
//!     Some("1000000.00"),
//!     "1050000.00",
//! ).await?;
//!
//! // Run compliance checks
//! let report = sox.run_compliance_checks().await?;
//! ```

#![cfg(feature = "sox")]

use crate::audit::{AuditLogger, AuditResult};
use crate::error::Result as SecurityResult;
use crate::rbac::AccessControl;
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

/// SOX compliance configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoxConfig {
    /// Enable SOX compliance features
    pub enabled: bool,

    /// Audit log retention period (default: 7 years per SOX requirements)
    pub audit_retention_years: u32,

    /// Enable segregation of duties enforcement
    pub enforce_segregation_of_duties: bool,

    /// Require approval for critical financial changes
    pub require_approval_workflow: bool,

    /// Enable immutable audit trails
    pub immutable_audit_trails: bool,

    /// Enable change tracking for financial data
    pub track_financial_changes: bool,

    /// Enable periodic access reviews
    pub periodic_access_reviews: bool,

    /// Access review interval in days
    pub access_review_interval_days: u32,

    /// Enable data validation rules
    pub enable_data_validation: bool,

    /// Enable backup verification
    pub verify_backups: bool,

    /// Backup verification interval in days
    pub backup_verification_interval_days: u32,
}

impl Default for SoxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            audit_retention_years: 7, // SOX requirement
            enforce_segregation_of_duties: true,
            require_approval_workflow: true,
            immutable_audit_trails: true,
            track_financial_changes: true,
            periodic_access_reviews: true,
            access_review_interval_days: 90, // Quarterly reviews
            enable_data_validation: true,
            verify_backups: true,
            backup_verification_interval_days: 30,
        }
    }
}

/// Financial data registry trait
///
/// Tracks financial data locations, types, and metadata for SOX compliance.
#[async_trait]
pub trait FinancialDataRegistry: Send + Sync {
    /// Register financial data
    async fn register_financial_data(
        &self,
        data_id: &str,
        data_type: FinancialDataType,
        location: &str,
        metadata: HashMap<String, String>,
    ) -> SecurityResult<()>;

    /// Get financial data information
    async fn get_financial_data(&self, data_id: &str) -> SecurityResult<Option<FinancialDataInfo>>;

    /// List all financial data
    async fn list_financial_data(&self) -> SecurityResult<Vec<FinancialDataInfo>>;

    /// Track financial data change
    async fn track_change(
        &self,
        data_id: &str,
        change: FinancialDataChange,
    ) -> SecurityResult<()>;

    /// Get change history for financial data
    async fn get_change_history(&self, data_id: &str) -> SecurityResult<Vec<FinancialDataChange>>;

    /// Verify data integrity
    async fn verify_integrity(&self, data_id: &str) -> SecurityResult<bool>;
}

/// Change management trait
///
/// Manages approval workflows and change tracking for SOX compliance.
#[async_trait]
pub trait ChangeManagement: Send + Sync {
    /// Submit change request
    async fn submit_change_request(
        &self,
        request: ChangeRequest,
    ) -> SecurityResult<String>; // Returns request ID

    /// Approve change request
    async fn approve_change(
        &self,
        request_id: &str,
        approver_id: &str,
        comments: Option<String>,
    ) -> SecurityResult<()>;

    /// Reject change request
    async fn reject_change(
        &self,
        request_id: &str,
        approver_id: &str,
        reason: String,
    ) -> SecurityResult<()>;

    /// Get change request status
    async fn get_change_request(&self, request_id: &str)
        -> SecurityResult<Option<ChangeRequest>>;

    /// List pending change requests
    async fn list_pending_changes(&self) -> SecurityResult<Vec<ChangeRequest>>;

    /// Verify segregation of duties
    async fn verify_segregation_of_duties(
        &self,
        user_id: &str,
        action: &str,
    ) -> SecurityResult<bool>;
}

/// Financial data type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FinancialDataType {
    /// Revenue data
    Revenue,
    /// Expense data
    Expense,
    /// Asset data
    Asset,
    /// Liability data
    Liability,
    /// Equity data
    Equity,
    /// Cash flow data
    CashFlow,
    /// General ledger entry
    GeneralLedger,
    /// Journal entry
    JournalEntry,
    /// Financial statement
    FinancialStatement,
    /// Tax record
    TaxRecord,
    /// Payroll data
    Payroll,
    /// Other financial data
    Other,
}

/// Financial data information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialDataInfo {
    /// Unique identifier
    pub id: String,
    /// Data type
    pub data_type: FinancialDataType,
    /// Storage location
    pub location: String,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Last modified timestamp
    pub modified_at: DateTime<Utc>,
    /// Data owner
    pub owner: String,
    /// Additional metadata
    pub metadata: HashMap<String, String>,
    /// Integrity hash
    pub integrity_hash: Option<Vec<u8>>,
}

/// Financial data change record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialDataChange {
    /// Change ID
    pub id: String,
    /// Financial data ID
    pub data_id: String,
    /// User who made the change
    pub user_id: String,
    /// Change timestamp
    pub timestamp: DateTime<Utc>,
    /// Change type
    pub change_type: ChangeType,
    /// Previous value (if applicable)
    pub old_value: Option<String>,
    /// New value
    pub new_value: String,
    /// Change reason/description
    pub reason: Option<String>,
    /// Approval status
    pub approval_status: ApprovalStatus,
    /// Approver ID (if approved)
    pub approver_id: Option<String>,
}

/// Change type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeType {
    /// Create new record
    Create,
    /// Update existing record
    Update,
    /// Delete record
    Delete,
    /// Adjustment/correction
    Adjustment,
}

/// Approval status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalStatus {
    /// Pending approval
    Pending,
    /// Approved
    Approved,
    /// Rejected
    Rejected,
    /// Auto-approved (for non-critical changes)
    AutoApproved,
}

/// Change request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeRequest {
    /// Request ID
    pub id: String,
    /// Requester user ID
    pub requester_id: String,
    /// Request timestamp
    pub requested_at: DateTime<Utc>,
    /// Change description
    pub description: String,
    /// Change type
    pub change_type: ChangeType,
    /// Affected financial data
    pub affected_data: Vec<String>,
    /// Business justification
    pub justification: String,
    /// Approval status
    pub status: ApprovalStatus,
    /// Approver ID (if approved/rejected)
    pub approver_id: Option<String>,
    /// Approval/rejection timestamp
    pub decision_at: Option<DateTime<Utc>>,
    /// Approver comments
    pub comments: Option<String>,
}

/// SOX compliance check result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoxComplianceCheck {
    /// Check name
    pub name: String,
    /// Check description
    pub description: String,
    /// Check result
    pub passed: bool,
    /// Issues found (if any)
    pub issues: Vec<String>,
    /// Recommendations
    pub recommendations: Vec<String>,
    /// Check timestamp
    pub checked_at: DateTime<Utc>,
}

/// SOX compliance report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoxComplianceReport {
    /// Report generation timestamp
    pub generated_at: DateTime<Utc>,
    /// Overall compliance status
    pub compliant: bool,
    /// Individual check results
    pub checks: Vec<SoxComplianceCheck>,
    /// Summary of issues
    pub summary: String,
    /// Recommendations
    pub recommendations: Vec<String>,
}

/// Segregation of duties violation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SodViolation {
    /// User ID
    pub user_id: String,
    /// Conflicting roles/permissions
    pub conflicts: Vec<String>,
    /// Description of violation
    pub description: String,
    /// Detected timestamp
    pub detected_at: DateTime<Utc>,
}

/// SOX compliance manager
pub struct SoxCompliance {
    /// SOX configuration
    config: SoxConfig,
    /// Financial data registry
    financial_data_registry: Arc<dyn FinancialDataRegistry>,
    /// Access control system
    access_control: Arc<dyn AccessControl>,
    /// Audit logger
    audit_logger: Arc<dyn AuditLogger>,
    /// Change management system
    change_management: Arc<dyn ChangeManagement>,
}

impl SoxCompliance {
    /// Create a new SOX compliance manager
    pub fn new(
        config: SoxConfig,
        financial_data_registry: Arc<dyn FinancialDataRegistry>,
        access_control: Arc<dyn AccessControl>,
        audit_logger: Arc<dyn AuditLogger>,
        change_management: Arc<dyn ChangeManagement>,
    ) -> Self {
        Self {
            config,
            financial_data_registry,
            access_control,
            audit_logger,
            change_management,
        }
    }

    /// Track a financial data change
    ///
    /// Records changes to financial data with before/after values for audit trail.
    pub async fn track_financial_change(
        &self,
        user_id: &str,
        data_id: &str,
        old_value: Option<&str>,
        new_value: &str,
        reason: Option<String>,
    ) -> SecurityResult<()> {
        // TODO: Implement financial data change tracking
        // 1. Verify user has permission to modify financial data
        // 2. Create change record with before/after values
        // 3. Store in financial data registry
        // 4. Log to audit trail
        // 5. If approval required, create change request
        // 6. Verify segregation of duties

        let _ = (user_id, data_id, old_value, new_value, reason);
        todo!("Implement financial data change tracking")
    }

    /// Submit a change request for approval
    ///
    /// Creates a change request that requires approval before execution.
    pub async fn submit_change_request(
        &self,
        requester_id: &str,
        description: String,
        change_type: ChangeType,
        affected_data: Vec<String>,
        justification: String,
    ) -> SecurityResult<String> {
        // TODO: Implement change request submission
        // 1. Validate requester permissions
        // 2. Create change request
        // 3. Submit to change management system
        // 4. Log to audit trail
        // 5. Notify approvers
        // 6. Return request ID

        let _ = (requester_id, description, change_type, affected_data, justification);
        todo!("Implement change request submission")
    }

    /// Approve a change request
    pub async fn approve_change_request(
        &self,
        request_id: &str,
        approver_id: &str,
        comments: Option<String>,
    ) -> SecurityResult<()> {
        // TODO: Implement change request approval
        // 1. Verify approver has approval authority
        // 2. Verify approver is not the requester (segregation of duties)
        // 3. Approve change in change management system
        // 4. Log approval to audit trail
        // 5. Execute approved change
        // 6. Notify requester

        let _ = (request_id, approver_id, comments);
        todo!("Implement change request approval")
    }

    /// Reject a change request
    pub async fn reject_change_request(
        &self,
        request_id: &str,
        approver_id: &str,
        reason: String,
    ) -> SecurityResult<()> {
        // TODO: Implement change request rejection
        // 1. Verify approver has approval authority
        // 2. Reject change in change management system
        // 3. Log rejection to audit trail
        // 4. Notify requester with reason

        let _ = (request_id, approver_id, reason);
        todo!("Implement change request rejection")
    }

    /// Check segregation of duties
    ///
    /// Verifies that a user does not have conflicting roles or permissions.
    pub async fn check_segregation_of_duties(&self, user_id: &str) -> SecurityResult<Vec<SodViolation>> {
        // TODO: Implement segregation of duties check
        // 1. Get user's roles and permissions
        // 2. Check for conflicting combinations:
        //    - Cannot both create and approve transactions
        //    - Cannot both record and reconcile transactions
        //    - Cannot both authorize and execute payments
        // 3. Return list of violations

        let _ = user_id;
        todo!("Implement segregation of duties check")
    }

    /// Verify audit trail immutability
    ///
    /// Ensures that audit logs cannot be modified or deleted.
    pub async fn verify_audit_trail_immutability(&self) -> SecurityResult<SoxComplianceCheck> {
        // TODO: Implement audit trail immutability verification
        // 1. Check that audit logs are write-only
        // 2. Verify cryptographic signatures on audit entries
        // 3. Check for any gaps or inconsistencies in audit chain
        // 4. Verify no unauthorized modifications

        todo!("Implement audit trail immutability verification")
    }

    /// Verify audit log retention
    ///
    /// Ensures audit logs are retained for the required period (7 years for SOX).
    pub async fn verify_audit_retention(&self) -> SecurityResult<SoxComplianceCheck> {
        // TODO: Implement audit retention verification
        // 1. Check audit log retention policy
        // 2. Verify logs exist for required period (7 years)
        // 3. Check for any gaps in retention
        // 4. Verify backup and archival procedures

        todo!("Implement audit retention verification")
    }

    /// Verify access controls
    ///
    /// Ensures proper access controls are in place for financial data.
    pub async fn verify_access_controls(&self) -> SecurityResult<SoxComplianceCheck> {
        // TODO: Implement access control verification
        // 1. Check that least privilege principle is enforced
        // 2. Verify role-based access control is configured
        // 3. Check for overly permissive access
        // 4. Verify periodic access reviews are conducted
        // 5. Check for orphaned accounts

        todo!("Implement access control verification")
    }

    /// Verify change management procedures
    ///
    /// Ensures proper change management procedures are followed.
    pub async fn verify_change_management(&self) -> SecurityResult<SoxComplianceCheck> {
        // TODO: Implement change management verification
        // 1. Check that approval workflows are configured
        // 2. Verify all critical changes require approval
        // 3. Check for unapproved changes
        // 4. Verify change documentation
        // 5. Check rollback procedures

        todo!("Implement change management verification")
    }

    /// Verify backup procedures
    ///
    /// Ensures proper backup and recovery procedures are in place.
    pub async fn verify_backup_procedures(&self) -> SecurityResult<SoxComplianceCheck> {
        // TODO: Implement backup procedure verification
        // 1. Check that backups are performed regularly
        // 2. Verify backup integrity
        // 3. Test backup restoration
        // 4. Verify offsite backup storage
        // 5. Check backup retention policy

        todo!("Implement backup procedure verification")
    }

    /// Run all SOX compliance checks
    ///
    /// Executes all compliance checks and generates a comprehensive report.
    pub async fn run_compliance_checks(&self) -> SecurityResult<SoxComplianceReport> {
        // TODO: Implement comprehensive compliance checking
        // 1. Run all individual compliance checks
        // 2. Aggregate results
        // 3. Determine overall compliance status
        // 4. Generate recommendations
        // 5. Create compliance report
        // 6. Log compliance check to audit trail

        todo!("Implement comprehensive compliance checking")
    }

    /// Get financial data change history
    ///
    /// Retrieves the complete change history for financial data.
    pub async fn get_change_history(
        &self,
        data_id: &str,
        start_date: Option<DateTime<Utc>>,
        end_date: Option<DateTime<Utc>>,
    ) -> SecurityResult<Vec<FinancialDataChange>> {
        // TODO: Implement change history retrieval
        // 1. Query financial data registry for changes
        // 2. Filter by date range if provided
        // 3. Return chronological list of changes
        // 4. Include approval information

        let _ = (data_id, start_date, end_date);
        todo!("Implement change history retrieval")
    }

    /// Verify data integrity
    ///
    /// Verifies the integrity of financial data using cryptographic hashes.
    pub async fn verify_data_integrity(&self, data_id: &str) -> SecurityResult<bool> {
        // TODO: Implement data integrity verification
        // 1. Retrieve financial data
        // 2. Calculate current hash
        // 3. Compare with stored hash
        // 4. Check for tampering
        // 5. Log verification result

        let _ = data_id;
        todo!("Implement data integrity verification")
    }

    /// Conduct access review
    ///
    /// Performs a periodic review of user access to financial data.
    pub async fn conduct_access_review(&self) -> SecurityResult<AccessReviewReport> {
        // TODO: Implement access review
        // 1. List all users with access to financial data
        // 2. Review each user's permissions
        // 3. Identify excessive permissions
        // 4. Identify inactive accounts
        // 5. Generate review report
        // 6. Create remediation tasks

        todo!("Implement access review")
    }

    /// Get audit retention period
    ///
    /// Returns the configured audit retention period in days.
    pub fn get_audit_retention_period(&self) -> Duration {
        Duration::days((self.config.audit_retention_years * 365) as i64)
    }

    /// Check if SOX compliance is enabled
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }
}

/// Access review report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessReviewReport {
    /// Review timestamp
    pub reviewed_at: DateTime<Utc>,
    /// Total users reviewed
    pub total_users: usize,
    /// Users with excessive permissions
    pub excessive_permissions: Vec<String>,
    /// Inactive accounts
    pub inactive_accounts: Vec<String>,
    /// Segregation of duties violations
    pub sod_violations: Vec<SodViolation>,
    /// Recommendations
    pub recommendations: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditEvent;
    use crate::rbac::{Action, User};
    use std::collections::HashSet;

    /// Mock financial data registry for testing
    struct MockFinancialDataRegistry;

    #[async_trait]
    impl FinancialDataRegistry for MockFinancialDataRegistry {
        async fn register_financial_data(
            &self,
            _data_id: &str,
            _data_type: FinancialDataType,
            _location: &str,
            _metadata: HashMap<String, String>,
        ) -> SecurityResult<()> {
            Ok(())
        }

        async fn get_financial_data(
            &self,
            _data_id: &str,
        ) -> SecurityResult<Option<FinancialDataInfo>> {
            Ok(None)
        }

        async fn list_financial_data(&self) -> SecurityResult<Vec<FinancialDataInfo>> {
            Ok(Vec::new())
        }

        async fn track_change(
            &self,
            _data_id: &str,
            _change: FinancialDataChange,
        ) -> SecurityResult<()> {
            Ok(())
        }

        async fn get_change_history(
            &self,
            _data_id: &str,
        ) -> SecurityResult<Vec<FinancialDataChange>> {
            Ok(Vec::new())
        }

        async fn verify_integrity(&self, _data_id: &str) -> SecurityResult<bool> {
            Ok(true)
        }
    }

    /// Mock access control for testing
    struct MockAccessControl;

    #[async_trait]
    impl AccessControl for MockAccessControl {
        async fn check_permission(
            &self,
            _user: &User,
            _resource: &str,
            _action: Action,
            _context: &crate::rbac::Context,
        ) -> crate::error::AuthorizationResult<bool> {
            Ok(true)
        }

        async fn grant_role(
            &self,
            _user_id: &str,
            _role: &str,
        ) -> crate::error::AuthorizationResult<()> {
            Ok(())
        }

        async fn revoke_role(
            &self,
            _user_id: &str,
            _role: &str,
        ) -> crate::error::AuthorizationResult<()> {
            Ok(())
        }

        async fn grant_permission(
            &self,
            _role: &str,
            _permission: crate::rbac::Permission,
        ) -> crate::error::AuthorizationResult<()> {
            Ok(())
        }

        async fn revoke_permission(
            &self,
            _role: &str,
            _permission: crate::rbac::Permission,
        ) -> crate::error::AuthorizationResult<()> {
            Ok(())
        }

        async fn create_policy(
            &self,
            _policy: crate::rbac::Policy,
        ) -> crate::error::AuthorizationResult<()> {
            Ok(())
        }

        async fn delete_policy(
            &self,
            _policy_id: &str,
        ) -> crate::error::AuthorizationResult<()> {
            Ok(())
        }

        async fn evaluate_policies(
            &self,
            _user: &User,
            _resource: &str,
            _action: Action,
            _context: &crate::rbac::Context,
        ) -> crate::error::AuthorizationResult<crate::rbac::Effect> {
            Ok(crate::rbac::Effect::Allow)
        }
    }

    /// Mock audit logger for testing
    struct MockAuditLogger;

    #[async_trait]
    impl AuditLogger for MockAuditLogger {
        async fn log(&self, _event: AuditEvent) -> AuditResult<()> {
            Ok(())
        }

        async fn log_authentication(
            &self,
            _user_id: &str,
            _success: bool,
            _details: HashMap<String, String>,
        ) -> AuditResult<()> {
            Ok(())
        }

        async fn log_authorization(
            &self,
            _user_id: &str,
            _resource: &str,
            _action: &str,
            _granted: bool,
        ) -> AuditResult<()> {
            Ok(())
        }

        async fn log_data_access(
            &self,
            _user_id: &str,
            _resource: &str,
            _operation: &str,
        ) -> AuditResult<()> {
            Ok(())
        }

        async fn log_configuration_change(
            &self,
            _user_id: &str,
            _change: &str,
            _old_value: Option<String>,
            _new_value: Option<String>,
        ) -> AuditResult<()> {
            Ok(())
        }

        async fn query(
            &self,
            _query: &crate::audit::AuditQuery,
        ) -> AuditResult<Vec<AuditEvent>> {
            Ok(Vec::new())
        }

        async fn verify_integrity(&self, _event_id: &str) -> AuditResult<bool> {
            Ok(true)
        }
    }

    /// Mock change management for testing
    struct MockChangeManagement;

    #[async_trait]
    impl ChangeManagement for MockChangeManagement {
        async fn submit_change_request(
            &self,
            _request: ChangeRequest,
        ) -> SecurityResult<String> {
            Ok("request123".to_string())
        }

        async fn approve_change(
            &self,
            _request_id: &str,
            _approver_id: &str,
            _comments: Option<String>,
        ) -> SecurityResult<()> {
            Ok(())
        }

        async fn reject_change(
            &self,
            _request_id: &str,
            _approver_id: &str,
            _reason: String,
        ) -> SecurityResult<()> {
            Ok(())
        }

        async fn get_change_request(
            &self,
            _request_id: &str,
        ) -> SecurityResult<Option<ChangeRequest>> {
            Ok(None)
        }

        async fn list_pending_changes(&self) -> SecurityResult<Vec<ChangeRequest>> {
            Ok(Vec::new())
        }

        async fn verify_segregation_of_duties(
            &self,
            _user_id: &str,
            _action: &str,
        ) -> SecurityResult<bool> {
            Ok(true)
        }
    }

    #[test]
    fn test_sox_config_default() {
        let config = SoxConfig::default();
        assert!(config.enabled);
        assert_eq!(config.audit_retention_years, 7);
        assert!(config.enforce_segregation_of_duties);
        assert!(config.require_approval_workflow);
        assert!(config.immutable_audit_trails);
    }

    #[test]
    fn test_sox_compliance_creation() {
        let config = SoxConfig::default();
        let registry = Arc::new(MockFinancialDataRegistry);
        let access_control = Arc::new(MockAccessControl);
        let audit_logger = Arc::new(MockAuditLogger);
        let change_management = Arc::new(MockChangeManagement);

        let sox = SoxCompliance::new(
            config,
            registry,
            access_control,
            audit_logger,
            change_management,
        );

        assert!(sox.is_enabled());
    }

    #[test]
    fn test_audit_retention_period() {
        let config = SoxConfig::default();
        let registry = Arc::new(MockFinancialDataRegistry);
        let access_control = Arc::new(MockAccessControl);
        let audit_logger = Arc::new(MockAuditLogger);
        let change_management = Arc::new(MockChangeManagement);

        let sox = SoxCompliance::new(
            config,
            registry,
            access_control,
            audit_logger,
            change_management,
        );

        let retention = sox.get_audit_retention_period();
        assert_eq!(retention.num_days(), 7 * 365);
    }

    #[test]
    fn test_financial_data_type_serialization() {
        let data_type = FinancialDataType::Revenue;
        let serialized = serde_json::to_string(&data_type).unwrap();
        let deserialized: FinancialDataType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(data_type, deserialized);
    }

    #[test]
    fn test_change_type_serialization() {
        let change_type = ChangeType::Update;
        let serialized = serde_json::to_string(&change_type).unwrap();
        let deserialized: ChangeType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(change_type, deserialized);
    }

    #[test]
    fn test_approval_status_serialization() {
        let status = ApprovalStatus::Pending;
        let serialized = serde_json::to_string(&status).unwrap();
        let deserialized: ApprovalStatus = serde_json::from_str(&serialized).unwrap();
        assert_eq!(status, deserialized);
    }

    #[test]
    fn test_financial_data_info_creation() {
        let info = FinancialDataInfo {
            id: "data123".to_string(),
            data_type: FinancialDataType::Revenue,
            location: "database.table.column".to_string(),
            created_at: Utc::now(),
            modified_at: Utc::now(),
            owner: "user123".to_string(),
            metadata: HashMap::new(),
            integrity_hash: None,
        };

        assert_eq!(info.id, "data123");
        assert_eq!(info.data_type, FinancialDataType::Revenue);
    }

    #[test]
    fn test_change_request_creation() {
        let request = ChangeRequest {
            id: "req123".to_string(),
            requester_id: "user123".to_string(),
            requested_at: Utc::now(),
            description: "Update revenue figure".to_string(),
            change_type: ChangeType::Update,
            affected_data: vec!["data123".to_string()],
            justification: "Correction based on audit findings".to_string(),
            status: ApprovalStatus::Pending,
            approver_id: None,
            decision_at: None,
            comments: None,
        };

        assert_eq!(request.id, "req123");
        assert_eq!(request.status, ApprovalStatus::Pending);
    }

    #[test]
    fn test_sod_violation_creation() {
        let violation = SodViolation {
            user_id: "user123".to_string(),
            conflicts: vec![
                "create_transaction".to_string(),
                "approve_transaction".to_string(),
            ],
            description: "User has both creation and approval permissions".to_string(),
            detected_at: Utc::now(),
        };

        assert_eq!(violation.user_id, "user123");
        assert_eq!(violation.conflicts.len(), 2);
    }
}