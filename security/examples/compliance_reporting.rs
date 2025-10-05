//! Compliance Reporting Example
//!
//! This example demonstrates how to use the security module's compliance features:
//! - Configure and run compliance checks
//! - Generate compliance reports
//! - Implement GDPR right to erasure
//! - Implement GDPR data portability
//! - Query audit logs for compliance purposes
//!
//! Run this example with:
//! ```bash
//! cargo run --example compliance_reporting --features gdpr
//! ```

use chrono::{DateTime, Duration, Utc};
use std::collections::HashMap;
use std::sync::Arc;

// Import security module types
use security::{
    audit::{AuditEvent, AuditLogger, AuditQuery, EventType, Severity},
    compliance::{
        ComplianceCheck, ComplianceCheckResult, ComplianceManager, ComplianceReport,
        ComplianceSeverity, ComplianceStandard, ComplianceStatus,
    },
    error::Result,
};

#[cfg(feature = "gdpr")]
use security::compliance::gdpr::{
    ConsentManager, ConsentRecord, DataBreach, DataRegistry, ExportFormat, GdprCompliance,
};

/// Mock implementation of a compliance check for demonstration
struct EncryptionEnabledCheck;

impl ComplianceCheck for EncryptionEnabledCheck {
    fn check(&self) -> security::compliance::Result<ComplianceStatus> {
        // In a real implementation, this would check if encryption is actually enabled
        println!("  [CHECK] Verifying encryption is enabled for sensitive data...");
        
        // Simulate check logic
        let encryption_enabled = true; // Would check actual config
        
        if encryption_enabled {
            Ok(ComplianceStatus::Compliant)
        } else {
            Ok(ComplianceStatus::NonCompliant {
                issues: vec!["Encryption is not enabled for sensitive data".to_string()],
            })
        }
    }

    fn name(&self) -> &str {
        "Encryption Enabled"
    }

    fn description(&self) -> &str {
        "Verify that encryption is enabled for all sensitive data at rest and in transit"
    }

    fn severity(&self) -> ComplianceSeverity {
        ComplianceSeverity::Critical
    }
}

/// Mock implementation of audit log retention check
struct AuditLogRetentionCheck {
    required_retention_days: i64,
}

impl ComplianceCheck for AuditLogRetentionCheck {
    fn check(&self) -> security::compliance::Result<ComplianceStatus> {
        println!(
            "  [CHECK] Verifying audit logs are retained for {} days...",
            self.required_retention_days
        );
        
        // In a real implementation, check actual retention policy
        let configured_retention_days = 365; // Would check actual config
        
        if configured_retention_days >= self.required_retention_days {
            Ok(ComplianceStatus::Compliant)
        } else {
            Ok(ComplianceStatus::NonCompliant {
                issues: vec![format!(
                    "Audit log retention is {} days, but {} days required",
                    configured_retention_days, self.required_retention_days
                )],
            })
        }
    }

    fn name(&self) -> &str {
        "Audit Log Retention"
    }

    fn description(&self) -> &str {
        "Verify that audit logs are retained for the required compliance period"
    }

    fn severity(&self) -> ComplianceSeverity {
        ComplianceSeverity::High
    }
}

/// Mock implementation of access control check
struct AccessControlCheck;

impl ComplianceCheck for AccessControlCheck {
    fn check(&self) -> security::compliance::Result<ComplianceStatus> {
        println!("  [CHECK] Verifying role-based access control is configured...");
        
        // In a real implementation, verify RBAC is properly configured
        let rbac_enabled = true;
        let has_admin_role = true;
        let has_user_role = true;
        
        let mut issues = Vec::new();
        
        if !rbac_enabled {
            issues.push("RBAC is not enabled".to_string());
        }
        if !has_admin_role {
            issues.push("Admin role is not configured".to_string());
        }
        if !has_user_role {
            issues.push("User role is not configured".to_string());
        }
        
        if issues.is_empty() {
            Ok(ComplianceStatus::Compliant)
        } else {
            Ok(ComplianceStatus::NonCompliant { issues })
        }
    }

    fn name(&self) -> &str {
        "Access Control Configuration"
    }

    fn description(&self) -> &str {
        "Verify that role-based access control is properly configured"
    }

    fn severity(&self) -> ComplianceSeverity {
        ComplianceSeverity::Critical
    }
}

#[cfg(feature = "gdpr")]
/// Mock implementation of GDPR consent check
struct GdprConsentCheck;

#[cfg(feature = "gdpr")]
impl ComplianceCheck for GdprConsentCheck {
    fn check(&self) -> security::compliance::Result<ComplianceStatus> {
        println!("  [CHECK] Verifying consent management is implemented...");
        
        // In a real implementation, verify consent tracking is in place
        let consent_tracking_enabled = true;
        let consent_records_exist = true;
        
        if consent_tracking_enabled && consent_records_exist {
            Ok(ComplianceStatus::Compliant)
        } else {
            Ok(ComplianceStatus::NonCompliant {
                issues: vec!["Consent management is not properly implemented".to_string()],
            })
        }
    }

    fn name(&self) -> &str {
        "GDPR Consent Management"
    }

    fn description(&self) -> &str {
        "Verify that user consent is properly tracked and managed"
    }

    fn severity(&self) -> ComplianceSeverity {
        ComplianceSeverity::Critical
    }
}

#[cfg(feature = "gdpr")]
/// Mock implementation of data registry for GDPR
struct MockDataRegistry;

#[cfg(feature = "gdpr")]
impl DataRegistry for MockDataRegistry {
    async fn register_data(
        &self,
        data_type: &str,
        location: &str,
        purpose: &str,
        retention: Duration,
    ) -> security::compliance::Result<()> {
        println!(
            "  [REGISTRY] Registered {} at {} for {} (retention: {} days)",
            data_type,
            location,
            purpose,
            retention.num_days()
        );
        Ok(())
    }

    async fn find_user_data(
        &self,
        user_id: &str,
    ) -> security::compliance::Result<Vec<security::compliance::gdpr::DataLocation>> {
        println!("  [REGISTRY] Finding data for user: {}", user_id);
        
        // Mock data locations
        Ok(vec![
            security::compliance::gdpr::DataLocation {
                data_type: "profile".to_string(),
                location: "users_table".to_string(),
                purpose: "account_management".to_string(),
                retention_period: Duration::days(365),
            },
            security::compliance::gdpr::DataLocation {
                data_type: "activity_logs".to_string(),
                location: "audit_logs".to_string(),
                purpose: "security_monitoring".to_string(),
                retention_period: Duration::days(90),
            },
        ])
    }

    async fn delete_user_data(&self, user_id: &str) -> security::compliance::Result<u64> {
        println!("  [REGISTRY] Deleting all data for user: {}", user_id);
        
        // Mock deletion - would actually delete from all registered locations
        let records_deleted = 42;
        Ok(records_deleted)
    }
}

#[cfg(feature = "gdpr")]
/// Mock implementation of consent manager
struct MockConsentManager;

#[cfg(feature = "gdpr")]
impl ConsentManager for MockConsentManager {
    async fn record_consent(
        &self,
        user_id: &str,
        purpose: &str,
        granted: bool,
        metadata: HashMap<String, String>,
    ) -> security::compliance::Result<()> {
        println!(
            "  [CONSENT] Recorded consent for user {} - purpose: {}, granted: {}",
            user_id, purpose, granted
        );
        Ok(())
    }

    async fn check_consent(
        &self,
        user_id: &str,
        purpose: &str,
    ) -> security::compliance::Result<bool> {
        println!(
            "  [CONSENT] Checking consent for user {} - purpose: {}",
            user_id, purpose
        );
        
        // Mock consent check - would query actual consent records
        Ok(true)
    }

    async fn withdraw_consent(
        &self,
        user_id: &str,
        purpose: &str,
    ) -> security::compliance::Result<()> {
        println!(
            "  [CONSENT] Withdrawing consent for user {} - purpose: {}",
            user_id, purpose
        );
        Ok(())
    }

    async fn get_consent_history(
        &self,
        user_id: &str,
    ) -> security::compliance::Result<Vec<ConsentRecord>> {
        println!("  [CONSENT] Retrieving consent history for user: {}", user_id);
        
        // Mock consent history
        Ok(vec![
            ConsentRecord {
                user_id: user_id.to_string(),
                purpose: "marketing".to_string(),
                granted: true,
                timestamp: Utc::now() - Duration::days(30),
                metadata: HashMap::new(),
            },
            ConsentRecord {
                user_id: user_id.to_string(),
                purpose: "analytics".to_string(),
                granted: false,
                timestamp: Utc::now() - Duration::days(15),
                metadata: HashMap::new(),
            },
        ])
    }
}

/// Mock audit logger for demonstration
struct MockAuditLogger;

impl AuditLogger for MockAuditLogger {
    async fn log(&self, event: AuditEvent) -> security::audit::Result<()> {
        println!(
            "  [AUDIT] Logged event: {} - {} - {:?}",
            event.event_type, event.action.unwrap_or_default(), event.result
        );
        Ok(())
    }

    async fn log_authentication(
        &self,
        user_id: &str,
        success: bool,
        details: HashMap<String, String>,
    ) -> security::audit::Result<()> {
        println!(
            "  [AUDIT] Authentication: user={}, success={}",
            user_id, success
        );
        Ok(())
    }

    async fn log_authorization(
        &self,
        user_id: &str,
        resource: &str,
        action: &str,
        granted: bool,
    ) -> security::audit::Result<()> {
        println!(
            "  [AUDIT] Authorization: user={}, resource={}, action={}, granted={}",
            user_id, resource, action, granted
        );
        Ok(())
    }

    async fn log_data_access(
        &self,
        user_id: &str,
        resource: &str,
        operation: &str,
    ) -> security::audit::Result<()> {
        println!(
            "  [AUDIT] Data access: user={}, resource={}, operation={}",
            user_id, resource, operation
        );
        Ok(())
    }

    async fn log_configuration_change(
        &self,
        user_id: &str,
        change: &str,
        old_value: Option<String>,
        new_value: Option<String>,
    ) -> security::audit::Result<()> {
        println!(
            "  [AUDIT] Config change: user={}, change={}, old={:?}, new={:?}",
            user_id, change, old_value, new_value
        );
        Ok(())
    }

    async fn query(&self, query: &AuditQuery) -> security::audit::Result<Vec<AuditEvent>> {
        println!("  [AUDIT] Querying audit logs...");
        
        // Mock query results
        Ok(vec![
            AuditEvent::new(EventType::DataAccess)
                .with_user("user123".to_string())
                .with_resource("sensitive_data".to_string())
                .with_action("read".to_string()),
            AuditEvent::new(EventType::DataModification)
                .with_user("user123".to_string())
                .with_resource("user_profile".to_string())
                .with_action("update".to_string()),
        ])
    }

    async fn verify_integrity(&self, event_id: &str) -> security::audit::Result<bool> {
        println!("  [AUDIT] Verifying integrity of event: {}", event_id);
        Ok(true)
    }
}

/// Print a formatted compliance report
fn print_compliance_report(report: &ComplianceReport) {
    println!("\n╔════════════════════════════════════════════════════════════════╗");
    println!("║              COMPLIANCE REPORT                                 ║");
    println!("╚════════════════════════════════════════════════════════════════╝");
    println!("\nStandard: {:?}", report.standard);
    println!("Generated: {}", report.timestamp.format("%Y-%m-%d %H:%M:%S UTC"));
    println!("\nOverall Status: {:?}", report.overall_status);
    
    println!("\n┌─────────────────────────────────────────────────────────────┐");
    println!("│ Compliance Checks                                           │");
    println!("└─────────────────────────────────────────────────────────────┘");
    
    for check in &report.checks {
        let status_symbol = match check.status {
            ComplianceStatus::Compliant => "✓",
            ComplianceStatus::NonCompliant { .. } => "✗",
            ComplianceStatus::PartiallyCompliant { .. } => "⚠",
            ComplianceStatus::Unknown => "?",
        };
        
        let severity_label = match check.severity {
            ComplianceSeverity::Critical => "[CRITICAL]",
            ComplianceSeverity::High => "[HIGH]    ",
            ComplianceSeverity::Medium => "[MEDIUM]  ",
            ComplianceSeverity::Low => "[LOW]     ",
        };
        
        println!("\n{} {} {}", status_symbol, severity_label, check.check_name);
        println!("   Status: {:?}", check.status);
        
        if let ComplianceStatus::NonCompliant { issues } = &check.status {
            for issue in issues {
                println!("   Issue: {}", issue);
            }
        }
    }
    
    if !report.recommendations.is_empty() {
        println!("\n┌─────────────────────────────────────────────────────────────┐");
        println!("│ Recommendations                                             │");
        println!("└─────────────────────────────────────────────────────────────┘");
        for (i, rec) in report.recommendations.iter().enumerate() {
            println!("{}. {}", i + 1, rec);
        }
    }
    
    println!("\n════════════════════════════════════════════════════════════════\n");
}

#[tokio::main]
async fn main() -> Result<()> {
    println!("╔════════════════════════════════════════════════════════════════╗");
    println!("║        Security Module - Compliance Reporting Example         ║");
    println!("╚════════════════════════════════════════════════════════════════╝\n");

    // ========================================================================
    // 1. Create Compliance Manager
    // ========================================================================
    println!("┌─────────────────────────────────────────────────────────────┐");
    println!("│ Step 1: Initialize Compliance Manager                      │");
    println!("└─────────────────────────────────────────────────────────────┘\n");
    
    let config = security::compliance::ComplianceConfig {
        gdpr_enabled: true,
        hipaa_enabled: false,
        pci_dss_enabled: false,
        sox_enabled: false,
    };
    
    let mut compliance = ComplianceManager::new(config);
    println!("✓ Compliance manager initialized\n");

    // ========================================================================
    // 2. Register Compliance Checks
    // ========================================================================
    println!("┌─────────────────────────────────────────────────────────────┐");
    println!("│ Step 2: Register Compliance Checks                         │");
    println!("└─────────────────────────────────────────────────────────────┘\n");
    
    compliance.register_check(Box::new(EncryptionEnabledCheck));
    println!("✓ Registered: Encryption Enabled Check");
    
    compliance.register_check(Box::new(AuditLogRetentionCheck {
        required_retention_days: 365,
    }));
    println!("✓ Registered: Audit Log Retention Check");
    
    compliance.register_check(Box::new(AccessControlCheck));
    println!("✓ Registered: Access Control Check");
    
    #[cfg(feature = "gdpr")]
    {
        compliance.register_check(Box::new(GdprConsentCheck));
        println!("✓ Registered: GDPR Consent Check");
    }
    
    println!();

    // ========================================================================
    // 3. Run Compliance Checks
    // ========================================================================
    println!("┌─────────────────────────────────────────────────────────────┐");
    println!("│ Step 3: Run Compliance Checks                              │");
    println!("└─────────────────────────────────────────────────────────────┘\n");
    
    let report = compliance.run_checks()?;
    println!("\n✓ Compliance checks completed\n");

    // ========================================================================
    // 4. Display Compliance Report
    // ========================================================================
    print_compliance_report(&report);

    // ========================================================================
    // 5. Query Audit Logs for Compliance
    // ========================================================================
    println!("┌─────────────────────────────────────────────────────────────┐");
    println!("│ Step 4: Query Audit Logs for Compliance                    │");
    println!("└─────────────────────────────────────────────────────────────┘\n");
    
    let audit_logger = Arc::new(MockAuditLogger);
    
    // Query data access events for the last 30 days
    let query = AuditQuery::builder()
        .time_range(Utc::now() - Duration::days(30), Utc::now())
        .event_type(EventType::DataAccess)
        .user_id("user123".to_string())
        .limit(100)
        .build();
    
    println!("Querying audit logs for data access events...");
    let events = audit_logger.query(&query).await?;
    println!("✓ Found {} audit events\n", events.len());
    
    for (i, event) in events.iter().enumerate() {
        println!(
            "  Event {}: {} accessed {} (action: {})",
            i + 1,
            event.user_id.as_ref().unwrap_or(&"unknown".to_string()),
            event.resource.as_ref().unwrap_or(&"unknown".to_string()),
            event.action.as_ref().unwrap_or(&"unknown".to_string())
        );
    }
    println!();

    // ========================================================================
    // 6. GDPR Features (if enabled)
    // ========================================================================
    #[cfg(feature = "gdpr")]
    {
        println!("┌─────────────────────────────────────────────────────────────┐");
        println!("│ Step 5: Demonstrate GDPR Features                          │");
        println!("└─────────────────────────────────────────────────────────────┘\n");
        
        let data_registry = Arc::new(MockDataRegistry);
        let consent_manager = Arc::new(MockConsentManager);
        
        let gdpr_config = security::compliance::gdpr::GdprConfig {
            data_retention_days: 365,
            anonymization_enabled: true,
            consent_required: true,
            breach_notification_hours: 72,
        };
        
        let gdpr = GdprCompliance::new(
            gdpr_config,
            data_registry.clone(),
            consent_manager.clone(),
            audit_logger.clone(),
        );
        
        println!("✓ GDPR compliance manager initialized\n");
        
        // ────────────────────────────────────────────────────────────────
        // 6a. Consent Management
        // ────────────────────────────────────────────────────────────────
        println!("─── Consent Management ───\n");
        
        let user_id = "user123";
        
        // Record consent
        println!("Recording user consent...");
        gdpr.record_consent(user_id, "marketing", true).await?;
        gdpr.record_consent(user_id, "analytics", false).await?;
        println!();
        
        // Check consent
        println!("Checking consent status...");
        let has_marketing_consent = gdpr.check_consent(user_id, "marketing").await?;
        let has_analytics_consent = gdpr.check_consent(user_id, "analytics").await?;
        println!("  Marketing consent: {}", has_marketing_consent);
        println!("  Analytics consent: {}", has_analytics_consent);
        println!();
        
        // Get consent history
        println!("Retrieving consent history...");
        let history = consent_manager.get_consent_history(user_id).await?;
        println!("  Found {} consent records:", history.len());
        for record in &history {
            println!(
                "    - {}: {} ({})",
                record.purpose,
                if record.granted { "granted" } else { "denied" },
                record.timestamp.format("%Y-%m-%d")
            );
        }
        println!();
        
        // ────────────────────────────────────────────────────────────────
        // 6b. Data Portability (Right to Data Portability)
        // ────────────────────────────────────────────────────────────────
        println!("─── Data Portability (Article 20) ───\n");
        
        println!("Exporting user data in JSON format...");
        let export_json = gdpr.data_portability(user_id, ExportFormat::JSON).await?;
        println!("✓ Exported {} bytes in JSON format", export_json.len());
        
        println!("\nExporting user data in CSV format...");
        let export_csv = gdpr.data_portability(user_id, ExportFormat::CSV).await?;
        println!("✓ Exported {} bytes in CSV format", export_csv.len());
        
        println!("\nExporting user data in XML format...");
        let export_xml = gdpr.data_portability(user_id, ExportFormat::XML).await?;
        println!("✓ Exported {} bytes in XML format", export_xml.len());
        println!();
        
        // ────────────────────────────────────────────────────────────────
        // 6c. Right to Erasure (Right to be Forgotten)
        // ────────────────────────────────────────────────────────────────
        println!("─── Right to Erasure (Article 17) ───\n");
        
        println!("Processing erasure request for user: {}", user_id);
        println!("Finding all personal data...");
        let data_locations = data_registry.find_user_data(user_id).await?;
        println!("  Found data in {} locations:", data_locations.len());
        for location in &data_locations {
            println!(
                "    - {} at {} (purpose: {})",
                location.data_type, location.location, location.purpose
            );
        }
        println!();
        
        println!("Executing erasure...");
        let erasure_report = gdpr.right_to_erasure(user_id).await?;
        println!("✓ Erasure completed:");
        println!("  Records deleted: {}", erasure_report.records_deleted);
        println!("  Locations processed: {}", erasure_report.locations_processed);
        println!("  Completion time: {}", erasure_report.completed_at.format("%Y-%m-%d %H:%M:%S UTC"));
        println!();
        
        // ────────────────────────────────────────────────────────────────
        // 6d. Data Breach Notification (Article 33)
        // ────────────────────────────────────────────────────────────────
        println!("─── Data Breach Notification (Article 33) ───\n");
        
        let breach = DataBreach {
            id: "BREACH-2024-001".to_string(),
            discovered_at: Utc::now(),
            description: "Unauthorized access to user database detected".to_string(),
            affected_users: vec!["user123".to_string(), "user456".to_string()],
            data_types: vec!["email".to_string(), "name".to_string()],
            severity: security::compliance::gdpr::BreachSeverity::High,
            mitigation: "Access revoked, passwords reset, users notified".to_string(),
        };
        
        println!("Processing data breach notification...");
        println!("  Breach ID: {}", breach.id);
        println!("  Severity: {:?}", breach.severity);
        println!("  Affected users: {}", breach.affected_users.len());
        println!("  Data types: {}", breach.data_types.join(", "));
        
        gdpr.breach_notification(breach).await?;
        println!("✓ Breach notification processed (72-hour requirement)");
        println!("  - Supervisory authority notified");
        println!("  - Affected individuals notified");
        println!("  - Incident documented in audit log");
        println!();
    }

    // ========================================================================
    // Summary
    // ========================================================================
    println!("┌─────────────────────────────────────────────────────────────┐");
    println!("│ Summary                                                     │");
    println!("└─────────────────────────────────────────────────────────────┘\n");
    
    println!("This example demonstrated:");
    println!("  ✓ Compliance manager configuration");
    println!("  ✓ Registration and execution of compliance checks");
    println!("  ✓ Compliance report generation");
    println!("  ✓ Audit log queries for compliance purposes");
    
    #[cfg(feature = "gdpr")]
    println!("  ✓ GDPR consent management");
    #[cfg(feature = "gdpr")]
    println!("  ✓ GDPR data portability (Article 20)");
    #[cfg(feature = "gdpr")]
    println!("  ✓ GDPR right to erasure (Article 17)");
    #[cfg(feature = "gdpr")]
    println!("  ✓ GDPR breach notification (Article 33)");
    
    println!("\nFor production use:");
    println!("  • Implement actual data registry with database integration");
    println!("  • Store consent records in persistent storage");
    println!("  • Configure proper audit log retention policies");
    println!("  • Implement automated compliance monitoring");
    println!("  • Set up alerts for compliance violations");
    println!("  • Regular compliance audits and reviews");
    println!("  • Document all compliance procedures");
    
    println!("\n════════════════════════════════════════════════════════════════");
    println!("Example completed successfully!");
    println!("════════════════════════════════════════════════════════════════\n");

    Ok(())
}