//! Compliance Module
//!
//! This module provides comprehensive compliance features for various regulatory standards
//! including GDPR, HIPAA, PCI-DSS, and SOX. It offers automated compliance checks, reporting,
//! and enforcement mechanisms to help ensure your application meets regulatory requirements.
//!
//! # Supported Standards
//!
//! - **GDPR** (General Data Protection Regulation): EU data protection and privacy regulation
//!   - Right to erasure (right to be forgotten)
//!   - Data portability
//!   - Consent management
//!   - Data breach notification (72-hour requirement)
//!
//! - **HIPAA** (Health Insurance Portability and Accountability Act): US healthcare data protection
//!   - Protected Health Information (PHI) security
//!   - Access controls and audit trails
//!   - Minimum necessary access principle
//!   - 6-year audit log retention
//!
//! - **PCI-DSS** (Payment Card Industry Data Security Standard): Payment card data security
//!   - Cardholder data protection
//!   - Tokenization and encryption
//!   - Access controls and monitoring
//!   - Network segmentation
//!
//! - **SOX** (Sarbanes-Oxley Act): Financial data integrity and controls
//!   - Immutable audit trails
//!   - Segregation of duties
//!   - Change management
//!   - 7-year audit log retention
//!
//! # Features
//!
//! Each compliance standard is available as an optional feature:
//! - `gdpr` - Enable GDPR compliance features
//! - `hipaa` - Enable HIPAA compliance features
//! - `pci-dss` - Enable PCI-DSS compliance features
//! - `sox` - Enable SOX compliance features
//!
//! # Architecture
//!
//! The compliance module is built around the `ComplianceCheck` trait, which defines
//! a standard interface for implementing compliance checks. The `ComplianceManager`
//! orchestrates multiple checks and generates comprehensive compliance reports.
//!
//! # Usage Example
//!
//! ```rust,no_run
//! use dabstract_security::compliance::{
//!     ComplianceManager, ComplianceConfig, ComplianceStandard, ComplianceCheck
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Create compliance configuration
//! let config = ComplianceConfig {
//!     enabled_standards: vec![ComplianceStandard::GDPR, ComplianceStandard::HIPAA],
//!     auto_remediation: false,
//!     report_format: Default::default(),
//! };
//!
//! // Create compliance manager
//! let mut manager = ComplianceManager::new(config);
//!
//! // Register custom compliance checks
//! // manager.register_check(Box::new(MyCustomCheck));
//!
//! // Run all compliance checks
//! let report = manager.run_checks()?;
//!
//! // Review compliance status
//! println!("Overall Status: {:?}", report.overall_status);
//! for check_result in &report.checks {
//!     println!("  {}: {:?}", check_result.check_name, check_result.status);
//! }
//!
//! // Generate recommendations
//! for recommendation in &report.recommendations {
//!     println!("Recommendation: {}", recommendation);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Compliance Checks
//!
//! Compliance checks are implemented using the `ComplianceCheck` trait:
//!
//! ```rust
//! use dabstract_security::compliance::{
//!     ComplianceCheck, ComplianceStatus, ComplianceSeverity, ComplianceResult
//! };
//!
//! struct EncryptionCheck;
//!
//! impl ComplianceCheck for EncryptionCheck {
//!     fn check(&self) -> ComplianceResult<ComplianceStatus> {
//!         // Implement your compliance check logic
//!         Ok(ComplianceStatus::Compliant)
//!     }
//!
//!     fn name(&self) -> &str {
//!         "Encryption Enabled"
//!     }
//!
//!     fn description(&self) -> &str {
//!         "Verifies that encryption is enabled for sensitive data"
//!     }
//!
//!     fn severity(&self) -> ComplianceSeverity {
//!         ComplianceSeverity::Critical
//!     }
//! }
//! ```
//!
//! # Best Practices
//!
//! 1. **Regular Audits**: Run compliance checks regularly (daily or weekly)
//! 2. **Automated Monitoring**: Integrate compliance checks into CI/CD pipelines
//! 3. **Documentation**: Maintain documentation of compliance measures
//! 4. **Incident Response**: Have procedures for handling compliance violations
//! 5. **Training**: Ensure team members understand compliance requirements
//! 6. **Data Minimization**: Only collect and retain necessary data
//! 7. **Access Controls**: Implement least privilege access
//! 8. **Audit Trails**: Maintain comprehensive, tamper-proof audit logs

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::Result as ComplianceResult;

// Conditionally compile compliance standard modules based on features
#[cfg(feature = "gdpr")]
pub mod gdpr;

#[cfg(feature = "hipaa")]
pub mod hipaa;

#[cfg(feature = "pci-dss")]
pub mod pci_dss;

#[cfg(feature = "sox")]
pub mod sox;

// Re-export compliance types from feature-gated modules
#[cfg(feature = "gdpr")]
pub use gdpr::{GdprCompliance, GdprConfig};

#[cfg(feature = "hipaa")]
pub use hipaa::{HipaaCompliance, HipaaConfig};

#[cfg(feature = "pci-dss")]
pub use pci_dss::{PciDssCompliance, PciDssConfig};

#[cfg(feature = "sox")]
pub use sox::{SoxCompliance, SoxConfig};

/// Trait for implementing compliance checks
///
/// This trait defines the interface for compliance checks. Each check should
/// verify a specific compliance requirement and return a status indicating
/// whether the requirement is met.
///
/// # Example
///
/// ```rust
/// use dabstract_security::compliance::{
///     ComplianceCheck, ComplianceStatus, ComplianceSeverity, ComplianceResult
/// };
///
/// struct DataEncryptionCheck {
///     encryption_enabled: bool,
/// }
///
/// impl ComplianceCheck for DataEncryptionCheck {
///     fn check(&self) -> ComplianceResult<ComplianceStatus> {
///         if self.encryption_enabled {
///             Ok(ComplianceStatus::Compliant)
///         } else {
///             Ok(ComplianceStatus::NonCompliant {
///                 issues: vec!["Data encryption is not enabled".to_string()],
///             })
///         }
///     }
///
///     fn name(&self) -> &str {
///         "Data Encryption Check"
///     }
///
///     fn description(&self) -> &str {
///         "Verifies that data encryption is enabled for all sensitive data"
///     }
///
///     fn severity(&self) -> ComplianceSeverity {
///         ComplianceSeverity::Critical
///     }
/// }
/// ```
pub trait ComplianceCheck: Send + Sync {
    /// Run the compliance check
    ///
    /// Returns the compliance status indicating whether the check passed,
    /// failed, or is partially compliant.
    fn check(&self) -> ComplianceResult<ComplianceStatus>;

    /// Get the name of the compliance check
    ///
    /// Should be a short, descriptive name for the check.
    fn name(&self) -> &str;

    /// Get a detailed description of what the check verifies
    ///
    /// Should explain the compliance requirement being checked and why it matters.
    fn description(&self) -> &str;

    /// Get the severity level of this compliance requirement
    ///
    /// Indicates how critical this requirement is for overall compliance.
    fn severity(&self) -> ComplianceSeverity;
}

/// Status of a compliance check
///
/// Represents the result of running a compliance check, indicating whether
/// the system is compliant, non-compliant, or partially compliant with
/// the requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceStatus {
    /// Fully compliant with the requirement
    Compliant,

    /// Not compliant with the requirement
    ///
    /// Includes a list of specific issues that need to be addressed.
    NonCompliant {
        /// Specific issues preventing compliance
        issues: Vec<String>,
    },

    /// Partially compliant with the requirement
    ///
    /// Some aspects of the requirement are met, but others are not.
    PartiallyCompliant {
        /// Issues that need to be addressed for full compliance
        issues: Vec<String>,
    },

    /// Compliance status cannot be determined
    ///
    /// This may occur if the check cannot be performed due to missing
    /// information or system unavailability.
    Unknown,
}

impl ComplianceStatus {
    /// Check if the status indicates full compliance
    pub fn is_compliant(&self) -> bool {
        matches!(self, ComplianceStatus::Compliant)
    }

    /// Check if the status indicates non-compliance
    pub fn is_non_compliant(&self) -> bool {
        matches!(self, ComplianceStatus::NonCompliant { .. })
    }

    /// Check if the status indicates partial compliance
    pub fn is_partially_compliant(&self) -> bool {
        matches!(self, ComplianceStatus::PartiallyCompliant { .. })
    }

    /// Get the issues associated with this status
    pub fn issues(&self) -> Vec<String> {
        match self {
            ComplianceStatus::NonCompliant { issues } => issues.clone(),
            ComplianceStatus::PartiallyCompliant { issues } => issues.clone(),
            _ => Vec::new(),
        }
    }
}

impl fmt::Display for ComplianceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComplianceStatus::Compliant => write!(f, "Compliant"),
            ComplianceStatus::NonCompliant { issues } => {
                write!(f, "Non-Compliant ({} issues)", issues.len())
            }
            ComplianceStatus::PartiallyCompliant { issues } => {
                write!(f, "Partially Compliant ({} issues)", issues.len())
            }
            ComplianceStatus::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Severity level of a compliance requirement
///
/// Indicates the importance and priority of a compliance requirement.
/// Critical requirements must be addressed immediately, while lower
/// severity issues can be addressed over time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ComplianceSeverity {
    /// Critical compliance requirement
    ///
    /// Must be addressed immediately. Failure to comply may result in
    /// severe penalties, legal action, or system shutdown.
    Critical,

    /// High priority requirement
    ///
    /// Should be addressed as soon as possible. May result in penalties
    /// or audit findings if not addressed.
    High,

    /// Medium priority requirement
    ///
    /// Should be addressed in a reasonable timeframe. May be noted in
    /// audits but typically doesn't result in immediate penalties.
    Medium,

    /// Low priority requirement
    ///
    /// Nice to have but not strictly required. May be best practices
    /// or recommendations rather than hard requirements.
    Low,
}

impl fmt::Display for ComplianceSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComplianceSeverity::Critical => write!(f, "Critical"),
            ComplianceSeverity::High => write!(f, "High"),
            ComplianceSeverity::Medium => write!(f, "Medium"),
            ComplianceSeverity::Low => write!(f, "Low"),
        }
    }
}

/// Compliance standard or regulation
///
/// Represents the various compliance standards and regulations that
/// the system can check against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ComplianceStandard {
    /// General Data Protection Regulation (EU)
    ///
    /// EU regulation on data protection and privacy for individuals
    /// within the European Union and European Economic Area.
    GDPR,

    /// Health Insurance Portability and Accountability Act (US)
    ///
    /// US legislation that provides data privacy and security provisions
    /// for safeguarding medical information.
    HIPAA,

    /// Payment Card Industry Data Security Standard
    ///
    /// Information security standard for organizations that handle
    /// branded credit cards from major card schemes.
    PCIDSS,

    /// Sarbanes-Oxley Act (US)
    ///
    /// US federal law that sets requirements for all US public company
    /// boards, management, and public accounting firms regarding
    /// financial record keeping and reporting.
    SOX,
}

impl fmt::Display for ComplianceStandard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComplianceStandard::GDPR => write!(f, "GDPR"),
            ComplianceStandard::HIPAA => write!(f, "HIPAA"),
            ComplianceStandard::PCIDSS => write!(f, "PCI-DSS"),
            ComplianceStandard::SOX => write!(f, "SOX"),
        }
    }
}

/// Result of a single compliance check
///
/// Contains the outcome of running a specific compliance check,
/// including the status, severity, and detailed information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceCheckResult {
    /// Name of the compliance check
    pub check_name: String,

    /// Status of the check (compliant, non-compliant, etc.)
    pub status: ComplianceStatus,

    /// Severity level of this requirement
    pub severity: ComplianceSeverity,

    /// Detailed information about the check result
    pub details: String,
}

impl ComplianceCheckResult {
    /// Create a new compliance check result
    pub fn new(
        check_name: String,
        status: ComplianceStatus,
        severity: ComplianceSeverity,
        details: String,
    ) -> Self {
        Self {
            check_name,
            status,
            severity,
            details,
        }
    }
}

/// Comprehensive compliance report
///
/// Contains the results of all compliance checks for a specific standard,
/// along with an overall compliance status and recommendations for
/// achieving or maintaining compliance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    /// The compliance standard this report covers
    pub standard: ComplianceStandard,

    /// When this report was generated
    pub timestamp: DateTime<Utc>,

    /// Results of individual compliance checks
    pub checks: Vec<ComplianceCheckResult>,

    /// Overall compliance status
    pub overall_status: ComplianceStatus,

    /// Recommendations for achieving or maintaining compliance
    pub recommendations: Vec<String>,
}

impl ComplianceReport {
    /// Create a new compliance report
    pub fn new(standard: ComplianceStandard) -> Self {
        Self {
            standard,
            timestamp: Utc::now(),
            checks: Vec::new(),
            overall_status: ComplianceStatus::Unknown,
            recommendations: Vec::new(),
        }
    }

    /// Add a check result to the report
    pub fn add_check(&mut self, result: ComplianceCheckResult) {
        self.checks.push(result);
    }

    /// Add a recommendation to the report
    pub fn add_recommendation(&mut self, recommendation: String) {
        self.recommendations.push(recommendation);
    }

    /// Calculate and set the overall compliance status
    ///
    /// The overall status is determined by the worst status among all checks:
    /// - If any check is non-compliant, overall is non-compliant
    /// - If any check is partially compliant (and none are non-compliant), overall is partially compliant
    /// - If all checks are compliant, overall is compliant
    /// - If there are no checks or all are unknown, overall is unknown
    pub fn calculate_overall_status(&mut self) {
        if self.checks.is_empty() {
            self.overall_status = ComplianceStatus::Unknown;
            return;
        }

        let mut has_non_compliant = false;
        let mut has_partially_compliant = false;
        let mut all_issues = Vec::new();

        for check in &self.checks {
            match &check.status {
                ComplianceStatus::NonCompliant { issues } => {
                    has_non_compliant = true;
                    all_issues.extend(issues.clone());
                }
                ComplianceStatus::PartiallyCompliant { issues } => {
                    has_partially_compliant = true;
                    all_issues.extend(issues.clone());
                }
                ComplianceStatus::Compliant => {}
                ComplianceStatus::Unknown => {}
            }
        }

        self.overall_status = if has_non_compliant {
            ComplianceStatus::NonCompliant { issues: all_issues }
        } else if has_partially_compliant {
            ComplianceStatus::PartiallyCompliant { issues: all_issues }
        } else {
            ComplianceStatus::Compliant
        };
    }

    /// Get the number of compliant checks
    pub fn compliant_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status.is_compliant())
            .count()
    }

    /// Get the number of non-compliant checks
    pub fn non_compliant_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status.is_non_compliant())
            .count()
    }

    /// Get the number of partially compliant checks
    pub fn partially_compliant_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status.is_partially_compliant())
            .count()
    }
}

/// Configuration for the compliance manager
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceConfig {
    /// Compliance standards to check against
    pub enabled_standards: Vec<ComplianceStandard>,

    /// Whether to attempt automatic remediation of issues
    pub auto_remediation: bool,

    /// Report output format preferences
    pub report_format: ReportFormat,
}

impl Default for ComplianceConfig {
    fn default() -> Self {
        Self {
            enabled_standards: Vec::new(),
            auto_remediation: false,
            report_format: ReportFormat::default(),
        }
    }
}

/// Report output format configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportFormat {
    /// Include detailed check descriptions
    pub include_descriptions: bool,

    /// Include recommendations in report
    pub include_recommendations: bool,

    /// Include timestamp in report
    pub include_timestamp: bool,
}

impl Default for ReportFormat {
    fn default() -> Self {
        Self {
            include_descriptions: true,
            include_recommendations: true,
            include_timestamp: true,
        }
    }
}

/// Compliance manager for orchestrating compliance checks
///
/// The compliance manager maintains a registry of compliance checks and
/// provides methods to run checks and generate compliance reports.
///
/// # Example
///
/// ```rust
/// use dabstract_security::compliance::{
///     ComplianceManager, ComplianceConfig, ComplianceStandard
/// };
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let config = ComplianceConfig {
///     enabled_standards: vec![ComplianceStandard::GDPR],
///     auto_remediation: false,
///     report_format: Default::default(),
/// };
///
/// let mut manager = ComplianceManager::new(config);
///
/// // Register custom checks
/// // manager.register_check(Box::new(MyCheck));
///
/// // Run all checks
/// let report = manager.run_checks()?;
///
/// println!("Compliance Status: {:?}", report.overall_status);
/// # Ok(())
/// # }
/// ```
pub struct ComplianceManager {
    /// Registered compliance checks
    checks: Vec<Box<dyn ComplianceCheck>>,

    /// Compliance configuration
    config: ComplianceConfig,
}

impl ComplianceManager {
    /// Create a new compliance manager with the given configuration
    ///
    /// # Arguments
    ///
    /// * `config` - Configuration for the compliance manager
    ///
    /// # Example
    ///
    /// ```rust
    /// use dabstract_security::compliance::{ComplianceManager, ComplianceConfig};
    ///
    /// let config = ComplianceConfig::default();
    /// let manager = ComplianceManager::new(config);
    /// ```
    pub fn new(config: ComplianceConfig) -> Self {
        Self {
            checks: Vec::new(),
            config,
        }
    }

    /// Register a compliance check
    ///
    /// Adds a new compliance check to the manager's registry. The check
    /// will be included when `run_checks()` is called.
    ///
    /// # Arguments
    ///
    /// * `check` - The compliance check to register
    ///
    /// # Example
    ///
    /// ```rust
    /// use dabstract_security::compliance::{
    ///     ComplianceManager, ComplianceConfig, ComplianceCheck,
    ///     ComplianceStatus, ComplianceSeverity, ComplianceResult
    /// };
    ///
    /// struct MyCheck;
    ///
    /// impl ComplianceCheck for MyCheck {
    ///     fn check(&self) -> ComplianceResult<ComplianceStatus> {
    ///         Ok(ComplianceStatus::Compliant)
    ///     }
    ///     fn name(&self) -> &str { "My Check" }
    ///     fn description(&self) -> &str { "A custom check" }
    ///     fn severity(&self) -> ComplianceSeverity { ComplianceSeverity::Medium }
    /// }
    ///
    /// let mut manager = ComplianceManager::new(ComplianceConfig::default());
    /// manager.register_check(Box::new(MyCheck));
    /// ```
    pub fn register_check(&mut self, check: Box<dyn ComplianceCheck>) {
        self.checks.push(check);
    }

    /// Run all registered compliance checks
    ///
    /// Executes all registered compliance checks and generates a comprehensive
    /// compliance report. The report includes individual check results, an
    /// overall compliance status, and recommendations.
    ///
    /// # Returns
    ///
    /// A `ComplianceReport` containing the results of all checks
    ///
    /// # Errors
    ///
    /// Returns an error if any check fails to execute (not if the check
    /// finds non-compliance, but if the check itself encounters an error).
    ///
    /// # Example
    ///
    /// ```rust
    /// use dabstract_security::compliance::{ComplianceManager, ComplianceConfig};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let manager = ComplianceManager::new(ComplianceConfig::default());
    /// let report = manager.run_checks()?;
    ///
    /// println!("Overall Status: {:?}", report.overall_status);
    /// println!("Checks Run: {}", report.checks.len());
    /// # Ok(())
    /// # }
    /// ```
    pub fn run_checks(&self) -> ComplianceResult<ComplianceReport> {
        // Determine which standard to report on (use first enabled standard or GDPR as default)
        let standard = self
            .config
            .enabled_standards
            .first()
            .copied()
            .unwrap_or(ComplianceStandard::GDPR);

        let mut report = ComplianceReport::new(standard);

        // Run each registered check
        for check in &self.checks {
            let status = check.check()?;
            let result = ComplianceCheckResult::new(
                check.name().to_string(),
                status.clone(),
                check.severity(),
                check.description().to_string(),
            );

            // Generate recommendations for non-compliant checks
            if !status.is_compliant() {
                let recommendation = format!(
                    "Address issues in '{}': {}",
                    check.name(),
                    check.description()
                );
                report.add_recommendation(recommendation);
            }

            report.add_check(result);
        }

        // Calculate overall compliance status
        report.calculate_overall_status();

        // Add general recommendations based on overall status
        if !report.overall_status.is_compliant() {
            report.add_recommendation(
                "Review and address all non-compliant checks to achieve full compliance"
                    .to_string(),
            );
            report.add_recommendation(
                "Consider implementing automated compliance monitoring".to_string(),
            );
        }

        Ok(report)
    }

    /// Run a specific compliance check by name
    ///
    /// Executes a single compliance check identified by its name and returns
    /// the result.
    ///
    /// # Arguments
    ///
    /// * `check_name` - The name of the check to run
    ///
    /// # Returns
    ///
    /// A `ComplianceCheckResult` for the specified check
    ///
    /// # Errors
    ///
    /// Returns an error if the check is not found or if the check fails to execute.
    ///
    /// # Example
    ///
    /// ```rust
    /// use dabstract_security::compliance::{ComplianceManager, ComplianceConfig};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let manager = ComplianceManager::new(ComplianceConfig::default());
    ///
    /// // This would fail because no check is registered
    /// // let result = manager.run_check("My Check")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn run_check(&self, check_name: &str) -> ComplianceResult<ComplianceCheckResult> {
        let check = self
            .checks
            .iter()
            .find(|c| c.name() == check_name)
            .ok_or_else(|| {
                crate::error::SecurityError::Configuration(format!(
                    "Compliance check '{}' not found",
                    check_name
                ))
            })?;

        let status = check.check()?;
        Ok(ComplianceCheckResult::new(
            check.name().to_string(),
            status,
            check.severity(),
            check.description().to_string(),
        ))
    }

    /// Get the number of registered checks
    pub fn check_count(&self) -> usize {
        self.checks.len()
    }

    /// Get the names of all registered checks
    pub fn check_names(&self) -> Vec<String> {
        self.checks.iter().map(|c| c.name().to_string()).collect()
    }

    /// Get the configuration
    pub fn config(&self) -> &ComplianceConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockCompliantCheck;

    impl ComplianceCheck for MockCompliantCheck {
        fn check(&self) -> ComplianceResult<ComplianceStatus> {
            Ok(ComplianceStatus::Compliant)
        }

        fn name(&self) -> &str {
            "Mock Compliant Check"
        }

        fn description(&self) -> &str {
            "A mock check that always passes"
        }

        fn severity(&self) -> ComplianceSeverity {
            ComplianceSeverity::Medium
        }
    }

    struct MockNonCompliantCheck;

    impl ComplianceCheck for MockNonCompliantCheck {
        fn check(&self) -> ComplianceResult<ComplianceStatus> {
            Ok(ComplianceStatus::NonCompliant {
                issues: vec!["Test issue".to_string()],
            })
        }

        fn name(&self) -> &str {
            "Mock Non-Compliant Check"
        }

        fn description(&self) -> &str {
            "A mock check that always fails"
        }

        fn severity(&self) -> ComplianceSeverity {
            ComplianceSeverity::Critical
        }
    }

    #[test]
    fn test_compliance_status_is_compliant() {
        assert!(ComplianceStatus::Compliant.is_compliant());
        assert!(!ComplianceStatus::NonCompliant {
            issues: vec![]
        }
        .is_compliant());
    }

    #[test]
    fn test_compliance_status_issues() {
        let status = ComplianceStatus::NonCompliant {
            issues: vec!["Issue 1".to_string(), "Issue 2".to_string()],
        };
        assert_eq!(status.issues().len(), 2);
    }

    #[test]
    fn test_compliance_manager_new() {
        let config = ComplianceConfig::default();
        let manager = ComplianceManager::new(config);
        assert_eq!(manager.check_count(), 0);
    }

    #[test]
    fn test_compliance_manager_register_check() {
        let config = ComplianceConfig::default();
        let mut manager = ComplianceManager::new(config);

        manager.register_check(Box::new(MockCompliantCheck));
        assert_eq!(manager.check_count(), 1);
    }

    #[test]
    fn test_compliance_manager_run_checks() {
        let config = ComplianceConfig::default();
        let mut manager = ComplianceManager::new(config);

        manager.register_check(Box::new(MockCompliantCheck));
        manager.register_check(Box::new(MockNonCompliantCheck));

        let report = manager.run_checks().unwrap();
        assert_eq!(report.checks.len(), 2);
        assert!(report.overall_status.is_non_compliant());
    }

    #[test]
    fn test_compliance_manager_run_check() {
        let config = ComplianceConfig::default();
        let mut manager = ComplianceManager::new(config);

        manager.register_check(Box::new(MockCompliantCheck));

        let result = manager.run_check("Mock Compliant Check").unwrap();
        assert!(result.status.is_compliant());
    }

    #[test]
    fn test_compliance_report_calculate_overall_status() {
        let mut report = ComplianceReport::new(ComplianceStandard::GDPR);

        report.add_check(ComplianceCheckResult::new(
            "Check 1".to_string(),
            ComplianceStatus::Compliant,
            ComplianceSeverity::Medium,
            "Details".to_string(),
        ));

        report.calculate_overall_status();
        assert!(report.overall_status.is_compliant());

        report.add_check(ComplianceCheckResult::new(
            "Check 2".to_string(),
            ComplianceStatus::NonCompliant {
                issues: vec!["Issue".to_string()],
            },
            ComplianceSeverity::Critical,
            "Details".to_string(),
        ));

        report.calculate_overall_status();
        assert!(report.overall_status.is_non_compliant());
    }

    #[test]
    fn test_compliance_report_counts() {
        let mut report = ComplianceReport::new(ComplianceStandard::GDPR);

        report.add_check(ComplianceCheckResult::new(
            "Check 1".to_string(),
            ComplianceStatus::Compliant,
            ComplianceSeverity::Medium,
            "Details".to_string(),
        ));

        report.add_check(ComplianceCheckResult::new(
            "Check 2".to_string(),
            ComplianceStatus::NonCompliant {
                issues: vec!["Issue".to_string()],
            },
            ComplianceSeverity::Critical,
            "Details".to_string(),
        ));

        assert_eq!(report.compliant_count(), 1);
        assert_eq!(report.non_compliant_count(), 1);
    }
}