//! Oso policy engine integration for policy-based access control.
//!
//! This module provides integration with the Oso authorization library, which uses
//! the Polar declarative policy language for expressing authorization logic.
//!
//! # Polar Policy Language
//!
//! Polar is a declarative language designed specifically for authorization. It allows
//! you to express complex authorization rules in a clear, readable format.
//!
//! ## Example Policies
//!
//! ```polar
//! # Allow users to read their own resources
//! allow(user: User, "read", resource: Resource) if
//!     resource.owner_id = user.id;
//!
//! # Allow admins to do anything
//! allow(user: User, _action, _resource) if
//!     "admin" in user.roles;
//!
//! # ABAC rule: department-based access
//! allow(user: User, "read", resource: Resource) if
//!     user.department = resource.department;
//!
//! # Time-based access control
//! allow(user: User, "read", resource: Resource) if
//!     resource.classification = "public" and
//!     user.clearance_level >= resource.required_clearance;
//! ```
//!
//! # Usage
//!
//! ```rust,no_run
//! use dabstract_security::rbac::{OsoEngine, User, Action, Context, AccessControl};
//! use dabstract_security::config::RbacConfig;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create Oso engine
//! let mut engine = OsoEngine::new()?;
//!
//! // Load policy from file
//! engine.load_policy_file("policies/authorization.polar".into())?;
//!
//! // Or load policy from string
//! engine.load_policy_str(r#"
//!     allow(user: User, "read", resource) if
//!         "reader" in user.roles;
//! "#)?;
//!
//! // Check permission
//! let user = User::new("user123".to_string(), "alice".to_string())
//!     .with_role("reader".to_string());
//! let context = Context::new();
//! let allowed = engine.check_permission(&user, "documents", Action::Read, &context).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Type Registration
//!
//! Rust types must be registered with Oso to be used in policies. This module
//! automatically registers the `User` type and provides utilities for registering
//! custom resource types.

#[cfg(feature = "policy-based")]
use crate::config::RbacConfig;
#[cfg(feature = "policy-based")]
use crate::error::{AuthorizationError, AuthorizationResult, SecurityError};
#[cfg(feature = "policy-based")]
use crate::rbac::{AccessControl, Action, Context, Effect, Permission, Policy, User};
#[cfg(feature = "policy-based")]
use async_trait::async_trait;
#[cfg(feature = "policy-based")]
use oso::{Oso, PolarClass, ToPolar};
#[cfg(feature = "policy-based")]
use std::path::PathBuf;

/// Oso policy engine wrapper for policy-based access control.
///
/// This structure wraps the Oso authorization engine and implements the
/// `AccessControl` trait, allowing it to be used interchangeably with other
/// access control implementations.
#[cfg(feature = "policy-based")]
#[derive(Clone)]
pub struct OsoEngine {
    /// Oso instance
    oso: Oso,
    
    /// Loaded policy files
    policy_files: Vec<PathBuf>,
}

#[cfg(feature = "policy-based")]
impl OsoEngine {
    /// Create a new Oso engine with default configuration.
    ///
    /// This initializes the Oso engine and registers the `User` type for use
    /// in policies.
    ///
    /// # Returns
    ///
    /// Returns a new `OsoEngine` instance or an error if initialization fails.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use dabstract_security::rbac::OsoEngine;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let engine = OsoEngine::new()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new() -> AuthorizationResult<Self> {
        let mut oso = Oso::new();
        
        // Register User type with Oso
        oso.register_class(
            User::get_polar_class_builder()
                .name("User")
                .add_method("has_role", |user: &User, role: String| {
                    user.roles.contains(&role)
                })
                .add_method("has_group", |user: &User, group: String| {
                    user.groups.contains(&group)
                })
                .add_method("get_attribute", |user: &User, key: String| {
                    user.attributes.get(&key).cloned()
                })
                .build(),
        ).map_err(|e| AuthorizationError::PolicyEvaluationFailed(
            format!("Failed to register User class: {}", e)
        ))?;
        
        // Register Resource type (generic resource representation)
        oso.register_class(
            Resource::get_polar_class_builder()
                .name("Resource")
                .build(),
        ).map_err(|e| AuthorizationError::PolicyEvaluationFailed(
            format!("Failed to register Resource class: {}", e)
        ))?;
        
        Ok(Self {
            oso,
            policy_files: Vec::new(),
        })
    }
    
    /// Load a Polar policy file.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the Polar policy file
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the policy was loaded successfully, or an error if
    /// the file could not be read or the policy is invalid.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use dabstract_security::rbac::OsoEngine;
    /// use std::path::PathBuf;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut engine = OsoEngine::new()?;
    /// engine.load_policy_file(PathBuf::from("policies/authorization.polar"))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn load_policy_file(&mut self, path: PathBuf) -> AuthorizationResult<()> {
        if !path.exists() {
            return Err(AuthorizationError::InvalidPolicy {
                policy_id: path.display().to_string(),
                reason: "File does not exist".to_string(),
            });
        }
        
        self.oso.load_file(&path).map_err(|e| {
            AuthorizationError::InvalidPolicy {
                policy_id: path.display().to_string(),
                reason: format!("Failed to load policy file: {}", e),
            }
        })?;
        
        self.policy_files.push(path);
        Ok(())
    }
    
    /// Load a Polar policy from a string.
    ///
    /// # Arguments
    ///
    /// * `policy` - Polar policy source code
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the policy was loaded successfully, or an error if
    /// the policy is invalid.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use dabstract_security::rbac::OsoEngine;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut engine = OsoEngine::new()?;
    /// engine.load_policy_str(r#"
    ///     allow(user: User, "read", resource) if
    ///         "reader" in user.roles;
    /// "#)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn load_policy_str(&mut self, policy: &str) -> AuthorizationResult<()> {
        self.oso.load_str(policy).map_err(|e| {
            AuthorizationError::InvalidPolicy {
                policy_id: "inline".to_string(),
                reason: format!("Failed to load policy: {}", e),
            }
        })?;
        
        Ok(())
    }
    
    /// Create an Oso engine from RBAC configuration.
    ///
    /// This loads policies from the path specified in the configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - RBAC configuration
    ///
    /// # Returns
    ///
    /// Returns a new `OsoEngine` instance with policies loaded from the
    /// configuration, or an error if initialization or policy loading fails.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use dabstract_security::rbac::OsoEngine;
    /// use dabstract_security::config::RbacConfig;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = RbacConfig::default();
    /// let engine = OsoEngine::from_config(&config)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_config(config: &RbacConfig) -> AuthorizationResult<Self> {
        let mut engine = Self::new()?;
        
        // Load policies from configured path
        if let Some(ref policy_path) = config.policy_path {
            if policy_path.is_file() {
                engine.load_policy_file(policy_path.clone())?;
            } else if policy_path.is_dir() {
                // Load all .polar files in the directory
                let entries = std::fs::read_dir(policy_path).map_err(|e| {
                    AuthorizationError::InvalidPolicy {
                        policy_id: policy_path.display().to_string(),
                        reason: format!("Failed to read policy directory: {}", e),
                    }
                })?;
                
                for entry in entries {
                    let entry = entry.map_err(|e| {
                        AuthorizationError::InvalidPolicy {
                            policy_id: policy_path.display().to_string(),
                            reason: format!("Failed to read directory entry: {}", e),
                        }
                    })?;
                    
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) == Some("polar") {
                        engine.load_policy_file(path)?;
                    }
                }
            }
        }
        
        Ok(engine)
    }
    
    /// Test a policy with sample data.
    ///
    /// This is useful for validating policies during development.
    ///
    /// # Arguments
    ///
    /// * `user` - User to test
    /// * `action` - Action to test
    /// * `resource` - Resource to test
    ///
    /// # Returns
    ///
    /// Returns `true` if the policy allows the action, `false` otherwise.
    pub fn test_policy(
        &self,
        user: &User,
        action: &str,
        resource: &Resource,
    ) -> AuthorizationResult<bool> {
        self.oso
            .is_allowed(user.clone(), action.to_string(), resource.clone())
            .map_err(|e| AuthorizationError::PolicyEvaluationFailed(
                format!("Policy evaluation failed: {}", e)
            ))
    }
    
    /// Clear all loaded policies.
    ///
    /// This removes all policies from the Oso engine, allowing you to reload
    /// them or load different policies.
    pub fn clear_policies(&mut self) -> AuthorizationResult<()> {
        self.oso.clear_rules().map_err(|e| {
            AuthorizationError::PolicyEvaluationFailed(
                format!("Failed to clear policies: {}", e)
            )
        })?;
        
        self.policy_files.clear();
        Ok(())
    }
    
    /// Get the list of loaded policy files.
    pub fn policy_files(&self) -> &[PathBuf] {
        &self.policy_files
    }
}

#[cfg(feature = "policy-based")]
#[async_trait]
impl AccessControl for OsoEngine {
    async fn check_permission(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        _context: &Context,
    ) -> AuthorizationResult<bool> {
        // Convert Action enum to string for Oso
        let action_str = action_to_string(&action);
        
        // Create a generic resource representation
        let resource_obj = Resource {
            id: resource.to_string(),
            resource_type: resource.to_string(),
            attributes: std::collections::HashMap::new(),
        };
        
        // Use Oso's is_allowed method
        self.oso
            .is_allowed(user.clone(), action_str, resource_obj)
            .map_err(|e| AuthorizationError::PolicyEvaluationFailed(
                format!("Oso policy evaluation failed: {}", e)
            ))
    }
    
    async fn grant_role(&self, _user_id: &str, _role: &str) -> AuthorizationResult<()> {
        // Oso doesn't manage user data directly, so this is a no-op
        // In a real implementation, you would update the user in your data store
        Err(AuthorizationError::PolicyEvaluationFailed(
            "OsoEngine does not manage user roles directly. Update user data in your data store.".to_string()
        ))
    }
    
    async fn revoke_role(&self, _user_id: &str, _role: &str) -> AuthorizationResult<()> {
        // Oso doesn't manage user data directly, so this is a no-op
        Err(AuthorizationError::PolicyEvaluationFailed(
            "OsoEngine does not manage user roles directly. Update user data in your data store.".to_string()
        ))
    }
    
    async fn grant_permission(&self, _role: &str, _permission: Permission) -> AuthorizationResult<()> {
        // Oso uses policies, not direct permission grants
        Err(AuthorizationError::PolicyEvaluationFailed(
            "OsoEngine uses policy-based access control. Define permissions in Polar policies.".to_string()
        ))
    }
    
    async fn revoke_permission(&self, _role: &str, _permission: Permission) -> AuthorizationResult<()> {
        // Oso uses policies, not direct permission grants
        Err(AuthorizationError::PolicyEvaluationFailed(
            "OsoEngine uses policy-based access control. Define permissions in Polar policies.".to_string()
        ))
    }
    
    async fn create_policy(&self, _policy: Policy) -> AuthorizationResult<()> {
        // Oso policies are defined in Polar language, not as Policy objects
        Err(AuthorizationError::PolicyEvaluationFailed(
            "OsoEngine uses Polar policy language. Use load_policy_str or load_policy_file.".to_string()
        ))
    }
    
    async fn delete_policy(&self, _policy_id: &str) -> AuthorizationResult<()> {
        // Oso doesn't support deleting individual policies
        Err(AuthorizationError::PolicyEvaluationFailed(
            "OsoEngine does not support deleting individual policies. Use clear_policies to remove all policies.".to_string()
        ))
    }
    
    async fn evaluate_policies(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<Effect> {
        let allowed = self.check_permission(user, resource, action, context).await?;
        
        if allowed {
            Ok(Effect::Allow)
        } else {
            Ok(Effect::Deny)
        }
    }
}

/// Generic resource representation for Oso policies.
///
/// This structure represents a resource in the system. You can extend this
/// or create custom resource types for your specific use case.
#[cfg(feature = "policy-based")]
#[derive(Clone, Debug, PolarClass)]
pub struct Resource {
    /// Resource identifier
    #[polar(attribute)]
    pub id: String,
    
    /// Resource type (e.g., "document", "user", "order")
    #[polar(attribute)]
    pub resource_type: String,
    
    /// Resource attributes for ABAC
    #[polar(attribute)]
    pub attributes: std::collections::HashMap<String, String>,
}

#[cfg(feature = "policy-based")]
impl Resource {
    /// Create a new resource.
    pub fn new(id: String, resource_type: String) -> Self {
        Self {
            id,
            resource_type,
            attributes: std::collections::HashMap::new(),
        }
    }
    
    /// Add an attribute to the resource.
    pub fn with_attribute(mut self, key: String, value: String) -> Self {
        self.attributes.insert(key, value);
        self
    }
}

/// Convert Action enum to string for Oso.
#[cfg(feature = "policy-based")]
fn action_to_string(action: &Action) -> String {
    match action {
        Action::Create => "create".to_string(),
        Action::Read => "read".to_string(),
        Action::Update => "update".to_string(),
        Action::Delete => "delete".to_string(),
        Action::Execute => "execute".to_string(),
        Action::Grant => "grant".to_string(),
        Action::Revoke => "revoke".to_string(),
        Action::Admin => "admin".to_string(),
        Action::Custom(s) => s.clone(),
    }
}

/// Implement PolarClass for User to make it usable in Oso policies.
#[cfg(feature = "policy-based")]
impl PolarClass for User {
    fn get_polar_class_builder() -> oso::ClassBuilder<Self> {
        oso::Class::builder()
    }
}

/// Implement ToPolar for User to convert it to Polar values.
#[cfg(feature = "policy-based")]
impl ToPolar for User {
    fn to_polar(self) -> oso::PolarValue {
        oso::PolarValue::Instance(oso::Instance::new(self))
    }
}

// ============================================================================
// Example Polar Policies
// ============================================================================

/// Example Polar policies for common authorization scenarios.
///
/// These can be used as templates or starting points for your own policies.
#[cfg(feature = "policy-based")]
pub mod example_policies {
    /// Basic role-based access control policy.
    ///
    /// Allows users with specific roles to perform actions.
    pub const RBAC_POLICY: &str = r#"
        # Allow admins to do anything
        allow(user: User, _action, _resource) if
            user.has_role("admin");
        
        # Allow users to read resources
        allow(user: User, "read", _resource) if
            user.has_role("user");
        
        # Allow editors to read and write
        allow(user: User, action, _resource) if
            user.has_role("editor") and
            action in ["read", "update"];
    "#;
    
    /// Ownership-based access control policy.
    ///
    /// Allows users to access resources they own.
    pub const OWNERSHIP_POLICY: &str = r#"
        # Allow users to access their own resources
        allow(user: User, _action, resource: Resource) if
            resource.attributes.get("owner_id") = user.id;
    "#;
    
    /// Department-based access control policy (ABAC).
    ///
    /// Allows users to access resources in their department.
    pub const DEPARTMENT_POLICY: &str = r#"
        # Allow users to read resources in their department
        allow(user: User, "read", resource: Resource) if
            user.get_attribute("department") = resource.attributes.get("department");
    "#;
    
    /// Hierarchical access control policy.
    ///
    /// Allows managers to access resources of their subordinates.
    pub const HIERARCHICAL_POLICY: &str = r#"
        # Allow managers to access subordinate resources
        allow(user: User, action, resource: Resource) if
            user.has_role("manager") and
            resource.attributes.get("department") = user.get_attribute("department") and
            action in ["read", "update"];
    "#;
    
    /// Time-based access control policy.
    ///
    /// Allows access only during business hours (requires custom implementation).
    pub const TIME_BASED_POLICY: &str = r#"
        # Allow access during business hours
        # Note: This requires implementing time checking in Rust
        allow(user: User, "read", resource: Resource) if
            resource.attributes.get("classification") = "public";
    "#;
    
    /// Clearance-based access control policy.
    ///
    /// Allows access based on security clearance level.
    pub const CLEARANCE_POLICY: &str = r#"
        # Allow access if user clearance >= resource classification
        allow(user: User, "read", resource: Resource) if
            user.get_attribute("clearance_level") >= resource.attributes.get("classification_level");
    "#;
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(all(test, feature = "policy-based"))]
mod tests {
    use super::*;
    use crate::rbac::AttributeValue;
    
    #[tokio::test]
    async fn test_oso_engine_creation() {
        let engine = OsoEngine::new();
        assert!(engine.is_ok());
    }
    
    #[tokio::test]
    async fn test_load_policy_str() {
        let mut engine = OsoEngine::new().unwrap();
        
        let policy = r#"
            allow(user: User, "read", _resource) if
                user.has_role("reader");
        "#;
        
        let result = engine.load_policy_str(policy);
        assert!(result.is_ok());
    }
    
    #[tokio::test]
    async fn test_simple_rbac_policy() {
        let mut engine = OsoEngine::new().unwrap();
        
        engine.load_policy_str(r#"
            allow(user: User, "read", _resource) if
                user.has_role("reader");
        "#).unwrap();
        
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("reader".to_string());
        
        let context = Context::new();
        let allowed = engine.check_permission(&user, "documents", Action::Read, &context).await.unwrap();
        
        assert!(allowed);
    }
    
    #[tokio::test]
    async fn test_admin_policy() {
        let mut engine = OsoEngine::new().unwrap();
        
        engine.load_policy_str(r#"
            allow(user: User, _action, _resource) if
                user.has_role("admin");
        "#).unwrap();
        
        let user = User::new("user123".to_string(), "admin".to_string())
            .with_role("admin".to_string());
        
        let context = Context::new();
        
        // Admin should be able to do anything
        assert!(engine.check_permission(&user, "documents", Action::Read, &context).await.unwrap());
        assert!(engine.check_permission(&user, "documents", Action::Write, &context).await.unwrap());
        assert!(engine.check_permission(&user, "documents", Action::Delete, &context).await.unwrap());
    }
    
    #[tokio::test]
    async fn test_deny_without_role() {
        let mut engine = OsoEngine::new().unwrap();
        
        engine.load_policy_str(r#"
            allow(user: User, "read", _resource) if
                user.has_role("reader");
        "#).unwrap();
        
        let user = User::new("user123".to_string(), "alice".to_string());
        
        let context = Context::new();
        let allowed = engine.check_permission(&user, "documents", Action::Read, &context).await.unwrap();
        
        assert!(!allowed);
    }
    
    #[tokio::test]
    async fn test_group_based_policy() {
        let mut engine = OsoEngine::new().unwrap();
        
        engine.load_policy_str(r#"
            allow(user: User, "read", _resource) if
                user.has_group("engineering");
        "#).unwrap();
        
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_group("engineering".to_string());
        
        let context = Context::new();
        let allowed = engine.check_permission(&user, "documents", Action::Read, &context).await.unwrap();
        
        assert!(allowed);
    }
    
    #[tokio::test]
    async fn test_attribute_based_policy() {
        let mut engine = OsoEngine::new().unwrap();
        
        engine.load_policy_str(r#"
            allow(user: User, "read", resource: Resource) if
                user.get_attribute("department") = resource.attributes.get("department");
        "#).unwrap();
        
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("department".to_string(), AttributeValue::String("engineering".to_string()));
        
        let resource = Resource::new("doc1".to_string(), "document".to_string())
            .with_attribute("department".to_string(), "engineering".to_string());
        
        let result = engine.test_policy(&user, "read", &resource);
        assert!(result.is_ok());
        assert!(result.unwrap());
    }
    
    #[tokio::test]
    async fn test_multiple_policies() {
        let mut engine = OsoEngine::new().unwrap();
        
        engine.load_policy_str(r#"
            allow(user: User, "read", _resource) if
                user.has_role("reader");
            
            allow(user: User, "write", _resource) if
                user.has_role("writer");
        "#).unwrap();
        
        let reader = User::new("user1".to_string(), "alice".to_string())
            .with_role("reader".to_string());
        
        let writer = User::new("user2".to_string(), "bob".to_string())
            .with_role("writer".to_string());
        
        let context = Context::new();
        
        assert!(engine.check_permission(&reader, "documents", Action::Read, &context).await.unwrap());
        assert!(!engine.check_permission(&reader, "documents", Action::Update, &context).await.unwrap());
        
        assert!(!engine.check_permission(&writer, "documents", Action::Read, &context).await.unwrap());
        assert!(engine.check_permission(&writer, "documents", Action::Update, &context).await.unwrap());
    }
    
    #[tokio::test]
    async fn test_evaluate_policies() {
        let mut engine = OsoEngine::new().unwrap();
        
        engine.load_policy_str(r#"
            allow(user: User, "read", _resource) if
                user.has_role("reader");
        "#).unwrap();
        
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("reader".to_string());
        
        let context = Context::new();
        let effect = engine.evaluate_policies(&user, "documents", Action::Read, &context).await.unwrap();
        
        assert_eq!(effect, Effect::Allow);
    }
    
    #[tokio::test]
    async fn test_clear_policies() {
        let mut engine = OsoEngine::new().unwrap();
        
        engine.load_policy_str(r#"
            allow(user: User, "read", _resource) if
                user.has_role("reader");
        "#).unwrap();
        
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("reader".to_string());
        
        let context = Context::new();
        assert!(engine.check_permission(&user, "documents", Action::Read, &context).await.unwrap());
        
        engine.clear_policies().unwrap();
        
        // After clearing, no policies should match
        assert!(!engine.check_permission(&user, "documents", Action::Read, &context).await.unwrap());
    }
    
    #[tokio::test]
    async fn test_invalid_policy() {
        let mut engine = OsoEngine::new().unwrap();
        
        let result = engine.load_policy_str("invalid polar syntax {{{");
        assert!(result.is_err());
    }
    
    #[tokio::test]
    async fn test_action_conversion() {
        assert_eq!(action_to_string(&Action::Create), "create");
        assert_eq!(action_to_string(&Action::Read), "read");
        assert_eq!(action_to_string(&Action::Update), "update");
        assert_eq!(action_to_string(&Action::Delete), "delete");
        assert_eq!(action_to_string(&Action::Execute), "execute");
        assert_eq!(action_to_string(&Action::Grant), "grant");
        assert_eq!(action_to_string(&Action::Revoke), "revoke");
        assert_eq!(action_to_string(&Action::Admin), "admin");
        assert_eq!(action_to_string(&Action::Custom("custom".to_string())), "custom");
    }
    
    #[tokio::test]
    async fn test_resource_creation() {
        let resource = Resource::new("doc1".to_string(), "document".to_string())
            .with_attribute("owner".to_string(), "user123".to_string())
            .with_attribute("department".to_string(), "engineering".to_string());
        
        assert_eq!(resource.id, "doc1");
        assert_eq!(resource.resource_type, "document");
        assert_eq!(resource.attributes.get("owner"), Some(&"user123".to_string()));
        assert_eq!(resource.attributes.get("department"), Some(&"engineering".to_string()));
    }
    
    #[tokio::test]
    async fn test_example_policies() {
        // Test that example policies are valid Polar syntax
        let mut engine = OsoEngine::new().unwrap();
        
        assert!(engine.load_policy_str(example_policies::RBAC_POLICY).is_ok());
        
        engine.clear_policies().unwrap();
        assert!(engine.load_policy_str(example_policies::OWNERSHIP_POLICY).is_ok());
        
        engine.clear_policies().unwrap();
        assert!(engine.load_policy_str(example_policies::DEPARTMENT_POLICY).is_ok());
        
        engine.clear_policies().unwrap();
        assert!(engine.load_policy_str(example_policies::HIERARCHICAL_POLICY).is_ok());
    }
    
    #[test]
    fn test_from_config_no_path() {
        let config = RbacConfig::default();
        let engine = OsoEngine::from_config(&config);
        assert!(engine.is_ok());
    }
}