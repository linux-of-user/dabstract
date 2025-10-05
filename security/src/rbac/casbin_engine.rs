//! Casbin policy engine integration for RBAC/ABAC.
//!
//! This module provides integration with the Casbin authorization library,
//! enabling powerful policy-based access control with support for RBAC, ABAC,
//! and custom access control models.
//!
//! # Features
//!
//! - RBAC with role hierarchy and domains
//! - Policy persistence (file, database, Redis)
//! - Dynamic policy management
//! - Integration with core RBAC types
//!
//! # Example
//!
//! ```no_run
//! use security::rbac::casbin_engine::CasbinEngine;
//! use security::rbac::{AccessControl, User, Action, Context};
//! use std::path::PathBuf;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create Casbin engine
//! let engine = CasbinEngine::new(
//!     PathBuf::from("model.conf"),
//!     PathBuf::from("policy.csv")
//! )?;
//!
//! // Check permission
//! let user = User::new("alice");
//! let context = Context::default();
//! let allowed = engine.check_permission(
//!     &user,
//!     "data1",
//!     Action::Read,
//!     &context
//! ).await?;
//!
//! println!("Access allowed: {}", allowed);
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "policy-based")]
use crate::error::{AuthorizationError, AuthorizationResult};
#[cfg(feature = "policy-based")]
use crate::rbac::{AccessControl, Action, Context, Effect, Permission, Policy, User};
#[cfg(feature = "policy-based")]
use crate::config::RbacConfig;
#[cfg(feature = "policy-based")]
use async_trait::async_trait;
#[cfg(feature = "policy-based")]
use casbin::{CoreApi, Enforcer, FileAdapter, Model};
#[cfg(feature = "policy-based")]
use std::path::PathBuf;
#[cfg(feature = "policy-based")]
use std::sync::Arc;
#[cfg(feature = "policy-based")]
use tokio::sync::RwLock;

/// Default Casbin model for RBAC with domains.
///
/// This model supports:
/// - Role-based access control (RBAC)
/// - Domain/tenant isolation
/// - Role hierarchy
#[cfg(feature = "policy-based")]
pub const DEFAULT_CASBIN_MODEL: &str = r#"
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act
"#;

/// Casbin policy engine wrapper.
///
/// Provides integration between the security module's RBAC system and
/// the Casbin authorization library.
#[cfg(feature = "policy-based")]
pub struct CasbinEngine {
    /// Casbin enforcer instance (wrapped in Arc<RwLock> for async access)
    enforcer: Arc<RwLock<Enforcer>>,
    /// Path to Casbin model file
    model_path: PathBuf,
    /// Path to Casbin policy file
    policy_path: PathBuf,
}

#[cfg(feature = "policy-based")]
impl CasbinEngine {
    /// Create a new Casbin engine with specified model and policy files.
    ///
    /// # Arguments
    ///
    /// * `model_path` - Path to the Casbin model configuration file
    /// * `policy_path` - Path to the Casbin policy file (CSV format)
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Model file cannot be read or is invalid
    /// - Policy file cannot be read
    /// - Enforcer initialization fails
    ///
    /// # Example
    ///
    /// ```no_run
    /// use security::rbac::casbin_engine::CasbinEngine;
    /// use std::path::PathBuf;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let engine = CasbinEngine::new(
    ///     PathBuf::from("model.conf"),
    ///     PathBuf::from("policy.csv")
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(model_path: PathBuf, policy_path: PathBuf) -> AuthorizationResult<Self> {
        // Load model from file
        let model = Model::from_file(&model_path).map_err(|e| {
            AuthorizationError::PolicyEvaluationFailed(format!(
                "Failed to load Casbin model from {:?}: {}",
                model_path, e
            ))
        })?;

        // Create file adapter for policy persistence
        let adapter = FileAdapter::new(policy_path.to_str().ok_or_else(|| {
            AuthorizationError::InvalidPolicy {
                policy_id: "casbin".to_string(),
                reason: "Invalid policy path".to_string(),
            }
        })?);

        // Create enforcer
        let enforcer = Enforcer::new(model, Box::new(adapter)).map_err(|e| {
            AuthorizationError::PolicyEvaluationFailed(format!(
                "Failed to create Casbin enforcer: {}",
                e
            ))
        })?;

        Ok(Self {
            enforcer: Arc::new(RwLock::new(enforcer)),
            model_path,
            policy_path,
        })
    }

    /// Create a Casbin engine from RBAC configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - RBAC configuration containing policy paths
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Policy path is not configured
    /// - Model or policy files cannot be loaded
    ///
    /// # Example
    ///
    /// ```no_run
    /// use security::rbac::casbin_engine::CasbinEngine;
    /// use security::config::RbacConfig;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = RbacConfig::default();
    /// let engine = CasbinEngine::from_config(&config)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_config(config: &RbacConfig) -> AuthorizationResult<Self> {
        let policy_path = config.policy_path.clone().ok_or_else(|| {
            AuthorizationError::PolicyEvaluationFailed(
                "Policy path not configured for Casbin engine".to_string(),
            )
        })?;

        // Use default model if not specified
        let model_path = policy_path.parent().unwrap_or(&policy_path).join("model.conf");

        // Create default model file if it doesn't exist
        if !model_path.exists() {
            std::fs::write(&model_path, DEFAULT_CASBIN_MODEL).map_err(|e| {
                AuthorizationError::PolicyEvaluationFailed(format!(
                    "Failed to create default Casbin model: {}",
                    e
                ))
            })?;
        }

        Self::new(model_path, policy_path)
    }

    /// Reload policies from the policy file.
    ///
    /// This is useful when policies have been modified externally and need
    /// to be reloaded without restarting the application.
    ///
    /// # Errors
    ///
    /// Returns an error if the policy file cannot be read or is invalid.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use security::rbac::casbin_engine::CasbinEngine;
    /// # use std::path::PathBuf;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut engine = CasbinEngine::new(
    ///     PathBuf::from("model.conf"),
    ///     PathBuf::from("policy.csv")
    /// )?;
    ///
    /// // Reload policies after external modification
    /// engine.reload_policies().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn reload_policies(&mut self) -> AuthorizationResult<()> {
        let mut enforcer = self.enforcer.write().await;
        enforcer.load_policy().await.map_err(|e| {
            AuthorizationError::PolicyEvaluationFailed(format!(
                "Failed to reload Casbin policies: {}",
                e
            ))
        })?;
        Ok(())
    }

    /// Add a policy rule.
    ///
    /// # Arguments
    ///
    /// * `subject` - Subject (user or role)
    /// * `domain` - Domain/tenant (use "default" for single-tenant)
    /// * `object` - Resource/object
    /// * `action` - Action to perform
    ///
    /// # Errors
    ///
    /// Returns an error if the policy cannot be added.
    pub async fn add_policy(
        &self,
        subject: &str,
        domain: &str,
        object: &str,
        action: &str,
    ) -> AuthorizationResult<()> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .add_policy(vec![
                subject.to_string(),
                domain.to_string(),
                object.to_string(),
                action.to_string(),
            ])
            .await
            .map_err(|e| {
                AuthorizationError::PolicyEvaluationFailed(format!(
                    "Failed to add Casbin policy: {}",
                    e
                ))
            })?;
        Ok(())
    }

    /// Remove a policy rule.
    ///
    /// # Arguments
    ///
    /// * `subject` - Subject (user or role)
    /// * `domain` - Domain/tenant
    /// * `object` - Resource/object
    /// * `action` - Action
    ///
    /// # Errors
    ///
    /// Returns an error if the policy cannot be removed.
    pub async fn remove_policy(
        &self,
        subject: &str,
        domain: &str,
        object: &str,
        action: &str,
    ) -> AuthorizationResult<()> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .remove_policy(vec![
                subject.to_string(),
                domain.to_string(),
                object.to_string(),
                action.to_string(),
            ])
            .await
            .map_err(|e| {
                AuthorizationError::PolicyEvaluationFailed(format!(
                    "Failed to remove Casbin policy: {}",
                    e
                ))
            })?;
        Ok(())
    }

    /// Get all policy rules.
    ///
    /// Returns a vector of policy rules, where each rule is represented as
    /// a vector of strings: [subject, domain, object, action].
    pub async fn get_all_policies(&self) -> Vec<Vec<String>> {
        let enforcer = self.enforcer.read().await;
        enforcer.get_policy()
    }

    /// Get all roles for a user in a specific domain.
    ///
    /// # Arguments
    ///
    /// * `user` - User identifier
    /// * `domain` - Domain/tenant (use "default" for single-tenant)
    pub async fn get_roles_for_user(&self, user: &str, domain: &str) -> Vec<String> {
        let enforcer = self.enforcer.read().await;
        enforcer.get_roles_for_user(user, Some(domain))
    }

    /// Get all users that have a specific role in a domain.
    ///
    /// # Arguments
    ///
    /// * `role` - Role name
    /// * `domain` - Domain/tenant
    pub async fn get_users_for_role(&self, role: &str, domain: &str) -> Vec<String> {
        let enforcer = self.enforcer.read().await;
        enforcer.get_users_for_role(role, Some(domain))
    }

    /// Convert Action enum to Casbin action string.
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

    /// Extract domain from context or use default.
    fn get_domain(context: &Context) -> String {
        context
            .environment_attributes
            .get("domain")
            .and_then(|v| match v {
                crate::rbac::AttributeValue::String(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "default".to_string())
    }
}

#[cfg(feature = "policy-based")]
#[async_trait]
impl AccessControl for CasbinEngine {
    /// Check if a user has permission to perform an action on a resource.
    ///
    /// Uses Casbin's enforce method to evaluate the request against loaded policies.
    async fn check_permission(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<bool> {
        let enforcer = self.enforcer.read().await;
        let domain = Self::get_domain(context);
        let action_str = Self::action_to_string(&action);

        let result = enforcer
            .enforce(vec![
                user.id.clone(),
                domain,
                resource.to_string(),
                action_str,
            ])
            .map_err(|e| {
                AuthorizationError::PolicyEvaluationFailed(format!(
                    "Casbin enforcement failed: {}",
                    e
                ))
            })?;

        Ok(result)
    }

    /// Grant a role to a user.
    ///
    /// Adds a role assignment in Casbin's role hierarchy.
    async fn grant_role(&self, user_id: &str, role: &str) -> AuthorizationResult<()> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .add_role_for_user(user_id, role, Some("default"))
            .await
            .map_err(|e| {
                AuthorizationError::PolicyEvaluationFailed(format!(
                    "Failed to grant role in Casbin: {}",
                    e
                ))
            })?;
        Ok(())
    }

    /// Revoke a role from a user.
    ///
    /// Removes a role assignment from Casbin's role hierarchy.
    async fn revoke_role(&self, user_id: &str, role: &str) -> AuthorizationResult<()> {
        let mut enforcer = self.enforcer.write().await;
        enforcer
            .delete_role_for_user(user_id, role, Some("default"))
            .await
            .map_err(|e| {
                AuthorizationError::PolicyEvaluationFailed(format!(
                    "Failed to revoke role in Casbin: {}",
                    e
                ))
            })?;
        Ok(())
    }

    /// Grant a permission to a role.
    ///
    /// Adds a policy rule granting the specified permission.
    async fn grant_permission(
        &self,
        role: &str,
        permission: Permission,
    ) -> AuthorizationResult<()> {
        let action_str = Self::action_to_string(&permission.action);
        self.add_policy(role, "default", &permission.resource, &action_str)
            .await
    }

    /// Revoke a permission from a role.
    ///
    /// Removes a policy rule revoking the specified permission.
    async fn revoke_permission(
        &self,
        role: &str,
        permission: Permission,
    ) -> AuthorizationResult<()> {
        let action_str = Self::action_to_string(&permission.action);
        self.remove_policy(role, "default", &permission.resource, &action_str)
            .await
    }

    /// Create a new access control policy.
    ///
    /// Converts the policy to Casbin format and adds it to the enforcer.
    async fn create_policy(&self, policy: Policy) -> AuthorizationResult<()> {
        // Convert policy to Casbin rules
        for principal in &policy.principals {
            for resource in &policy.resources {
                for action in &policy.actions {
                    let subject = match principal {
                        crate::rbac::Principal::User(id) => id.clone(),
                        crate::rbac::Principal::Role(name) => name.clone(),
                        crate::rbac::Principal::Group(name) => format!("group:{}", name),
                        crate::rbac::Principal::Authenticated => "authenticated".to_string(),
                        crate::rbac::Principal::Anonymous => "anonymous".to_string(),
                        crate::rbac::Principal::All => "*".to_string(),
                    };

                    let action_str = Self::action_to_string(action);

                    // Only add Allow policies (Casbin uses default deny)
                    if policy.effect == Effect::Allow {
                        self.add_policy(&subject, "default", &resource.pattern, &action_str)
                            .await?;
                    }
                }
            }
        }

        Ok(())
    }

    /// Delete an access control policy.
    ///
    /// Note: This is a simplified implementation that removes all policies
    /// matching the policy ID. In a production system, you would need to
    /// track policy-to-rule mappings.
    async fn delete_policy(&self, policy_id: &str) -> AuthorizationResult<()> {
        // In a real implementation, you would need to track which Casbin rules
        // correspond to which policy IDs. For now, we return an error indicating
        // this limitation.
        Err(AuthorizationError::PolicyEvaluationFailed(format!(
            "Policy deletion by ID not fully implemented for Casbin. Policy ID: {}",
            policy_id
        )))
    }

    /// Evaluate all applicable policies for a request.
    ///
    /// Returns the final effect (Allow or Deny) based on Casbin's evaluation.
    async fn evaluate_policies(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<Effect> {
        let allowed = self
            .check_permission(user, resource, action, context)
            .await?;

        Ok(if allowed {
            Effect::Allow
        } else {
            Effect::Deny
        })
    }
}

#[cfg(all(test, feature = "policy-based"))]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use tempfile::TempDir;

    fn create_test_engine() -> (CasbinEngine, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let model_path = temp_dir.path().join("model.conf");
        let policy_path = temp_dir.path().join("policy.csv");

        // Write model file
        std::fs::write(&model_path, DEFAULT_CASBIN_MODEL).unwrap();

        // Write empty policy file
        std::fs::write(&policy_path, "").unwrap();

        let engine = CasbinEngine::new(model_path, policy_path).unwrap();
        (engine, temp_dir)
    }

    #[tokio::test]
    async fn test_casbin_engine_initialization() {
        let (_engine, _temp_dir) = create_test_engine();
        // If we get here, initialization succeeded
    }

    #[tokio::test]
    async fn test_add_and_check_policy() {
        let (engine, _temp_dir) = create_test_engine();

        // Add a policy
        engine
            .add_policy("alice", "default", "data1", "read")
            .await
            .unwrap();

        // Create user and context
        let user = User {
            id: "alice".to_string(),
            username: "alice".to_string(),
            roles: HashSet::new(),
            direct_permissions: HashSet::new(),
            attributes: HashMap::new(),
            groups: HashSet::new(),
            metadata: HashMap::new(),
        };
        let context = Context::default();

        // Check permission
        let allowed = engine
            .check_permission(&user, "data1", Action::Read, &context)
            .await
            .unwrap();

        assert!(allowed);

        // Check denied permission
        let denied = engine
            .check_permission(&user, "data2", Action::Read, &context)
            .await
            .unwrap();

        assert!(!denied);
    }

    #[tokio::test]
    async fn test_role_management() {
        let (engine, _temp_dir) = create_test_engine();

        // Add a policy for a role
        engine
            .add_policy("admin", "default", "data1", "read")
            .await
            .unwrap();

        // Grant role to user
        engine.grant_role("alice", "admin").await.unwrap();

        // Create user
        let user = User {
            id: "alice".to_string(),
            username: "alice".to_string(),
            roles: HashSet::new(),
            direct_permissions: HashSet::new(),
            attributes: HashMap::new(),
            groups: HashSet::new(),
            metadata: HashMap::new(),
        };
        let context = Context::default();

        // Check permission through role
        let allowed = engine
            .check_permission(&user, "data1", Action::Read, &context)
            .await
            .unwrap();

        assert!(allowed);

        // Revoke role
        engine.revoke_role("alice", "admin").await.unwrap();

        // Check permission is now denied
        let denied = engine
            .check_permission(&user, "data1", Action::Read, &context)
            .await
            .unwrap();

        assert!(!denied);
    }

    #[tokio::test]
    async fn test_get_roles_for_user() {
        let (engine, _temp_dir) = create_test_engine();

        // Grant roles
        engine.grant_role("alice", "admin").await.unwrap();
        engine.grant_role("alice", "user").await.unwrap();

        // Get roles
        let roles = engine.get_roles_for_user("alice", "default").await;

        assert_eq!(roles.len(), 2);
        assert!(roles.contains(&"admin".to_string()));
        assert!(roles.contains(&"user".to_string()));
    }

    #[tokio::test]
    async fn test_get_users_for_role() {
        let (engine, _temp_dir) = create_test_engine();

        // Grant role to users
        engine.grant_role("alice", "admin").await.unwrap();
        engine.grant_role("bob", "admin").await.unwrap();

        // Get users
        let users = engine.get_users_for_role("admin", "default").await;

        assert_eq!(users.len(), 2);
        assert!(users.contains(&"alice".to_string()));
        assert!(users.contains(&"bob".to_string()));
    }

    #[tokio::test]
    async fn test_remove_policy() {
        let (engine, _temp_dir) = create_test_engine();

        // Add policy
        engine
            .add_policy("alice", "default", "data1", "read")
            .await
            .unwrap();

        // Verify it exists
        let policies = engine.get_all_policies().await;
        assert_eq!(policies.len(), 1);

        // Remove policy
        engine
            .remove_policy("alice", "default", "data1", "read")
            .await
            .unwrap();

        // Verify it's gone
        let policies = engine.get_all_policies().await;
        assert_eq!(policies.len(), 0);
    }

    #[tokio::test]
    async fn test_grant_permission() {
        let (engine, _temp_dir) = create_test_engine();

        let permission = Permission {
            resource: "data1".to_string(),
            action: Action::Read,
            constraints: None,
            scope: crate::rbac::PermissionScope::Global,
        };

        // Grant permission to role
        engine.grant_permission("admin", permission).await.unwrap();

        // Verify policy was added
        let policies = engine.get_all_policies().await;
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0], vec!["admin", "default", "data1", "read"]);
    }

    #[tokio::test]
    async fn test_action_conversion() {
        assert_eq!(CasbinEngine::action_to_string(&Action::Create), "create");
        assert_eq!(CasbinEngine::action_to_string(&Action::Read), "read");
        assert_eq!(CasbinEngine::action_to_string(&Action::Update), "update");
        assert_eq!(CasbinEngine::action_to_string(&Action::Delete), "delete");
        assert_eq!(
            CasbinEngine::action_to_string(&Action::Execute),
            "execute"
        );
        assert_eq!(CasbinEngine::action_to_string(&Action::Grant), "grant");
        assert_eq!(CasbinEngine::action_to_string(&Action::Revoke), "revoke");
        assert_eq!(CasbinEngine::action_to_string(&Action::Admin), "admin");
        assert_eq!(
            CasbinEngine::action_to_string(&Action::Custom("custom".to_string())),
            "custom"
        );
    }

    #[tokio::test]
    async fn test_reload_policies() {
        let (mut engine, temp_dir) = create_test_engine();

        // Add a policy
        engine
            .add_policy("alice", "default", "data1", "read")
            .await
            .unwrap();

        // Reload policies
        engine.reload_policies().await.unwrap();

        // Verify policy still exists
        let policies = engine.get_all_policies().await;
        assert_eq!(policies.len(), 1);
    }
}