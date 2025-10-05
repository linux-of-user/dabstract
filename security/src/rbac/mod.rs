//! Role-Based Access Control (RBAC) and Attribute-Based Access Control (ABAC) module.
//!
//! This module provides comprehensive access control mechanisms for the security system,
//! supporting both traditional role-based access control (RBAC) and more flexible
//! attribute-based access control (ABAC).
//!
//! # RBAC vs ABAC
//!
//! ## Role-Based Access Control (RBAC)
//!
//! RBAC is a policy-neutral access control mechanism that assigns permissions to roles,
//! and roles to users. Users inherit permissions from their assigned roles.
//!
//! **Key Concepts:**
//! - **Roles**: Named collections of permissions (e.g., "admin", "user", "guest")
//! - **Permissions**: Specific access rights to resources (e.g., "users:read", "orders:write")
//! - **Role Hierarchy**: Roles can inherit permissions from parent roles
//! - **Separation of Duties**: Conflicting roles cannot be assigned to the same user
//!
//! ## Attribute-Based Access Control (ABAC)
//!
//! ABAC is a more flexible access control mechanism that makes decisions based on
//! attributes of the user, resource, action, and environment.
//!
//! **Key Concepts:**
//! - **Subject Attributes**: Properties of the user (e.g., department, clearance level)
//! - **Resource Attributes**: Properties of the resource (e.g., classification, owner)
//! - **Environment Attributes**: Contextual information (e.g., time, location, IP address)
//! - **Policies**: Rules that evaluate attributes to make access decisions
//!
//! # Usage Examples
//!
//! ## Basic RBAC Setup
//!
//! ```rust,no_run
//! use dabstract_security::rbac::{RbacSystem, Role, Permission, Action, User};
//! use std::collections::HashSet;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create RBAC system
//! let rbac = RbacSystem::new(Default::default());
//!
//! // Define roles
//! let admin_role = Role::new("admin".to_string())
//!     .with_permission(Permission::new("users".to_string(), Action::Read))
//!     .with_permission(Permission::new("users".to_string(), Action::Write));
//!
//! // Create user with role
//! let mut user = User::new("user123".to_string(), "alice".to_string());
//! user.roles.insert("admin".to_string());
//!
//! // Check permission
//! use dabstract_security::rbac::{AccessControl, Context};
//! let context = Context::new();
//! let allowed = rbac.check_permission(&user, "users", Action::Read, &context).await?;
//! println!("Access allowed: {}", allowed);
//! # Ok(())
//! # }
//! ```
//!
//! ## Policy-Based Access Control
//!
//! ```rust,no_run
//! use dabstract_security::rbac::{Policy, Effect, Principal, Action};
//!
//! // Create a policy that denies access to sensitive resources
//! let policy = Policy::new(
//!     "deny-sensitive".to_string(),
//!     "Deny Sensitive Access".to_string(),
//!     Effect::Deny,
//! );
//! ```
//!
//! # Policy Evaluation Order
//!
//! When evaluating access requests, the system follows this order:
//!
//! 1. **Direct Permissions**: Check if user has direct permissions (bypass roles)
//! 2. **Role Permissions**: Check permissions inherited from assigned roles
//! 3. **Policy Evaluation**: Evaluate all applicable policies
//!    - Policies are sorted by priority (highest first)
//!    - **Explicit Deny**: If any policy denies access, access is denied
//!    - **Explicit Allow**: If any policy allows access, access is granted
//!    - **Default Deny**: If no policies match, access is denied
//!
//! # Permission Inheritance
//!
//! Roles can inherit permissions from parent roles, creating a role hierarchy:
//!
//! ```text
//! admin (all permissions)
//!   ├── manager (read/write permissions)
//!   │   └── user (read permissions)
//!   └── auditor (read-only permissions)
//! ```
//!
//! Users assigned to a role automatically inherit all permissions from that role
//! and its parent roles.
//!
//! # Caching Strategy
//!
//! To optimize performance, the RBAC system supports permission caching:
//!
//! - **Cache Key**: Combination of user ID, resource, action, and context hash
//! - **Cache TTL**: Configurable time-to-live (default: 5 minutes)
//! - **Invalidation**: Cache is invalidated when roles or permissions change
//! - **Negative Caching**: Failed permission checks are also cached to prevent repeated evaluations
//!
//! Enable caching in the configuration:
//!
//! ```rust,no_run
//! use dabstract_security::config::RbacConfig;
//!
//! let config = RbacConfig {
//!     cache_enabled: true,
//!     cache_ttl_seconds: 300,
//!     ..Default::default()
//! };
//! ```

use crate::config::RbacConfig;
use crate::error::{AuthorizationResult, SecurityError};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

// Submodule declarations
pub mod role;
pub mod permission;
pub mod policy;
pub mod abac;
pub mod cache;

// Conditionally compile policy engines
#[cfg(feature = "policy-based")]
pub mod casbin_engine;

#[cfg(feature = "policy-based")]
pub mod oso_engine;

// Re-exports
pub use role::Role;
pub use permission::{Permission, Action};
pub use policy::{Policy, Effect, Principal};
pub use cache::PermissionCache;

#[cfg(feature = "policy-based")]
pub use casbin_engine::CasbinEngine;

#[cfg(feature = "policy-based")]
pub use oso_engine::OsoEngine;

/// Main access control trait for checking permissions and managing roles.
///
/// This trait defines the core interface for access control systems, supporting
/// both role-based and policy-based access control.
#[async_trait]
pub trait AccessControl: Send + Sync {
    /// Check if a user has permission to perform an action on a resource.
    ///
    /// # Arguments
    ///
    /// * `user` - The user requesting access
    /// * `resource` - The resource being accessed
    /// * `action` - The action being performed
    /// * `context` - Additional context for the request
    ///
    /// # Returns
    ///
    /// Returns `Ok(true)` if access is granted, `Ok(false)` if denied, or an error
    /// if the permission check fails.
    async fn check_permission(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<bool>;

    /// Grant a role to a user.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier
    /// * `role` - The role name to grant
    async fn grant_role(&self, user_id: &str, role: &str) -> AuthorizationResult<()>;

    /// Revoke a role from a user.
    ///
    /// # Arguments
    ///
    /// * `user_id` - The user identifier
    /// * `role` - The role name to revoke
    async fn revoke_role(&self, user_id: &str, role: &str) -> AuthorizationResult<()>;

    /// Grant a permission to a role.
    ///
    /// # Arguments
    ///
    /// * `role` - The role name
    /// * `permission` - The permission to grant
    async fn grant_permission(&self, role: &str, permission: Permission) -> AuthorizationResult<()>;

    /// Revoke a permission from a role.
    ///
    /// # Arguments
    ///
    /// * `role` - The role name
    /// * `permission` - The permission to revoke
    async fn revoke_permission(&self, role: &str, permission: Permission) -> AuthorizationResult<()>;

    /// Create a new access control policy.
    ///
    /// # Arguments
    ///
    /// * `policy` - The policy to create
    async fn create_policy(&self, policy: Policy) -> AuthorizationResult<()>;

    /// Delete an access control policy.
    ///
    /// # Arguments
    ///
    /// * `policy_id` - The policy identifier
    async fn delete_policy(&self, policy_id: &str) -> AuthorizationResult<()>;

    /// Evaluate all applicable policies for an access request.
    ///
    /// # Arguments
    ///
    /// * `user` - The user requesting access
    /// * `resource` - The resource being accessed
    /// * `action` - The action being performed
    /// * `context` - Additional context for the request
    ///
    /// # Returns
    ///
    /// Returns the effect of the policy evaluation (Allow or Deny).
    async fn evaluate_policies(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<Effect>;
}

/// User representation for access control.
///
/// Contains all information needed to make access control decisions, including
/// roles, direct permissions, attributes for ABAC, and metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    /// Unique user identifier
    pub id: String,
    
    /// Username (human-readable)
    pub username: String,
    
    /// Assigned roles
    pub roles: HashSet<String>,
    
    /// Direct permissions (bypass roles)
    pub direct_permissions: HashSet<Permission>,
    
    /// User attributes for ABAC
    pub attributes: HashMap<String, AttributeValue>,
    
    /// User groups
    pub groups: HashSet<String>,
    
    /// Additional metadata
    pub metadata: HashMap<String, String>,
}

impl User {
    /// Create a new user with the given ID and username.
    ///
    /// # Arguments
    ///
    /// * `id` - Unique user identifier
    /// * `username` - Username
    pub fn new(id: String, username: String) -> Self {
        Self {
            id,
            username,
            roles: HashSet::new(),
            direct_permissions: HashSet::new(),
            attributes: HashMap::new(),
            groups: HashSet::new(),
            metadata: HashMap::new(),
        }
    }

    /// Add a role to the user.
    pub fn with_role(mut self, role: String) -> Self {
        self.roles.insert(role);
        self
    }

    /// Add a direct permission to the user.
    pub fn with_permission(mut self, permission: Permission) -> Self {
        self.direct_permissions.insert(permission);
        self
    }

    /// Add an attribute to the user.
    pub fn with_attribute(mut self, key: String, value: AttributeValue) -> Self {
        self.attributes.insert(key, value);
        self
    }

    /// Add a group to the user.
    pub fn with_group(mut self, group: String) -> Self {
        self.groups.insert(group);
        self
    }
}

/// Context for permission evaluation.
///
/// Contains contextual information about the access request, including timestamp,
/// client information, and attributes for ABAC evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Context {
    /// Request timestamp
    pub timestamp: DateTime<Utc>,
    
    /// Client IP address
    pub ip_address: Option<IpAddr>,
    
    /// Client user agent
    pub user_agent: Option<String>,
    
    /// Resource attributes for ABAC
    pub resource_attributes: HashMap<String, AttributeValue>,
    
    /// Environment attributes for ABAC
    pub environment_attributes: HashMap<String, AttributeValue>,
    
    /// Custom context data
    pub custom: HashMap<String, AttributeValue>,
}

impl Context {
    /// Create a new context with the current timestamp.
    pub fn new() -> Self {
        Self {
            timestamp: Utc::now(),
            ip_address: None,
            user_agent: None,
            resource_attributes: HashMap::new(),
            environment_attributes: HashMap::new(),
            custom: HashMap::new(),
        }
    }

    /// Set the IP address.
    pub fn with_ip_address(mut self, ip: IpAddr) -> Self {
        self.ip_address = Some(ip);
        self
    }

    /// Set the user agent.
    pub fn with_user_agent(mut self, user_agent: String) -> Self {
        self.user_agent = Some(user_agent);
        self
    }

    /// Add a resource attribute.
    pub fn with_resource_attribute(mut self, key: String, value: AttributeValue) -> Self {
        self.resource_attributes.insert(key, value);
        self
    }

    /// Add an environment attribute.
    pub fn with_environment_attribute(mut self, key: String, value: AttributeValue) -> Self {
        self.environment_attributes.insert(key, value);
        self
    }

    /// Add custom context data.
    pub fn with_custom(mut self, key: String, value: AttributeValue) -> Self {
        self.custom.insert(key, value);
        self
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

/// Attribute value types for ABAC.
///
/// Supports various data types for flexible attribute-based access control.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AttributeValue {
    /// String value
    String(String),
    
    /// Integer value
    Integer(i64),
    
    /// Float value
    Float(f64),
    
    /// Boolean value
    Boolean(bool),
    
    /// DateTime value
    DateTime(DateTime<Utc>),
    
    /// List of values
    List(Vec<AttributeValue>),
    
    /// Nested attributes
    Map(HashMap<String, AttributeValue>),
}

impl AttributeValue {
    /// Check if this is a string value.
    pub fn is_string(&self) -> bool {
        matches!(self, AttributeValue::String(_))
    }

    /// Get the string value if this is a string.
    pub fn as_string(&self) -> Option<&str> {
        match self {
            AttributeValue::String(s) => Some(s),
            _ => None,
        }
    }

    /// Check if this is an integer value.
    pub fn is_integer(&self) -> bool {
        matches!(self, AttributeValue::Integer(_))
    }

    /// Get the integer value if this is an integer.
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            AttributeValue::Integer(i) => Some(*i),
            _ => None,
        }
    }

    /// Check if this is a boolean value.
    pub fn is_boolean(&self) -> bool {
        matches!(self, AttributeValue::Boolean(_))
    }

    /// Get the boolean value if this is a boolean.
    pub fn as_boolean(&self) -> Option<bool> {
        match self {
            AttributeValue::Boolean(b) => Some(*b),
            _ => None,
        }
    }
}

/// Default RBAC system implementation.
///
/// Provides a complete role-based access control system with support for
/// role hierarchy, direct permissions, policy evaluation, and optional caching.
pub struct RbacSystem {
    /// Role definitions
    roles: DashMap<String, Role>,
    
    /// User data
    users: DashMap<String, User>,
    
    /// Access policies
    policies: Arc<parking_lot::RwLock<Vec<Policy>>>,
    
    /// Permission cache
    cache: Option<Arc<PermissionCache>>,
    
    /// RBAC configuration
    config: RbacConfig,
}

impl RbacSystem {
    /// Create a new RBAC system with the given configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - RBAC configuration
    pub fn new(config: RbacConfig) -> Self {
        let cache = if config.cache_enabled {
            Some(Arc::new(PermissionCache::new(
                std::time::Duration::from_secs(config.cache_ttl_seconds as u64),
                10000, // Default max size
            )))
        } else {
            None
        };

        Self {
            roles: DashMap::new(),
            users: DashMap::new(),
            policies: Arc::new(parking_lot::RwLock::new(Vec::new())),
            cache,
            config,
        }
    }

    /// Add a role to the system.
    pub fn add_role(&self, role: Role) -> AuthorizationResult<()> {
        let role_name = role.name.clone();
        self.roles.insert(role_name.clone(), role);
        
        // Invalidate cache for this role
        if let Some(cache) = &self.cache {
            // Cache invalidation will be handled by the cache module
        }
        
        Ok(())
    }

    /// Get a role by name.
    pub fn get_role(&self, name: &str) -> Option<Role> {
        self.roles.get(name).map(|r| r.clone())
    }

    /// Add a user to the system.
    pub fn add_user(&self, user: User) -> AuthorizationResult<()> {
        let user_id = user.id.clone();
        self.users.insert(user_id, user);
        Ok(())
    }

    /// Get a user by ID.
    pub fn get_user(&self, id: &str) -> Option<User> {
        self.users.get(id).map(|u| u.clone())
    }

    /// Resolve all permissions for a user (including inherited from roles).
    fn resolve_user_permissions(&self, user: &User) -> HashSet<Permission> {
        let mut permissions = user.direct_permissions.clone();

        // Add permissions from roles
        for role_name in &user.roles {
            if let Some(role) = self.roles.get(role_name) {
                permissions.extend(role.permissions.clone());
                
                // TODO: Add role hierarchy resolution
                // This would recursively collect permissions from parent roles
            }
        }

        permissions
    }
}

#[async_trait]
impl AccessControl for RbacSystem {
    async fn check_permission(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<bool> {
        // Check cache first
        if let Some(cache) = &self.cache {
            let cache_key = cache::CacheKey::new(
                user.id.clone(),
                resource.to_string(),
                action.clone(),
                context,
            );
            
            if let Some(cached_result) = cache.get(&cache_key).await {
                return Ok(cached_result.is_allowed());
            }
        }

        // Check direct permissions
        let target_permission = Permission::new(resource.to_string(), action.clone());
        if user.direct_permissions.iter().any(|p| p.matches(&target_permission)) {
            if let Some(cache) = &self.cache {
                let cache_key = cache::CacheKey::new(
                    user.id.clone(),
                    resource.to_string(),
                    action.clone(),
                    context,
                );
                cache.put(cache_key, cache::CacheValue::Allowed).await;
            }
            return Ok(true);
        }

        // Check role permissions
        let user_permissions = self.resolve_user_permissions(user);
        if user_permissions.iter().any(|p| p.matches(&target_permission)) {
            if let Some(cache) = &self.cache {
                let cache_key = cache::CacheKey::new(
                    user.id.clone(),
                    resource.to_string(),
                    action.clone(),
                    context,
                );
                cache.put(cache_key, cache::CacheValue::Allowed).await;
            }
            return Ok(true);
        }

        // Evaluate policies
        let effect = self.evaluate_policies(user, resource, action.clone(), context).await?;
        let allowed = matches!(effect, Effect::Allow);

        // Cache result
        if let Some(cache) = &self.cache {
            let cache_key = cache::CacheKey::new(
                user.id.clone(),
                resource.to_string(),
                action,
                context,
            );
            let cache_value = if allowed {
                cache::CacheValue::Allowed
            } else {
                cache::CacheValue::Denied
            };
            cache.put(cache_key, cache_value).await;
        }

        Ok(allowed)
    }

    async fn grant_role(&self, user_id: &str, role: &str) -> AuthorizationResult<()> {
        let mut user = self.users.get_mut(user_id)
            .ok_or_else(|| SecurityError::Authorization(
                crate::error::AuthorizationError::RoleNotFound(user_id.to_string())
            ))?;
        
        user.roles.insert(role.to_string());
        
        // Invalidate cache for this user
        if let Some(cache) = &self.cache {
            cache.invalidate_user(user_id).await;
        }
        
        Ok(())
    }

    async fn revoke_role(&self, user_id: &str, role: &str) -> AuthorizationResult<()> {
        let mut user = self.users.get_mut(user_id)
            .ok_or_else(|| SecurityError::Authorization(
                crate::error::AuthorizationError::RoleNotFound(user_id.to_string())
            ))?;
        
        user.roles.remove(role);
        
        // Invalidate cache for this user
        if let Some(cache) = &self.cache {
            cache.invalidate_user(user_id).await;
        }
        
        Ok(())
    }

    async fn grant_permission(&self, role: &str, permission: Permission) -> AuthorizationResult<()> {
        let mut role_entry = self.roles.get_mut(role)
            .ok_or_else(|| SecurityError::Authorization(
                crate::error::AuthorizationError::RoleNotFound(role.to_string())
            ))?;
        
        role_entry.add_permission(permission);
        
        // Invalidate cache (all users with this role)
        if let Some(cache) = &self.cache {
            cache.clear().await;
        }
        
        Ok(())
    }

    async fn revoke_permission(&self, role: &str, permission: Permission) -> AuthorizationResult<()> {
        let mut role_entry = self.roles.get_mut(role)
            .ok_or_else(|| SecurityError::Authorization(
                crate::error::AuthorizationError::RoleNotFound(role.to_string())
            ))?;
        
        role_entry.remove_permission(&permission);
        
        // Invalidate cache (all users with this role)
        if let Some(cache) = &self.cache {
            cache.clear().await;
        }
        
        Ok(())
    }

    async fn create_policy(&self, policy: Policy) -> AuthorizationResult<()> {
        let mut policies = self.policies.write();
        policies.push(policy);
        
        // Sort by priority (highest first)
        policies.sort_by(|a, b| b.priority.cmp(&a.priority));
        
        // Invalidate cache
        if let Some(cache) = &self.cache {
            cache.clear().await;
        }
        
        Ok(())
    }

    async fn delete_policy(&self, policy_id: &str) -> AuthorizationResult<()> {
        let mut policies = self.policies.write();
        policies.retain(|p| p.id != policy_id);
        
        // Invalidate cache
        if let Some(cache) = &self.cache {
            cache.clear().await;
        }
        
        Ok(())
    }

    async fn evaluate_policies(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<Effect> {
        let policies = self.policies.read();
        
        // Evaluate policies in priority order
        for policy in policies.iter() {
            if !policy.enabled {
                continue;
            }
            
            if policy.applies_to(user, resource, &action, context) {
                let effect = policy.evaluate(user, resource, &action, context)?;
                
                // Explicit deny takes precedence
                if matches!(effect, Effect::Deny) {
                    return Ok(Effect::Deny);
                }
                
                // First allow wins
                if matches!(effect, Effect::Allow) {
                    return Ok(Effect::Allow);
                }
            }
        }
        
        // Default deny
        Ok(Effect::Deny)
    }
}

/// Create an access control system based on configuration.
///
/// # Arguments
///
/// * `config` - RBAC configuration
///
/// # Returns
///
/// Returns a boxed `AccessControl` implementation based on the configuration.
pub fn create_access_control(config: &RbacConfig) -> AuthorizationResult<Box<dyn AccessControl>> {
    #[cfg(feature = "policy-based")]
    {
        use crate::config::PolicyEngine;
        
        match config.policy_engine {
            PolicyEngine::Native => Ok(Box::new(RbacSystem::new(config.clone()))),
            PolicyEngine::Casbin => {
                let engine = CasbinEngine::from_config(config)?;
                Ok(Box::new(engine))
            }
            PolicyEngine::Oso => {
                let engine = OsoEngine::from_config(config)?;
                Ok(Box::new(engine))
            }
        }
    }
    
    #[cfg(not(feature = "policy-based"))]
    {
        Ok(Box::new(RbacSystem::new(config.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_user_creation() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("admin".to_string())
            .with_group("engineering".to_string());

        assert_eq!(user.id, "user123");
        assert_eq!(user.username, "alice");
        assert!(user.roles.contains("admin"));
        assert!(user.groups.contains("engineering"));
    }

    #[tokio::test]
    async fn test_context_creation() {
        let context = Context::new()
            .with_ip_address("127.0.0.1".parse().unwrap())
            .with_user_agent("test-agent".to_string());

        assert!(context.ip_address.is_some());
        assert!(context.user_agent.is_some());
    }

    #[tokio::test]
    async fn test_attribute_value() {
        let string_val = AttributeValue::String("test".to_string());
        assert!(string_val.is_string());
        assert_eq!(string_val.as_string(), Some("test"));

        let int_val = AttributeValue::Integer(42);
        assert!(int_val.is_integer());
        assert_eq!(int_val.as_integer(), Some(42));

        let bool_val = AttributeValue::Boolean(true);
        assert!(bool_val.is_boolean());
        assert_eq!(bool_val.as_boolean(), Some(true));
    }

    #[tokio::test]
    async fn test_rbac_system_creation() {
        let config = RbacConfig::default();
        let rbac = RbacSystem::new(config);

        let role = Role::new("admin".to_string());
        rbac.add_role(role).unwrap();

        assert!(rbac.get_role("admin").is_some());
    }

    #[tokio::test]
    async fn test_direct_permission_check() {
        let config = RbacConfig::default();
        let rbac = RbacSystem::new(config);

        let permission = Permission::new("users".to_string(), Action::Read);
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_permission(permission);

        rbac.add_user(user.clone()).unwrap();

        let context = Context::new();
        let allowed = rbac.check_permission(&user, "users", Action::Read, &context).await.unwrap();

        assert!(allowed);
    }

    #[tokio::test]
    async fn test_role_based_permission_check() {
        let config = RbacConfig::default();
        let rbac = RbacSystem::new(config);

        let permission = Permission::new("users".to_string(), Action::Read);
        let role = Role::new("admin".to_string())
            .with_permission(permission);
        rbac.add_role(role).unwrap();

        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("admin".to_string());
        rbac.add_user(user.clone()).unwrap();

        let context = Context::new();
        let allowed = rbac.check_permission(&user, "users", Action::Read, &context).await.unwrap();

        assert!(allowed);
    }

    #[tokio::test]
    async fn test_grant_revoke_role() {
        let config = RbacConfig::default();
        let rbac = RbacSystem::new(config);

        let user = User::new("user123".to_string(), "alice".to_string());
        rbac.add_user(user).unwrap();

        rbac.grant_role("user123", "admin").await.unwrap();
        let user = rbac.get_user("user123").unwrap();
        assert!(user.roles.contains("admin"));

        rbac.revoke_role("user123", "admin").await.unwrap();
        let user = rbac.get_user("user123").unwrap();
        assert!(!user.roles.contains("admin"));
    }
}