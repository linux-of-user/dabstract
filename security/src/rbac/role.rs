//! Role definitions and hierarchy management for RBAC.
//!
//! This module provides role management with support for:
//! - Role creation with permissions
//! - Role hierarchy and permission inheritance
//! - Circular dependency detection
//! - Separation of Duties (SoD) enforcement
//! - Predefined role templates
//!
//! # Examples
//!
//! ```
//! use dabstract_security::rbac::role::{Role, RoleStore};
//! use dabstract_security::rbac::permission::{Permission, Action};
//!
//! // Create a role with permissions
//! let admin_role = Role::new("admin".to_string())
//!     .with_permission(Permission::new("users".to_string(), Action::Read))
//!     .with_permission(Permission::new("users".to_string(), Action::Write));
//!
//! // Create role hierarchy
//! let manager_role = Role::new("manager".to_string())
//!     .with_parent("admin".to_string());
//!
//! // Store roles
//! let store = RoleStore::new();
//! store.add_role(admin_role).unwrap();
//! store.add_role(manager_role).unwrap();
//!
//! // Resolve permissions with inheritance
//! let permissions = store.resolve_permissions("manager").unwrap();
//! ```

use crate::error::{AuthorizationError, AuthorizationResult};
use crate::rbac::permission::Permission;
use crate::rbac::User;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// A role that groups permissions and can inherit from parent roles.
///
/// Roles are the fundamental building blocks of RBAC, representing a collection
/// of permissions that can be assigned to users. Roles support hierarchical
/// inheritance, allowing child roles to inherit all permissions from their parents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Role {
    /// Unique role name
    pub name: String,
    
    /// Human-readable description
    pub description: Option<String>,
    
    /// Permissions granted by this role
    pub permissions: HashSet<Permission>,
    
    /// Parent roles for inheritance
    pub parent_roles: Vec<String>,
    
    /// Additional metadata
    pub metadata: HashMap<String, String>,
    
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    
    /// Last update timestamp
    pub updated_at: DateTime<Utc>,
}

impl Role {
    /// Creates a new role with the given name.
    ///
    /// # Arguments
    ///
    /// * `name` - Unique role name
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::Role;
    ///
    /// let role = Role::new("admin".to_string());
    /// assert_eq!(role.name, "admin");
    /// ```
    pub fn new(name: String) -> Self {
        let now = Utc::now();
        Self {
            name,
            description: None,
            permissions: HashSet::new(),
            parent_roles: Vec::new(),
            metadata: HashMap::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// Adds a permission to this role (builder pattern).
    ///
    /// # Arguments
    ///
    /// * `permission` - Permission to add
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::Role;
    /// use dabstract_security::rbac::permission::{Permission, Action};
    ///
    /// let role = Role::new("admin".to_string())
    ///     .with_permission(Permission::new("users".to_string(), Action::Read));
    /// ```
    pub fn with_permission(mut self, permission: Permission) -> Self {
        self.permissions.insert(permission);
        self.updated_at = Utc::now();
        self
    }

    /// Adds a parent role for inheritance (builder pattern).
    ///
    /// # Arguments
    ///
    /// * `parent` - Parent role name
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::Role;
    ///
    /// let role = Role::new("manager".to_string())
    ///     .with_parent("admin".to_string());
    /// ```
    pub fn with_parent(mut self, parent: String) -> Self {
        if !self.parent_roles.contains(&parent) {
            self.parent_roles.push(parent);
            self.updated_at = Utc::now();
        }
        self
    }

    /// Sets the description (builder pattern).
    pub fn with_description(mut self, description: String) -> Self {
        self.description = Some(description);
        self.updated_at = Utc::now();
        self
    }

    /// Adds metadata (builder pattern).
    pub fn with_metadata(mut self, key: String, value: String) -> Self {
        self.metadata.insert(key, value);
        self.updated_at = Utc::now();
        self
    }

    /// Adds a permission to this role.
    ///
    /// # Arguments
    ///
    /// * `permission` - Permission to add
    pub fn add_permission(&mut self, permission: Permission) {
        self.permissions.insert(permission);
        self.updated_at = Utc::now();
    }

    /// Removes a permission from this role.
    ///
    /// # Arguments
    ///
    /// * `permission` - Permission to remove
    ///
    /// # Returns
    ///
    /// Returns `true` if the permission was present and removed, `false` otherwise.
    pub fn remove_permission(&mut self, permission: &Permission) -> bool {
        let removed = self.permissions.remove(permission);
        if removed {
            self.updated_at = Utc::now();
        }
        removed
    }

    /// Checks if this role has a specific permission (direct, not inherited).
    ///
    /// # Arguments
    ///
    /// * `permission` - Permission to check
    ///
    /// # Returns
    ///
    /// Returns `true` if the role has the permission directly.
    pub fn has_permission(&self, permission: &Permission) -> bool {
        self.permissions.contains(permission)
    }

    /// Gets all permissions including those inherited from parent roles.
    ///
    /// # Arguments
    ///
    /// * `role_store` - Role store for resolving parent roles
    ///
    /// # Returns
    ///
    /// Returns a set of all permissions (direct and inherited).
    pub fn get_all_permissions(&self, role_store: &RoleStore) -> HashSet<Permission> {
        role_store.resolve_permissions(&self.name).unwrap_or_else(|_| self.permissions.clone())
    }

    /// Creates an administrator role with all permissions.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::Role;
    ///
    /// let admin = Role::admin();
    /// assert_eq!(admin.name, "admin");
    /// ```
    pub fn admin() -> Self {
        use crate::rbac::permission::Action;
        
        Self::new("admin".to_string())
            .with_description("Administrator with full access".to_string())
            .with_permission(Permission::admin_all())
    }

    /// Creates a standard user role with basic permissions.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::Role;
    ///
    /// let user = Role::user();
    /// assert_eq!(user.name, "user");
    /// ```
    pub fn user() -> Self {
        use crate::rbac::permission::Action;
        
        Self::new("user".to_string())
            .with_description("Standard user with basic access".to_string())
            .with_permission(Permission::read_all())
    }

    /// Creates a read-only role.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::Role;
    ///
    /// let readonly = Role::readonly();
    /// assert_eq!(readonly.name, "readonly");
    /// ```
    pub fn readonly() -> Self {
        Self::new("readonly".to_string())
            .with_description("Read-only access to all resources".to_string())
            .with_permission(Permission::read_all())
    }

    /// Creates a guest role with minimal permissions.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::Role;
    ///
    /// let guest = Role::guest();
    /// assert_eq!(guest.name, "guest");
    /// ```
    pub fn guest() -> Self {
        use crate::rbac::permission::Action;
        
        Self::new("guest".to_string())
            .with_description("Guest with minimal access".to_string())
            .with_permission(Permission::new("public".to_string(), Action::Read))
    }
}

impl PartialEq for Role {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Role {}

/// Manages role storage and hierarchy resolution.
///
/// The `RoleStore` provides thread-safe storage for roles and handles
/// permission inheritance through role hierarchies. It detects circular
/// dependencies and caches resolved permissions for performance.
pub struct RoleStore {
    /// Role storage (thread-safe)
    roles: DashMap<String, Role>,
    
    /// Role hierarchy graph (role -> parent roles)
    hierarchy: DashMap<String, Vec<String>>,
    
    /// Cached resolved permissions (role -> all permissions)
    permission_cache: DashMap<String, HashSet<Permission>>,
}

impl RoleStore {
    /// Creates a new empty role store.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::RoleStore;
    ///
    /// let store = RoleStore::new();
    /// ```
    pub fn new() -> Self {
        Self {
            roles: DashMap::new(),
            hierarchy: DashMap::new(),
            permission_cache: DashMap::new(),
        }
    }

    /// Adds a role to the store.
    ///
    /// # Arguments
    ///
    /// * `role` - Role to add
    ///
    /// # Returns
    ///
    /// Returns an error if a circular dependency is detected.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::{Role, RoleStore};
    ///
    /// let store = RoleStore::new();
    /// let role = Role::new("admin".to_string());
    /// store.add_role(role).unwrap();
    /// ```
    pub fn add_role(&self, role: Role) -> AuthorizationResult<()> {
        let role_name = role.name.clone();
        let parent_roles = role.parent_roles.clone();

        // Check for circular dependencies before adding
        for parent in &parent_roles {
            if self.would_create_cycle(&role_name, parent)? {
                return Err(AuthorizationError::CircularDependency(
                    format!("Adding role '{}' with parent '{}' would create a circular dependency", role_name, parent)
                ));
            }
        }

        // Update hierarchy
        if !parent_roles.is_empty() {
            self.hierarchy.insert(role_name.clone(), parent_roles);
        }

        // Add role
        self.roles.insert(role_name.clone(), role);

        // Invalidate cache for this role and all roles that inherit from it
        self.invalidate_cache(&role_name);

        Ok(())
    }

    /// Gets a role by name.
    ///
    /// # Arguments
    ///
    /// * `name` - Role name
    ///
    /// # Returns
    ///
    /// Returns the role if found, `None` otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::{Role, RoleStore};
    ///
    /// let store = RoleStore::new();
    /// let role = Role::new("admin".to_string());
    /// store.add_role(role).unwrap();
    ///
    /// let retrieved = store.get_role("admin");
    /// assert!(retrieved.is_some());
    /// ```
    pub fn get_role(&self, name: &str) -> Option<Role> {
        self.roles.get(name).map(|r| r.clone())
    }

    /// Deletes a role from the store.
    ///
    /// # Arguments
    ///
    /// * `name` - Role name to delete
    ///
    /// # Returns
    ///
    /// Returns an error if the role is not found.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::{Role, RoleStore};
    ///
    /// let store = RoleStore::new();
    /// let role = Role::new("admin".to_string());
    /// store.add_role(role).unwrap();
    ///
    /// store.delete_role("admin").unwrap();
    /// assert!(store.get_role("admin").is_none());
    /// ```
    pub fn delete_role(&self, name: &str) -> AuthorizationResult<()> {
        if self.roles.remove(name).is_none() {
            return Err(AuthorizationError::RoleNotFound(name.to_string()));
        }

        // Remove from hierarchy
        self.hierarchy.remove(name);

        // Remove from parent lists of other roles
        for mut entry in self.hierarchy.iter_mut() {
            entry.value_mut().retain(|parent| parent != name);
        }

        // Invalidate cache
        self.invalidate_cache(name);

        Ok(())
    }

    /// Lists all roles in the store.
    ///
    /// # Returns
    ///
    /// Returns a vector of all roles.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::{Role, RoleStore};
    ///
    /// let store = RoleStore::new();
    /// store.add_role(Role::new("admin".to_string())).unwrap();
    /// store.add_role(Role::new("user".to_string())).unwrap();
    ///
    /// let roles = store.list_roles();
    /// assert_eq!(roles.len(), 2);
    /// ```
    pub fn list_roles(&self) -> Vec<Role> {
        self.roles.iter().map(|entry| entry.value().clone()).collect()
    }

    /// Gets the complete role hierarchy for a role (all parent roles recursively).
    ///
    /// # Arguments
    ///
    /// * `role_name` - Role name
    ///
    /// # Returns
    ///
    /// Returns a vector of all parent role names (including transitive parents).
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::{Role, RoleStore};
    ///
    /// let store = RoleStore::new();
    /// store.add_role(Role::new("admin".to_string())).unwrap();
    /// store.add_role(Role::new("manager".to_string()).with_parent("admin".to_string())).unwrap();
    /// store.add_role(Role::new("user".to_string()).with_parent("manager".to_string())).unwrap();
    ///
    /// let hierarchy = store.get_role_hierarchy("user");
    /// assert!(hierarchy.contains(&"manager".to_string()));
    /// assert!(hierarchy.contains(&"admin".to_string()));
    /// ```
    pub fn get_role_hierarchy(&self, role_name: &str) -> Vec<String> {
        let mut visited = HashSet::new();
        let mut hierarchy = Vec::new();
        self.collect_parents(role_name, &mut visited, &mut hierarchy);
        hierarchy
    }

    /// Recursively collects parent roles.
    fn collect_parents(&self, role_name: &str, visited: &mut HashSet<String>, result: &mut Vec<String>) {
        if visited.contains(role_name) {
            return;
        }
        visited.insert(role_name.to_string());

        if let Some(parents) = self.hierarchy.get(role_name) {
            for parent in parents.value() {
                if !result.contains(parent) {
                    result.push(parent.clone());
                }
                self.collect_parents(parent, visited, result);
            }
        }
    }

    /// Resolves all permissions for a role (including inherited permissions).
    ///
    /// # Arguments
    ///
    /// * `role_name` - Role name
    ///
    /// # Returns
    ///
    /// Returns a set of all permissions (direct and inherited).
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::{Role, RoleStore};
    /// use dabstract_security::rbac::permission::{Permission, Action};
    ///
    /// let store = RoleStore::new();
    /// let admin = Role::new("admin".to_string())
    ///     .with_permission(Permission::new("users".to_string(), Action::Read));
    /// let manager = Role::new("manager".to_string())
    ///     .with_parent("admin".to_string())
    ///     .with_permission(Permission::new("orders".to_string(), Action::Read));
    ///
    /// store.add_role(admin).unwrap();
    /// store.add_role(manager).unwrap();
    ///
    /// let permissions = store.resolve_permissions("manager").unwrap();
    /// assert_eq!(permissions.len(), 2);
    /// ```
    pub fn resolve_permissions(&self, role_name: &str) -> AuthorizationResult<HashSet<Permission>> {
        // Check cache first
        if let Some(cached) = self.permission_cache.get(role_name) {
            return Ok(cached.clone());
        }

        // Get the role
        let role = self.roles.get(role_name)
            .ok_or_else(|| AuthorizationError::RoleNotFound(role_name.to_string()))?;

        // Start with direct permissions
        let mut permissions = role.permissions.clone();

        // Add permissions from parent roles
        let hierarchy = self.get_role_hierarchy(role_name);
        for parent_name in hierarchy {
            if let Some(parent_role) = self.roles.get(&parent_name) {
                permissions.extend(parent_role.permissions.clone());
            }
        }

        // Cache the result
        self.permission_cache.insert(role_name.to_string(), permissions.clone());

        Ok(permissions)
    }

    /// Checks if adding a parent role would create a circular dependency.
    fn would_create_cycle(&self, role_name: &str, parent_name: &str) -> AuthorizationResult<bool> {
        // If parent doesn't exist yet, no cycle
        if !self.roles.contains_key(parent_name) {
            return Ok(false);
        }

        // Check if parent's hierarchy includes the role we're trying to add
        let parent_hierarchy = self.get_role_hierarchy(parent_name);
        Ok(parent_hierarchy.contains(&role_name.to_string()))
    }

    /// Invalidates the permission cache for a role and all roles that depend on it.
    fn invalidate_cache(&self, role_name: &str) {
        // Remove from cache
        self.permission_cache.remove(role_name);

        // Find all roles that have this role as a parent (directly or indirectly)
        for entry in self.roles.iter() {
            let child_name = entry.key();
            let hierarchy = self.get_role_hierarchy(child_name);
            if hierarchy.contains(&role_name.to_string()) {
                self.permission_cache.remove(child_name);
            }
        }
    }
}

impl Default for RoleStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Separation of Duties (SoD) configuration.
///
/// Defines conflicting roles that cannot be assigned to the same user
/// to enforce separation of duties policies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeparationOfDuties {
    /// Conflicting role pairs (role1, role2)
    conflicts: Vec<(String, String)>,
}

impl SeparationOfDuties {
    /// Creates a new SoD configuration.
    pub fn new() -> Self {
        Self {
            conflicts: Vec::new(),
        }
    }

    /// Adds a conflict between two roles.
    ///
    /// # Arguments
    ///
    /// * `role1` - First role name
    /// * `role2` - Second role name
    pub fn add_conflict(&mut self, role1: String, role2: String) {
        // Add both directions for easier checking
        self.conflicts.push((role1.clone(), role2.clone()));
        self.conflicts.push((role2, role1));
    }

    /// Checks if a user's roles violate separation of duties.
    ///
    /// # Arguments
    ///
    /// * `user` - User to check
    ///
    /// # Returns
    ///
    /// Returns `true` if there is a violation, `false` otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::role::SeparationOfDuties;
    /// use dabstract_security::rbac::User;
    ///
    /// let mut sod = SeparationOfDuties::new();
    /// sod.add_conflict("auditor".to_string(), "admin".to_string());
    ///
    /// let user = User::new("user123".to_string(), "alice".to_string())
    ///     .with_role("auditor".to_string())
    ///     .with_role("admin".to_string());
    ///
    /// assert!(sod.check_violation(&user));
    /// ```
    pub fn check_violation(&self, user: &User) -> bool {
        for (role1, role2) in &self.conflicts {
            if user.roles.contains(role1) && user.roles.contains(role2) {
                return true;
            }
        }
        false
    }

    /// Gets all conflicting roles for a given role.
    ///
    /// # Arguments
    ///
    /// * `role` - Role name
    ///
    /// # Returns
    ///
    /// Returns a vector of conflicting role names.
    pub fn get_conflicts(&self, role: &str) -> Vec<String> {
        self.conflicts
            .iter()
            .filter(|(r1, _)| r1 == role)
            .map(|(_, r2)| r2.clone())
            .collect()
    }

    /// Creates a default SoD configuration with common conflicts.
    pub fn default_conflicts() -> Self {
        let mut sod = Self::new();
        
        // Common separation of duties conflicts
        sod.add_conflict("auditor".to_string(), "admin".to_string());
        sod.add_conflict("auditor".to_string(), "developer".to_string());
        sod.add_conflict("approver".to_string(), "requester".to_string());
        
        sod
    }
}

impl Default for SeparationOfDuties {
    fn default() -> Self {
        Self::new()
    }
}

/// Checks if a user's roles violate separation of duties.
///
/// # Arguments
///
/// * `user` - User to check
///
/// # Returns
///
/// Returns `true` if there is a violation, `false` otherwise.
///
/// # Examples
///
/// ```
/// use dabstract_security::rbac::role::check_sod_violation;
/// use dabstract_security::rbac::User;
///
/// let user = User::new("user123".to_string(), "alice".to_string())
///     .with_role("auditor".to_string())
///     .with_role("admin".to_string());
///
/// assert!(check_sod_violation(&user));
/// ```
pub fn check_sod_violation(user: &User) -> bool {
    let sod = SeparationOfDuties::default_conflicts();
    sod.check_violation(user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::permission::Action;

    #[test]
    fn test_role_creation() {
        let role = Role::new("admin".to_string());
        assert_eq!(role.name, "admin");
        assert!(role.permissions.is_empty());
        assert!(role.parent_roles.is_empty());
    }

    #[test]
    fn test_role_with_permission() {
        let permission = Permission::new("users".to_string(), Action::Read);
        let role = Role::new("admin".to_string())
            .with_permission(permission.clone());
        
        assert!(role.has_permission(&permission));
    }

    #[test]
    fn test_role_with_parent() {
        let role = Role::new("manager".to_string())
            .with_parent("admin".to_string());
        
        assert_eq!(role.parent_roles.len(), 1);
        assert_eq!(role.parent_roles[0], "admin");
    }

    #[test]
    fn test_role_add_remove_permission() {
        let permission = Permission::new("users".to_string(), Action::Read);
        let mut role = Role::new("admin".to_string());
        
        role.add_permission(permission.clone());
        assert!(role.has_permission(&permission));
        
        let removed = role.remove_permission(&permission);
        assert!(removed);
        assert!(!role.has_permission(&permission));
    }

    #[test]
    fn test_predefined_roles() {
        let admin = Role::admin();
        assert_eq!(admin.name, "admin");
        assert!(!admin.permissions.is_empty());

        let user = Role::user();
        assert_eq!(user.name, "user");

        let readonly = Role::readonly();
        assert_eq!(readonly.name, "readonly");

        let guest = Role::guest();
        assert_eq!(guest.name, "guest");
    }

    #[test]
    fn test_role_store_add_get() {
        let store = RoleStore::new();
        let role = Role::new("admin".to_string());
        
        store.add_role(role).unwrap();
        
        let retrieved = store.get_role("admin");
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().name, "admin");
    }

    #[test]
    fn test_role_store_delete() {
        let store = RoleStore::new();
        let role = Role::new("admin".to_string());
        
        store.add_role(role).unwrap();
        store.delete_role("admin").unwrap();
        
        assert!(store.get_role("admin").is_none());
    }

    #[test]
    fn test_role_store_list() {
        let store = RoleStore::new();
        store.add_role(Role::new("admin".to_string())).unwrap();
        store.add_role(Role::new("user".to_string())).unwrap();
        
        let roles = store.list_roles();
        assert_eq!(roles.len(), 2);
    }

    #[test]
    fn test_role_hierarchy() {
        let store = RoleStore::new();
        
        store.add_role(Role::new("admin".to_string())).unwrap();
        store.add_role(Role::new("manager".to_string())
            .with_parent("admin".to_string())).unwrap();
        store.add_role(Role::new("user".to_string())
            .with_parent("manager".to_string())).unwrap();
        
        let hierarchy = store.get_role_hierarchy("user");
        assert_eq!(hierarchy.len(), 2);
        assert!(hierarchy.contains(&"manager".to_string()));
        assert!(hierarchy.contains(&"admin".to_string()));
    }

    #[test]
    fn test_permission_inheritance() {
        let store = RoleStore::new();
        
        let admin = Role::new("admin".to_string())
            .with_permission(Permission::new("users".to_string(), Action::Read));
        let manager = Role::new("manager".to_string())
            .with_parent("admin".to_string())
            .with_permission(Permission::new("orders".to_string(), Action::Read));
        
        store.add_role(admin).unwrap();
        store.add_role(manager).unwrap();
        
        let permissions = store.resolve_permissions("manager").unwrap();
        assert_eq!(permissions.len(), 2);
    }

    #[test]
    fn test_circular_dependency_detection() {
        let store = RoleStore::new();
        
        store.add_role(Role::new("role1".to_string())
            .with_parent("role2".to_string())).unwrap();
        
        let result = store.add_role(Role::new("role2".to_string())
            .with_parent("role1".to_string()));
        
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), AuthorizationError::CircularDependency(_)));
    }

    #[test]
    fn test_permission_cache() {
        let store = RoleStore::new();
        
        let role = Role::new("admin".to_string())
            .with_permission(Permission::new("users".to_string(), Action::Read));
        store.add_role(role).unwrap();
        
        // First call should populate cache
        let permissions1 = store.resolve_permissions("admin").unwrap();
        
        // Second call should use cache
        let permissions2 = store.resolve_permissions("admin").unwrap();
        
        assert_eq!(permissions1, permissions2);
    }

    #[test]
    fn test_cache_invalidation() {
        let store = RoleStore::new();
        
        let admin = Role::new("admin".to_string())
            .with_permission(Permission::new("users".to_string(), Action::Read));
        let manager = Role::new("manager".to_string())
            .with_parent("admin".to_string());
        
        store.add_role(admin).unwrap();
        store.add_role(manager).unwrap();
        
        // Populate cache
        let _ = store.resolve_permissions("manager").unwrap();
        
        // Update admin role (should invalidate manager's cache)
        let updated_admin = Role::new("admin".to_string())
            .with_permission(Permission::new("users".to_string(), Action::Read))
            .with_permission(Permission::new("orders".to_string(), Action::Read));
        store.add_role(updated_admin).unwrap();
        
        // Manager should now have updated permissions
        let permissions = store.resolve_permissions("manager").unwrap();
        assert_eq!(permissions.len(), 2);
    }

    #[test]
    fn test_separation_of_duties() {
        let mut sod = SeparationOfDuties::new();
        sod.add_conflict("auditor".to_string(), "admin".to_string());
        
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("auditor".to_string())
            .with_role("admin".to_string());
        
        assert!(sod.check_violation(&user));
    }

    #[test]
    fn test_no_sod_violation() {
        let mut sod = SeparationOfDuties::new();
        sod.add_conflict("auditor".to_string(), "admin".to_string());
        
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("user".to_string())
            .with_role("manager".to_string());
        
        assert!(!sod.check_violation(&user));
    }

    #[test]
    fn test_get_conflicts() {
        let mut sod = SeparationOfDuties::new();
        sod.add_conflict("auditor".to_string(), "admin".to_string());
        sod.add_conflict("auditor".to_string(), "developer".to_string());
        
        let conflicts = sod.get_conflicts("auditor");
        assert_eq!(conflicts.len(), 2);
        assert!(conflicts.contains(&"admin".to_string()));
        assert!(conflicts.contains(&"developer".to_string()));
    }

    #[test]
    fn test_default_sod_conflicts() {
        let sod = SeparationOfDuties::default_conflicts();
        
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("auditor".to_string())
            .with_role("admin".to_string());
        
        assert!(sod.check_violation(&user));
    }

    #[test]
    fn test_check_sod_violation_function() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("auditor".to_string())
            .with_role("admin".to_string());
        
        assert!(check_sod_violation(&user));
    }

    #[test]
    fn test_multiple_inheritance() {
        let store = RoleStore::new();
        
        let role1 = Role::new("role1".to_string())
            .with_permission(Permission::new("resource1".to_string(), Action::Read));
        let role2 = Role::new("role2".to_string())
            .with_permission(Permission::new("resource2".to_string(), Action::Read));
        let child = Role::new("child".to_string())
            .with_parent("role1".to_string())
            .with_parent("role2".to_string());
        
        store.add_role(role1).unwrap();
        store.add_role(role2).unwrap();
        store.add_role(child).unwrap();
        
        let permissions = store.resolve_permissions("child").unwrap();
        assert_eq!(permissions.len(), 2);
    }

    #[test]
    fn test_role_metadata() {
        let role = Role::new("admin".to_string())
            .with_metadata("department".to_string(), "IT".to_string())
            .with_metadata("level".to_string(), "5".to_string());
        
        assert_eq!(role.metadata.get("department"), Some(&"IT".to_string()));
        assert_eq!(role.metadata.get("level"), Some(&"5".to_string()));
    }

    #[test]
    fn test_role_description() {
        let role = Role::new("admin".to_string())
            .with_description("Administrator role".to_string());
        
        assert_eq!(role.description, Some("Administrator role".to_string()));
    }

    #[test]
    fn test_role_timestamps() {
        let role = Role::new("admin".to_string());
        assert!(role.created_at <= Utc::now());
        assert!(role.updated_at <= Utc::now());
        assert_eq!(role.created_at, role.updated_at);
    }

    #[test]
    fn test_role_equality() {
        let role1 = Role::new("admin".to_string());
        let role2 = Role::new("admin".to_string());
        let role3 = Role::new("user".to_string());
        
        assert_eq!(role1, role2);
        assert_ne!(role1, role3);
    }
}