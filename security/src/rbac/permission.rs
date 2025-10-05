//! Permission definitions and checks for RBAC/ABAC systems.
//!
//! This module provides granular permission definitions with support for:
//! - Resource-based permissions with hierarchical matching
//! - Action-based access control
//! - Constraint-based permissions (time, IP, attributes)
//! - Permission scoping (global, tenant, user, resource)
//! - Wildcard and hierarchical permission matching
//!
//! # Examples
//!
//! ```
//! use dabstract_security::rbac::permission::{Permission, Action, PermissionScope};
//!
//! // Create a simple permission
//! let perm = Permission::new("users".to_string(), Action::Read);
//!
//! // Create a permission with builder
//! let perm = Permission::builder()
//!     .resource("orders")
//!     .action(Action::Update)
//!     .scope(PermissionScope::Tenant("tenant1".to_string()))
//!     .build();
//!
//! // Check if permission matches
//! let wildcard = Permission::new("users:*".to_string(), Action::Read);
//! let specific = Permission::new("users:profile".to_string(), Action::Read);
//! assert!(wildcard.matches(&specific));
//! ```

use crate::error::{AuthorizationError, AuthorizationResult};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::str::FromStr;

/// Represents an action that can be performed on a resource.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    /// Create new resources
    Create,
    /// Read/view resources
    Read,
    /// Modify existing resources
    Update,
    /// Delete resources
    Delete,
    /// Execute operations
    Execute,
    /// Grant permissions to others
    Grant,
    /// Revoke permissions from others
    Revoke,
    /// Administrative actions
    Admin,
    /// Custom action
    Custom(String),
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::Create => write!(f, "create"),
            Action::Read => write!(f, "read"),
            Action::Update => write!(f, "update"),
            Action::Delete => write!(f, "delete"),
            Action::Execute => write!(f, "execute"),
            Action::Grant => write!(f, "grant"),
            Action::Revoke => write!(f, "revoke"),
            Action::Admin => write!(f, "admin"),
            Action::Custom(s) => write!(f, "{}", s),
        }
    }
}

impl FromStr for Action {
    type Err = AuthorizationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "create" => Ok(Action::Create),
            "read" => Ok(Action::Read),
            "update" => Ok(Action::Update),
            "delete" => Ok(Action::Delete),
            "execute" => Ok(Action::Execute),
            "grant" => Ok(Action::Grant),
            "revoke" => Ok(Action::Revoke),
            "admin" => Ok(Action::Admin),
            _ => Ok(Action::Custom(s.to_string())),
        }
    }
}

/// Comparison operators for attribute-based constraints.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Operator {
    /// Equality
    Equals,
    /// Inequality
    NotEquals,
    /// Greater than
    GreaterThan,
    /// Less than
    LessThan,
    /// Greater than or equal
    GreaterThanOrEqual,
    /// Less than or equal
    LessThanOrEqual,
    /// Value in list
    In,
    /// Value not in list
    NotIn,
    /// String contains
    Contains,
    /// Regex match
    Matches,
}

/// Attribute value types for ABAC constraints.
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
    /// Map of values
    Map(HashMap<String, AttributeValue>),
}

impl Eq for AttributeValue {}

impl Hash for AttributeValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            AttributeValue::String(s) => {
                0u8.hash(state);
                s.hash(state);
            }
            AttributeValue::Integer(i) => {
                1u8.hash(state);
                i.hash(state);
            }
            AttributeValue::Float(f) => {
                2u8.hash(state);
                f.to_bits().hash(state);
            }
            AttributeValue::Boolean(b) => {
                3u8.hash(state);
                b.hash(state);
            }
            AttributeValue::DateTime(dt) => {
                4u8.hash(state);
                dt.timestamp_nanos_opt().hash(state);
            }
            AttributeValue::List(list) => {
                5u8.hash(state);
                list.len().hash(state);
                for item in list {
                    item.hash(state);
                }
            }
            AttributeValue::Map(map) => {
                6u8.hash(state);
                map.len().hash(state);
                let mut pairs: Vec<_> = map.iter().collect();
                pairs.sort_by_key(|(k, _)| *k);
                for (k, v) in pairs {
                    k.hash(state);
                    v.hash(state);
                }
            }
        }
    }
}

/// Permission constraints that must be satisfied for the permission to apply.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Constraint {
    /// Time-based constraint
    TimeRange {
        /// Start time (inclusive)
        start: DateTime<Utc>,
        /// End time (exclusive)
        end: DateTime<Utc>,
    },
    /// IP address constraint (CIDR notation)
    IpRange {
        /// CIDR notation (e.g., "192.168.1.0/24")
        cidr: String,
    },
    /// Attribute-based constraint
    Attribute {
        /// Attribute key
        key: String,
        /// Comparison operator
        operator: Operator,
        /// Expected value
        value: AttributeValue,
    },
    /// Custom constraint expression
    Custom {
        /// Custom expression (implementation-defined)
        expression: String,
    },
}

/// Permission scope defines the boundaries of where a permission applies.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PermissionScope {
    /// Permission applies globally
    Global,
    /// Permission scoped to a specific tenant
    Tenant(String),
    /// Permission scoped to a specific user
    User(String),
    /// Permission scoped to a specific resource
    Resource(String),
}

/// A granular permission that defines access to a resource with optional constraints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permission {
    /// Resource identifier (supports wildcards and hierarchical notation)
    pub resource: String,
    /// Action to perform
    pub action: Action,
    /// Optional constraints on permission
    pub constraints: Option<Vec<Constraint>>,
    /// Permission scope
    pub scope: PermissionScope,
}

impl Permission {
    /// Creates a new permission with the specified resource and action.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::permission::{Permission, Action};
    ///
    /// let perm = Permission::new("users".to_string(), Action::Read);
    /// ```
    pub fn new(resource: String, action: Action) -> Self {
        Self {
            resource,
            action,
            constraints: None,
            scope: PermissionScope::Global,
        }
    }

    /// Adds a constraint to this permission (builder pattern).
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::permission::{Permission, Action, Constraint};
    /// use chrono::Utc;
    ///
    /// let start = Utc::now();
    /// let end = start + chrono::Duration::hours(1);
    /// let perm = Permission::new("users".to_string(), Action::Read)
    ///     .with_constraint(Constraint::TimeRange { start, end });
    /// ```
    pub fn with_constraint(mut self, constraint: Constraint) -> Self {
        if let Some(ref mut constraints) = self.constraints {
            constraints.push(constraint);
        } else {
            self.constraints = Some(vec![constraint]);
        }
        self
    }

    /// Sets the scope of this permission (builder pattern).
    pub fn with_scope(mut self, scope: PermissionScope) -> Self {
        self.scope = scope;
        self
    }

    /// Checks if this permission matches or implies another permission.
    ///
    /// Matching rules:
    /// - Exact match: resource and action match exactly
    /// - Wildcard match: "*" matches any resource
    /// - Hierarchical match: "database:*" matches "database:table:read"
    /// - Action must match exactly (no wildcards for actions)
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::permission::{Permission, Action};
    ///
    /// let wildcard = Permission::new("users:*".to_string(), Action::Read);
    /// let specific = Permission::new("users:profile".to_string(), Action::Read);
    /// assert!(wildcard.matches(&specific));
    /// ```
    pub fn matches(&self, other: &Permission) -> bool {
        // Actions must match exactly
        if self.action != other.action {
            return false;
        }

        // Check resource matching
        if !self.resource_matches(&other.resource) {
            return false;
        }

        // Scope must be compatible
        if !self.scope_matches(&other.scope) {
            return false;
        }

        true
    }

    /// Checks if this permission's resource pattern matches the given resource.
    fn resource_matches(&self, other_resource: &str) -> bool {
        // Exact match
        if self.resource == other_resource {
            return true;
        }

        // Global wildcard
        if self.resource == "*" {
            return true;
        }

        // Hierarchical wildcard matching
        if self.resource.ends_with(":*") {
            let prefix = &self.resource[..self.resource.len() - 2];
            if other_resource.starts_with(prefix) {
                // Check if it's a direct child or deeper
                let remainder = &other_resource[prefix.len()..];
                return remainder.is_empty() || remainder.starts_with(':');
            }
        }

        // Wildcard at any level
        if self.resource.contains('*') {
            return self.wildcard_matches(other_resource);
        }

        false
    }

    /// Performs wildcard matching using glob-style patterns.
    fn wildcard_matches(&self, other_resource: &str) -> bool {
        // Convert glob pattern to regex
        let pattern = self
            .resource
            .replace('.', r"\.")
            .replace('*', ".*")
            .replace('?', ".");
        
        if let Ok(regex) = Regex::new(&format!("^{}$", pattern)) {
            regex.is_match(other_resource)
        } else {
            false
        }
    }

    /// Checks if this permission's scope is compatible with another scope.
    fn scope_matches(&self, other_scope: &PermissionScope) -> bool {
        match (&self.scope, other_scope) {
            (PermissionScope::Global, _) => true,
            (PermissionScope::Tenant(t1), PermissionScope::Tenant(t2)) => t1 == t2,
            (PermissionScope::User(u1), PermissionScope::User(u2)) => u1 == u2,
            (PermissionScope::Resource(r1), PermissionScope::Resource(r2)) => r1 == r2,
            _ => false,
        }
    }

    /// Formats the permission as a string (e.g., "users:read").
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::permission::{Permission, Action};
    ///
    /// let perm = Permission::new("users".to_string(), Action::Read);
    /// assert_eq!(perm.to_string(), "users:read");
    /// ```
    pub fn to_string(&self) -> String {
        format!("{}:{}", self.resource, self.action)
    }

    /// Parses a permission from a string (e.g., "users:read").
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::permission::Permission;
    ///
    /// let perm = Permission::from_string("users:read").unwrap();
    /// assert_eq!(perm.resource, "users");
    /// ```
    pub fn from_string(s: &str) -> AuthorizationResult<Self> {
        let parts: Vec<&str> = s.splitn(2, ':').collect();
        if parts.len() != 2 {
            return Err(AuthorizationError::InvalidPolicy {
                policy_id: s.to_string(),
                reason: "Permission string must be in format 'resource:action'".to_string(),
            });
        }

        let resource = parts[0].to_string();
        let action = Action::from_str(parts[1])?;

        Ok(Self::new(resource, action))
    }

    /// Creates a builder for constructing permissions.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::permission::{Permission, Action, PermissionScope};
    ///
    /// let perm = Permission::builder()
    ///     .resource("orders")
    ///     .action(Action::Update)
    ///     .scope(PermissionScope::Tenant("tenant1".to_string()))
    ///     .build();
    /// ```
    pub fn builder() -> PermissionBuilder {
        PermissionBuilder::new()
    }

    /// Creates a permission that allows reading all resources.
    pub fn read_all() -> Self {
        Self::new("*".to_string(), Action::Read)
    }

    /// Creates a permission that allows writing (create, update, delete) all resources.
    pub fn write_all() -> Self {
        Self::new("*".to_string(), Action::Update)
    }

    /// Creates a permission that allows all administrative actions on all resources.
    pub fn admin_all() -> Self {
        Self::new("*".to_string(), Action::Admin)
    }
}

impl PartialEq for Permission {
    fn eq(&self, other: &Self) -> bool {
        self.resource == other.resource
            && self.action == other.action
            && self.constraints == other.constraints
            && self.scope == other.scope
    }
}

impl Eq for Permission {}

impl Hash for Permission {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.resource.hash(state);
        self.action.hash(state);
        self.constraints.hash(state);
        self.scope.hash(state);
    }
}

/// Builder for constructing permissions with a fluent API.
#[derive(Debug, Default)]
pub struct PermissionBuilder {
    resource: Option<String>,
    action: Option<Action>,
    constraints: Vec<Constraint>,
    scope: PermissionScope,
}

impl PermissionBuilder {
    /// Creates a new permission builder.
    pub fn new() -> Self {
        Self {
            resource: None,
            action: None,
            constraints: Vec::new(),
            scope: PermissionScope::Global,
        }
    }

    /// Sets the resource for the permission.
    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    /// Sets the action for the permission.
    pub fn action(mut self, action: Action) -> Self {
        self.action = Some(action);
        self
    }

    /// Adds a constraint to the permission.
    pub fn constraint(mut self, constraint: Constraint) -> Self {
        self.constraints.push(constraint);
        self
    }

    /// Sets the scope for the permission.
    pub fn scope(mut self, scope: PermissionScope) -> Self {
        self.scope = scope;
        self
    }

    /// Builds the permission.
    ///
    /// # Panics
    ///
    /// Panics if resource or action is not set.
    pub fn build(self) -> Permission {
        let resource = self.resource.expect("Resource must be set");
        let action = self.action.expect("Action must be set");

        Permission {
            resource,
            action,
            constraints: if self.constraints.is_empty() {
                None
            } else {
                Some(self.constraints)
            },
            scope: self.scope,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_permission_creation() {
        let perm = Permission::new("users".to_string(), Action::Read);
        assert_eq!(perm.resource, "users");
        assert_eq!(perm.action, Action::Read);
        assert!(perm.constraints.is_none());
        assert_eq!(perm.scope, PermissionScope::Global);
    }

    #[test]
    fn test_permission_with_constraint() {
        let start = Utc::now();
        let end = start + chrono::Duration::hours(1);
        let perm = Permission::new("users".to_string(), Action::Read)
            .with_constraint(Constraint::TimeRange { start, end });

        assert!(perm.constraints.is_some());
        assert_eq!(perm.constraints.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn test_permission_exact_match() {
        let perm1 = Permission::new("users".to_string(), Action::Read);
        let perm2 = Permission::new("users".to_string(), Action::Read);
        assert!(perm1.matches(&perm2));
    }

    #[test]
    fn test_permission_wildcard_match() {
        let wildcard = Permission::new("*".to_string(), Action::Read);
        let specific = Permission::new("users".to_string(), Action::Read);
        assert!(wildcard.matches(&specific));
    }

    #[test]
    fn test_permission_hierarchical_match() {
        let parent = Permission::new("database:*".to_string(), Action::Read);
        let child = Permission::new("database:table".to_string(), Action::Read);
        assert!(parent.matches(&child));

        let deep_child = Permission::new("database:table:column".to_string(), Action::Read);
        assert!(parent.matches(&deep_child));
    }

    #[test]
    fn test_permission_no_match_different_action() {
        let perm1 = Permission::new("users".to_string(), Action::Read);
        let perm2 = Permission::new("users".to_string(), Action::Write);
        assert!(!perm1.matches(&perm2));
    }

    #[test]
    fn test_permission_to_string() {
        let perm = Permission::new("users".to_string(), Action::Read);
        assert_eq!(perm.to_string(), "users:read");
    }

    #[test]
    fn test_permission_from_string() {
        let perm = Permission::from_string("users:read").unwrap();
        assert_eq!(perm.resource, "users");
        assert_eq!(perm.action, Action::Read);
    }

    #[test]
    fn test_permission_from_string_invalid() {
        let result = Permission::from_string("invalid");
        assert!(result.is_err());
    }

    #[test]
    fn test_permission_builder() {
        let perm = Permission::builder()
            .resource("orders")
            .action(Action::Update)
            .scope(PermissionScope::Tenant("tenant1".to_string()))
            .build();

        assert_eq!(perm.resource, "orders");
        assert_eq!(perm.action, Action::Update);
        assert_eq!(perm.scope, PermissionScope::Tenant("tenant1".to_string()));
    }

    #[test]
    fn test_permission_builder_with_constraints() {
        let start = Utc::now();
        let end = start + chrono::Duration::hours(1);
        
        let perm = Permission::builder()
            .resource("users")
            .action(Action::Read)
            .constraint(Constraint::TimeRange { start, end })
            .constraint(Constraint::IpRange {
                cidr: "192.168.1.0/24".to_string(),
            })
            .build();

        assert_eq!(perm.constraints.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn test_predefined_permissions() {
        let read_all = Permission::read_all();
        assert_eq!(read_all.resource, "*");
        assert_eq!(read_all.action, Action::Read);

        let write_all = Permission::write_all();
        assert_eq!(write_all.resource, "*");
        assert_eq!(write_all.action, Action::Update);

        let admin_all = Permission::admin_all();
        assert_eq!(admin_all.resource, "*");
        assert_eq!(admin_all.action, Action::Admin);
    }

    #[test]
    fn test_action_display() {
        assert_eq!(Action::Read.to_string(), "read");
        assert_eq!(Action::Write.to_string(), "write");
        assert_eq!(Action::Custom("custom".to_string()).to_string(), "custom");
    }

    #[test]
    fn test_action_from_str() {
        assert_eq!(Action::from_str("read").unwrap(), Action::Read);
        assert_eq!(Action::from_str("write").unwrap(), Action::Write);
        assert_eq!(
            Action::from_str("custom").unwrap(),
            Action::Custom("custom".to_string())
        );
    }

    #[test]
    fn test_permission_scope_matching() {
        let global = Permission::new("users".to_string(), Action::Read)
            .with_scope(PermissionScope::Global);
        let tenant = Permission::new("users".to_string(), Action::Read)
            .with_scope(PermissionScope::Tenant("tenant1".to_string()));

        assert!(global.matches(&tenant));
        assert!(!tenant.matches(&global));
    }

    #[test]
    fn test_permission_hash_eq() {
        use std::collections::HashSet;

        let perm1 = Permission::new("users".to_string(), Action::Read);
        let perm2 = Permission::new("users".to_string(), Action::Read);
        let perm3 = Permission::new("orders".to_string(), Action::Read);

        let mut set = HashSet::new();
        set.insert(perm1.clone());
        set.insert(perm2.clone());
        set.insert(perm3.clone());

        assert_eq!(set.len(), 2); // perm1 and perm2 are equal
        assert!(set.contains(&perm1));
        assert!(set.contains(&perm3));
    }

    #[test]
    fn test_wildcard_pattern_matching() {
        let pattern = Permission::new("users:*:profile".to_string(), Action::Read);
        let specific = Permission::new("users:123:profile".to_string(), Action::Read);
        assert!(pattern.matches(&specific));
    }

    #[test]
    fn test_attribute_value_hash() {
        use std::collections::HashSet;

        let mut set = HashSet::new();
        set.insert(AttributeValue::String("test".to_string()));
        set.insert(AttributeValue::Integer(42));
        set.insert(AttributeValue::Boolean(true));

        assert_eq!(set.len(), 3);
    }
}