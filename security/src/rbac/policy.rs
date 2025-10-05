//! Policy-based access control implementation.
//!
//! This module provides a flexible policy-based access control system that allows
//! defining fine-grained access policies with conditions, priorities, and conflict resolution.
//!
//! # Policy Evaluation
//!
//! Policies are evaluated in priority order (highest first). The evaluation follows these rules:
//!
//! 1. **Explicit Deny**: If any policy with `Effect::Deny` applies, access is denied immediately
//! 2. **Explicit Allow**: If any policy with `Effect::Allow` applies, access is granted
//! 3. **Default Deny**: If no policies apply, access is denied by default
//!
//! # Examples
//!
//! ```
//! use dabstract_security::rbac::policy::{Policy, Effect, Principal, PolicyEngine};
//! use dabstract_security::rbac::{Action, User, Context};
//!
//! // Create a policy that allows admins to read all resources
//! let policy = Policy::new(
//!     "admin-read-all".to_string(),
//!     "Admin Read All".to_string(),
//!     Effect::Allow,
//! )
//! .with_principal(Principal::Role("admin".to_string()))
//! .with_resource_pattern("*")
//! .with_action(Action::Read);
//!
//! // Create policy engine and add policy
//! let mut engine = PolicyEngine::new();
//! engine.add_policy(policy).unwrap();
//!
//! // Evaluate policy
//! let user = User::new("user123".to_string(), "alice".to_string())
//!     .with_role("admin".to_string());
//! let context = Context::new();
//! let effect = engine.evaluate(&user, "users", &Action::Read, &context).unwrap();
//! assert_eq!(effect, Effect::Allow);
//! ```

use crate::error::{AuthorizationError, AuthorizationResult};
use crate::rbac::{Action, AttributeValue, Context, User};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Effect of a policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Effect {
    /// Grant access
    Allow,
    /// Deny access (takes precedence over Allow)
    Deny,
}

impl Effect {
    /// Check if this effect allows access.
    pub fn is_allow(&self) -> bool {
        matches!(self, Effect::Allow)
    }

    /// Check if this effect denies access.
    pub fn is_deny(&self) -> bool {
        matches!(self, Effect::Deny)
    }
}

/// Principal defines who a policy applies to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Principal {
    /// Specific user ID
    User(String),
    /// Users with specific role
    Role(String),
    /// Users in specific group
    Group(String),
    /// Any authenticated user
    Authenticated,
    /// Unauthenticated users
    Anonymous,
    /// Everyone (authenticated and anonymous)
    All,
}

impl Principal {
    /// Check if this principal matches the given user.
    pub fn matches(&self, user: &User) -> bool {
        match self {
            Principal::User(user_id) => user.id == *user_id,
            Principal::Role(role) => user.roles.contains(role),
            Principal::Group(group) => user.groups.contains(group),
            Principal::Authenticated => true, // Assume user is authenticated if we have a User object
            Principal::Anonymous => false,    // User object means authenticated
            Principal::All => true,
        }
    }
}

/// Resource pattern for matching resources with wildcard support.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcePattern {
    /// Resource pattern (supports wildcards)
    pub pattern: String,
    /// Compiled regex for matching (cached)
    #[serde(skip)]
    regex: Option<Regex>,
}

impl ResourcePattern {
    /// Create a new resource pattern.
    ///
    /// # Arguments
    ///
    /// * `pattern` - Resource pattern (supports wildcards: `*` and `?`)
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::policy::ResourcePattern;
    ///
    /// let pattern = ResourcePattern::new("users:*".to_string());
    /// assert!(pattern.matches("users:123"));
    /// assert!(pattern.matches("users:profile"));
    /// assert!(!pattern.matches("orders:123"));
    /// ```
    pub fn new(pattern: String) -> Self {
        let regex = Self::compile_pattern(&pattern);
        Self { pattern, regex }
    }

    /// Compile a glob pattern to a regex.
    fn compile_pattern(pattern: &str) -> Option<Regex> {
        // Convert glob pattern to regex
        let regex_pattern = pattern
            .replace('.', r"\.")
            .replace('*', ".*")
            .replace('?', ".");
        
        Regex::new(&format!("^{}$", regex_pattern)).ok()
    }

    /// Check if this pattern matches the given resource.
    ///
    /// # Arguments
    ///
    /// * `resource` - Resource identifier to match
    ///
    /// # Returns
    ///
    /// Returns `true` if the resource matches this pattern.
    pub fn matches(&self, resource: &str) -> bool {
        // Exact match
        if self.pattern == resource {
            return true;
        }

        // Global wildcard
        if self.pattern == "*" {
            return true;
        }

        // Use compiled regex if available
        if let Some(ref regex) = self.regex {
            return regex.is_match(resource);
        }

        false
    }
}

impl PartialEq for ResourcePattern {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for ResourcePattern {}

/// Policy condition for fine-grained access control.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Condition {
    /// String equality condition
    StringEquals {
        /// Attribute key to check
        key: String,
        /// Expected value
        value: String,
    },
    /// String pattern match condition
    StringLike {
        /// Attribute key to check
        key: String,
        /// Pattern to match (supports wildcards)
        pattern: String,
    },
    /// Numeric equality condition
    NumericEquals {
        /// Attribute key to check
        key: String,
        /// Expected value
        value: f64,
    },
    /// Numeric less than condition
    NumericLessThan {
        /// Attribute key to check
        key: String,
        /// Threshold value
        value: f64,
    },
    /// Numeric greater than condition
    NumericGreaterThan {
        /// Attribute key to check
        key: String,
        /// Threshold value
        value: f64,
    },
    /// Date equality condition
    DateEquals {
        /// Attribute key to check
        key: String,
        /// Expected date
        value: DateTime<Utc>,
    },
    /// Date less than condition
    DateLessThan {
        /// Attribute key to check
        key: String,
        /// Threshold date
        value: DateTime<Utc>,
    },
    /// Date greater than condition
    DateGreaterThan {
        /// Attribute key to check
        key: String,
        /// Threshold date
        value: DateTime<Utc>,
    },
    /// IP address in CIDR range condition
    IpAddress {
        /// Attribute key to check
        key: String,
        /// CIDR notation (e.g., "192.168.1.0/24")
        cidr: String,
    },
    /// Boolean condition
    Bool {
        /// Attribute key to check
        key: String,
        /// Expected value
        value: bool,
    },
    /// Null check condition
    Null {
        /// Attribute key to check
        key: String,
        /// Whether the value should be null
        is_null: bool,
    },
    /// Logical AND of multiple conditions
    And(Vec<Condition>),
    /// Logical OR of multiple conditions
    Or(Vec<Condition>),
    /// Logical NOT of a condition
    Not(Box<Condition>),
}

impl Condition {
    /// Evaluate this condition against the given context.
    ///
    /// # Arguments
    ///
    /// * `user` - User making the request
    /// * `context` - Request context
    ///
    /// # Returns
    ///
    /// Returns `true` if the condition is satisfied.
    pub fn evaluate(&self, user: &User, context: &Context) -> bool {
        match self {
            Condition::StringEquals { key, value } => {
                self.get_string_value(key, user, context)
                    .map(|v| v == *value)
                    .unwrap_or(false)
            }
            Condition::StringLike { key, pattern } => {
                self.get_string_value(key, user, context)
                    .and_then(|v| {
                        let regex_pattern = pattern
                            .replace('.', r"\.")
                            .replace('*', ".*")
                            .replace('?', ".");
                        Regex::new(&format!("^{}$", regex_pattern))
                            .ok()
                            .map(|re| re.is_match(&v))
                    })
                    .unwrap_or(false)
            }
            Condition::NumericEquals { key, value } => {
                self.get_numeric_value(key, user, context)
                    .map(|v| (v - value).abs() < f64::EPSILON)
                    .unwrap_or(false)
            }
            Condition::NumericLessThan { key, value } => {
                self.get_numeric_value(key, user, context)
                    .map(|v| v < *value)
                    .unwrap_or(false)
            }
            Condition::NumericGreaterThan { key, value } => {
                self.get_numeric_value(key, user, context)
                    .map(|v| v > *value)
                    .unwrap_or(false)
            }
            Condition::DateEquals { key, value } => {
                self.get_date_value(key, user, context)
                    .map(|v| v == *value)
                    .unwrap_or(false)
            }
            Condition::DateLessThan { key, value } => {
                self.get_date_value(key, user, context)
                    .map(|v| v < *value)
                    .unwrap_or(false)
            }
            Condition::DateGreaterThan { key, value } => {
                self.get_date_value(key, user, context)
                    .map(|v| v > *value)
                    .unwrap_or(false)
            }
            Condition::IpAddress { key, cidr } => {
                self.get_ip_value(key, context)
                    .and_then(|ip| self.ip_in_cidr(&ip, cidr))
                    .unwrap_or(false)
            }
            Condition::Bool { key, value } => {
                self.get_bool_value(key, user, context)
                    .map(|v| v == *value)
                    .unwrap_or(false)
            }
            Condition::Null { key, is_null } => {
                let exists = self.get_attribute_value(key, user, context).is_some();
                exists != *is_null
            }
            Condition::And(conditions) => {
                conditions.iter().all(|c| c.evaluate(user, context))
            }
            Condition::Or(conditions) => {
                conditions.iter().any(|c| c.evaluate(user, context))
            }
            Condition::Not(condition) => !condition.evaluate(user, context),
        }
    }

    /// Get attribute value from user or context.
    fn get_attribute_value(&self, key: &str, user: &User, context: &Context) -> Option<&AttributeValue> {
        // Check user attributes first
        if let Some(value) = user.attributes.get(key) {
            return Some(value);
        }

        // Check context attributes
        if let Some(value) = context.resource_attributes.get(key) {
            return Some(value);
        }

        if let Some(value) = context.environment_attributes.get(key) {
            return Some(value);
        }

        if let Some(value) = context.custom.get(key) {
            return Some(value);
        }

        None
    }

    /// Get string value from attributes.
    fn get_string_value(&self, key: &str, user: &User, context: &Context) -> Option<String> {
        self.get_attribute_value(key, user, context)
            .and_then(|v| match v {
                AttributeValue::String(s) => Some(s.clone()),
                _ => None,
            })
    }

    /// Get numeric value from attributes.
    fn get_numeric_value(&self, key: &str, user: &User, context: &Context) -> Option<f64> {
        self.get_attribute_value(key, user, context)
            .and_then(|v| match v {
                AttributeValue::Integer(i) => Some(*i as f64),
                AttributeValue::Float(f) => Some(*f),
                _ => None,
            })
    }

    /// Get date value from attributes.
    fn get_date_value(&self, key: &str, user: &User, context: &Context) -> Option<DateTime<Utc>> {
        self.get_attribute_value(key, user, context)
            .and_then(|v| match v {
                AttributeValue::DateTime(dt) => Some(*dt),
                _ => None,
            })
    }

    /// Get boolean value from attributes.
    fn get_bool_value(&self, key: &str, user: &User, context: &Context) -> Option<bool> {
        self.get_attribute_value(key, user, context)
            .and_then(|v| match v {
                AttributeValue::Boolean(b) => Some(*b),
                _ => None,
            })
    }

    /// Get IP address from context.
    fn get_ip_value(&self, key: &str, context: &Context) -> Option<IpAddr> {
        // Special handling for IP address
        if key == "ip_address" || key == "source_ip" {
            return context.ip_address;
        }

        // Try to get from attributes and parse
        self.get_string_value(key, &User::new("".to_string(), "".to_string()), context)
            .and_then(|s| s.parse().ok())
    }

    /// Check if IP address is in CIDR range.
    fn ip_in_cidr(&self, ip: &IpAddr, cidr: &str) -> Option<bool> {
        // Parse CIDR notation
        let parts: Vec<&str> = cidr.split('/').collect();
        if parts.len() != 2 {
            return None;
        }

        let network_ip: IpAddr = parts[0].parse().ok()?;
        let prefix_len: u8 = parts[1].parse().ok()?;

        // Check if IP types match
        match (ip, network_ip) {
            (IpAddr::V4(ip), IpAddr::V4(network)) => {
                let ip_bits = u32::from(*ip);
                let network_bits = u32::from(network);
                let mask = !0u32 << (32 - prefix_len);
                Some((ip_bits & mask) == (network_bits & mask))
            }
            (IpAddr::V6(ip), IpAddr::V6(network)) => {
                let ip_bits = u128::from(*ip);
                let network_bits = u128::from(network);
                let mask = !0u128 << (128 - prefix_len);
                Some((ip_bits & mask) == (network_bits & mask))
            }
            _ => None,
        }
    }
}

/// Access control policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Unique policy identifier
    pub id: String,
    /// Human-readable policy name
    pub name: String,
    /// Policy description
    pub description: Option<String>,
    /// Policy effect (Allow or Deny)
    pub effect: Effect,
    /// Principals this policy applies to
    pub principals: Vec<Principal>,
    /// Resource patterns this policy applies to
    pub resources: Vec<ResourcePattern>,
    /// Actions this policy applies to
    pub actions: Vec<Action>,
    /// Conditions for policy application
    pub conditions: Option<Vec<Condition>>,
    /// Policy priority (higher priority evaluated first)
    pub priority: i32,
    /// Whether policy is active
    pub enabled: bool,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Last update timestamp
    pub updated_at: DateTime<Utc>,
}

impl Policy {
    /// Create a new policy.
    ///
    /// # Arguments
    ///
    /// * `id` - Unique policy identifier
    /// * `name` - Human-readable policy name
    /// * `effect` - Policy effect (Allow or Deny)
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::policy::{Policy, Effect};
    ///
    /// let policy = Policy::new(
    ///     "policy-1".to_string(),
    ///     "Allow Read".to_string(),
    ///     Effect::Allow,
    /// );
    /// ```
    pub fn new(id: String, name: String, effect: Effect) -> Self {
        let now = Utc::now();
        Self {
            id,
            name,
            description: None,
            effect,
            principals: Vec::new(),
            resources: Vec::new(),
            actions: Vec::new(),
            conditions: None,
            priority: 0,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// Set the policy description (builder pattern).
    pub fn with_description(mut self, description: String) -> Self {
        self.description = Some(description);
        self
    }

    /// Add a principal to this policy (builder pattern).
    pub fn with_principal(mut self, principal: Principal) -> Self {
        self.principals.push(principal);
        self
    }

    /// Add a resource pattern to this policy (builder pattern).
    pub fn with_resource_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.resources.push(ResourcePattern::new(pattern.into()));
        self
    }

    /// Add an action to this policy (builder pattern).
    pub fn with_action(mut self, action: Action) -> Self {
        self.actions.push(action);
        self
    }

    /// Add a condition to this policy (builder pattern).
    pub fn with_condition(mut self, condition: Condition) -> Self {
        if let Some(ref mut conditions) = self.conditions {
            conditions.push(condition);
        } else {
            self.conditions = Some(vec![condition]);
        }
        self
    }

    /// Set the policy priority (builder pattern).
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// Set whether the policy is enabled (builder pattern).
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Check if this policy applies to the given request.
    ///
    /// # Arguments
    ///
    /// * `user` - User making the request
    /// * `resource` - Resource being accessed
    /// * `action` - Action being performed
    /// * `context` - Request context
    ///
    /// # Returns
    ///
    /// Returns `true` if this policy applies to the request.
    pub fn applies_to(&self, user: &User, resource: &str, action: &Action, context: &Context) -> bool {
        // Check if policy is enabled
        if !self.enabled {
            return false;
        }

        // Check principals
        if !self.principals.is_empty() && !self.principals.iter().any(|p| p.matches(user)) {
            return false;
        }

        // Check resources
        if !self.resources.is_empty() && !self.resources.iter().any(|r| r.matches(resource)) {
            return false;
        }

        // Check actions
        if !self.actions.is_empty() && !self.actions.contains(action) {
            return false;
        }

        // Check conditions
        if let Some(ref conditions) = self.conditions {
            if !conditions.iter().all(|c| c.evaluate(user, context)) {
                return false;
            }
        }

        true
    }

    /// Evaluate this policy for the given request.
    ///
    /// # Arguments
    ///
    /// * `user` - User making the request
    /// * `resource` - Resource being accessed
    /// * `action` - Action being performed
    /// * `context` - Request context
    ///
    /// # Returns
    ///
    /// Returns the policy effect if the policy applies, or an error if evaluation fails.
    pub fn evaluate(
        &self,
        user: &User,
        resource: &str,
        action: &Action,
        context: &Context,
    ) -> AuthorizationResult<Effect> {
        if self.applies_to(user, resource, action, context) {
            Ok(self.effect)
        } else {
            // Policy doesn't apply, return default deny
            Ok(Effect::Deny)
        }
    }
}

/// Policy engine for managing and evaluating policies.
#[derive(Debug)]
pub struct PolicyEngine {
    /// All policies
    policies: Vec<Policy>,
    /// Index for fast lookup by policy ID
    policy_index: HashMap<String, usize>,
}

impl PolicyEngine {
    /// Create a new empty policy engine.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::policy::PolicyEngine;
    ///
    /// let engine = PolicyEngine::new();
    /// ```
    pub fn new() -> Self {
        Self {
            policies: Vec::new(),
            policy_index: HashMap::new(),
        }
    }

    /// Add a policy to the engine.
    ///
    /// Policies are automatically sorted by priority after addition.
    ///
    /// # Arguments
    ///
    /// * `policy` - Policy to add
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the policy was added successfully, or an error if a policy
    /// with the same ID already exists.
    pub fn add_policy(&mut self, policy: Policy) -> AuthorizationResult<()> {
        // Check for duplicate policy ID
        if self.policy_index.contains_key(&policy.id) {
            return Err(AuthorizationError::InvalidPolicy {
                policy_id: policy.id.clone(),
                reason: "Policy with this ID already exists".to_string(),
            });
        }

        let policy_id = policy.id.clone();
        let index = self.policies.len();
        self.policies.push(policy);
        self.policy_index.insert(policy_id, index);

        // Sort policies by priority (highest first)
        self.policies.sort_by(|a, b| b.priority.cmp(&a.priority));

        // Rebuild index after sorting
        self.rebuild_index();

        Ok(())
    }

    /// Remove a policy from the engine.
    ///
    /// # Arguments
    ///
    /// * `policy_id` - ID of the policy to remove
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the policy was removed, or an error if the policy was not found.
    pub fn remove_policy(&mut self, policy_id: &str) -> AuthorizationResult<()> {
        if let Some(&index) = self.policy_index.get(policy_id) {
            self.policies.remove(index);
            self.rebuild_index();
            Ok(())
        } else {
            Err(AuthorizationError::InvalidPolicy {
                policy_id: policy_id.to_string(),
                reason: "Policy not found".to_string(),
            })
        }
    }

    /// Get a policy by ID.
    ///
    /// # Arguments
    ///
    /// * `policy_id` - ID of the policy to retrieve
    ///
    /// # Returns
    ///
    /// Returns a reference to the policy if found, or `None` if not found.
    pub fn get_policy(&self, policy_id: &str) -> Option<&Policy> {
        self.policy_index
            .get(policy_id)
            .and_then(|&index| self.policies.get(index))
    }

    /// Evaluate all applicable policies for an access request.
    ///
    /// # Policy Evaluation Algorithm
    ///
    /// 1. Find all policies that apply to the request
    /// 2. Policies are already sorted by priority (highest first)
    /// 3. If any policy has `Effect::Deny` and applies, return `Deny` (explicit deny)
    /// 4. If any policy has `Effect::Allow` and applies, return `Allow`
    /// 5. If no policies apply, return `Deny` (default deny)
    ///
    /// # Arguments
    ///
    /// * `user` - User making the request
    /// * `resource` - Resource being accessed
    /// * `action` - Action being performed
    /// * `context` - Request context
    ///
    /// # Returns
    ///
    /// Returns the effect of the policy evaluation.
    pub fn evaluate(
        &self,
        user: &User,
        resource: &str,
        action: &Action,
        context: &Context,
    ) -> AuthorizationResult<Effect> {
        let mut has_allow = false;

        // Evaluate policies in priority order
        for policy in &self.policies {
            if !policy.enabled {
                continue;
            }

            if policy.applies_to(user, resource, action, context) {
                match policy.effect {
                    // Explicit deny takes precedence
                    Effect::Deny => return Ok(Effect::Deny),
                    // Track if we have an allow
                    Effect::Allow => has_allow = true,
                }
            }
        }

        // If we have at least one allow and no denies, allow access
        if has_allow {
            Ok(Effect::Allow)
        } else {
            // Default deny
            Ok(Effect::Deny)
        }
    }

    /// List all policies that apply to the given request.
    ///
    /// # Arguments
    ///
    /// * `user` - User making the request
    /// * `resource` - Resource being accessed
    /// * `action` - Action being performed
    ///
    /// # Returns
    ///
    /// Returns a vector of references to applicable policies.
    pub fn list_applicable_policies(
        &self,
        user: &User,
        resource: &str,
        action: &Action,
    ) -> Vec<&Policy> {
        let context = Context::new();
        self.policies
            .iter()
            .filter(|p| p.enabled && p.applies_to(user, resource, action, &context))
            .collect()
    }

    /// Rebuild the policy index after modifications.
    fn rebuild_index(&mut self) {
        self.policy_index.clear();
        for (index, policy) in self.policies.iter().enumerate() {
            self.policy_index.insert(policy.id.clone(), index);
        }
    }

    /// Get the total number of policies.
    pub fn policy_count(&self) -> usize {
        self.policies.len()
    }

    /// Get the number of enabled policies.
    pub fn enabled_policy_count(&self) -> usize {
        self.policies.iter().filter(|p| p.enabled).count()
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_effect() {
        assert!(Effect::Allow.is_allow());
        assert!(!Effect::Allow.is_deny());
        assert!(Effect::Deny.is_deny());
        assert!(!Effect::Deny.is_allow());
    }

    #[test]
    fn test_principal_matches() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("admin".to_string())
            .with_group("engineering".to_string());

        assert!(Principal::User("user123".to_string()).matches(&user));
        assert!(!Principal::User("user456".to_string()).matches(&user));
        assert!(Principal::Role("admin".to_string()).matches(&user));
        assert!(!Principal::Role("guest".to_string()).matches(&user));
        assert!(Principal::Group("engineering".to_string()).matches(&user));
        assert!(!Principal::Group("sales".to_string()).matches(&user));
        assert!(Principal::Authenticated.matches(&user));
        assert!(!Principal::Anonymous.matches(&user));
        assert!(Principal::All.matches(&user));
    }

    #[test]
    fn test_resource_pattern_exact_match() {
        let pattern = ResourcePattern::new("users".to_string());
        assert!(pattern.matches("users"));
        assert!(!pattern.matches("orders"));
    }

    #[test]
    fn test_resource_pattern_wildcard() {
        let pattern = ResourcePattern::new("*".to_string());
        assert!(pattern.matches("users"));
        assert!(pattern.matches("orders"));
        assert!(pattern.matches("anything"));
    }

    #[test]
    fn test_resource_pattern_glob() {
        let pattern = ResourcePattern::new("users:*".to_string());
        assert!(pattern.matches("users:123"));
        assert!(pattern.matches("users:profile"));
        assert!(!pattern.matches("orders:123"));

        let pattern = ResourcePattern::new("users:*:profile".to_string());
        assert!(pattern.matches("users:123:profile"));
        assert!(pattern.matches("users:abc:profile"));
        assert!(!pattern.matches("users:123:settings"));
    }

    #[test]
    fn test_condition_string_equals() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("department".to_string(), AttributeValue::String("engineering".to_string()));
        let context = Context::new();

        let condition = Condition::StringEquals {
            key: "department".to_string(),
            value: "engineering".to_string(),
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::StringEquals {
            key: "department".to_string(),
            value: "sales".to_string(),
        };
        assert!(!condition.evaluate(&user, &context));
    }

    #[test]
    fn test_condition_numeric_comparison() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("clearance_level".to_string(), AttributeValue::Integer(5));
        let context = Context::new();

        let condition = Condition::NumericGreaterThan {
            key: "clearance_level".to_string(),
            value: 3.0,
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::NumericLessThan {
            key: "clearance_level".to_string(),
            value: 10.0,
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::NumericEquals {
            key: "clearance_level".to_string(),
            value: 5.0,
        };
        assert!(condition.evaluate(&user, &context));
    }

    #[test]
    fn test_condition_bool() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("mfa_enabled".to_string(), AttributeValue::Boolean(true));
        let context = Context::new();

        let condition = Condition::Bool {
            key: "mfa_enabled".to_string(),
            value: true,
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::Bool {
            key: "mfa_enabled".to_string(),
            value: false,
        };
        assert!(!condition.evaluate(&user, &context));
    }

    #[test]
    fn test_condition_and_or_not() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("department".to_string(), AttributeValue::String("engineering".to_string()))
            .with_attribute("clearance_level".to_string(), AttributeValue::Integer(5));
        let context = Context::new();

        // AND condition
        let condition = Condition::And(vec![
            Condition::StringEquals {
                key: "department".to_string(),
                value: "engineering".to_string(),
            },
            Condition::NumericGreaterThan {
                key: "clearance_level".to_string(),
                value: 3.0,
            },
        ]);
        assert!(condition.evaluate(&user, &context));

        // OR condition
        let condition = Condition::Or(vec![
            Condition::StringEquals {
                key: "department".to_string(),
                value: "sales".to_string(),
            },
            Condition::NumericGreaterThan {
                key: "clearance_level".to_string(),
                value: 3.0,
            },
        ]);
        assert!(condition.evaluate(&user, &context));

        // NOT condition
        let condition = Condition::Not(Box::new(Condition::StringEquals {
            key: "department".to_string(),
            value: "sales".to_string(),
        }));
        assert!(condition.evaluate(&user, &context));
    }

    #[test]
    fn test_policy_creation() {
        let policy = Policy::new(
            "policy-1".to_string(),
            "Test Policy".to_string(),
            Effect::Allow,
        )
        .with_description("Test description".to_string())
        .with_principal(Principal::Role("admin".to_string()))
        .with_resource_pattern("users:*")
        .with_action(Action::Read)
        .with_priority(10);

        assert_eq!(policy.id, "policy-1");
        assert_eq!(policy.name, "Test Policy");
        assert_eq!(policy.effect, Effect::Allow);
        assert_eq!(policy.principals.len(), 1);
        assert_eq!(policy.resources.len(), 1);
        assert_eq!(policy.actions.len(), 1);
        assert_eq!(policy.priority, 10);
        assert!(policy.enabled);
    }

    #[test]
    fn test_policy_applies_to() {
        let policy = Policy::new(
            "policy-1".to_string(),
            "Admin Read".to_string(),
            Effect::Allow,
        )
        .with_principal(Principal::Role("admin".to_string()))
        .with_resource_pattern("users:*")
        .with_action(Action::Read);

        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("admin".to_string());
        let context = Context::new();

        assert!(policy.applies_to(&user, "users:123", &Action::Read, &context));
        assert!(!policy.applies_to(&user, "users:123", &Action::Write, &context));
        assert!(!policy.applies_to(&user, "orders:123", &Action::Read, &context));

        let guest_user = User::new("user456".to_string(), "bob".to_string());
        assert!(!policy.applies_to(&guest_user, "users:123", &Action::Read, &context));
    }

    #[test]
    fn test_policy_with_conditions() {
        let policy = Policy::new(
            "policy-1".to_string(),
            "Conditional Access".to_string(),
            Effect::Allow,
        )
        .with_principal(Principal::All)
        .with_resource_pattern("*")
        .with_action(Action::Read)
        .with_condition(Condition::StringEquals {
            key: "department".to_string(),
            value: "engineering".to_string(),
        });

        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("department".to_string(), AttributeValue::String("engineering".to_string()));
        let context = Context::new();

        assert!(policy.applies_to(&user, "users", &Action::Read, &context));

        let other_user = User::new("user456".to_string(), "bob".to_string())
            .with_attribute("department".to_string(), AttributeValue::String("sales".to_string()));
        assert!(!policy.applies_to(&other_user, "users", &Action::Read, &context));
    }

    #[test]
    fn test_policy_engine_add_remove() {
        let mut engine = PolicyEngine::new();

        let policy = Policy::new(
            "policy-1".to_string(),
            "Test Policy".to_string(),
            Effect::Allow,
        );

        engine.add_policy(policy).unwrap();
        assert_eq!(engine.policy_count(), 1);

        assert!(engine.get_policy("policy-1").is_some());

        engine.remove_policy("policy-1").unwrap();
        assert_eq!(engine.policy_count(), 0);
        assert!(engine.get_policy("policy-1").is_none());
    }

    #[test]
    fn test_policy_engine_duplicate_id() {
        let mut engine = PolicyEngine::new();

        let policy1 = Policy::new(
            "policy-1".to_string(),
            "Test Policy 1".to_string(),
            Effect::Allow,
        );
        engine.add_policy(policy1).unwrap();

        let policy2 = Policy::new(
            "policy-1".to_string(),
            "Test Policy 2".to_string(),
            Effect::Allow,
        );
        let result = engine.add_policy(policy2);
        assert!(result.is_err());
    }

    #[test]
    fn test_policy_engine_evaluate_allow() {
        let mut engine = PolicyEngine::new();

        let policy = Policy::new(
            "policy-1".to_string(),
            "Allow Read".to_string(),
            Effect::Allow,
        )
        .with_principal(Principal::Role("admin".to_string()))
        .with_resource_pattern("users:*")
        .with_action(Action::Read);

        engine.add_policy(policy).unwrap();

        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("admin".to_string());
        let context = Context::new();

        let effect = engine.evaluate(&user, "users:123", &Action::Read, &context).unwrap();
        assert_eq!(effect, Effect::Allow);
    }

    #[test]
    fn test_policy_engine_evaluate_deny() {
        let mut engine = PolicyEngine::new();

        let policy = Policy::new(
            "policy-1".to_string(),
            "Deny Delete".to_string(),
            Effect::Deny,
        )
        .with_principal(Principal::All)
        .with_resource_pattern("users:*")
        .with_action(Action::Delete);

        engine.add_policy(policy).unwrap();

        let user = User::new("user123".to_string(), "alice".to_string());
        let context = Context::new();

        let effect = engine.evaluate(&user, "users:123", &Action::Delete, &context).unwrap();
        assert_eq!(effect, Effect::Deny);
    }

    #[test]
    fn test_policy_engine_explicit_deny_precedence() {
        let mut engine = PolicyEngine::new();

        // Add allow policy
        let allow_policy = Policy::new(
            "policy-allow".to_string(),
            "Allow All".to_string(),
            Effect::Allow,
        )
        .with_principal(Principal::All)
        .with_resource_pattern("*")
        .with_action(Action::Read)
        .with_priority(1);

        // Add deny policy with higher priority
        let deny_policy = Policy::new(
            "policy-deny".to_string(),
            "Deny Sensitive".to_string(),
            Effect::Deny,
        )
        .with_principal(Principal::All)
        .with_resource_pattern("sensitive:*")
        .with_action(Action::Read)
        .with_priority(10);

        engine.add_policy(allow_policy).unwrap();
        engine.add_policy(deny_policy).unwrap();

        let user = User::new("user123".to_string(), "alice".to_string());
        let context = Context::new();

        // Deny should take precedence
        let effect = engine.evaluate(&user, "sensitive:data", &Action::Read, &context).unwrap();
        assert_eq!(effect, Effect::Deny);

        // Allow should work for non-sensitive resources
        let effect = engine.evaluate(&user, "public:data", &Action::Read, &context).unwrap();
        assert_eq!(effect, Effect::Allow);
    }

    #[test]
    fn test_policy_engine_default_deny() {
        let engine = PolicyEngine::new();

        let user = User::new("user123".to_string(), "alice".to_string());
        let context = Context::new();

        // No policies, should default to deny
        let effect = engine.evaluate(&user, "users", &Action::Read, &context).unwrap();
        assert_eq!(effect, Effect::Deny);
    }

    #[test]
    fn test_policy_engine_priority_ordering() {
        let mut engine = PolicyEngine::new();

        let low_priority = Policy::new(
            "policy-low".to_string(),
            "Low Priority".to_string(),
            Effect::Allow,
        )
        .with_priority(1);

        let high_priority = Policy::new(
            "policy-high".to_string(),
            "High Priority".to_string(),
            Effect::Allow,
        )
        .with_priority(10);

        engine.add_policy(low_priority).unwrap();
        engine.add_policy(high_priority).unwrap();

        // Policies should be sorted by priority
        assert_eq!(engine.policies[0].id, "policy-high");
        assert_eq!(engine.policies[1].id, "policy-low");
    }

    #[test]
    fn test_policy_engine_list_applicable() {
        let mut engine = PolicyEngine::new();

        let policy1 = Policy::new(
            "policy-1".to_string(),
            "Admin Read".to_string(),
            Effect::Allow,
        )
        .with_principal(Principal::Role("admin".to_string()))
        .with_resource_pattern("*")
        .with_action(Action::Read);

        let policy2 = Policy::new(
            "policy-2".to_string(),
            "User Write".to_string(),
            Effect::Allow,
        )
        .with_principal(Principal::Role("user".to_string()))
        .with_resource_pattern("*")
        .with_action(Action::Write);

        engine.add_policy(policy1).unwrap();
        engine.add_policy(policy2).unwrap();

        let user = User::new("user123".to_string(), "alice".to_string())
            .with_role("admin".to_string());

        let applicable = engine.list_applicable_policies(&user, "users", &Action::Read);
        assert_eq!(applicable.len(), 1);
        assert_eq!(applicable[0].id, "policy-1");
    }

    #[test]
    fn test_policy_engine_disabled_policy() {
        let mut engine = PolicyEngine::new();

        let policy = Policy::new(
            "policy-1".to_string(),
            "Disabled Policy".to_string(),
            Effect::Allow,
        )
        .with_principal(Principal::All)
        .with_resource_pattern("*")
        .with_action(Action::Read)
        .with_enabled(false);

        engine.add_policy(policy).unwrap();

        let user = User::new("user123".to_string(), "alice".to_string());
        let context = Context::new();

        // Disabled policy should not apply
        let effect = engine.evaluate(&user, "users", &Action::Read, &context).unwrap();
        assert_eq!(effect, Effect::Deny);
    }

    #[test]
    fn test_ip_address_condition() {
        let context = Context::new()
            .with_ip_address("192.168.1.100".parse().unwrap());
        let user = User::new("user123".to_string(), "alice".to_string());

        let condition = Condition::IpAddress {
            key: "ip_address".to_string(),
            cidr: "192.168.1.0/24".to_string(),
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::IpAddress {
            key: "ip_address".to_string(),
            cidr: "10.0.0.0/8".to_string(),
        };
        assert!(!condition.evaluate(&user, &context));
    }

    #[test]
    fn test_date_condition() {
        let now = Utc::now();
        let past = now - chrono::Duration::hours(1);
        let future = now + chrono::Duration::hours(1);

        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("last_login".to_string(), AttributeValue::DateTime(past));
        let context = Context::new();

        let condition = Condition::DateLessThan {
            key: "last_login".to_string(),
            value: now,
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::DateGreaterThan {
            key: "last_login".to_string(),
            value: future,
        };
        assert!(!condition.evaluate(&user, &context));
    }

    #[test]
    fn test_null_condition() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("department".to_string(), AttributeValue::String("engineering".to_string()));
        let context = Context::new();

        let condition = Condition::Null {
            key: "department".to_string(),
            is_null: false,
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::Null {
            key: "nonexistent".to_string(),
            is_null: true,
        };
        assert!(condition.evaluate(&user, &context));
    }

    #[test]
    fn test_string_like_condition() {
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("email".to_string(), AttributeValue::String("alice@example.com".to_string()));
        let context = Context::new();

        let condition = Condition::StringLike {
            key: "email".to_string(),
            pattern: "*@example.com".to_string(),
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::StringLike {
            key: "email".to_string(),
            pattern: "alice@*".to_string(),
        };
        assert!(condition.evaluate(&user, &context));

        let condition = Condition::StringLike {
            key: "email".to_string(),
            pattern: "*@other.com".to_string(),
        };
        assert!(!condition.evaluate(&user, &context));
    }
}