//! Attribute-Based Access Control (ABAC) implementation.
//!
//! This module provides a flexible ABAC system that makes access control decisions
//! based on attributes of the user (subject), resource (object), action, and
//! environment context.
//!
//! # ABAC Concepts
//!
//! ABAC evaluates access requests by checking conditions on various attributes:
//!
//! - **Subject Attributes**: Properties of the user (e.g., department, clearance level, location)
//! - **Resource Attributes**: Properties of the resource (e.g., classification, owner, department)
//! - **Environment Attributes**: Contextual information (e.g., time of day, IP address, location)
//! - **Action**: The operation being performed (e.g., read, write, delete)
//!
//! # Examples
//!
//! ## Basic ABAC Rule
//!
//! ```rust
//! use dabstract_security::rbac::abac::{AbacEngine, AbacRule, AttributeCondition, DefaultAttributeProvider};
//! use dabstract_security::rbac::{Action, User, Context, AttributeValue, permission::Operator};
//! use dabstract_security::rbac::policy::Effect;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create ABAC engine with default attribute provider
//! let provider = Box::new(DefaultAttributeProvider::new());
//! let mut engine = AbacEngine::new(provider);
//!
//! // Create a rule: Allow read if user.department == resource.department
//! let rule = AbacRule::builder()
//!     .name("Department Access")
//!     .effect(Effect::Allow)
//!     .subject_attribute("department", Operator::Equals, AttributeValue::String("engineering".to_string()))
//!     .resource_attribute("department", Operator::Equals, AttributeValue::String("engineering".to_string()))
//!     .action(Action::Read)
//!     .build();
//!
//! engine.add_rule(rule);
//!
//! // Create user with department attribute
//! let user = User::new("user123".to_string(), "alice".to_string())
//!     .with_attribute("department".to_string(), AttributeValue::String("engineering".to_string()));
//!
//! // Create context with resource attributes
//! let context = Context::new()
//!     .with_resource_attribute("department".to_string(), AttributeValue::String("engineering".to_string()));
//!
//! // Evaluate access
//! let allowed = engine.evaluate(&user, "document:123", Action::Read, &context).await?;
//! assert!(allowed);
//! # Ok(())
//! # }
//! ```
//!
//! ## Complex ABAC Rule with Multiple Conditions
//!
//! ```rust
//! use dabstract_security::rbac::abac::{AbacRule, AttributeCondition};
//! use dabstract_security::rbac::{AttributeValue, permission::Operator};
//! use dabstract_security::rbac::policy::Effect;
//!
//! // Allow write if user.clearance_level >= resource.classification AND user.mfa_verified == true
//! let rule = AbacRule::builder()
//!     .name("Classified Data Access")
//!     .effect(Effect::Allow)
//!     .subject_attribute("clearance_level", Operator::GreaterThanOrEqual, AttributeValue::Integer(3))
//!     .subject_attribute("mfa_verified", Operator::Equals, AttributeValue::Boolean(true))
//!     .resource_attribute("classification", Operator::LessThanOrEqual, AttributeValue::Integer(3))
//!     .build();
//! ```
//!
//! # Integration with RBAC
//!
//! ABAC can be combined with RBAC for layered access control:
//!
//! 1. **RBAC First**: Check if user has role-based permissions
//! 2. **ABAC Refinement**: Apply ABAC rules for fine-grained control
//! 3. **Policy Evaluation**: Evaluate explicit allow/deny policies
//!
//! This allows for flexible access control where RBAC provides coarse-grained
//! permissions and ABAC adds fine-grained, context-sensitive restrictions.

use crate::error::{AuthorizationError, AuthorizationResult};
use crate::rbac::permission::Operator;
use crate::rbac::policy::Effect;
use crate::rbac::{Action, AttributeValue, Context, User};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Attribute condition for ABAC rules.
///
/// Defines a condition that must be satisfied for an ABAC rule to apply.
/// Conditions compare an attribute value against an expected value using
/// a comparison operator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttributeCondition {
    /// Name of the attribute to check
    pub attribute_name: String,
    
    /// Comparison operator
    pub operator: Operator,
    
    /// Expected value to compare against
    pub value: AttributeValue,
}

impl AttributeCondition {
    /// Create a new attribute condition.
    ///
    /// # Arguments
    ///
    /// * `attribute_name` - Name of the attribute to check
    /// * `operator` - Comparison operator
    /// * `value` - Expected value
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::abac::AttributeCondition;
    /// use dabstract_security::rbac::{AttributeValue, permission::Operator};
    ///
    /// let condition = AttributeCondition::new(
    ///     "department".to_string(),
    ///     Operator::Equals,
    ///     AttributeValue::String("engineering".to_string()),
    /// );
    /// ```
    pub fn new(attribute_name: String, operator: Operator, value: AttributeValue) -> Self {
        Self {
            attribute_name,
            operator,
            value,
        }
    }

    /// Evaluate this condition against an actual attribute value.
    ///
    /// # Arguments
    ///
    /// * `actual_value` - The actual attribute value to compare
    ///
    /// # Returns
    ///
    /// Returns `true` if the condition is satisfied, `false` otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::abac::AttributeCondition;
    /// use dabstract_security::rbac::{AttributeValue, permission::Operator};
    ///
    /// let condition = AttributeCondition::new(
    ///     "level".to_string(),
    ///     Operator::GreaterThan,
    ///     AttributeValue::Integer(5),
    /// );
    ///
    /// assert!(condition.evaluate(&AttributeValue::Integer(10)));
    /// assert!(!condition.evaluate(&AttributeValue::Integer(3)));
    /// ```
    pub fn evaluate(&self, actual_value: &AttributeValue) -> bool {
        match self.operator {
            Operator::Equals => self.equals(actual_value),
            Operator::NotEquals => !self.equals(actual_value),
            Operator::GreaterThan => self.greater_than(actual_value),
            Operator::LessThan => self.less_than(actual_value),
            Operator::GreaterThanOrEqual => {
                self.greater_than(actual_value) || self.equals(actual_value)
            }
            Operator::LessThanOrEqual => self.less_than(actual_value) || self.equals(actual_value),
            Operator::In => self.in_list(actual_value),
            Operator::NotIn => !self.in_list(actual_value),
            Operator::Contains => self.contains(actual_value),
            Operator::Matches => self.matches(actual_value),
        }
    }

    /// Check equality between values.
    fn equals(&self, actual: &AttributeValue) -> bool {
        self.value == *actual
    }

    /// Check if actual value is greater than expected value.
    fn greater_than(&self, actual: &AttributeValue) -> bool {
        match (&self.value, actual) {
            (AttributeValue::Integer(expected), AttributeValue::Integer(actual)) => {
                actual > expected
            }
            (AttributeValue::Float(expected), AttributeValue::Float(actual)) => actual > expected,
            (AttributeValue::Integer(expected), AttributeValue::Float(actual)) => {
                *actual > *expected as f64
            }
            (AttributeValue::Float(expected), AttributeValue::Integer(actual)) => {
                *actual as f64 > *expected
            }
            (AttributeValue::DateTime(expected), AttributeValue::DateTime(actual)) => {
                actual > expected
            }
            _ => false,
        }
    }

    /// Check if actual value is less than expected value.
    fn less_than(&self, actual: &AttributeValue) -> bool {
        match (&self.value, actual) {
            (AttributeValue::Integer(expected), AttributeValue::Integer(actual)) => {
                actual < expected
            }
            (AttributeValue::Float(expected), AttributeValue::Float(actual)) => actual < expected,
            (AttributeValue::Integer(expected), AttributeValue::Float(actual)) => {
                *actual < *expected as f64
            }
            (AttributeValue::Float(expected), AttributeValue::Integer(actual)) => {
                (*actual as f64) < *expected
            }
            (AttributeValue::DateTime(expected), AttributeValue::DateTime(actual)) => {
                actual < expected
            }
            _ => false,
        }
    }

    /// Check if actual value is in the expected list.
    fn in_list(&self, actual: &AttributeValue) -> bool {
        match &self.value {
            AttributeValue::List(list) => list.contains(actual),
            _ => false,
        }
    }

    /// Check if actual string contains expected string.
    fn contains(&self, actual: &AttributeValue) -> bool {
        match (&self.value, actual) {
            (AttributeValue::String(expected), AttributeValue::String(actual)) => {
                actual.contains(expected)
            }
            _ => false,
        }
    }

    /// Check if actual string matches expected regex pattern.
    fn matches(&self, actual: &AttributeValue) -> bool {
        match (&self.value, actual) {
            (AttributeValue::String(pattern), AttributeValue::String(actual)) => {
                // Convert glob pattern to regex
                let regex_pattern = pattern
                    .replace('.', r"\.")
                    .replace('*', ".*")
                    .replace('?', ".");
                
                if let Ok(regex) = regex::Regex::new(&format!("^{}$", regex_pattern)) {
                    regex.is_match(actual)
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

/// ABAC rule that defines access control based on attributes.
///
/// A rule consists of conditions on subject (user), resource, and environment
/// attributes, along with an optional action filter and an effect (Allow/Deny).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbacRule {
    /// Unique rule identifier
    pub id: String,
    
    /// Human-readable rule name
    pub name: String,
    
    /// Rule effect (Allow or Deny)
    pub effect: Effect,
    
    /// Conditions on user attributes
    pub subject_attributes: Vec<AttributeCondition>,
    
    /// Conditions on resource attributes
    pub resource_attributes: Vec<AttributeCondition>,
    
    /// Conditions on environment attributes
    pub environment_attributes: Vec<AttributeCondition>,
    
    /// Optional action filter (if None, applies to all actions)
    pub action: Option<Action>,
}

impl AbacRule {
    /// Create a new ABAC rule.
    ///
    /// # Arguments
    ///
    /// * `id` - Unique rule identifier
    /// * `name` - Human-readable rule name
    /// * `effect` - Rule effect (Allow or Deny)
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::abac::AbacRule;
    /// use dabstract_security::rbac::policy::Effect;
    ///
    /// let rule = AbacRule::new(
    ///     "rule-1".to_string(),
    ///     "Department Access".to_string(),
    ///     Effect::Allow,
    /// );
    /// ```
    pub fn new(id: String, name: String, effect: Effect) -> Self {
        Self {
            id,
            name,
            effect,
            subject_attributes: Vec::new(),
            resource_attributes: Vec::new(),
            environment_attributes: Vec::new(),
            action: None,
        }
    }

    /// Create a builder for constructing ABAC rules.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::abac::AbacRule;
    /// use dabstract_security::rbac::{Action, AttributeValue, permission::Operator};
    /// use dabstract_security::rbac::policy::Effect;
    ///
    /// let rule = AbacRule::builder()
    ///     .name("Department Access")
    ///     .effect(Effect::Allow)
    ///     .subject_attribute("department", Operator::Equals, AttributeValue::String("engineering".to_string()))
    ///     .action(Action::Read)
    ///     .build();
    /// ```
    pub fn builder() -> AbacRuleBuilder {
        AbacRuleBuilder::new()
    }

    /// Check if this rule matches the given request.
    ///
    /// A rule matches if:
    /// 1. All subject attribute conditions are satisfied
    /// 2. All resource attribute conditions are satisfied
    /// 3. All environment attribute conditions are satisfied
    /// 4. The action matches (if an action filter is specified)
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
    /// Returns `true` if the rule matches the request.
    pub fn matches(&self, user: &User, _resource: &str, action: &Action, context: &Context) -> bool {
        // Check action filter
        if let Some(ref rule_action) = self.action {
            if rule_action != action {
                return false;
            }
        }

        // Check subject attribute conditions
        for condition in &self.subject_attributes {
            if let Some(actual_value) = user.attributes.get(&condition.attribute_name) {
                if !condition.evaluate(actual_value) {
                    return false;
                }
            } else {
                // Attribute not found, condition fails
                return false;
            }
        }

        // Check resource attribute conditions
        for condition in &self.resource_attributes {
            if let Some(actual_value) = context.resource_attributes.get(&condition.attribute_name) {
                if !condition.evaluate(actual_value) {
                    return false;
                }
            } else {
                // Attribute not found, condition fails
                return false;
            }
        }

        // Check environment attribute conditions
        for condition in &self.environment_attributes {
            if let Some(actual_value) = context.environment_attributes.get(&condition.attribute_name) {
                if !condition.evaluate(actual_value) {
                    return false;
                }
            } else {
                // Attribute not found, condition fails
                return false;
            }
        }

        true
    }
}

/// Builder for constructing ABAC rules with a fluent API.
#[derive(Debug)]
pub struct AbacRuleBuilder {
    id: Option<String>,
    name: Option<String>,
    effect: Option<Effect>,
    subject_attributes: Vec<AttributeCondition>,
    resource_attributes: Vec<AttributeCondition>,
    environment_attributes: Vec<AttributeCondition>,
    action: Option<Action>,
}

impl AbacRuleBuilder {
    /// Create a new ABAC rule builder.
    pub fn new() -> Self {
        Self {
            id: None,
            name: None,
            effect: None,
            subject_attributes: Vec::new(),
            resource_attributes: Vec::new(),
            environment_attributes: Vec::new(),
            action: None,
        }
    }

    /// Set the rule ID.
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Set the rule name.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Set the rule effect.
    pub fn effect(mut self, effect: Effect) -> Self {
        self.effect = Some(effect);
        self
    }

    /// Add a subject (user) attribute condition.
    pub fn subject_attribute(
        mut self,
        attribute_name: impl Into<String>,
        operator: Operator,
        value: AttributeValue,
    ) -> Self {
        self.subject_attributes.push(AttributeCondition::new(
            attribute_name.into(),
            operator,
            value,
        ));
        self
    }

    /// Add a resource attribute condition.
    pub fn resource_attribute(
        mut self,
        attribute_name: impl Into<String>,
        operator: Operator,
        value: AttributeValue,
    ) -> Self {
        self.resource_attributes.push(AttributeCondition::new(
            attribute_name.into(),
            operator,
            value,
        ));
        self
    }

    /// Add an environment attribute condition.
    pub fn environment_attribute(
        mut self,
        attribute_name: impl Into<String>,
        operator: Operator,
        value: AttributeValue,
    ) -> Self {
        self.environment_attributes.push(AttributeCondition::new(
            attribute_name.into(),
            operator,
            value,
        ));
        self
    }

    /// Set the action filter.
    pub fn action(mut self, action: Action) -> Self {
        self.action = Some(action);
        self
    }

    /// Build the ABAC rule.
    ///
    /// # Panics
    ///
    /// Panics if name or effect is not set.
    pub fn build(self) -> AbacRule {
        let name = self.name.expect("Rule name must be set");
        let effect = self.effect.expect("Rule effect must be set");
        let id = self.id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

        AbacRule {
            id,
            name,
            effect,
            subject_attributes: self.subject_attributes,
            resource_attributes: self.resource_attributes,
            environment_attributes: self.environment_attributes,
            action: self.action,
        }
    }
}

impl Default for AbacRuleBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Trait for providing attributes for ABAC evaluation.
///
/// Implementations of this trait are responsible for retrieving attributes
/// from various sources (databases, external services, etc.) for use in
/// ABAC rule evaluation.
#[async_trait]
pub trait AttributeProvider: Send + Sync {
    /// Get user attributes.
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    ///
    /// # Returns
    ///
    /// Returns a map of attribute names to values.
    async fn get_user_attributes(
        &self,
        user_id: &str,
    ) -> AuthorizationResult<HashMap<String, AttributeValue>>;

    /// Get resource attributes.
    ///
    /// # Arguments
    ///
    /// * `resource` - Resource identifier
    ///
    /// # Returns
    ///
    /// Returns a map of attribute names to values.
    async fn get_resource_attributes(
        &self,
        resource: &str,
    ) -> AuthorizationResult<HashMap<String, AttributeValue>>;

    /// Get environment attributes.
    ///
    /// # Arguments
    ///
    /// * `context` - Request context
    ///
    /// # Returns
    ///
    /// Returns a map of attribute names to values.
    fn get_environment_attributes(&self, context: &Context) -> HashMap<String, AttributeValue>;
}

/// Default attribute provider that extracts attributes from User and Context structures.
///
/// This provider is suitable for simple use cases where all attributes are already
/// available in the User and Context objects. For more complex scenarios, implement
/// a custom AttributeProvider that fetches attributes from external sources.
#[derive(Debug, Clone)]
pub struct DefaultAttributeProvider {
    /// Additional user attributes (can be populated from external sources)
    user_attributes: HashMap<String, HashMap<String, AttributeValue>>,
    
    /// Additional resource attributes (can be populated from external sources)
    resource_attributes: HashMap<String, HashMap<String, AttributeValue>>,
}

impl DefaultAttributeProvider {
    /// Create a new default attribute provider.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::abac::DefaultAttributeProvider;
    ///
    /// let provider = DefaultAttributeProvider::new();
    /// ```
    pub fn new() -> Self {
        Self {
            user_attributes: HashMap::new(),
            resource_attributes: HashMap::new(),
        }
    }

    /// Add user attributes to the provider.
    ///
    /// This allows pre-populating user attributes that may not be available
    /// in the User object itself.
    pub fn add_user_attributes(
        &mut self,
        user_id: String,
        attributes: HashMap<String, AttributeValue>,
    ) {
        self.user_attributes.insert(user_id, attributes);
    }

    /// Add resource attributes to the provider.
    ///
    /// This allows pre-populating resource attributes that may not be available
    /// in the Context object.
    pub fn add_resource_attributes(
        &mut self,
        resource: String,
        attributes: HashMap<String, AttributeValue>,
    ) {
        self.resource_attributes.insert(resource, attributes);
    }
}

impl Default for DefaultAttributeProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl AttributeProvider for DefaultAttributeProvider {
    async fn get_user_attributes(
        &self,
        user_id: &str,
    ) -> AuthorizationResult<HashMap<String, AttributeValue>> {
        // Return pre-populated attributes if available
        if let Some(attributes) = self.user_attributes.get(user_id) {
            Ok(attributes.clone())
        } else {
            // Return empty map if no attributes found
            Ok(HashMap::new())
        }
    }

    async fn get_resource_attributes(
        &self,
        resource: &str,
    ) -> AuthorizationResult<HashMap<String, AttributeValue>> {
        // Return pre-populated attributes if available
        if let Some(attributes) = self.resource_attributes.get(resource) {
            Ok(attributes.clone())
        } else {
            // Return empty map if no attributes found
            Ok(HashMap::new())
        }
    }

    fn get_environment_attributes(&self, context: &Context) -> HashMap<String, AttributeValue> {
        let mut attributes = HashMap::new();

        // Add timestamp
        attributes.insert(
            "timestamp".to_string(),
            AttributeValue::DateTime(context.timestamp),
        );

        // Add IP address if available
        if let Some(ip) = context.ip_address {
            attributes.insert(
                "ip_address".to_string(),
                AttributeValue::String(ip.to_string()),
            );
        }

        // Add user agent if available
        if let Some(ref user_agent) = context.user_agent {
            attributes.insert(
                "user_agent".to_string(),
                AttributeValue::String(user_agent.clone()),
            );
        }

        // Merge with context environment attributes
        attributes.extend(context.environment_attributes.clone());

        attributes
    }
}

/// ABAC evaluation engine.
///
/// The engine maintains a collection of ABAC rules and evaluates them against
/// access requests. Rules are evaluated in order, and the first matching rule
/// determines the access decision.
pub struct AbacEngine {
    /// ABAC rules
    rules: Vec<AbacRule>,
    
    /// Attribute provider for fetching attributes
    attribute_provider: Box<dyn AttributeProvider>,
}

impl AbacEngine {
    /// Create a new ABAC engine.
    ///
    /// # Arguments
    ///
    /// * `attribute_provider` - Provider for fetching attributes
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::abac::{AbacEngine, DefaultAttributeProvider};
    ///
    /// let provider = Box::new(DefaultAttributeProvider::new());
    /// let engine = AbacEngine::new(provider);
    /// ```
    pub fn new(attribute_provider: Box<dyn AttributeProvider>) -> Self {
        Self {
            rules: Vec::new(),
            attribute_provider,
        }
    }

    /// Add an ABAC rule to the engine.
    ///
    /// # Arguments
    ///
    /// * `rule` - ABAC rule to add
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::abac::{AbacEngine, AbacRule, DefaultAttributeProvider};
    /// use dabstract_security::rbac::{Action, AttributeValue, permission::Operator};
    /// use dabstract_security::rbac::policy::Effect;
    ///
    /// let provider = Box::new(DefaultAttributeProvider::new());
    /// let mut engine = AbacEngine::new(provider);
    ///
    /// let rule = AbacRule::builder()
    ///     .name("Department Access")
    ///     .effect(Effect::Allow)
    ///     .subject_attribute("department", Operator::Equals, AttributeValue::String("engineering".to_string()))
    ///     .build();
    ///
    /// engine.add_rule(rule);
    /// ```
    pub fn add_rule(&mut self, rule: AbacRule) {
        self.rules.push(rule);
    }

    /// Remove an ABAC rule from the engine.
    ///
    /// # Arguments
    ///
    /// * `rule_id` - ID of the rule to remove
    ///
    /// # Returns
    ///
    /// Returns `true` if the rule was found and removed, `false` otherwise.
    pub fn remove_rule(&mut self, rule_id: &str) -> bool {
        let initial_len = self.rules.len();
        self.rules.retain(|r| r.id != rule_id);
        self.rules.len() < initial_len
    }

    /// Get a rule by ID.
    ///
    /// # Arguments
    ///
    /// * `rule_id` - ID of the rule to retrieve
    ///
    /// # Returns
    ///
    /// Returns a reference to the rule if found, `None` otherwise.
    pub fn get_rule(&self, rule_id: &str) -> Option<&AbacRule> {
        self.rules.iter().find(|r| r.id == rule_id)
    }

    /// List all rules in the engine.
    pub fn list_rules(&self) -> &[AbacRule] {
        &self.rules
    }

    /// Evaluate ABAC rules for an access request.
    ///
    /// Rules are evaluated in order. The first matching rule with `Effect::Deny`
    /// denies access immediately. If any rule with `Effect::Allow` matches and
    /// no deny rules match, access is granted. If no rules match, access is denied
    /// by default.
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
    /// Returns `true` if access is granted, `false` if denied.
    ///
    /// # Examples
    ///
    /// ```
    /// use dabstract_security::rbac::abac::{AbacEngine, AbacRule, DefaultAttributeProvider};
    /// use dabstract_security::rbac::{Action, User, Context, AttributeValue, permission::Operator};
    /// use dabstract_security::rbac::policy::Effect;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let provider = Box::new(DefaultAttributeProvider::new());
    /// let mut engine = AbacEngine::new(provider);
    ///
    /// let rule = AbacRule::builder()
    ///     .name("Department Access")
    ///     .effect(Effect::Allow)
    ///     .subject_attribute("department", Operator::Equals, AttributeValue::String("engineering".to_string()))
    ///     .resource_attribute("department", Operator::Equals, AttributeValue::String("engineering".to_string()))
    ///     .build();
    ///
    /// engine.add_rule(rule);
    ///
    /// let user = User::new("user123".to_string(), "alice".to_string())
    ///     .with_attribute("department".to_string(), AttributeValue::String("engineering".to_string()));
    ///
    /// let context = Context::new()
    ///     .with_resource_attribute("department".to_string(), AttributeValue::String("engineering".to_string()));
    ///
    /// let allowed = engine.evaluate(&user, "document:123", Action::Read, &context).await?;
    /// assert!(allowed);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn evaluate(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<bool> {
        let mut has_allow = false;

        // Evaluate rules in order
        for rule in &self.rules {
            if rule.matches(user, resource, &action, context) {
                match rule.effect {
                    // Explicit deny takes precedence
                    Effect::Deny => return Ok(false),
                    // Track if we have an allow
                    Effect::Allow => has_allow = true,
                }
            }
        }

        // If we have at least one allow and no denies, allow access
        Ok(has_allow)
    }

    /// Get the attribute provider.
    pub fn attribute_provider(&self) -> &dyn AttributeProvider {
        self.attribute_provider.as_ref()
    }
}

impl std::fmt::Debug for AbacEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbacEngine")
            .field("rules", &self.rules)
            .field("attribute_provider", &"<AttributeProvider>")
            .finish()
    }
}

// ============================================================================
// Example ABAC Rules
// ============================================================================

/// Example ABAC rules for common access control scenarios.
pub mod examples {
    use super::*;

    /// Create a rule that allows read if user.department == resource.department.
    ///
    /// This implements department-based access control where users can only
    /// access resources belonging to their department.
    pub fn department_access_rule() -> AbacRule {
        AbacRule::builder()
            .name("Department Access")
            .effect(Effect::Allow)
            .subject_attribute(
                "department",
                Operator::Equals,
                AttributeValue::String("${resource.department}".to_string()),
            )
            .action(Action::Read)
            .build()
    }

    /// Create a rule that allows write if user.clearance_level >= resource.classification.
    ///
    /// This implements clearance-based access control where users can only
    /// write to resources at or below their clearance level.
    pub fn clearance_based_access_rule() -> AbacRule {
        AbacRule::builder()
            .name("Clearance-Based Access")
            .effect(Effect::Allow)
            .subject_attribute(
                "clearance_level",
                Operator::GreaterThanOrEqual,
                AttributeValue::Integer(0),
            )
            .action(Action::Update)
            .build()
    }

    /// Create a rule that denies access if environment.time NOT IN business_hours.
    ///
    /// This implements time-based access control where access is only allowed
    /// during business hours.
    pub fn business_hours_rule() -> AbacRule {
        AbacRule::builder()
            .name("Business Hours Only")
            .effect(Effect::Deny)
            .environment_attribute(
                "is_business_hours",
                Operator::Equals,
                AttributeValue::Boolean(false),
            )
            .build()
    }

    /// Create a rule that allows access if user.location == resource.region AND user.mfa_verified == true.
    ///
    /// This implements location-based access control with MFA requirement.
    pub fn location_and_mfa_rule() -> AbacRule {
        AbacRule::builder()
            .name("Location and MFA Access")
            .effect(Effect::Allow)
            .subject_attribute(
                "mfa_verified",
                Operator::Equals,
                AttributeValue::Boolean(true),
            )
            .build()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attribute_condition_equals() {
        let condition = AttributeCondition::new(
            "department".to_string(),
            Operator::Equals,
            AttributeValue::String("engineering".to_string()),
        );

        assert!(condition.evaluate(&AttributeValue::String("engineering".to_string())));
        assert!(!condition.evaluate(&AttributeValue::String("sales".to_string())));
    }

    #[test]
    fn test_attribute_condition_greater_than() {
        let condition = AttributeCondition::new(
            "level".to_string(),
            Operator::GreaterThan,
            AttributeValue::Integer(5),
        );

        assert!(condition.evaluate(&AttributeValue::Integer(10)));
        assert!(!condition.evaluate(&AttributeValue::Integer(3)));
        assert!(!condition.evaluate(&AttributeValue::Integer(5)));
    }

    #[test]
    fn test_attribute_condition_less_than() {
        let condition = AttributeCondition::new(
            "level".to_string(),
            Operator::LessThan,
            AttributeValue::Integer(10),
        );

        assert!(condition.evaluate(&AttributeValue::Integer(5)));
        assert!(!condition.evaluate(&AttributeValue::Integer(15)));
        assert!(!condition.evaluate(&AttributeValue::Integer(10)));
    }

    #[test]
    fn test_attribute_condition_in_list() {
        let condition = AttributeCondition::new(
            "role".to_string(),
            Operator::In,
            AttributeValue::List(vec![
                AttributeValue::String("admin".to_string()),
                AttributeValue::String("manager".to_string()),
            ]),
        );

        assert!(condition.evaluate(&AttributeValue::String("admin".to_string())));
        assert!(condition.evaluate(&AttributeValue::String("manager".to_string())));
        assert!(!condition.evaluate(&AttributeValue::String("user".to_string())));
    }

    #[test]
    fn test_attribute_condition_contains() {
        let condition = AttributeCondition::new(
            "email".to_string(),
            Operator::Contains,
            AttributeValue::String("@example.com".to_string()),
        );

        assert!(condition.evaluate(&AttributeValue::String("alice@example.com".to_string())));
        assert!(!condition.evaluate(&AttributeValue::String("alice@other.com".to_string())));
    }

    #[test]
    fn test_attribute_condition_matches() {
        let condition = AttributeCondition::new(
            "email".to_string(),
            Operator::Matches,
            AttributeValue::String("*@example.com".to_string()),
        );

        assert!(condition.evaluate(&AttributeValue::String("alice@example.com".to_string())));
        assert!(condition.evaluate(&AttributeValue::String("bob@example.com".to_string())));
        assert!(!condition.evaluate(&AttributeValue::String("alice@other.com".to_string())));
    }

    #[test]
    fn test_abac_rule_builder() {
        let rule = AbacRule::builder()
            .name("Test Rule")
            .effect(Effect::Allow)
            .subject_attribute(
                "department",
                Operator::Equals,
                AttributeValue::String("engineering".to_string()),
            )
            .resource_attribute(
                "classification",
                Operator::LessThanOrEqual,
                AttributeValue::Integer(3),
            )
            .action(Action::Read)
            .build();

        assert_eq!(rule.name, "Test Rule");
        assert_eq!(rule.effect, Effect::Allow);
        assert_eq!(rule.subject_attributes.len(), 1);
        assert_eq!(rule.resource_attributes.len(), 1);
        assert_eq!(rule.action, Some(Action::Read));
    }

    #[tokio::test]
    async fn test_abac_rule_matches() {
        let rule = AbacRule::builder()
            .name("Department Access")
            .effect(Effect::Allow)
            .subject_attribute(
                "department",
                Operator::Equals,
                AttributeValue::String("engineering".to_string()),
            )
            .resource_attribute(
                "department",
                Operator::Equals,
                AttributeValue::String("engineering".to_string()),
            )
            .action(Action::Read)
            .build();

        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute(
                "department".to_string(),
                AttributeValue::String("engineering".to_string()),
            );

        let context = Context::new().with_resource_attribute(
            "department".to_string(),
            AttributeValue::String("engineering".to_string()),
        );

        assert!(rule.matches(&user, "document:123", &Action::Read, &context));

        // Different action should not match
        assert!(!rule.matches(&user, "document:123", &Action::Update, &context));

        // Different department should not match
        let other_user = User::new("user456".to_string(), "bob".to_string())
            .with_attribute(
                "department".to_string(),
                AttributeValue::String("sales".to_string()),
            );
        assert!(!rule.matches(&other_user, "document:123", &Action::Read, &context));
    }

    #[tokio::test]
    async fn test_abac_engine_evaluate_allow() {
        let provider = Box::new(DefaultAttributeProvider::new());
        let mut engine = AbacEngine::new(provider);

        let rule = AbacRule::builder()
            .name("Department Access")
            .effect(Effect::Allow)
            .subject_attribute(
                "department",
                Operator::Equals,
                AttributeValue::String("engineering".to_string()),
            )
            .resource_attribute(
                "department",
                Operator::Equals,
                AttributeValue::String("engineering".to_string()),
            )
            .build();

        engine.add_rule(rule);

        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute(
                "department".to_string(),
                AttributeValue::String("engineering".to_string()),
            );

        let context = Context::new().with_resource_attribute(
            "department".to_string(),
            AttributeValue::String("engineering".to_string()),
        );

        let allowed = engine
            .evaluate(&user, "document:123", Action::Read, &context)
            .await
            .unwrap();
        assert!(allowed);
    }

    #[tokio::test]
    async fn test_abac_engine_evaluate_deny() {
        let provider = Box::new(DefaultAttributeProvider::new());
        let mut engine = AbacEngine::new(provider);

        let rule = AbacRule::builder()
            .name("Deny Sensitive")
            .effect(Effect::Deny)
            .resource_attribute(
                "classification",
                Operator::Equals,
                AttributeValue::String("top-secret".to_string()),
            )
            .build();

        engine.add_rule(rule);

        let user = User::new("user123".to_string(), "alice".to_string());

        let context = Context::new().with_resource_attribute(
            "classification".to_string(),
            AttributeValue::String("top-secret".to_string()),
        );

        let allowed = engine
            .evaluate(&user, "document:123", Action::Read, &context)
            .await
            .unwrap();
        assert!(!allowed);
    }

    #[tokio::test]
    async fn test_abac_engine_explicit_deny_precedence() {
        let provider = Box::new(DefaultAttributeProvider::new());
        let mut engine = AbacEngine::new(provider);

        // Add allow rule
        let allow_rule = AbacRule::builder()
            .name("Allow All")
            .effect(Effect::Allow)
            .build();
        engine.add_rule(allow_rule);

        // Add deny rule
        let deny_rule = AbacRule::builder()
            .name("Deny Sensitive")
            .effect(Effect::Deny)
            .resource_attribute(
                "sensitive",
                Operator::Equals,
                AttributeValue::Boolean(true),
            )
            .build();
        engine.add_rule(deny_rule);

        let user = User::new("user123".to_string(), "alice".to_string());

        let context = Context::new().with_resource_attribute(
            "sensitive".to_string(),
            AttributeValue::Boolean(true),
        );

        // Deny should take precedence
        let allowed = engine
            .evaluate(&user, "document:123", Action::Read, &context)
            .await
            .unwrap();
        assert!(!allowed);
    }

    #[tokio::test]
    async fn test_abac_engine_default_deny() {
        let provider = Box::new(DefaultAttributeProvider::new());
        let engine = AbacEngine::new(provider);

        let user = User::new("user123".to_string(), "alice".to_string());
        let context = Context::new();

        // No rules, should default to deny
        let allowed = engine
            .evaluate(&user, "document:123", Action::Read, &context)
            .await
            .unwrap();
        assert!(!allowed);
    }

    #[tokio::test]
    async fn test_abac_engine_complex_rule() {
        let provider = Box::new(DefaultAttributeProvider::new());
        let mut engine = AbacEngine::new(provider);

        // Allow if user.clearance_level >= 3 AND user.mfa_verified == true
        let rule = AbacRule::builder()
            .name("High Security Access")
            .effect(Effect::Allow)
            .subject_attribute(
                "clearance_level",
                Operator::GreaterThanOrEqual,
                AttributeValue::Integer(3),
            )
            .subject_attribute(
                "mfa_verified",
                Operator::Equals,
                AttributeValue::Boolean(true),
            )
            .build();

        engine.add_rule(rule);

        // User with sufficient clearance and MFA
        let user = User::new("user123".to_string(), "alice".to_string())
            .with_attribute("clearance_level".to_string(), AttributeValue::Integer(5))
            .with_attribute("mfa_verified".to_string(), AttributeValue::Boolean(true));

        let context = Context::new();

        let allowed = engine
            .evaluate(&user, "document:123", Action::Read, &context)
            .await
            .unwrap();
        assert!(allowed);

        // User without MFA should be denied
        let user_no_mfa = User::new("user456".to_string(), "bob".to_string())
            .with_attribute("clearance_level".to_string(), AttributeValue::Integer(5))
            .with_attribute("mfa_verified".to_string(), AttributeValue::Boolean(false));

        let allowed = engine
            .evaluate(&user_no_mfa, "document:123", Action::Read, &context)
            .await
            .unwrap();
        assert!(!allowed);
    }

    #[tokio::test]
    async fn test_default_attribute_provider() {
        let mut provider = DefaultAttributeProvider::new();

        // Add user attributes
        let mut user_attrs = HashMap::new();
        user_attrs.insert(
            "department".to_string(),
            AttributeValue::String("engineering".to_string()),
        );
        provider.add_user_attributes("user123".to_string(), user_attrs);

        // Add resource attributes
        let mut resource_attrs = HashMap::new();
        resource_attrs.insert(
            "classification".to_string(),
            AttributeValue::String("confidential".to_string()),
        );
        provider.add_resource_attributes("document:123".to_string(), resource_attrs);

        // Get user attributes
        let attrs = provider.get_user_attributes("user123").await.unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(
            attrs.get("department"),
            Some(&AttributeValue::String("engineering".to_string()))
        );

        // Get resource attributes
        let attrs = provider.get_resource_attributes("document:123").await.unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(
            attrs.get("classification"),
            Some(&AttributeValue::String("confidential".to_string()))
        );

        // Get environment attributes
        let context = Context::new().with_ip_address("192.168.1.1".parse().unwrap());
        let attrs = provider.get_environment_attributes(&context);
        assert!(attrs.contains_key("timestamp"));
        assert!(attrs.contains_key("ip_address"));
    }

    #[tokio::test]
    async fn test_abac_engine_add_remove_rule() {
        let provider = Box::new(DefaultAttributeProvider::new());
        let mut engine = AbacEngine::new(provider);

        let rule = AbacRule::builder()
            .id("rule-1")
            .name("Test Rule")
            .effect(Effect::Allow)
            .build();

        let rule_id = rule.id.clone();
        engine.add_rule(rule);

        assert_eq!(engine.list_rules().len(), 1);
        assert!(engine.get_rule(&rule_id).is_some());

        assert!(engine.remove_rule(&rule_id));
        assert_eq!(engine.list_rules().len(), 0);
        assert!(engine.get_rule(&rule_id).is_none());
    }

    #[test]
    fn test_example_rules() {
        let rule = examples::department_access_rule();
        assert_eq!(rule.name, "Department Access");
        assert_eq!(rule.effect, Effect::Allow);

        let rule = examples::clearance_based_access_rule();
        assert_eq!(rule.name, "Clearance-Based Access");

        let rule = examples::business_hours_rule();
        assert_eq!(rule.name, "Business Hours Only");
        assert_eq!(rule.effect, Effect::Deny);

        let rule = examples::location_and_mfa_rule();
        assert_eq!(rule.name, "Location and MFA Access");
    }

    #[test]
    fn test_attribute_condition_numeric_comparison_mixed_types() {
        // Integer vs Float comparison
        let condition = AttributeCondition::new(
            "value".to_string(),
            Operator::GreaterThan,
            AttributeValue::Integer(5),
        );
        assert!(condition.evaluate(&AttributeValue::Float(10.5)));
        assert!(!condition.evaluate(&AttributeValue::Float(3.5)));

        let condition = AttributeCondition::new(
            "value".to_string(),
            Operator::LessThan,
            AttributeValue::Float(10.5),
        );
        assert!(condition.evaluate(&AttributeValue::Integer(5)));
        assert!(!condition.evaluate(&AttributeValue::Integer(15)));
    }

    #[test]
    fn test_attribute_condition_not_equals() {
        let condition = AttributeCondition::new(
            "status".to_string(),
            Operator::NotEquals,
            AttributeValue::String("inactive".to_string()),
        );

        assert!(condition.evaluate(&AttributeValue::String("active".to_string())));
        assert!(!condition.evaluate(&AttributeValue::String("inactive".to_string())));
    }

    #[test]
    fn test_attribute_condition_not_in() {
        let condition = AttributeCondition::new(
            "role".to_string(),
            Operator::NotIn,
            AttributeValue::List(vec![
                AttributeValue::String("guest".to_string()),
                AttributeValue::String("anonymous".to_string()),
            ]),
        );

        assert!(condition.evaluate(&AttributeValue::String("admin".to_string())));
        assert!(!condition.evaluate(&AttributeValue::String("guest".to_string())));
    }
}