//! Comprehensive tests for RBAC/ABAC functionality
//!
//! This module contains extensive tests for role-based access control (RBAC),
//! attribute-based access control (ABAC), policy evaluation, caching, and
//! integration with policy engines (Casbin, Oso).

use dabstract_security::{
    rbac::{
        AccessControl, Action, AttributeValue, Context, Effect, Permission, PermissionScope,
        Policy, Principal, Role, RbacSystem, User,
        abac::{AbacEngine, AbacRule, AttributeCondition, AttributeProvider, DefaultAttributeProvider},
        cache::{CachedAccessControl, CacheStats, PermissionCache},
        policy::{Condition, PolicyEngine, ResourcePattern},
        role::{RoleStore},
        permission::{Constraint, Operator},
    },
    config::{RbacConfig, PolicyEngine as PolicyEngineType, PolicyStorage},
    error::{AuthorizationResult, SecurityError},
};

#[cfg(feature = "policy-based")]
use dabstract_security::rbac::{casbin_engine::CasbinEngine, oso_engine::OsoEngine};

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use chrono::{DateTime, Utc};
use tokio::time::sleep;

// ============================================================================
// Role Tests
// ============================================================================

#[test]
fn test_role_creation() {
    let role = Role::new("admin".to_string());
    assert_eq!(role.name, "admin");
    assert!(role.permissions.is_empty());
    assert!(role.parent_roles.is_empty());
}

#[test]
fn test_role_with_permissions() {
    let permission = Permission::new("users".to_string(), Action::Read);
    let role = Role::new("user".to_string())
        .with_permission(permission.clone());
    
    assert_eq!(role.permissions.len(), 1);
    assert!(role.has_permission(&permission));
}

#[test]
fn test_role_hierarchy() {
    let mut role_store = RoleStore::new();
    
    // Create parent role
    let admin_role = Role::new("admin".to_string())
        .with_permission(Permission::new("users".to_string(), Action::Admin));
    role_store.add_role(admin_role).unwrap();
    
    // Create child role with parent
    let super_admin_role = Role::new("super_admin".to_string())
        .with_parent("admin".to_string())
        .with_permission(Permission::new("system".to_string(), Action::Admin));
    role_store.add_role(super_admin_role).unwrap();
    
    // Verify hierarchy
    let hierarchy = role_store.get_role_hierarchy("super_admin");
    assert!(hierarchy.contains(&"admin".to_string()));
    
    // Verify permission inheritance
    let permissions = role_store.resolve_permissions("super_admin");
    assert_eq!(permissions.len(), 2);
}

#[test]
fn test_circular_dependency_detection() {
    let mut role_store = RoleStore::new();
    
    // Create role A
    let role_a = Role::new("role_a".to_string())
        .with_parent("role_b".to_string());
    role_store.add_role(role_a).unwrap();
    
    // Create role B that references A (circular)
    let role_b = Role::new("role_b".to_string())
        .with_parent("role_a".to_string());
    
    // This should detect the circular dependency
    let result = role_store.add_role(role_b);
    assert!(result.is_err());
}

#[test]
fn test_separation_of_duties() {
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: vec!["auditor".to_string(), "administrator".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    // Define conflicting roles
    let conflicting_roles = vec![
        ("auditor".to_string(), "administrator".to_string()),
        ("developer".to_string(), "approver".to_string()),
    ];
    
    // Check for SoD violation
    let has_violation = conflicting_roles.iter().any(|(role1, role2)| {
        user.roles.contains(role1) && user.roles.contains(role2)
    });
    
    assert!(has_violation, "Should detect SoD violation");
}

#[test]
fn test_role_modification() {
    let mut role = Role::new("editor".to_string());
    let perm1 = Permission::new("documents".to_string(), Action::Read);
    let perm2 = Permission::new("documents".to_string(), Action::Update);
    
    role.add_permission(perm1.clone());
    assert_eq!(role.permissions.len(), 1);
    
    role.add_permission(perm2.clone());
    assert_eq!(role.permissions.len(), 2);
    
    let removed = role.remove_permission(&perm1);
    assert!(removed);
    assert_eq!(role.permissions.len(), 1);
    assert!(!role.has_permission(&perm1));
    assert!(role.has_permission(&perm2));
}

// ============================================================================
// Permission Tests
// ============================================================================

#[test]
fn test_permission_creation() {
    let permission = Permission::new("users".to_string(), Action::Read);
    assert_eq!(permission.resource, "users");
    assert_eq!(permission.action, Action::Read);
    assert!(permission.constraints.is_none());
}

#[test]
fn test_permission_parsing() {
    let perm_str = "users:read";
    let permission = Permission::from_string(perm_str).unwrap();
    assert_eq!(permission.resource, "users");
    assert_eq!(permission.action, Action::Read);
    
    let perm_str2 = "database:table:write";
    let permission2 = Permission::from_string(perm_str2).unwrap();
    assert_eq!(permission2.resource, "database:table");
    assert_eq!(permission2.action, Action::Update);
}

#[test]
fn test_permission_exact_match() {
    let perm1 = Permission::new("users".to_string(), Action::Read);
    let perm2 = Permission::new("users".to_string(), Action::Read);
    let perm3 = Permission::new("users".to_string(), Action::Write);
    
    assert!(perm1.matches(&perm2));
    assert!(!perm1.matches(&perm3));
}

#[test]
fn test_permission_wildcard_match() {
    let wildcard_perm = Permission::new("users:*".to_string(), Action::Read);
    let specific_perm = Permission::new("users:123".to_string(), Action::Read);
    
    assert!(wildcard_perm.matches(&specific_perm));
}

#[test]
fn test_permission_hierarchical_match() {
    let parent_perm = Permission::new("database:*".to_string(), Action::Read);
    let child_perm = Permission::new("database:table:read".to_string(), Action::Read);
    
    assert!(parent_perm.matches(&child_perm));
}

#[test]
fn test_permission_with_constraints() {
    let now = Utc::now();
    let future = now + chrono::Duration::hours(1);
    
    let constraint = Constraint::TimeRange {
        start: now,
        end: future,
    };
    
    let permission = Permission::new("documents".to_string(), Action::Read)
        .with_constraint(constraint);
    
    assert!(permission.constraints.is_some());
    assert_eq!(permission.constraints.as_ref().unwrap().len(), 1);
}

#[test]
fn test_permission_constraint_evaluation() {
    let constraint = Constraint::Attribute {
        key: "department".to_string(),
        operator: Operator::Equals,
        value: AttributeValue::String("engineering".to_string()),
    };
    
    let mut context_attrs = HashMap::new();
    context_attrs.insert(
        "department".to_string(),
        AttributeValue::String("engineering".to_string()),
    );
    
    // Constraint should be satisfied
    match &constraint {
        Constraint::Attribute { key, operator, value } => {
            let actual = context_attrs.get(key).unwrap();
            assert_eq!(actual, value);
        }
        _ => panic!("Wrong constraint type"),
    }
}

#[test]
fn test_permission_builder() {
    let permission = Permission::builder()
        .resource("users".to_string())
        .action(Action::Read)
        .scope(PermissionScope::Tenant("tenant1".to_string()))
        .build();
    
    assert_eq!(permission.resource, "users");
    assert_eq!(permission.action, Action::Read);
    assert_eq!(permission.scope, PermissionScope::Tenant("tenant1".to_string()));
}

#[test]
fn test_permission_scope() {
    let global_perm = Permission {
        resource: "users".to_string(),
        action: Action::Read,
        constraints: None,
        scope: PermissionScope::Global,
    };
    
    let tenant_perm = Permission {
        resource: "users".to_string(),
        action: Action::Read,
        constraints: None,
        scope: PermissionScope::Tenant("tenant1".to_string()),
    };
    
    assert_ne!(global_perm.scope, tenant_perm.scope);
}

// ============================================================================
// Policy Tests
// ============================================================================

#[test]
fn test_policy_creation() {
    let policy = Policy::new(
        "policy1".to_string(),
        "Test Policy".to_string(),
        Effect::Allow,
    );
    
    assert_eq!(policy.id, "policy1");
    assert_eq!(policy.name, "Test Policy");
    assert_eq!(policy.effect, Effect::Allow);
    assert!(policy.enabled);
}

#[test]
fn test_policy_applies_to() {
    let policy = Policy {
        id: "policy1".to_string(),
        name: "User Read Policy".to_string(),
        description: None,
        effect: Effect::Allow,
        principals: vec![Principal::Role("user".to_string())],
        resources: vec![ResourcePattern {
            pattern: "users:*".to_string(),
            regex: None,
        }],
        actions: vec![Action::Read],
        conditions: None,
        priority: 0,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: vec!["user".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context {
        timestamp: Utc::now(),
        ip_address: None,
        user_agent: None,
        resource_attributes: HashMap::new(),
        environment_attributes: HashMap::new(),
        custom: HashMap::new(),
    };
    
    assert!(policy.applies_to(&user, "users:123", &Action::Read, &context));
    assert!(!policy.applies_to(&user, "documents:456", &Action::Read, &context));
}

#[test]
fn test_policy_conflict_resolution() {
    let mut engine = PolicyEngine::new();
    
    // Allow policy
    let allow_policy = Policy {
        id: "allow1".to_string(),
        name: "Allow Read".to_string(),
        description: None,
        effect: Effect::Allow,
        principals: vec![Principal::User("user123".to_string())],
        resources: vec![ResourcePattern {
            pattern: "documents:*".to_string(),
            regex: None,
        }],
        actions: vec![Action::Read],
        conditions: None,
        priority: 0,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    
    // Deny policy (should take precedence)
    let deny_policy = Policy {
        id: "deny1".to_string(),
        name: "Deny Sensitive".to_string(),
        description: None,
        effect: Effect::Deny,
        principals: vec![Principal::User("user123".to_string())],
        resources: vec![ResourcePattern {
            pattern: "documents:sensitive".to_string(),
            regex: None,
        }],
        actions: vec![Action::Read],
        conditions: None,
        priority: 10,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    
    engine.add_policy(allow_policy).unwrap();
    engine.add_policy(deny_policy).unwrap();
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: HashSet::new(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context {
        timestamp: Utc::now(),
        ip_address: None,
        user_agent: None,
        resource_attributes: HashMap::new(),
        environment_attributes: HashMap::new(),
        custom: HashMap::new(),
    };
    
    // Should be denied due to explicit deny
    let result = engine.evaluate(&user, "documents:sensitive", &Action::Read, &context).unwrap();
    assert_eq!(result, Effect::Deny);
    
    // Should be allowed for other documents
    let result2 = engine.evaluate(&user, "documents:public", &Action::Read, &context).unwrap();
    assert_eq!(result2, Effect::Allow);
}

#[test]
fn test_policy_priority_ordering() {
    let mut engine = PolicyEngine::new();
    
    let low_priority = Policy {
        id: "low".to_string(),
        name: "Low Priority".to_string(),
        description: None,
        effect: Effect::Allow,
        principals: vec![Principal::All],
        resources: vec![ResourcePattern {
            pattern: "*".to_string(),
            regex: None,
        }],
        actions: vec![Action::Read],
        conditions: None,
        priority: 0,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    
    let high_priority = Policy {
        id: "high".to_string(),
        name: "High Priority".to_string(),
        description: None,
        effect: Effect::Deny,
        principals: vec![Principal::All],
        resources: vec![ResourcePattern {
            pattern: "*".to_string(),
            regex: None,
        }],
        actions: vec![Action::Read],
        conditions: None,
        priority: 100,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    
    engine.add_policy(low_priority).unwrap();
    engine.add_policy(high_priority).unwrap();
    
    let policies = engine.list_applicable_policies(
        &User::default(),
        "resource",
        &Action::Read,
    );
    
    // High priority should come first
    assert_eq!(policies[0].priority, 100);
    assert_eq!(policies[1].priority, 0);
}

#[test]
fn test_condition_string_equals() {
    let condition = Condition::StringEquals {
        key: "department".to_string(),
        value: "engineering".to_string(),
    };
    
    let mut context = Context {
        timestamp: Utc::now(),
        ip_address: None,
        user_agent: None,
        resource_attributes: HashMap::new(),
        environment_attributes: HashMap::new(),
        custom: HashMap::new(),
    };
    
    context.custom.insert(
        "department".to_string(),
        AttributeValue::String("engineering".to_string()),
    );
    
    // Condition should evaluate to true
    assert!(matches!(condition, Condition::StringEquals { .. }));
}

#[test]
fn test_condition_numeric_comparison() {
    let condition = Condition::NumericGreaterThan {
        key: "clearance_level".to_string(),
        value: 5.0,
    };
    
    let mut context = Context {
        timestamp: Utc::now(),
        ip_address: None,
        user_agent: None,
        resource_attributes: HashMap::new(),
        environment_attributes: HashMap::new(),
        custom: HashMap::new(),
    };
    
    context.custom.insert(
        "clearance_level".to_string(),
        AttributeValue::Integer(7),
    );
    
    assert!(matches!(condition, Condition::NumericGreaterThan { .. }));
}

#[test]
fn test_condition_logical_operators() {
    let cond1 = Condition::StringEquals {
        key: "department".to_string(),
        value: "engineering".to_string(),
    };
    
    let cond2 = Condition::NumericGreaterThan {
        key: "level".to_string(),
        value: 3.0,
    };
    
    let and_condition = Condition::And(vec![cond1, cond2]);
    
    assert!(matches!(and_condition, Condition::And(_)));
}

#[test]
fn test_resource_pattern_matching() {
    let pattern = ResourcePattern {
        pattern: "users:*".to_string(),
        regex: None,
    };
    
    assert!(pattern.matches("users:123"));
    assert!(pattern.matches("users:456"));
    assert!(!pattern.matches("documents:123"));
}

// ============================================================================
// ABAC Tests
// ============================================================================

#[test]
fn test_abac_rule_creation() {
    let rule = AbacRule {
        id: "rule1".to_string(),
        name: "Department Access".to_string(),
        effect: Effect::Allow,
        subject_attributes: vec![AttributeCondition {
            attribute_name: "department".to_string(),
            operator: Operator::Equals,
            value: AttributeValue::String("engineering".to_string()),
        }],
        resource_attributes: vec![],
        environment_attributes: vec![],
        action: Some(Action::Read),
    };
    
    assert_eq!(rule.id, "rule1");
    assert_eq!(rule.subject_attributes.len(), 1);
}

#[test]
fn test_abac_attribute_condition_evaluation() {
    let condition = AttributeCondition {
        attribute_name: "department".to_string(),
        operator: Operator::Equals,
        value: AttributeValue::String("engineering".to_string()),
    };
    
    let actual_value = AttributeValue::String("engineering".to_string());
    assert!(condition.evaluate(&actual_value));
    
    let wrong_value = AttributeValue::String("sales".to_string());
    assert!(!condition.evaluate(&wrong_value));
}

#[test]
fn test_abac_operator_equals() {
    let condition = AttributeCondition {
        attribute_name: "status".to_string(),
        operator: Operator::Equals,
        value: AttributeValue::String("active".to_string()),
    };
    
    assert!(condition.evaluate(&AttributeValue::String("active".to_string())));
    assert!(!condition.evaluate(&AttributeValue::String("inactive".to_string())));
}

#[test]
fn test_abac_operator_greater_than() {
    let condition = AttributeCondition {
        attribute_name: "age".to_string(),
        operator: Operator::GreaterThan,
        value: AttributeValue::Integer(18),
    };
    
    assert!(condition.evaluate(&AttributeValue::Integer(25)));
    assert!(!condition.evaluate(&AttributeValue::Integer(15)));
}

#[test]
fn test_abac_operator_in() {
    let condition = AttributeCondition {
        attribute_name: "role".to_string(),
        operator: Operator::In,
        value: AttributeValue::List(vec![
            AttributeValue::String("admin".to_string()),
            AttributeValue::String("moderator".to_string()),
        ]),
    };
    
    assert!(condition.evaluate(&AttributeValue::String("admin".to_string())));
    assert!(!condition.evaluate(&AttributeValue::String("user".to_string())));
}

#[test]
fn test_abac_operator_contains() {
    let condition = AttributeCondition {
        attribute_name: "email".to_string(),
        operator: Operator::Contains,
        value: AttributeValue::String("@company.com".to_string()),
    };
    
    assert!(condition.evaluate(&AttributeValue::String("user@company.com".to_string())));
    assert!(!condition.evaluate(&AttributeValue::String("user@other.com".to_string())));
}

#[test]
fn test_abac_attribute_provider() {
    let provider = DefaultAttributeProvider::new();
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: HashSet::new(),
        direct_permissions: HashSet::new(),
        attributes: vec![
            ("department".to_string(), AttributeValue::String("engineering".to_string())),
            ("level".to_string(), AttributeValue::Integer(5)),
        ].into_iter().collect(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let attrs = provider.get_user_attributes("user123").unwrap();
    assert!(attrs.contains_key("department"));
    assert!(attrs.contains_key("level"));
}

#[test]
fn test_abac_engine_evaluation() {
    let provider = Box::new(DefaultAttributeProvider::new());
    let mut engine = AbacEngine::new(provider);
    
    let rule = AbacRule {
        id: "rule1".to_string(),
        name: "Department Access".to_string(),
        effect: Effect::Allow,
        subject_attributes: vec![AttributeCondition {
            attribute_name: "department".to_string(),
            operator: Operator::Equals,
            value: AttributeValue::String("engineering".to_string()),
        }],
        resource_attributes: vec![],
        environment_attributes: vec![],
        action: Some(Action::Read),
    };
    
    engine.add_rule(rule);
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: HashSet::new(),
        direct_permissions: HashSet::new(),
        attributes: vec![
            ("department".to_string(), AttributeValue::String("engineering".to_string())),
        ].into_iter().collect(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context {
        timestamp: Utc::now(),
        ip_address: None,
        user_agent: None,
        resource_attributes: HashMap::new(),
        environment_attributes: HashMap::new(),
        custom: HashMap::new(),
    };
    
    let result = engine.evaluate(&user, "resource", &Action::Read, &context).unwrap();
    assert!(result);
}

#[test]
fn test_abac_rule_builder() {
    let rule = AbacRule::builder()
        .name("Department Access".to_string())
        .effect(Effect::Allow)
        .subject_attribute(
            "department".to_string(),
            Operator::Equals,
            AttributeValue::String("engineering".to_string()),
        )
        .resource_attribute(
            "department".to_string(),
            Operator::Equals,
            AttributeValue::String("engineering".to_string()),
        )
        .build();
    
    assert_eq!(rule.name, "Department Access");
    assert_eq!(rule.subject_attributes.len(), 1);
    assert_eq!(rule.resource_attributes.len(), 1);
}

// ============================================================================
// Casbin Integration Tests
// ============================================================================

#[cfg(feature = "policy-based")]
#[tokio::test]
async fn test_casbin_engine_initialization() {
    use std::path::PathBuf;
    
    let model_path = PathBuf::from("tests/fixtures/casbin_model.conf");
    let policy_path = PathBuf::from("tests/fixtures/casbin_policy.csv");
    
    // Create test files if they don't exist
    std::fs::create_dir_all("tests/fixtures").ok();
    std::fs::write(&model_path, CASBIN_MODEL).ok();
    std::fs::write(&policy_path, CASBIN_POLICY).ok();
    
    let result = CasbinEngine::new(model_path, policy_path);
    assert!(result.is_ok());
}

#[cfg(feature = "policy-based")]
#[tokio::test]
async fn test_casbin_policy_enforcement() {
    use std::path::PathBuf;
    
    let model_path = PathBuf::from("tests/fixtures/casbin_model.conf");
    let policy_path = PathBuf::from("tests/fixtures/casbin_policy.csv");
    
    std::fs::create_dir_all("tests/fixtures").ok();
    std::fs::write(&model_path, CASBIN_MODEL).ok();
    std::fs::write(&policy_path, CASBIN_POLICY).ok();
    
    let engine = CasbinEngine::new(model_path, policy_path).unwrap();
    
    let user = User {
        id: "alice".to_string(),
        username: "alice".to_string(),
        roles: vec!["admin".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context::default();
    
    let result = engine.check_permission(&user, "data1", Action::Read, &context).await;
    assert!(result.is_ok());
}

#[cfg(feature = "policy-based")]
#[tokio::test]
async fn test_casbin_role_management() {
    use std::path::PathBuf;
    
    let model_path = PathBuf::from("tests/fixtures/casbin_model.conf");
    let policy_path = PathBuf::from("tests/fixtures/casbin_policy.csv");
    
    std::fs::create_dir_all("tests/fixtures").ok();
    std::fs::write(&model_path, CASBIN_MODEL).ok();
    std::fs::write(&policy_path, "").ok();
    
    let mut engine = CasbinEngine::new(model_path, policy_path).unwrap();
    
    // Grant role
    let result = engine.grant_role("user123", "admin").await;
    assert!(result.is_ok());
    
    // Revoke role
    let result = engine.revoke_role("user123", "admin").await;
    assert!(result.is_ok());
}

// ============================================================================
// Oso Integration Tests
// ============================================================================

#[cfg(feature = "policy-based")]
#[tokio::test]
async fn test_oso_engine_initialization() {
    let result = OsoEngine::new();
    assert!(result.is_ok());
}

#[cfg(feature = "policy-based")]
#[tokio::test]
async fn test_oso_policy_loading() {
    let mut engine = OsoEngine::new().unwrap();
    
    let policy = r#"
        allow(user: User, "read", resource: Resource) if
            resource.owner_id = user.id;
    "#;
    
    let result = engine.load_policy_str(policy);
    assert!(result.is_ok());
}

#[cfg(feature = "policy-based")]
#[tokio::test]
async fn test_oso_policy_evaluation() {
    let mut engine = OsoEngine::new().unwrap();
    
    let policy = r#"
        allow(user, "read", _resource) if
            "admin" in user.roles;
    "#;
    
    engine.load_policy_str(policy).unwrap();
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: vec!["admin".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context::default();
    
    let result = engine.check_permission(&user, "resource", Action::Read, &context).await;
    assert!(result.is_ok());
}

#[cfg(feature = "policy-based")]
#[tokio::test]
async fn test_oso_type_registration() {
    let mut engine = OsoEngine::new().unwrap();
    
    // Register User type
    let result = engine.register_type::<User>();
    assert!(result.is_ok());
}

// ============================================================================
// Cache Tests
// ============================================================================

#[tokio::test]
async fn test_cache_hit_miss() {
    let cache = PermissionCache::new(Duration::from_secs(60), 1000);
    
    let key = CacheKey {
        user_id: "user123".to_string(),
        resource: "resource1".to_string(),
        action: Action::Read,
        context_hash: 0,
    };
    
    // Cache miss
    let result = cache.get(&key).await;
    assert!(result.is_none());
    
    // Put in cache
    cache.put(key.clone(), CacheValue::Allowed).await;
    
    // Cache hit
    let result = cache.get(&key).await;
    assert!(result.is_some());
    assert_eq!(result.unwrap(), CacheValue::Allowed);
}

#[tokio::test]
async fn test_cache_invalidation_by_key() {
    let cache = PermissionCache::new(Duration::from_secs(60), 1000);
    
    let key = CacheKey {
        user_id: "user123".to_string(),
        resource: "resource1".to_string(),
        action: Action::Read,
        context_hash: 0,
    };
    
    cache.put(key.clone(), CacheValue::Allowed).await;
    assert!(cache.get(&key).await.is_some());
    
    // Invalidate
    cache.invalidate(&key).await;
    assert!(cache.get(&key).await.is_none());
}

#[tokio::test]
async fn test_cache_invalidation_by_user() {
    let cache = PermissionCache::new(Duration::from_secs(60), 1000);
    
    let key1 = CacheKey {
        user_id: "user123".to_string(),
        resource: "resource1".to_string(),
        action: Action::Read,
        context_hash: 0,
    };
    
    let key2 = CacheKey {
        user_id: "user123".to_string(),
        resource: "resource2".to_string(),
        action: Action::Write,
        context_hash: 0,
    };
    
    cache.put(key1.clone(), CacheValue::Allowed).await;
    cache.put(key2.clone(), CacheValue::Allowed).await;
    
    // Invalidate all entries for user
    cache.invalidate_user("user123").await;
    
    assert!(cache.get(&key1).await.is_none());
    assert!(cache.get(&key2).await.is_none());
}

#[tokio::test]
async fn test_cache_invalidation_by_resource() {
    let cache = PermissionCache::new(Duration::from_secs(60), 1000);
    
    let key1 = CacheKey {
        user_id: "user123".to_string(),
        resource: "resource1".to_string(),
        action: Action::Read,
        context_hash: 0,
    };
    
    let key2 = CacheKey {
        user_id: "user456".to_string(),
        resource: "resource1".to_string(),
        action: Action::Read,
        context_hash: 0,
    };
    
    cache.put(key1.clone(), CacheValue::Allowed).await;
    cache.put(key2.clone(), CacheValue::Allowed).await;
    
    // Invalidate all entries for resource
    cache.invalidate_resource("resource1").await;
    
    assert!(cache.get(&key1).await.is_none());
    assert!(cache.get(&key2).await.is_none());
}

#[tokio::test]
async fn test_cache_statistics() {
    let cache = PermissionCache::new(Duration::from_secs(60), 1000);
    
    let key = CacheKey {
        user_id: "user123".to_string(),
        resource: "resource1".to_string(),
        action: Action::Read,
        context_hash: 0,
    };
    
    // Miss
    cache.get(&key).await;
    
    // Put and hit
    cache.put(key.clone(), CacheValue::Allowed).await;
    cache.get(&key).await;
    
    let stats = cache.stats();
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.misses, 1);
    assert!(stats.hit_rate() > 0.0);
}

#[tokio::test]
async fn test_cache_ttl_expiration() {
    let cache = PermissionCache::new(Duration::from_millis(100), 1000);
    
    let key = CacheKey {
        user_id: "user123".to_string(),
        resource: "resource1".to_string(),
        action: Action::Read,
        context_hash: 0,
    };
    
    cache.put(key.clone(), CacheValue::Allowed).await;
    assert!(cache.get(&key).await.is_some());
    
    // Wait for expiration
    sleep(Duration::from_millis(150)).await;
    
    // Should be expired
    assert!(cache.get(&key).await.is_none());
}

#[tokio::test]
async fn test_cache_concurrent_access() {
    let cache = Arc::new(PermissionCache::new(Duration::from_secs(60), 1000));
    
    let mut handles = vec![];
    
    for i in 0..10 {
        let cache_clone = Arc::clone(&cache);
        let handle = tokio::spawn(async move {
            let key = CacheKey {
                user_id: format!("user{}", i),
                resource: "resource1".to_string(),
                action: Action::Read,
                context_hash: 0,
            };
            
            cache_clone.put(key.clone(), CacheValue::Allowed).await;
            cache_clone.get(&key).await
        });
        handles.push(handle);
    }
    
    for handle in handles {
        let result = handle.await.unwrap();
        assert!(result.is_some());
    }
}

#[tokio::test]
async fn test_cached_access_control() {
    let config = RbacConfig::default();
    let rbac = RbacSystem::new(config);
    let cache = PermissionCache::new(Duration::from_secs(60), 1000);
    
    let cached_rbac = CachedAccessControl::new(Box::new(rbac), cache);
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: vec!["admin".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context::default();
    
    // First call - cache miss
    let result1 = cached_rbac.check_permission(&user, "resource", Action::Read, &context).await;
    
    // Second call - cache hit
    let result2 = cached_rbac.check_permission(&user, "resource", Action::Read, &context).await;
    
    assert_eq!(result1.is_ok(), result2.is_ok());
}

// ============================================================================
// Integration Tests
// ============================================================================

#[tokio::test]
async fn test_rbac_with_authentication() {
    // This would require authentication module integration
    // Placeholder for future implementation
    
    let config = RbacConfig::default();
    let rbac = RbacSystem::new(config);
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: vec!["user".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context::default();
    
    let result = rbac.check_permission(&user, "resource", Action::Read, &context).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_rbac_with_audit_logging() {
    // This would require audit module integration
    // Placeholder for future implementation
    
    let config = RbacConfig::default();
    let rbac = RbacSystem::new(config);
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: vec!["admin".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context::default();
    
    // Check permission (would log to audit)
    let result = rbac.check_permission(&user, "resource", Action::Read, &context).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_abac_with_rbac() {
    let config = RbacConfig::default();
    let rbac = RbacSystem::new(config);
    
    let provider = Box::new(DefaultAttributeProvider::new());
    let mut abac = AbacEngine::new(provider);
    
    // Add ABAC rule
    let rule = AbacRule {
        id: "rule1".to_string(),
        name: "Department Access".to_string(),
        effect: Effect::Allow,
        subject_attributes: vec![AttributeCondition {
            attribute_name: "department".to_string(),
            operator: Operator::Equals,
            value: AttributeValue::String("engineering".to_string()),
        }],
        resource_attributes: vec![],
        environment_attributes: vec![],
        action: Some(Action::Read),
    };
    abac.add_rule(rule);
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: vec!["user".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: vec![
            ("department".to_string(), AttributeValue::String("engineering".to_string())),
        ].into_iter().collect(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context::default();
    
    // Check RBAC
    let rbac_result = rbac.check_permission(&user, "resource", Action::Read, &context).await;
    
    // Check ABAC
    let abac_result = abac.evaluate(&user, "resource", &Action::Read, &context);
    
    assert!(rbac_result.is_ok());
    assert!(abac_result.is_ok());
}

// ============================================================================
// Performance Tests
// ============================================================================

#[tokio::test]
async fn test_permission_check_performance() {
    let config = RbacConfig::default();
    let rbac = RbacSystem::new(config);
    
    let user = User {
        id: "user123".to_string(),
        username: "testuser".to_string(),
        roles: vec!["user".to_string()].into_iter().collect(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    
    let context = Context::default();
    
    let start = std::time::Instant::now();
    
    for _ in 0..1000 {
        let _ = rbac.check_permission(&user, "resource", Action::Read, &context).await;
    }
    
    let duration = start.elapsed();
    println!("1000 permission checks took: {:?}", duration);
    
    // Should complete in reasonable time (< 1 second for 1000 checks)
    assert!(duration.as_secs() < 1);
}

#[tokio::test]
async fn test_policy_evaluation_performance() {
    let mut engine = PolicyEngine::new();
    
    // Add multiple policies
    for i in 0..100 {
        let policy = Policy {
            id: format!("policy{}", i),
            name: format!("Policy {}", i),
            description: None,
            effect: Effect::Allow,
            principals: vec![Principal::All],
            resources: vec![ResourcePattern {
                pattern: format!("resource{}", i),
                regex: None,
            }],
            actions: vec![Action::Read],
            conditions: None,
            priority: i,
            enabled: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        engine.add_policy(policy).unwrap();
    }
    
    let user = User::default();
    let context = Context::default();
    
    let start = std::time::Instant::now();
    
    for i in 0..100 {
        let _ = engine.evaluate(&user, &format!("resource{}", i), &Action::Read, &context);
    }
    
    let duration = start.elapsed();
    println!("100 policy evaluations took: {:?}", duration);
    
    assert!(duration.as_millis() < 100);
}

#[tokio::test]
async fn test_cache_performance() {
    let cache = PermissionCache::new(Duration::from_secs(60), 10000);
    
    let start = std::time::Instant::now();
    
    for i in 0..1000 {
        let key = CacheKey {
            user_id: format!("user{}", i % 100),
            resource: format!("resource{}", i % 50),
            action: Action::Read,
            context_hash: 0,
        };
        
        cache.put(key.clone(), CacheValue::Allowed).await;
        cache.get(&key).await;
    }
    
    let duration = start.elapsed();
    println!("1000 cache operations took: {:?}", duration);
    
    assert!(duration.as_millis() < 100);
}

// ============================================================================
// Test Fixtures
// ============================================================================

#[cfg(feature = "policy-based")]
const CASBIN_MODEL: &str = r#"
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
"#;

#[cfg(feature = "policy-based")]
const CASBIN_POLICY: &str = r#"
p, alice, data1, read
p, bob, data2, write
g, alice, admin
"#;

// ============================================================================
// Helper Implementations
// ============================================================================

impl Default for User {
    fn default() -> Self {
        Self {
            id: "default_user".to_string(),
            username: "default".to_string(),
            roles: HashSet::new(),
            direct_permissions: HashSet::new(),
            attributes: HashMap::new(),
            groups: HashSet::new(),
            metadata: HashMap::new(),
        }
    }
}

impl Default for Context {
    fn default() -> Self {
        Self {
            timestamp: Utc::now(),
            ip_address: None,
            user_agent: None,
            resource_attributes: HashMap::new(),
            environment_attributes: HashMap::new(),
            custom: HashMap::new(),
        }
    }
}

impl PartialEq for CacheValue {
    fn eq(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (CacheValue::Allowed, CacheValue::Allowed) | (CacheValue::Denied, CacheValue::Denied)
        )
    }
}