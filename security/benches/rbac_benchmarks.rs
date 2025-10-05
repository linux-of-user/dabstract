//! Performance benchmarks for RBAC/ABAC access control systems.
//!
//! This benchmark suite measures the performance characteristics of various
//! access control operations including permission checks, policy evaluation,
//! ABAC rule processing, and caching strategies.

use criterion::{
    black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

// Mock types for benchmarking (these would normally come from the security module)

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Action {
    Create,
    Read,
    Update,
    Delete,
    Execute,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Permission {
    resource: String,
    action: Action,
}

impl Permission {
    fn new(resource: &str, action: Action) -> Self {
        Self {
            resource: resource.to_string(),
            action,
        }
    }
}

#[derive(Clone, Debug)]
struct Role {
    name: String,
    permissions: HashSet<Permission>,
    parent_roles: Vec<String>,
}

impl Role {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            permissions: HashSet::new(),
            parent_roles: Vec::new(),
        }
    }

    fn with_permission(mut self, permission: Permission) -> Self {
        self.permissions.insert(permission);
        self
    }

    fn with_parent(mut self, parent: &str) -> Self {
        self.parent_roles.push(parent.to_string());
        self
    }
}

#[derive(Clone, Debug)]
struct User {
    id: String,
    roles: HashSet<String>,
    attributes: HashMap<String, AttributeValue>,
}

impl User {
    fn new(id: &str) -> Self {
        Self {
            id: id.to_string(),
            roles: HashSet::new(),
            attributes: HashMap::new(),
        }
    }

    fn with_role(mut self, role: &str) -> Self {
        self.roles.insert(role.to_string());
        self
    }

    fn with_attribute(mut self, key: &str, value: AttributeValue) -> Self {
        self.attributes.insert(key.to_string(), value);
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
enum AttributeValue {
    String(String),
    Integer(i64),
    Boolean(bool),
}

#[derive(Clone, Debug)]
enum Effect {
    Allow,
    Deny,
}

#[derive(Clone, Debug)]
enum Operator {
    Equals,
    GreaterThan,
    LessThan,
}

#[derive(Clone, Debug)]
struct AttributeCondition {
    attribute_name: String,
    operator: Operator,
    value: AttributeValue,
}

impl AttributeCondition {
    fn evaluate(&self, actual_value: &AttributeValue) -> bool {
        match (&self.operator, &self.value, actual_value) {
            (Operator::Equals, AttributeValue::String(expected), AttributeValue::String(actual)) => {
                expected == actual
            }
            (Operator::Equals, AttributeValue::Integer(expected), AttributeValue::Integer(actual)) => {
                expected == actual
            }
            (Operator::Equals, AttributeValue::Boolean(expected), AttributeValue::Boolean(actual)) => {
                expected == actual
            }
            (Operator::GreaterThan, AttributeValue::Integer(expected), AttributeValue::Integer(actual)) => {
                actual > expected
            }
            (Operator::LessThan, AttributeValue::Integer(expected), AttributeValue::Integer(actual)) => {
                actual < expected
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
struct AbacRule {
    id: String,
    effect: Effect,
    subject_attributes: Vec<AttributeCondition>,
    resource_attributes: Vec<AttributeCondition>,
}

impl AbacRule {
    fn matches(&self, user: &User, _resource: &str, context: &Context) -> bool {
        // Check subject attributes
        for condition in &self.subject_attributes {
            if let Some(actual_value) = user.attributes.get(&condition.attribute_name) {
                if !condition.evaluate(actual_value) {
                    return false;
                }
            } else {
                return false;
            }
        }

        // Check resource attributes
        for condition in &self.resource_attributes {
            if let Some(actual_value) = context.resource_attributes.get(&condition.attribute_name) {
                if !condition.evaluate(actual_value) {
                    return false;
                }
            } else {
                return false;
            }
        }

        true
    }
}

#[derive(Clone, Debug)]
struct Policy {
    id: String,
    effect: Effect,
    resources: Vec<String>,
    actions: Vec<Action>,
    priority: i32,
}

impl Policy {
    fn applies_to(&self, resource: &str, action: &Action) -> bool {
        let resource_matches = self.resources.iter().any(|r| {
            r == "*" || r == resource || resource.starts_with(&format!("{}:", r))
        });
        let action_matches = self.actions.contains(action);
        resource_matches && action_matches
    }
}

#[derive(Clone, Debug)]
struct Context {
    resource_attributes: HashMap<String, AttributeValue>,
}

impl Context {
    fn new() -> Self {
        Self {
            resource_attributes: HashMap::new(),
        }
    }

    fn with_attribute(mut self, key: &str, value: AttributeValue) -> Self {
        self.resource_attributes.insert(key.to_string(), value);
        self
    }
}

// Simple RBAC system for benchmarking
struct RbacSystem {
    roles: HashMap<String, Role>,
    users: HashMap<String, User>,
    policies: Vec<Policy>,
    abac_rules: Vec<AbacRule>,
}

impl RbacSystem {
    fn new() -> Self {
        Self {
            roles: HashMap::new(),
            users: HashMap::new(),
            policies: Vec::new(),
            abac_rules: Vec::new(),
        }
    }

    fn add_role(&mut self, role: Role) {
        self.roles.insert(role.name.clone(), role);
    }

    fn add_user(&mut self, user: User) {
        self.users.insert(user.id.clone(), user);
    }

    fn add_policy(&mut self, policy: Policy) {
        self.policies.push(policy);
    }

    fn add_abac_rule(&mut self, rule: AbacRule) {
        self.abac_rules.push(rule);
    }

    fn check_permission(&self, user_id: &str, resource: &str, action: &Action) -> bool {
        if let Some(user) = self.users.get(user_id) {
            self.check_permission_internal(user, resource, action)
        } else {
            false
        }
    }

    fn check_permission_internal(&self, user: &User, resource: &str, action: &Action) -> bool {
        let permission = Permission::new(resource, action.clone());

        // Check direct permissions through roles
        for role_name in &user.roles {
            if let Some(role) = self.roles.get(role_name) {
                if self.role_has_permission(role, &permission) {
                    return true;
                }
            }
        }

        false
    }

    fn role_has_permission(&self, role: &Role, permission: &Permission) -> bool {
        // Check direct permissions
        if role.permissions.contains(permission) {
            return true;
        }

        // Check parent roles (hierarchy)
        for parent_name in &role.parent_roles {
            if let Some(parent_role) = self.roles.get(parent_name) {
                if self.role_has_permission(parent_role, permission) {
                    return true;
                }
            }
        }

        false
    }

    fn evaluate_policies(&self, user_id: &str, resource: &str, action: &Action) -> bool {
        if let Some(_user) = self.users.get(user_id) {
            let mut applicable_policies: Vec<&Policy> = self
                .policies
                .iter()
                .filter(|p| p.applies_to(resource, action))
                .collect();

            // Sort by priority (highest first)
            applicable_policies.sort_by(|a, b| b.priority.cmp(&a.priority));

            // Explicit deny wins
            for policy in &applicable_policies {
                if matches!(policy.effect, Effect::Deny) {
                    return false;
                }
            }

            // Any allow grants access
            for policy in &applicable_policies {
                if matches!(policy.effect, Effect::Allow) {
                    return true;
                }
            }
        }

        false
    }

    fn evaluate_abac(&self, user_id: &str, resource: &str, action: &Action, context: &Context) -> bool {
        if let Some(user) = self.users.get(user_id) {
            for rule in &self.abac_rules {
                if rule.matches(user, resource, context) {
                    return matches!(rule.effect, Effect::Allow);
                }
            }
        }

        false
    }
}

// Simple cache implementation
struct PermissionCache {
    cache: HashMap<String, bool>,
}

impl PermissionCache {
    fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    fn get(&self, key: &str) -> Option<bool> {
        self.cache.get(key).copied()
    }

    fn put(&mut self, key: String, value: bool) {
        self.cache.insert(key, value);
    }

    fn invalidate(&mut self, key: &str) {
        self.cache.remove(key);
    }

    fn clear(&mut self) {
        self.cache.clear();
    }
}

// Helper function to create cache key
fn cache_key(user_id: &str, resource: &str, action: &Action) -> String {
    format!("{}:{}:{:?}", user_id, resource, action)
}

// Benchmark setup helpers
fn setup_simple_rbac() -> RbacSystem {
    let mut rbac = RbacSystem::new();

    // Create roles
    let admin_role = Role::new("admin")
        .with_permission(Permission::new("users", Action::Read))
        .with_permission(Permission::new("users", Action::Create))
        .with_permission(Permission::new("users", Action::Update))
        .with_permission(Permission::new("users", Action::Delete));

    let user_role = Role::new("user")
        .with_permission(Permission::new("users", Action::Read));

    rbac.add_role(admin_role);
    rbac.add_role(user_role);

    // Create user
    let user = User::new("user123").with_role("user");
    rbac.add_user(user);

    rbac
}

fn setup_hierarchical_rbac() -> RbacSystem {
    let mut rbac = RbacSystem::new();

    // Create role hierarchy: admin -> manager -> user
    let user_role = Role::new("user")
        .with_permission(Permission::new("documents", Action::Read));

    let manager_role = Role::new("manager")
        .with_parent("user")
        .with_permission(Permission::new("documents", Action::Update));

    let admin_role = Role::new("admin")
        .with_parent("manager")
        .with_permission(Permission::new("documents", Action::Delete));

    rbac.add_role(user_role);
    rbac.add_role(manager_role);
    rbac.add_role(admin_role);

    // Create user with admin role
    let user = User::new("admin123").with_role("admin");
    rbac.add_user(user);

    rbac
}

fn setup_rbac_with_policies(policy_count: usize) -> RbacSystem {
    let mut rbac = RbacSystem::new();

    // Create user
    let user = User::new("user123");
    rbac.add_user(user);

    // Create policies
    for i in 0..policy_count {
        let policy = Policy {
            id: format!("policy_{}", i),
            effect: if i % 2 == 0 { Effect::Allow } else { Effect::Deny },
            resources: vec![format!("resource_{}", i % 10)],
            actions: vec![Action::Read, Action::Update],
            priority: i as i32,
        };
        rbac.add_policy(policy);
    }

    rbac
}

fn setup_abac_system() -> RbacSystem {
    let mut rbac = RbacSystem::new();

    // Create user with attributes
    let user = User::new("user123")
        .with_attribute("department", AttributeValue::String("engineering".to_string()))
        .with_attribute("clearance_level", AttributeValue::Integer(3));
    rbac.add_user(user);

    // Create ABAC rules
    let rule = AbacRule {
        id: "rule1".to_string(),
        effect: Effect::Allow,
        subject_attributes: vec![
            AttributeCondition {
                attribute_name: "department".to_string(),
                operator: Operator::Equals,
                value: AttributeValue::String("engineering".to_string()),
            },
        ],
        resource_attributes: vec![
            AttributeCondition {
                attribute_name: "department".to_string(),
                operator: Operator::Equals,
                value: AttributeValue::String("engineering".to_string()),
            },
        ],
    };
    rbac.add_abac_rule(rule);

    rbac
}

fn setup_scalability_test(user_count: usize, role_count: usize, permission_count: usize) -> RbacSystem {
    let mut rbac = RbacSystem::new();

    // Create roles with permissions
    for i in 0..role_count {
        let mut role = Role::new(&format!("role_{}", i));
        for j in 0..permission_count {
            role = role.with_permission(Permission::new(
                &format!("resource_{}", j),
                Action::Read,
            ));
        }
        rbac.add_role(role);
    }

    // Create users with roles
    for i in 0..user_count {
        let user = User::new(&format!("user_{}", i))
            .with_role(&format!("role_{}", i % role_count));
        rbac.add_user(user);
    }

    rbac
}

// Benchmark functions

fn permission_check_simple(c: &mut Criterion) {
    let rbac = setup_simple_rbac();

    c.bench_function("permission_check_simple", |b| {
        b.iter(|| {
            black_box(rbac.check_permission(
                black_box("user123"),
                black_box("users"),
                black_box(&Action::Read),
            ))
        })
    });
}

fn permission_check_hierarchy(c: &mut Criterion) {
    let rbac = setup_hierarchical_rbac();

    c.bench_function("permission_check_hierarchy", |b| {
        b.iter(|| {
            black_box(rbac.check_permission(
                black_box("admin123"),
                black_box("documents"),
                black_box(&Action::Read),
            ))
        })
    });
}

fn permission_check_with_cache(c: &mut Criterion) {
    let rbac = setup_simple_rbac();
    let mut cache = PermissionCache::new();

    let mut group = c.benchmark_group("permission_check_cache");

    // Benchmark cache miss
    group.bench_function("cache_miss", |b| {
        b.iter(|| {
            let key = cache_key("user123", "users", &Action::Read);
            if cache.get(&key).is_none() {
                let result = rbac.check_permission("user123", "users", &Action::Read);
                black_box(result)
            } else {
                black_box(false)
            }
        })
    });

    // Populate cache
    let key = cache_key("user123", "users", &Action::Read);
    let result = rbac.check_permission("user123", "users", &Action::Read);
    cache.put(key.clone(), result);

    // Benchmark cache hit
    group.bench_function("cache_hit", |b| {
        b.iter(|| {
            let key = cache_key("user123", "users", &Action::Read);
            black_box(cache.get(&key))
        })
    });

    group.finish();
}

fn policy_evaluation_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("policy_evaluation");

    for policy_count in [10, 100, 1000].iter() {
        let rbac = setup_rbac_with_policies(*policy_count);

        group.throughput(Throughput::Elements(*policy_count as u64));
        group.bench_with_input(
            BenchmarkId::from_parameter(policy_count),
            policy_count,
            |b, _| {
                b.iter(|| {
                    black_box(rbac.evaluate_policies(
                        black_box("user123"),
                        black_box("resource_5"),
                        black_box(&Action::Read),
                    ))
                })
            },
        );
    }

    group.finish();
}

fn abac_evaluation_benchmarks(c: &mut Criterion) {
    let rbac = setup_abac_system();
    let context = Context::new()
        .with_attribute("department", AttributeValue::String("engineering".to_string()));

    c.bench_function("abac_rule_evaluation", |b| {
        b.iter(|| {
            black_box(rbac.evaluate_abac(
                black_box("user123"),
                black_box("document"),
                black_box(&Action::Read),
                black_box(&context),
            ))
        })
    });
}

fn cache_operations_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("cache_operations");

    let mut cache = PermissionCache::new();

    // Benchmark cache put
    group.bench_function("cache_put", |b| {
        let mut counter = 0;
        b.iter(|| {
            let key = format!("user_{}:resource:read", counter);
            cache.put(black_box(key), black_box(true));
            counter += 1;
        })
    });

    // Populate cache for other benchmarks
    for i in 0..1000 {
        cache.put(format!("user_{}:resource:read", i), true);
    }

    // Benchmark cache get (hit)
    group.bench_function("cache_get_hit", |b| {
        b.iter(|| {
            black_box(cache.get(black_box("user_500:resource:read")))
        })
    });

    // Benchmark cache get (miss)
    group.bench_function("cache_get_miss", |b| {
        b.iter(|| {
            black_box(cache.get(black_box("nonexistent_key")))
        })
    });

    // Benchmark cache invalidation
    group.bench_function("cache_invalidate", |b| {
        b.iter(|| {
            cache.invalidate(black_box("user_500:resource:read"));
        })
    });

    // Benchmark cache clear
    group.bench_function("cache_clear", |b| {
        b.iter(|| {
            cache.clear();
        })
    });

    group.finish();
}

fn scalability_benchmarks(c: &mut Criterion) {
    let mut group = c.benchmark_group("scalability");
    group.sample_size(50); // Reduce sample size for slower benchmarks
    group.measurement_time(Duration::from_secs(10));

    // Benchmark with increasing number of users
    for user_count in [10, 100, 1000].iter() {
        let rbac = setup_scalability_test(*user_count, 10, 10);
        group.bench_with_input(
            BenchmarkId::new("users", user_count),
            user_count,
            |b, _| {
                b.iter(|| {
                    black_box(rbac.check_permission(
                        black_box(&format!("user_{}", user_count / 2)),
                        black_box("resource_5"),
                        black_box(&Action::Read),
                    ))
                })
            },
        );
    }

    // Benchmark with increasing number of roles
    for role_count in [10, 50, 100].iter() {
        let rbac = setup_scalability_test(100, *role_count, 10);
        group.bench_with_input(
            BenchmarkId::new("roles", role_count),
            role_count,
            |b, _| {
                b.iter(|| {
                    black_box(rbac.check_permission(
                        black_box("user_50"),
                        black_box("resource_5"),
                        black_box(&Action::Read),
                    ))
                })
            },
        );
    }

    // Benchmark with increasing number of permissions
    for permission_count in [10, 50, 100].iter() {
        let rbac = setup_scalability_test(100, 10, *permission_count);
        group.bench_with_input(
            BenchmarkId::new("permissions", permission_count),
            permission_count,
            |b, _| {
                b.iter(|| {
                    black_box(rbac.check_permission(
                        black_box("user_50"),
                        black_box("resource_5"),
                        black_box(&Action::Read),
                    ))
                })
            },
        );
    }

    group.finish();
}

fn concurrent_cache_access(c: &mut Criterion) {
    use std::sync::{Arc, Mutex};
    use std::thread;

    let mut group = c.benchmark_group("concurrent_cache");
    group.sample_size(20);

    let cache = Arc::new(Mutex::new(PermissionCache::new()));

    // Populate cache
    {
        let mut cache_lock = cache.lock().unwrap();
        for i in 0..100 {
            cache_lock.put(format!("user_{}:resource:read", i), true);
        }
    }

    group.bench_function("concurrent_reads", |b| {
        b.iter(|| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let cache_clone = Arc::clone(&cache);
                    thread::spawn(move || {
                        let cache_lock = cache_clone.lock().unwrap();
                        for i in 0..25 {
                            black_box(cache_lock.get(&format!("user_{}:resource:read", i)));
                        }
                    })
                })
                .collect();

            for handle in handles {
                handle.join().unwrap();
            }
        })
    });

    group.finish();
}

fn complex_policy_conditions(c: &mut Criterion) {
    let mut rbac = RbacSystem::new();

    // Create user with multiple attributes
    let user = User::new("user123")
        .with_attribute("department", AttributeValue::String("engineering".to_string()))
        .with_attribute("clearance_level", AttributeValue::Integer(5))
        .with_attribute("is_manager", AttributeValue::Boolean(true));
    rbac.add_user(user);

    // Create complex ABAC rule with multiple conditions
    let rule = AbacRule {
        id: "complex_rule".to_string(),
        effect: Effect::Allow,
        subject_attributes: vec![
            AttributeCondition {
                attribute_name: "department".to_string(),
                operator: Operator::Equals,
                value: AttributeValue::String("engineering".to_string()),
            },
            AttributeCondition {
                attribute_name: "clearance_level".to_string(),
                operator: Operator::GreaterThan,
                value: AttributeValue::Integer(3),
            },
            AttributeCondition {
                attribute_name: "is_manager".to_string(),
                operator: Operator::Equals,
                value: AttributeValue::Boolean(true),
            },
        ],
        resource_attributes: vec![
            AttributeCondition {
                attribute_name: "classification".to_string(),
                operator: Operator::LessThan,
                value: AttributeValue::Integer(5),
            },
        ],
    };
    rbac.add_abac_rule(rule);

    let context = Context::new()
        .with_attribute("classification", AttributeValue::Integer(3));

    c.bench_function("complex_abac_conditions", |b| {
        b.iter(|| {
            black_box(rbac.evaluate_abac(
                black_box("user123"),
                black_box("classified_document"),
                black_box(&Action::Read),
                black_box(&context),
            ))
        })
    });
}

criterion_group!(
    benches,
    permission_check_simple,
    permission_check_hierarchy,
    permission_check_with_cache,
    policy_evaluation_benchmarks,
    abac_evaluation_benchmarks,
    cache_operations_benchmarks,
    scalability_benchmarks,
    concurrent_cache_access,
    complex_policy_conditions,
);

criterion_main!(benches);