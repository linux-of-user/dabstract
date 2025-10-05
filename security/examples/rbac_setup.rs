//! RBAC (Role-Based Access Control) Setup Example
//!
//! This example demonstrates how to configure and use the RBAC system in the security module.
//! It covers:
//! - Creating roles with permissions
//! - Building role hierarchies
//! - Assigning roles to users
//! - Checking permissions
//! - Using ABAC (Attribute-Based Access Control)
//! - Policy-based access control

use dabstract_security::{
    rbac::{
        Role, Permission, Action, User, Context, AttributeValue, Policy, Effect, Principal,
        ResourcePattern, Condition, RbacSystem, AccessControl, AbacEngine, AbacRule,
        PolicyEngine, PermissionScope,
    },
    config::{RbacConfig, PolicyEngine as PolicyEngineType, PolicyStorage},
    error::Result,
};
use std::collections::{HashMap, HashSet};
use chrono::Utc;

#[tokio::main]
async fn main() -> Result<()> {
    println!("=== RBAC Setup Example ===\n");

    // Step 1: Create RBAC configuration
    println!("1. Creating RBAC configuration...");
    let config = RbacConfig {
        enabled: true,
        policy_engine: PolicyEngineType::Native,
        policy_storage: PolicyStorage::Memory,
        policy_path: None,
        cache_enabled: true,
        cache_ttl_seconds: 300,
        enable_abac: true,
        enable_dynamic_permissions: true,
    };

    // Step 2: Initialize RBAC system
    println!("2. Initializing RBAC system...");
    let rbac = RbacSystem::new(config);

    // Step 3: Define permissions
    println!("\n3. Defining permissions...");
    
    // Create granular permissions for different resources
    let read_users = Permission::new("users".to_string(), Action::Read)
        .with_scope(PermissionScope::Global);
    
    let write_users = Permission::new("users".to_string(), Action::Update)
        .with_scope(PermissionScope::Global);
    
    let delete_users = Permission::new("users".to_string(), Action::Delete)
        .with_scope(PermissionScope::Global);
    
    let read_orders = Permission::new("orders".to_string(), Action::Read)
        .with_scope(PermissionScope::Global);
    
    let write_orders = Permission::new("orders".to_string(), Action::Create)
        .with_scope(PermissionScope::Global);
    
    let admin_all = Permission::admin_all();

    println!("   ✓ Created permissions for users and orders");

    // Step 4: Create roles with permissions
    println!("\n4. Creating roles...");
    
    // Admin role - full access
    let admin_role = Role::new("admin".to_string())
        .with_permission(admin_all.clone())
        .with_description("Administrator with full system access");
    
    // Manager role - can read and write
    let manager_role = Role::new("manager".to_string())
        .with_permission(read_users.clone())
        .with_permission(write_users.clone())
        .with_permission(read_orders.clone())
        .with_permission(write_orders.clone())
        .with_description("Manager with read/write access");
    
    // User role - read-only access
    let user_role = Role::new("user".to_string())
        .with_permission(read_users.clone())
        .with_permission(read_orders.clone())
        .with_description("Standard user with read-only access");
    
    // Guest role - minimal access
    let guest_role = Role::new("guest".to_string())
        .with_permission(read_orders.clone())
        .with_description("Guest with minimal access");

    // Add roles to RBAC system
    rbac.add_role(admin_role)?;
    rbac.add_role(manager_role)?;
    rbac.add_role(user_role)?;
    rbac.add_role(guest_role)?;

    println!("   ✓ Created roles: admin, manager, user, guest");

    // Step 5: Create role hierarchy
    println!("\n5. Setting up role hierarchy...");
    
    // Create a supervisor role that inherits from manager
    let supervisor_role = Role::new("supervisor".to_string())
        .with_parent("manager".to_string())
        .with_permission(delete_users.clone())
        .with_description("Supervisor inherits manager permissions plus delete");
    
    rbac.add_role(supervisor_role)?;
    
    println!("   ✓ Created hierarchy: supervisor -> manager -> user");
    println!("   ✓ Supervisor inherits all manager permissions");

    // Step 6: Create users and assign roles
    println!("\n6. Creating users and assigning roles...");
    
    let mut admin_user = User {
        id: "user001".to_string(),
        username: "alice".to_string(),
        roles: HashSet::new(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    admin_user.roles.insert("admin".to_string());
    admin_user.attributes.insert(
        "department".to_string(),
        AttributeValue::String("engineering".to_string()),
    );
    admin_user.attributes.insert(
        "clearance_level".to_string(),
        AttributeValue::Integer(5),
    );

    let mut manager_user = User {
        id: "user002".to_string(),
        username: "bob".to_string(),
        roles: HashSet::new(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    manager_user.roles.insert("manager".to_string());
    manager_user.attributes.insert(
        "department".to_string(),
        AttributeValue::String("sales".to_string()),
    );
    manager_user.attributes.insert(
        "clearance_level".to_string(),
        AttributeValue::Integer(3),
    );

    let mut regular_user = User {
        id: "user003".to_string(),
        username: "charlie".to_string(),
        roles: HashSet::new(),
        direct_permissions: HashSet::new(),
        attributes: HashMap::new(),
        groups: HashSet::new(),
        metadata: HashMap::new(),
    };
    regular_user.roles.insert("user".to_string());
    regular_user.attributes.insert(
        "department".to_string(),
        AttributeValue::String("engineering".to_string()),
    );
    regular_user.attributes.insert(
        "clearance_level".to_string(),
        AttributeValue::Integer(2),
    );

    println!("   ✓ Created users: alice (admin), bob (manager), charlie (user)");

    // Step 7: Check permissions
    println!("\n7. Checking permissions...");
    
    let context = Context {
        timestamp: Utc::now(),
        ip_address: Some("192.168.1.100".parse().unwrap()),
        user_agent: Some("Example/1.0".to_string()),
        resource_attributes: HashMap::new(),
        environment_attributes: HashMap::new(),
        custom: HashMap::new(),
    };

    // Check admin permissions
    let admin_can_delete = rbac.check_permission(
        &admin_user,
        "users",
        Action::Delete,
        &context,
    ).await?;
    println!("   ✓ Admin can delete users: {}", admin_can_delete);

    // Check manager permissions
    let manager_can_write = rbac.check_permission(
        &manager_user,
        "users",
        Action::Update,
        &context,
    ).await?;
    println!("   ✓ Manager can update users: {}", manager_can_write);

    let manager_can_delete = rbac.check_permission(
        &manager_user,
        "users",
        Action::Delete,
        &context,
    ).await?;
    println!("   ✓ Manager can delete users: {}", manager_can_delete);

    // Check regular user permissions
    let user_can_read = rbac.check_permission(
        &regular_user,
        "users",
        Action::Read,
        &context,
    ).await?;
    println!("   ✓ User can read users: {}", user_can_read);

    let user_can_write = rbac.check_permission(
        &regular_user,
        "users",
        Action::Update,
        &context,
    ).await?;
    println!("   ✓ User can update users: {}", user_can_write);

    // Step 8: Demonstrate ABAC (Attribute-Based Access Control)
    println!("\n8. Demonstrating ABAC...");
    
    // Create ABAC engine
    let mut abac_engine = AbacEngine::new(Box::new(DefaultAttributeProvider));
    
    // Rule: Allow access if user and resource are in the same department
    let department_rule = AbacRule {
        id: "dept_rule_001".to_string(),
        name: "Department Access Rule".to_string(),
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
        environment_attributes: vec![],
        action: Some(Action::Read),
    };
    
    abac_engine.add_rule(department_rule);
    
    // Rule: Allow access if clearance level is sufficient
    let clearance_rule = AbacRule {
        id: "clearance_rule_001".to_string(),
        name: "Clearance Level Rule".to_string(),
        effect: Effect::Allow,
        subject_attributes: vec![
            AttributeCondition {
                attribute_name: "clearance_level".to_string(),
                operator: Operator::GreaterThanOrEqual,
                value: AttributeValue::Integer(3),
            },
        ],
        resource_attributes: vec![],
        environment_attributes: vec![],
        action: Some(Action::Update),
    };
    
    abac_engine.add_rule(clearance_rule);
    
    // Test ABAC rules
    let mut abac_context = context.clone();
    abac_context.resource_attributes.insert(
        "department".to_string(),
        AttributeValue::String("engineering".to_string()),
    );
    
    let alice_abac_allowed = abac_engine.evaluate(
        &admin_user,
        "sensitive_data",
        &Action::Read,
        &abac_context,
    ).await?;
    println!("   ✓ Alice (engineering, clearance 5) can access engineering data: {}", alice_abac_allowed);
    
    let bob_abac_allowed = abac_engine.evaluate(
        &manager_user,
        "sensitive_data",
        &Action::Read,
        &abac_context,
    ).await?;
    println!("   ✓ Bob (sales, clearance 3) can access engineering data: {}", bob_abac_allowed);
    
    let charlie_abac_allowed = abac_engine.evaluate(
        &regular_user,
        "sensitive_data",
        &Action::Read,
        &abac_context,
    ).await?;
    println!("   ✓ Charlie (engineering, clearance 2) can access engineering data: {}", charlie_abac_allowed);

    // Step 9: Demonstrate policy-based access control
    println!("\n9. Demonstrating policy-based access control...");
    
    let mut policy_engine = PolicyEngine::new();
    
    // Policy: Deny access outside business hours
    let business_hours_policy = Policy {
        id: "policy_001".to_string(),
        name: "Business Hours Policy".to_string(),
        description: Some("Deny access outside 9 AM - 5 PM".to_string()),
        effect: Effect::Deny,
        principals: vec![Principal::Authenticated],
        resources: vec![ResourcePattern {
            pattern: "sensitive_*".to_string(),
            regex: None,
        }],
        actions: vec![Action::Update, Action::Delete],
        conditions: Some(vec![
            Condition::Or(vec![
                Condition::NumericLessThan {
                    key: "hour".to_string(),
                    value: 9.0,
                },
                Condition::NumericGreaterThan {
                    key: "hour".to_string(),
                    value: 17.0,
                },
            ]),
        ]),
        priority: 100,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    
    policy_engine.add_policy(business_hours_policy)?;
    
    // Policy: Allow admins to access everything
    let admin_policy = Policy {
        id: "policy_002".to_string(),
        name: "Admin Full Access".to_string(),
        description: Some("Admins have full access".to_string()),
        effect: Effect::Allow,
        principals: vec![Principal::Role("admin".to_string())],
        resources: vec![ResourcePattern {
            pattern: "*".to_string(),
            regex: None,
        }],
        actions: vec![
            Action::Create,
            Action::Read,
            Action::Update,
            Action::Delete,
            Action::Admin,
        ],
        conditions: None,
        priority: 50,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    
    policy_engine.add_policy(admin_policy)?;
    
    // Policy: Require MFA for sensitive operations
    let mfa_policy = Policy {
        id: "policy_003".to_string(),
        name: "MFA Required for Sensitive Operations".to_string(),
        description: Some("Require MFA for delete operations".to_string()),
        effect: Effect::Deny,
        principals: vec![Principal::Authenticated],
        resources: vec![ResourcePattern {
            pattern: "*".to_string(),
            regex: None,
        }],
        actions: vec![Action::Delete],
        conditions: Some(vec![
            Condition::Bool {
                key: "mfa_verified".to_string(),
                value: false,
            },
        ]),
        priority: 90,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    
    policy_engine.add_policy(mfa_policy)?;
    
    println!("   ✓ Created policies: business hours, admin access, MFA requirement");
    
    // Evaluate policies
    let mut policy_context = context.clone();
    policy_context.environment_attributes.insert(
        "hour".to_string(),
        AttributeValue::Integer(14), // 2 PM
    );
    policy_context.custom.insert(
        "mfa_verified".to_string(),
        AttributeValue::Boolean(true),
    );
    
    let admin_effect = policy_engine.evaluate(
        &admin_user,
        "sensitive_data",
        &Action::Delete,
        &policy_context,
    ).await?;
    println!("   ✓ Admin delete during business hours with MFA: {:?}", admin_effect);
    
    // Test without MFA
    policy_context.custom.insert(
        "mfa_verified".to_string(),
        AttributeValue::Boolean(false),
    );
    
    let manager_effect = policy_engine.evaluate(
        &manager_user,
        "sensitive_data",
        &Action::Delete,
        &policy_context,
    ).await?;
    println!("   ✓ Manager delete without MFA: {:?}", manager_effect);
    
    // Test outside business hours
    policy_context.environment_attributes.insert(
        "hour".to_string(),
        AttributeValue::Integer(20), // 8 PM
    );
    policy_context.custom.insert(
        "mfa_verified".to_string(),
        AttributeValue::Boolean(true),
    );
    
    let after_hours_effect = policy_engine.evaluate(
        &manager_user,
        "sensitive_data",
        &Action::Update,
        &policy_context,
    ).await?;
    println!("   ✓ Manager update after hours: {:?}", after_hours_effect);

    // Step 10: Grant and revoke roles dynamically
    println!("\n10. Dynamic role management...");
    
    // Grant supervisor role to Bob
    rbac.grant_role("user002", "supervisor").await?;
    println!("   ✓ Granted 'supervisor' role to Bob");
    
    // Update Bob's user object
    manager_user.roles.insert("supervisor".to_string());
    
    // Check if Bob now has delete permission (inherited from supervisor)
    let bob_can_delete = rbac.check_permission(
        &manager_user,
        "users",
        Action::Delete,
        &context,
    ).await?;
    println!("   ✓ Bob can now delete users: {}", bob_can_delete);
    
    // Revoke supervisor role
    rbac.revoke_role("user002", "supervisor").await?;
    println!("   ✓ Revoked 'supervisor' role from Bob");

    // Step 11: Direct permission assignment
    println!("\n11. Direct permission assignment...");
    
    // Grant Charlie a direct permission (bypassing roles)
    let special_permission = Permission::new("reports".to_string(), Action::Execute)
        .with_scope(PermissionScope::Global);
    
    rbac.grant_permission("user", &special_permission).await?;
    regular_user.direct_permissions.insert(special_permission.clone());
    
    println!("   ✓ Granted Charlie direct permission to execute reports");
    
    let charlie_can_execute = rbac.check_permission(
        &regular_user,
        "reports",
        Action::Execute,
        &context,
    ).await?;
    println!("   ✓ Charlie can execute reports: {}", charlie_can_execute);

    // Summary
    println!("\n=== Summary ===");
    println!("✓ Created 5 roles with hierarchical inheritance");
    println!("✓ Defined granular permissions for different resources");
    println!("✓ Assigned roles to 3 users with different access levels");
    println!("✓ Demonstrated RBAC permission checks");
    println!("✓ Implemented ABAC rules based on user attributes");
    println!("✓ Created policies for business rules (hours, MFA, admin access)");
    println!("✓ Showed dynamic role and permission management");
    println!("\nRBAC system is fully configured and operational!");

    Ok(())
}

// Helper types for the example (these would normally be in the security module)

use dabstract_security::rbac::{AttributeCondition, Operator};

struct DefaultAttributeProvider;

impl dabstract_security::rbac::AttributeProvider for DefaultAttributeProvider {
    fn get_user_attributes(&self, _user_id: &str) -> dabstract_security::error::AuthorizationResult<HashMap<String, AttributeValue>> {
        Ok(HashMap::new())
    }
    
    fn get_resource_attributes(&self, _resource: &str) -> dabstract_security::error::AuthorizationResult<HashMap<String, AttributeValue>> {
        Ok(HashMap::new())
    }
    
    fn get_environment_attributes(&self, _context: &Context) -> HashMap<String, AttributeValue> {
        HashMap::new()
    }
}