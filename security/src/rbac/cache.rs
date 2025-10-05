//! Permission caching for high-performance authorization.
//!
//! This module provides caching mechanisms to improve the performance of permission checks
//! by storing the results of expensive authorization evaluations. The cache supports:
//!
//! - Time-based expiration (TTL)
//! - Size-based eviction (LRU)
//! - Intelligent invalidation strategies (user-level, resource-level, global)
//! - Cache statistics and monitoring
//! - Negative caching (caching denial decisions)
//! - Cache warming for frequently accessed permissions
//!
//! # Examples
//!
//! ```rust,no_run
//! use std::time::Duration;
//! use dabstract_security::rbac::cache::{PermissionCache, CacheKey, CacheValue};
//! use dabstract_security::rbac::Action;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create a cache with 5-minute TTL and max 10,000 entries
//! let cache = PermissionCache::new(Duration::from_secs(300), 10_000);
//!
//! // Create a cache key
//! let key = CacheKey::new(
//!     "user123".to_string(),
//!     "documents".to_string(),
//!     Action::Read,
//!     0, // context hash
//! );
//!
//! // Store a permission check result
//! cache.put(key.clone(), CacheValue::Allowed).await;
//!
//! // Retrieve the cached result
//! if let Some(value) = cache.get(&key).await {
//!     println!("Permission cached: {:?}", value);
//! }
//!
//! // Get cache statistics
//! let stats = cache.stats();
//! println!("Cache hit rate: {:.2}%", stats.hit_rate());
//! # Ok(())
//! # }
//! ```

use crate::error::{AuthorizationResult, SecurityError};
use crate::rbac::{AccessControl, Action, Context, Permission, Policy, User};
use async_trait::async_trait;
use moka::future::Cache;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

/// Cache key for permission checks.
///
/// This structure uniquely identifies a permission check by combining the user,
/// resource, action, and a hash of the context. The context hash allows for
/// context-sensitive caching while keeping the key size manageable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// User identifier
    pub user_id: String,
    /// Resource identifier
    pub resource: String,
    /// Action being performed
    pub action: Action,
    /// Hash of the context for context-sensitive caching
    pub context_hash: u64,
}

impl CacheKey {
    /// Create a new cache key.
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    /// * `resource` - Resource identifier
    /// * `action` - Action being performed
    /// * `context_hash` - Hash of the context
    pub fn new(user_id: String, resource: String, action: Action, context_hash: u64) -> Self {
        Self {
            user_id,
            resource,
            action,
            context_hash,
        }
    }

    /// Create a cache key from permission check parameters.
    ///
    /// This method automatically computes the context hash.
    pub fn from_check(user: &User, resource: &str, action: Action, context: &Context) -> Self {
        let context_hash = Self::hash_context(context);
        Self {
            user_id: user.id.clone(),
            resource: resource.to_string(),
            action,
            context_hash,
        }
    }

    /// Compute a hash of the context for caching purposes.
    ///
    /// This creates a stable hash of the context that can be used as part of the cache key.
    fn hash_context(context: &Context) -> u64 {
        let mut hasher = DefaultHasher::new();
        
        // Hash timestamp (rounded to nearest minute for stability)
        let timestamp_minutes = context.timestamp.timestamp() / 60;
        timestamp_minutes.hash(&mut hasher);
        
        // Hash IP address if present
        if let Some(ip) = &context.ip_address {
            ip.hash(&mut hasher);
        }
        
        // Hash resource attributes (sorted for stability)
        let mut sorted_attrs: Vec<_> = context.resource_attributes.iter().collect();
        sorted_attrs.sort_by_key(|(k, _)| *k);
        for (key, value) in sorted_attrs {
            key.hash(&mut hasher);
            // Hash the debug representation of the value
            format!("{:?}", value).hash(&mut hasher);
        }
        
        hasher.finish()
    }
}

/// Cached permission check result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheValue {
    /// Permission is granted
    Allowed,
    /// Permission is denied
    Denied,
}

impl From<bool> for CacheValue {
    fn from(allowed: bool) -> Self {
        if allowed {
            CacheValue::Allowed
        } else {
            CacheValue::Denied
        }
    }
}

impl From<CacheValue> for bool {
    fn from(value: CacheValue) -> Self {
        matches!(value, CacheValue::Allowed)
    }
}

/// Cache statistics for monitoring and optimization.
#[derive(Debug, Clone, Default)]
pub struct CacheStats {
    /// Number of cache hits
    pub hits: u64,
    /// Number of cache misses
    pub misses: u64,
    /// Number of cache evictions
    pub evictions: u64,
    /// Current cache size
    pub size: u64,
}

impl CacheStats {
    /// Create new empty statistics.
    pub fn new() -> Self {
        Self::default()
    }

    /// Calculate the cache hit rate as a percentage.
    ///
    /// Returns 0.0 if there have been no cache accesses.
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            (self.hits as f64 / total as f64) * 100.0
        }
    }

    /// Reset all statistics to zero.
    pub fn reset(&mut self) {
        self.hits = 0;
        self.misses = 0;
        self.evictions = 0;
        self.size = 0;
    }

    /// Record a cache hit.
    fn record_hit(&mut self) {
        self.hits += 1;
    }

    /// Record a cache miss.
    fn record_miss(&mut self) {
        self.misses += 1;
    }

    /// Record a cache eviction.
    fn record_eviction(&mut self) {
        self.evictions += 1;
    }

    /// Update the cache size.
    fn update_size(&mut self, size: u64) {
        self.size = size;
    }
}

/// High-performance permission cache using Moka.
///
/// This cache stores the results of permission checks to avoid expensive
/// re-evaluation of policies and rules. It supports:
///
/// - Automatic TTL-based expiration
/// - Size-based LRU eviction
/// - Granular invalidation (by user, resource, or globally)
/// - Statistics tracking
/// - Negative caching (caching denials)
pub struct PermissionCache {
    /// Underlying Moka cache
    cache: Cache<CacheKey, CacheValue>,
    /// Time-to-live for cache entries
    ttl: Duration,
    /// Maximum cache size
    max_size: u64,
    /// Cache statistics
    stats: Arc<RwLock<CacheStats>>,
}

impl PermissionCache {
    /// Create a new permission cache.
    ///
    /// # Arguments
    ///
    /// * `ttl` - Time-to-live for cache entries
    /// * `max_size` - Maximum number of entries in the cache
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::time::Duration;
    /// use dabstract_security::rbac::cache::PermissionCache;
    ///
    /// // Create a cache with 5-minute TTL and max 10,000 entries
    /// let cache = PermissionCache::new(Duration::from_secs(300), 10_000);
    /// ```
    pub fn new(ttl: Duration, max_size: u64) -> Self {
        let cache = Cache::builder()
            .max_capacity(max_size)
            .time_to_live(ttl)
            .build();

        Self {
            cache,
            ttl,
            max_size,
            stats: Arc::new(RwLock::new(CacheStats::new())),
        }
    }

    /// Get a cached permission check result.
    ///
    /// Returns `Some(value)` if the key is in the cache, `None` otherwise.
    /// Updates cache statistics.
    pub async fn get(&self, key: &CacheKey) -> Option<CacheValue> {
        let value = self.cache.get(key).await;
        
        let mut stats = self.stats.write().await;
        if value.is_some() {
            stats.record_hit();
        } else {
            stats.record_miss();
        }
        stats.update_size(self.cache.entry_count());
        
        value
    }

    /// Store a permission check result in the cache.
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key
    /// * `value` - Permission check result
    pub async fn put(&self, key: CacheKey, value: CacheValue) {
        self.cache.insert(key, value).await;
        
        let mut stats = self.stats.write().await;
        stats.update_size(self.cache.entry_count());
    }

    /// Invalidate a specific cache entry.
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key to invalidate
    pub async fn invalidate(&self, key: &CacheKey) {
        self.cache.invalidate(key).await;
        
        let mut stats = self.stats.write().await;
        stats.record_eviction();
        stats.update_size(self.cache.entry_count());
    }

    /// Invalidate all cache entries for a specific user.
    ///
    /// This is useful when a user's roles or permissions change.
    ///
    /// # Arguments
    ///
    /// * `user_id` - User identifier
    pub async fn invalidate_user(&self, user_id: &str) {
        // Moka doesn't support prefix-based invalidation, so we need to
        // iterate through all keys and invalidate matching ones
        let keys_to_invalidate: Vec<CacheKey> = self
            .cache
            .iter()
            .filter(|entry| entry.0.user_id == user_id)
            .map(|entry| entry.0.clone())
            .collect();

        let count = keys_to_invalidate.len();
        for key in keys_to_invalidate {
            self.cache.invalidate(&key).await;
        }

        let mut stats = self.stats.write().await;
        stats.evictions += count as u64;
        stats.update_size(self.cache.entry_count());
    }

    /// Invalidate all cache entries for a specific resource.
    ///
    /// This is useful when resource permissions or attributes change.
    ///
    /// # Arguments
    ///
    /// * `resource` - Resource identifier
    pub async fn invalidate_resource(&self, resource: &str) {
        let keys_to_invalidate: Vec<CacheKey> = self
            .cache
            .iter()
            .filter(|entry| entry.0.resource == resource)
            .map(|entry| entry.0.clone())
            .collect();

        let count = keys_to_invalidate.len();
        for key in keys_to_invalidate {
            self.cache.invalidate(&key).await;
        }

        let mut stats = self.stats.write().await;
        stats.evictions += count as u64;
        stats.update_size(self.cache.entry_count());
    }

    /// Clear the entire cache.
    ///
    /// This removes all cached entries and is useful for global policy changes.
    pub async fn clear(&self) {
        let count = self.cache.entry_count();
        self.cache.invalidate_all();
        
        // Wait for invalidation to complete
        self.cache.run_pending_tasks().await;

        let mut stats = self.stats.write().await;
        stats.evictions += count;
        stats.update_size(0);
    }

    /// Get current cache statistics.
    ///
    /// Returns a snapshot of the current cache statistics including hits,
    /// misses, evictions, and size.
    pub fn stats(&self) -> CacheStats {
        // Use try_read to avoid blocking, fall back to default if locked
        self.stats.try_read().map(|s| s.clone()).unwrap_or_default()
    }

    /// Get the cache's time-to-live setting.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Get the cache's maximum size setting.
    pub fn max_size(&self) -> u64 {
        self.max_size
    }

    /// Get the current number of entries in the cache.
    pub async fn entry_count(&self) -> u64 {
        self.cache.entry_count()
    }

    /// Warm the cache with common permission checks.
    ///
    /// This method pre-populates the cache with frequently accessed permissions
    /// to improve initial performance.
    ///
    /// # Arguments
    ///
    /// * `access_control` - The underlying access control implementation
    /// * `warmup_checks` - List of (user_id, resource, action) tuples to warm up
    pub async fn warm<AC: AccessControl + ?Sized>(
        &self,
        access_control: &AC,
        warmup_checks: Vec<(String, String, Action)>,
    ) -> AuthorizationResult<usize> {
        let mut warmed = 0;
        let context = Context::default();

        for (user_id, resource, action) in warmup_checks {
            // Create a minimal user for the check
            let user = User {
                id: user_id.clone(),
                username: user_id.clone(),
                roles: Default::default(),
                direct_permissions: Default::default(),
                attributes: Default::default(),
                groups: Default::default(),
                metadata: Default::default(),
            };

            // Perform the permission check
            match access_control.check_permission(&user, &resource, action, &context).await {
                Ok(allowed) => {
                    let key = CacheKey::from_check(&user, &resource, action, &context);
                    self.put(key, allowed.into()).await;
                    warmed += 1;
                }
                Err(_) => {
                    // Skip errors during warming
                    continue;
                }
            }
        }

        Ok(warmed)
    }
}

/// Wrapper that adds caching to any `AccessControl` implementation.
///
/// This wrapper intercepts permission checks and caches the results,
/// significantly improving performance for repeated checks. It automatically
/// invalidates cache entries when roles or permissions are modified.
///
/// # Examples
///
/// ```rust,no_run
/// use std::time::Duration;
/// use dabstract_security::rbac::cache::{CachedAccessControl, PermissionCache};
/// use dabstract_security::rbac::RbacSystem;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// // Create the underlying access control system
/// let rbac = RbacSystem::new(Default::default());
///
/// // Wrap it with caching
/// let cache = PermissionCache::new(Duration::from_secs(300), 10_000);
/// let cached_rbac = CachedAccessControl::new(Box::new(rbac), cache);
///
/// // Now use cached_rbac for permission checks - they'll be cached automatically
/// # Ok(())
/// # }
/// ```
pub struct CachedAccessControl {
    /// Underlying access control implementation
    inner: Box<dyn AccessControl>,
    /// Permission cache
    cache: PermissionCache,
}

impl CachedAccessControl {
    /// Create a new cached access control wrapper.
    ///
    /// # Arguments
    ///
    /// * `inner` - The underlying access control implementation
    /// * `cache` - The permission cache to use
    pub fn new(inner: Box<dyn AccessControl>, cache: PermissionCache) -> Self {
        Self { inner, cache }
    }

    /// Get a reference to the underlying access control implementation.
    pub fn inner(&self) -> &dyn AccessControl {
        self.inner.as_ref()
    }

    /// Get a reference to the cache.
    pub fn cache(&self) -> &PermissionCache {
        &self.cache
    }

    /// Get cache statistics.
    pub fn stats(&self) -> CacheStats {
        self.cache.stats()
    }
}

#[async_trait]
impl AccessControl for CachedAccessControl {
    async fn check_permission(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<bool> {
        // Create cache key
        let key = CacheKey::from_check(user, resource, action, context);

        // Check cache first
        if let Some(cached_value) = self.cache.get(&key).await {
            return Ok(cached_value.into());
        }

        // Cache miss - delegate to inner implementation
        let result = self.inner.check_permission(user, resource, action, context).await?;

        // Store result in cache
        self.cache.put(key, result.into()).await;

        Ok(result)
    }

    async fn grant_role(&self, user_id: &str, role: &str) -> AuthorizationResult<()> {
        // Invalidate user's cache entries before granting role
        self.cache.invalidate_user(user_id).await;
        
        // Delegate to inner implementation
        self.inner.grant_role(user_id, role).await
    }

    async fn revoke_role(&self, user_id: &str, role: &str) -> AuthorizationResult<()> {
        // Invalidate user's cache entries before revoking role
        self.cache.invalidate_user(user_id).await;
        
        // Delegate to inner implementation
        self.inner.revoke_role(user_id, role).await
    }

    async fn grant_permission(&self, role: &str, permission: Permission) -> AuthorizationResult<()> {
        // Clear entire cache since we don't know which users have this role
        self.cache.clear().await;
        
        // Delegate to inner implementation
        self.inner.grant_permission(role, permission).await
    }

    async fn revoke_permission(&self, role: &str, permission: Permission) -> AuthorizationResult<()> {
        // Clear entire cache since we don't know which users have this role
        self.cache.clear().await;
        
        // Delegate to inner implementation
        self.inner.revoke_permission(role, permission).await
    }

    async fn create_policy(&self, policy: Policy) -> AuthorizationResult<()> {
        // Clear entire cache since policies affect all permission checks
        self.cache.clear().await;
        
        // Delegate to inner implementation
        self.inner.create_policy(policy).await
    }

    async fn delete_policy(&self, policy_id: &str) -> AuthorizationResult<()> {
        // Clear entire cache since policies affect all permission checks
        self.cache.clear().await;
        
        // Delegate to inner implementation
        self.inner.delete_policy(policy_id).await
    }

    async fn evaluate_policies(
        &self,
        user: &User,
        resource: &str,
        action: Action,
        context: &Context,
    ) -> AuthorizationResult<crate::rbac::Effect> {
        // Policy evaluation is typically not cached as it's used for detailed analysis
        // Delegate directly to inner implementation
        self.inner.evaluate_policies(user, resource, action, context).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::{Effect, Principal, ResourcePattern};
    use chrono::Utc;
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;

    /// Mock AccessControl implementation for testing
    struct MockAccessControl {
        check_count: Arc<RwLock<u64>>,
        allow_all: bool,
    }

    impl MockAccessControl {
        fn new(allow_all: bool) -> Self {
            Self {
                check_count: Arc::new(RwLock::new(0)),
                allow_all,
            }
        }

        async fn check_count(&self) -> u64 {
            *self.check_count.read().await
        }
    }

    #[async_trait]
    impl AccessControl for MockAccessControl {
        async fn check_permission(
            &self,
            _user: &User,
            _resource: &str,
            _action: Action,
            _context: &Context,
        ) -> AuthorizationResult<bool> {
            *self.check_count.write().await += 1;
            Ok(self.allow_all)
        }

        async fn grant_role(&self, _user_id: &str, _role: &str) -> AuthorizationResult<()> {
            Ok(())
        }

        async fn revoke_role(&self, _user_id: &str, _role: &str) -> AuthorizationResult<()> {
            Ok(())
        }

        async fn grant_permission(&self, _role: &str, _permission: Permission) -> AuthorizationResult<()> {
            Ok(())
        }

        async fn revoke_permission(&self, _role: &str, _permission: Permission) -> AuthorizationResult<()> {
            Ok(())
        }

        async fn create_policy(&self, _policy: Policy) -> AuthorizationResult<()> {
            Ok(())
        }

        async fn delete_policy(&self, _policy_id: &str) -> AuthorizationResult<()> {
            Ok(())
        }

        async fn evaluate_policies(
            &self,
            _user: &User,
            _resource: &str,
            _action: Action,
            _context: &Context,
        ) -> AuthorizationResult<Effect> {
            Ok(if self.allow_all { Effect::Allow } else { Effect::Deny })
        }
    }

    fn create_test_user(id: &str) -> User {
        User {
            id: id.to_string(),
            username: id.to_string(),
            roles: HashSet::new(),
            direct_permissions: HashSet::new(),
            attributes: HashMap::new(),
            groups: HashSet::new(),
            metadata: HashMap::new(),
        }
    }

    fn create_test_context() -> Context {
        Context {
            timestamp: Utc::now(),
            ip_address: Some("127.0.0.1".parse().unwrap()),
            user_agent: Some("test".to_string()),
            resource_attributes: HashMap::new(),
            environment_attributes: HashMap::new(),
            custom: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn test_cache_key_equality() {
        let key1 = CacheKey::new(
            "user1".to_string(),
            "resource1".to_string(),
            Action::Read,
            12345,
        );
        let key2 = CacheKey::new(
            "user1".to_string(),
            "resource1".to_string(),
            Action::Read,
            12345,
        );
        let key3 = CacheKey::new(
            "user2".to_string(),
            "resource1".to_string(),
            Action::Read,
            12345,
        );

        assert_eq!(key1, key2);
        assert_ne!(key1, key3);
    }

    #[tokio::test]
    async fn test_cache_value_conversion() {
        assert_eq!(CacheValue::from(true), CacheValue::Allowed);
        assert_eq!(CacheValue::from(false), CacheValue::Denied);
        assert_eq!(bool::from(CacheValue::Allowed), true);
        assert_eq!(bool::from(CacheValue::Denied), false);
    }

    #[tokio::test]
    async fn test_cache_stats() {
        let mut stats = CacheStats::new();
        assert_eq!(stats.hit_rate(), 0.0);

        stats.record_hit();
        stats.record_hit();
        stats.record_miss();
        assert_eq!(stats.hits, 2);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.hit_rate(), 66.66666666666666);

        stats.reset();
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.misses, 0);
    }

    #[tokio::test]
    async fn test_permission_cache_basic() {
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        let key = CacheKey::new(
            "user1".to_string(),
            "resource1".to_string(),
            Action::Read,
            0,
        );

        // Cache miss
        assert!(cache.get(&key).await.is_none());

        // Store value
        cache.put(key.clone(), CacheValue::Allowed).await;

        // Cache hit
        assert_eq!(cache.get(&key).await, Some(CacheValue::Allowed));
    }

    #[tokio::test]
    async fn test_cache_invalidation() {
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        let key = CacheKey::new(
            "user1".to_string(),
            "resource1".to_string(),
            Action::Read,
            0,
        );

        cache.put(key.clone(), CacheValue::Allowed).await;
        assert!(cache.get(&key).await.is_some());

        cache.invalidate(&key).await;
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn test_cache_invalidate_user() {
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        
        let key1 = CacheKey::new(
            "user1".to_string(),
            "resource1".to_string(),
            Action::Read,
            0,
        );
        let key2 = CacheKey::new(
            "user1".to_string(),
            "resource2".to_string(),
            Action::Write,
            0,
        );
        let key3 = CacheKey::new(
            "user2".to_string(),
            "resource1".to_string(),
            Action::Read,
            0,
        );

        cache.put(key1.clone(), CacheValue::Allowed).await;
        cache.put(key2.clone(), CacheValue::Denied).await;
        cache.put(key3.clone(), CacheValue::Allowed).await;

        cache.invalidate_user("user1").await;

        assert!(cache.get(&key1).await.is_none());
        assert!(cache.get(&key2).await.is_none());
        assert!(cache.get(&key3).await.is_some());
    }

    #[tokio::test]
    async fn test_cache_invalidate_resource() {
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        
        let key1 = CacheKey::new(
            "user1".to_string(),
            "resource1".to_string(),
            Action::Read,
            0,
        );
        let key2 = CacheKey::new(
            "user2".to_string(),
            "resource1".to_string(),
            Action::Write,
            0,
        );
        let key3 = CacheKey::new(
            "user1".to_string(),
            "resource2".to_string(),
            Action::Read,
            0,
        );

        cache.put(key1.clone(), CacheValue::Allowed).await;
        cache.put(key2.clone(), CacheValue::Denied).await;
        cache.put(key3.clone(), CacheValue::Allowed).await;

        cache.invalidate_resource("resource1").await;

        assert!(cache.get(&key1).await.is_none());
        assert!(cache.get(&key2).await.is_none());
        assert!(cache.get(&key3).await.is_some());
    }

    #[tokio::test]
    async fn test_cache_clear() {
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        
        let key1 = CacheKey::new(
            "user1".to_string(),
            "resource1".to_string(),
            Action::Read,
            0,
        );
        let key2 = CacheKey::new(
            "user2".to_string(),
            "resource2".to_string(),
            Action::Write,
            0,
        );

        cache.put(key1.clone(), CacheValue::Allowed).await;
        cache.put(key2.clone(), CacheValue::Denied).await;

        cache.clear().await;

        assert!(cache.get(&key1).await.is_none());
        assert!(cache.get(&key2).await.is_none());
    }

    #[tokio::test]
    async fn test_cached_access_control() {
        let mock = MockAccessControl::new(true);
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        let cached = CachedAccessControl::new(Box::new(mock), cache);

        let user = create_test_user("user1");
        let context = create_test_context();

        // First check - cache miss
        let result1 = cached.check_permission(&user, "resource1", Action::Read, &context).await;
        assert!(result1.unwrap());
        assert_eq!(cached.inner().check_count().await, 1);

        // Second check - cache hit
        let result2 = cached.check_permission(&user, "resource1", Action::Read, &context).await;
        assert!(result2.unwrap());
        assert_eq!(cached.inner().check_count().await, 1); // Still 1, not incremented

        let stats = cached.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
    }

    #[tokio::test]
    async fn test_cached_access_control_invalidation_on_grant_role() {
        let mock = MockAccessControl::new(true);
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        let cached = CachedAccessControl::new(Box::new(mock), cache);

        let user = create_test_user("user1");
        let context = create_test_context();

        // Cache a permission check
        cached.check_permission(&user, "resource1", Action::Read, &context).await.unwrap();

        // Grant role should invalidate user's cache
        cached.grant_role("user1", "admin").await.unwrap();

        // Next check should be a cache miss
        cached.check_permission(&user, "resource1", Action::Read, &context).await.unwrap();
        assert_eq!(cached.inner().check_count().await, 2);
    }

    #[tokio::test]
    async fn test_negative_caching() {
        let mock = MockAccessControl::new(false); // Deny all
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        let cached = CachedAccessControl::new(Box::new(mock), cache);

        let user = create_test_user("user1");
        let context = create_test_context();

        // First check - cache miss, denied
        let result1 = cached.check_permission(&user, "resource1", Action::Read, &context).await;
        assert!(!result1.unwrap());
        assert_eq!(cached.inner().check_count().await, 1);

        // Second check - cache hit, still denied
        let result2 = cached.check_permission(&user, "resource1", Action::Read, &context).await;
        assert!(!result2.unwrap());
        assert_eq!(cached.inner().check_count().await, 1); // Cached denial
    }

    #[tokio::test]
    async fn test_cache_statistics_tracking() {
        let cache = PermissionCache::new(Duration::from_secs(60), 100);
        let key = CacheKey::new(
            "user1".to_string(),
            "resource1".to_string(),
            Action::Read,
            0,
        );

        // Initial stats
        let stats = cache.stats();
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.misses, 0);

        // Cache miss
        cache.get(&key).await;
        let stats = cache.stats();
        assert_eq!(stats.misses, 1);

        // Store and hit
        cache.put(key.clone(), CacheValue::Allowed).await;
        cache.get(&key).await;
        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
        assert!(stats.hit_rate() > 0.0);
    }

    #[tokio::test]
    async fn test_context_hash_stability() {
        let user = create_test_user("user1");
        let context1 = create_test_context();
        let context2 = create_test_context();

        let key1 = CacheKey::from_check(&user, "resource1", Action::Read, &context1);
        let key2 = CacheKey::from_check(&user, "resource1", Action::Read, &context2);

        // Keys should be equal if contexts are similar (within same minute)
        assert_eq!(key1.context_hash, key2.context_hash);
    }
}