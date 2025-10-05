//! Session management for user authentication.
//!
//! This module provides comprehensive session management functionality including:
//! - Secure session ID generation
//! - Session lifecycle management (creation, refresh, expiration)
//! - Multiple storage backends (in-memory, Redis)
//! - Session security features (IP binding, user agent binding, CSRF tokens)
//! - Automatic cleanup of expired sessions
//!
//! # Examples
//!
//! ```rust,no_run
//! use security::authentication::session::{SessionManager, SessionConfig, InMemorySessionStorage};
//! use std::time::Duration;
//! use std::collections::HashMap;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create session configuration
//! let config = SessionConfig {
//!     ttl: Duration::from_secs(24 * 3600),
//!     idle_timeout: Duration::from_secs(30 * 60),
//!     absolute_timeout: Duration::from_secs(7 * 24 * 3600),
//!     sliding_expiration: true,
//!     single_session_per_user: false,
//! };
//!
//! // Create session manager with in-memory storage
//! let storage = Box::new(InMemorySessionStorage::new());
//! let manager = SessionManager::new(config, storage);
//!
//! // Create a new session
//! let session = manager.create_session("user123", HashMap::new()).await?;
//! println!("Session ID: {}", session.id);
//!
//! // Retrieve session
//! let retrieved = manager.get_session(&session.id).await?;
//!
//! // Refresh session
//! let refreshed = manager.refresh_session(&session.id).await?;
//!
//! // Delete session
//! manager.delete_session(&session.id).await?;
//! # Ok(())
//! # }
//! ```

use crate::error::{AuthenticationError, AuthenticationResult};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::interval;

/// Session configuration.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Session time-to-live (default: 24 hours)
    pub ttl: Duration,
    /// Idle timeout (default: 30 minutes)
    pub idle_timeout: Duration,
    /// Absolute timeout (default: 7 days)
    pub absolute_timeout: Duration,
    /// Extend expiration on activity
    pub sliding_expiration: bool,
    /// Allow only one session per user
    pub single_session_per_user: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(24 * 3600),           // 24 hours
            idle_timeout: Duration::from_secs(30 * 60),    // 30 minutes
            absolute_timeout: Duration::from_secs(7 * 24 * 3600), // 7 days
            sliding_expiration: true,
            single_session_per_user: false,
        }
    }
}

/// User session representation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    /// Unique session identifier
    pub id: String,
    /// User identifier
    pub user_id: String,
    /// Session creation time
    pub created_at: DateTime<Utc>,
    /// Session expiration time
    pub expires_at: DateTime<Utc>,
    /// Last activity timestamp
    pub last_activity: DateTime<Utc>,
    /// Client IP address
    pub ip_address: Option<IpAddr>,
    /// Client user agent
    pub user_agent: Option<String>,
    /// Additional session data
    pub metadata: HashMap<String, String>,
    /// CSRF token for this session
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
}

impl Session {
    /// Check if session is expired.
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }

    /// Check if session is idle.
    pub fn is_idle(&self, idle_timeout: Duration) -> bool {
        let idle_duration = Utc::now() - self.last_activity;
        idle_duration.num_seconds() > idle_timeout.as_secs() as i64
    }

    /// Refresh session expiration.
    pub fn refresh(&mut self, ttl: Duration) {
        self.last_activity = Utc::now();
        self.expires_at = Utc::now() + ChronoDuration::seconds(ttl.as_secs() as i64);
    }

    /// Check if session has exceeded absolute timeout.
    pub fn is_absolute_timeout_exceeded(&self, absolute_timeout: Duration) -> bool {
        let session_age = Utc::now() - self.created_at;
        session_age.num_seconds() > absolute_timeout.as_secs() as i64
    }
}

/// Trait for persistent session storage.
#[async_trait]
pub trait SessionStorage: Send + Sync {
    /// Store session.
    async fn store_session(&self, session: &Session) -> AuthenticationResult<()>;

    /// Load session by ID.
    async fn load_session(&self, session_id: &str) -> AuthenticationResult<Option<Session>>;

    /// Delete session by ID.
    async fn delete_session(&self, session_id: &str) -> AuthenticationResult<()>;

    /// Delete all sessions for a user.
    async fn delete_user_sessions(&self, user_id: &str) -> AuthenticationResult<()>;

    /// List all sessions for a user.
    async fn list_user_sessions(&self, user_id: &str) -> AuthenticationResult<Vec<Session>>;
}

/// In-memory session storage implementation.
///
/// Suitable for single-instance deployments. Sessions are lost on restart.
pub struct InMemorySessionStorage {
    sessions: Arc<DashMap<String, Session>>,
    user_sessions: Arc<DashMap<String, Vec<String>>>,
}

impl InMemorySessionStorage {
    /// Create a new in-memory session storage.
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            user_sessions: Arc::new(DashMap::new()),
        }
    }
}

impl Default for InMemorySessionStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SessionStorage for InMemorySessionStorage {
    async fn store_session(&self, session: &Session) -> AuthenticationResult<()> {
        // Store session
        self.sessions.insert(session.id.clone(), session.clone());

        // Track user sessions
        self.user_sessions
            .entry(session.user_id.clone())
            .or_insert_with(Vec::new)
            .push(session.id.clone());

        Ok(())
    }

    async fn load_session(&self, session_id: &str) -> AuthenticationResult<Option<Session>> {
        Ok(self.sessions.get(session_id).map(|s| s.clone()))
    }

    async fn delete_session(&self, session_id: &str) -> AuthenticationResult<()> {
        if let Some((_, session)) = self.sessions.remove(session_id) {
            // Remove from user sessions tracking
            if let Some(mut user_sessions) = self.user_sessions.get_mut(&session.user_id) {
                user_sessions.retain(|id| id != session_id);
            }
        }
        Ok(())
    }

    async fn delete_user_sessions(&self, user_id: &str) -> AuthenticationResult<()> {
        if let Some((_, session_ids)) = self.user_sessions.remove(user_id) {
            for session_id in session_ids {
                self.sessions.remove(&session_id);
            }
        }
        Ok(())
    }

    async fn list_user_sessions(&self, user_id: &str) -> AuthenticationResult<Vec<Session>> {
        let session_ids = self
            .user_sessions
            .get(user_id)
            .map(|ids| ids.clone())
            .unwrap_or_default();

        let sessions = session_ids
            .iter()
            .filter_map(|id| self.sessions.get(id).map(|s| s.clone()))
            .collect();

        Ok(sessions)
    }
}

/// Redis-backed session storage (scaffold).
///
/// Suitable for distributed deployments. Sessions persist across restarts.
/// Full implementation requires Redis client integration.
pub struct RedisSessionStorage {
    // TODO: Add Redis client when redis crate is integrated
    // client: redis::Client,
    prefix: String,
}

impl RedisSessionStorage {
    /// Create a new Redis session storage.
    ///
    /// # Arguments
    ///
    /// * `redis_url` - Redis connection URL
    /// * `prefix` - Key prefix for session storage
    ///
    /// # Note
    ///
    /// This is a scaffold implementation. Full Redis integration pending.
    pub fn new(_redis_url: &str, prefix: String) -> AuthenticationResult<Self> {
        // TODO: Initialize Redis client
        // let client = redis::Client::open(redis_url)
        //     .map_err(|e| AuthenticationError::SessionError(e.to_string()))?;

        Ok(Self { prefix })
    }

    fn _session_key(&self, session_id: &str) -> String {
        format!("{}:session:{}", self.prefix, session_id)
    }

    fn _user_sessions_key(&self, user_id: &str) -> String {
        format!("{}:user:{}:sessions", self.prefix, user_id)
    }
}

#[async_trait]
impl SessionStorage for RedisSessionStorage {
    async fn store_session(&self, _session: &Session) -> AuthenticationResult<()> {
        // TODO: Implement Redis storage
        // - Serialize session to JSON
        // - Store in Redis with TTL
        // - Add session ID to user's session set
        Err(AuthenticationError::SessionNotFound(
            "Redis storage not yet implemented".to_string(),
        ))
    }

    async fn load_session(&self, _session_id: &str) -> AuthenticationResult<Option<Session>> {
        // TODO: Implement Redis retrieval
        // - Get session from Redis
        // - Deserialize from JSON
        // - Return None if not found
        Err(AuthenticationError::SessionNotFound(
            "Redis storage not yet implemented".to_string(),
        ))
    }

    async fn delete_session(&self, _session_id: &str) -> AuthenticationResult<()> {
        // TODO: Implement Redis deletion
        // - Delete session key
        // - Remove from user's session set
        Err(AuthenticationError::SessionNotFound(
            "Redis storage not yet implemented".to_string(),
        ))
    }

    async fn delete_user_sessions(&self, _user_id: &str) -> AuthenticationResult<()> {
        // TODO: Implement user sessions deletion
        // - Get all session IDs for user
        // - Delete each session
        // - Delete user's session set
        Err(AuthenticationError::SessionNotFound(
            "Redis storage not yet implemented".to_string(),
        ))
    }

    async fn list_user_sessions(&self, _user_id: &str) -> AuthenticationResult<Vec<Session>> {
        // TODO: Implement user sessions listing
        // - Get session IDs from user's session set
        // - Retrieve each session
        // - Return list of sessions
        Err(AuthenticationError::SessionNotFound(
            "Redis storage not yet implemented".to_string(),
        ))
    }
}

/// Session manager for handling user sessions.
pub struct SessionManager {
    sessions: Arc<DashMap<String, Session>>,
    config: SessionConfig,
    storage: Arc<RwLock<Box<dyn SessionStorage>>>,
    cleanup_running: Arc<RwLock<bool>>,
}

impl SessionManager {
    /// Create a new session manager.
    pub fn new(config: SessionConfig, storage: Box<dyn SessionStorage>) -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            config,
            storage: Arc::new(RwLock::new(storage)),
            cleanup_running: Arc::new(RwLock::new(false)),
        }
    }

    /// Generate a cryptographically secure session ID.
    fn generate_session_id() -> String {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let bytes: [u8; 32] = rng.gen();
        hex::encode(bytes)
    }

    /// Generate a CSRF token.
    fn generate_csrf_token() -> String {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let bytes: [u8; 32] = rng.gen();
        hex::encode(bytes)
    }

    /// Create a new session.
    pub async fn create_session(
        &self,
        user_id: &str,
        metadata: HashMap<String, String>,
    ) -> AuthenticationResult<Session> {
        // If single session per user, delete existing sessions
        if self.config.single_session_per_user {
            self.delete_user_sessions(user_id).await?;
        }

        let now = Utc::now();
        let session_id = Self::generate_session_id();
        let csrf_token = Self::generate_csrf_token();

        let session = Session {
            id: session_id.clone(),
            user_id: user_id.to_string(),
            created_at: now,
            expires_at: now + ChronoDuration::seconds(self.config.ttl.as_secs() as i64),
            last_activity: now,
            ip_address: metadata
                .get("ip_address")
                .and_then(|ip| ip.parse().ok()),
            user_agent: metadata.get("user_agent").cloned(),
            metadata,
            csrf_token: Some(csrf_token),
        };

        // Store in memory cache
        self.sessions.insert(session_id.clone(), session.clone());

        // Store in persistent storage
        let storage = self.storage.read().await;
        storage.store_session(&session).await?;

        Ok(session)
    }

    /// Get session by ID.
    pub async fn get_session(&self, session_id: &str) -> AuthenticationResult<Session> {
        // Check memory cache first
        if let Some(session) = self.sessions.get(session_id) {
            let session = session.clone();

            // Check if expired
            if session.is_expired() {
                self.delete_session(session_id).await?;
                return Err(AuthenticationError::SessionExpired);
            }

            // Check idle timeout
            if session.is_idle(self.config.idle_timeout) {
                self.delete_session(session_id).await?;
                return Err(AuthenticationError::SessionExpired);
            }

            // Check absolute timeout
            if session.is_absolute_timeout_exceeded(self.config.absolute_timeout) {
                self.delete_session(session_id).await?;
                return Err(AuthenticationError::SessionExpired);
            }

            return Ok(session);
        }

        // Load from persistent storage
        let storage = self.storage.read().await;
        if let Some(session) = storage.load_session(session_id).await? {
            // Check if expired
            if session.is_expired()
                || session.is_idle(self.config.idle_timeout)
                || session.is_absolute_timeout_exceeded(self.config.absolute_timeout)
            {
                self.delete_session(session_id).await?;
                return Err(AuthenticationError::SessionExpired);
            }

            // Cache in memory
            self.sessions.insert(session_id.to_string(), session.clone());
            Ok(session)
        } else {
            Err(AuthenticationError::SessionNotFound(
                session_id.to_string(),
            ))
        }
    }

    /// Refresh session expiration.
    pub async fn refresh_session(&self, session_id: &str) -> AuthenticationResult<Session> {
        let mut session = self.get_session(session_id).await?;

        if self.config.sliding_expiration {
            session.refresh(self.config.ttl);

            // Update in memory cache
            self.sessions.insert(session_id.to_string(), session.clone());

            // Update in persistent storage
            let storage = self.storage.read().await;
            storage.store_session(&session).await?;
        }

        Ok(session)
    }

    /// Delete session by ID.
    pub async fn delete_session(&self, session_id: &str) -> AuthenticationResult<()> {
        // Remove from memory cache
        self.sessions.remove(session_id);

        // Remove from persistent storage
        let storage = self.storage.read().await;
        storage.delete_session(session_id).await?;

        Ok(())
    }

    /// Delete all sessions for a user.
    pub async fn delete_user_sessions(&self, user_id: &str) -> AuthenticationResult<()> {
        // Get all sessions for user from storage
        let storage = self.storage.read().await;
        let sessions = storage.list_user_sessions(user_id).await?;

        // Remove from memory cache
        for session in &sessions {
            self.sessions.remove(&session.id);
        }

        // Remove from persistent storage
        storage.delete_user_sessions(user_id).await?;

        Ok(())
    }

    /// Remove expired sessions.
    pub async fn cleanup_expired(&self) -> AuthenticationResult<u64> {
        let mut count = 0u64;

        // Collect expired session IDs
        let expired_ids: Vec<String> = self
            .sessions
            .iter()
            .filter(|entry| {
                let session = entry.value();
                session.is_expired()
                    || session.is_idle(self.config.idle_timeout)
                    || session.is_absolute_timeout_exceeded(self.config.absolute_timeout)
            })
            .map(|entry| entry.key().clone())
            .collect();

        // Delete expired sessions
        for session_id in expired_ids {
            if self.delete_session(&session_id).await.is_ok() {
                count += 1;
            }
        }

        Ok(count)
    }

    /// Start background cleanup task.
    ///
    /// Periodically removes expired sessions based on the cleanup interval.
    pub async fn start_cleanup_task(&self, cleanup_interval: Duration) {
        let mut running = self.cleanup_running.write().await;
        if *running {
            return; // Already running
        }
        *running = true;
        drop(running);

        let sessions = self.sessions.clone();
        let config = self.config.clone();
        let storage = self.storage.clone();
        let cleanup_running = self.cleanup_running.clone();

        tokio::spawn(async move {
            let mut interval = interval(cleanup_interval);

            loop {
                interval.tick().await;

                // Check if cleanup should stop
                let running = cleanup_running.read().await;
                if !*running {
                    break;
                }
                drop(running);

                // Collect expired session IDs
                let expired_ids: Vec<String> = sessions
                    .iter()
                    .filter(|entry| {
                        let session = entry.value();
                        session.is_expired()
                            || session.is_idle(config.idle_timeout)
                            || session.is_absolute_timeout_exceeded(config.absolute_timeout)
                    })
                    .map(|entry| entry.key().clone())
                    .collect();

                // Delete expired sessions
                for session_id in expired_ids {
                    sessions.remove(&session_id);

                    let storage = storage.read().await;
                    let _ = storage.delete_session(&session_id).await;
                }
            }
        });
    }

    /// Stop background cleanup task.
    pub async fn stop_cleanup_task(&self) {
        let mut running = self.cleanup_running.write().await;
        *running = false;
    }

    /// Validate session binding (IP address and user agent).
    pub fn validate_session_binding(
        &self,
        session: &Session,
        ip_address: Option<IpAddr>,
        user_agent: Option<&str>,
    ) -> bool {
        // Check IP address binding
        if let Some(session_ip) = session.ip_address {
            if let Some(request_ip) = ip_address {
                if session_ip != request_ip {
                    return false;
                }
            }
        }

        // Check user agent binding
        if let Some(session_ua) = &session.user_agent {
            if let Some(request_ua) = user_agent {
                if session_ua != request_ua {
                    return false;
                }
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_session_creation() {
        let config = SessionConfig::default();
        let storage = Box::new(InMemorySessionStorage::new());
        let manager = SessionManager::new(config, storage);

        let mut metadata = HashMap::new();
        metadata.insert("ip_address".to_string(), "127.0.0.1".to_string());

        let session = manager
            .create_session("user123", metadata)
            .await
            .unwrap();

        assert_eq!(session.user_id, "user123");
        assert!(session.csrf_token.is_some());
        assert!(session.ip_address.is_some());
    }

    #[tokio::test]
    async fn test_session_retrieval() {
        let config = SessionConfig::default();
        let storage = Box::new(InMemorySessionStorage::new());
        let manager = SessionManager::new(config, storage);

        let session = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();

        let retrieved = manager.get_session(&session.id).await.unwrap();
        assert_eq!(retrieved.id, session.id);
        assert_eq!(retrieved.user_id, "user123");
    }

    #[tokio::test]
    async fn test_session_refresh() {
        let config = SessionConfig::default();
        let storage = Box::new(InMemorySessionStorage::new());
        let manager = SessionManager::new(config, storage);

        let session = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();

        let original_expires = session.expires_at;

        // Wait a bit
        tokio::time::sleep(Duration::from_millis(100)).await;

        let refreshed = manager.refresh_session(&session.id).await.unwrap();
        assert!(refreshed.expires_at > original_expires);
    }

    #[tokio::test]
    async fn test_session_deletion() {
        let config = SessionConfig::default();
        let storage = Box::new(InMemorySessionStorage::new());
        let manager = SessionManager::new(config, storage);

        let session = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();

        manager.delete_session(&session.id).await.unwrap();

        let result = manager.get_session(&session.id).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_delete_user_sessions() {
        let config = SessionConfig::default();
        let storage = Box::new(InMemorySessionStorage::new());
        let manager = SessionManager::new(config, storage);

        let session1 = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();
        let session2 = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();

        manager.delete_user_sessions("user123").await.unwrap();

        assert!(manager.get_session(&session1.id).await.is_err());
        assert!(manager.get_session(&session2.id).await.is_err());
    }

    #[tokio::test]
    async fn test_session_expiration() {
        let mut config = SessionConfig::default();
        config.ttl = Duration::from_millis(100);

        let storage = Box::new(InMemorySessionStorage::new());
        let manager = SessionManager::new(config, storage);

        let session = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();

        // Wait for expiration
        tokio::time::sleep(Duration::from_millis(150)).await;

        let result = manager.get_session(&session.id).await;
        assert!(matches!(result, Err(AuthenticationError::SessionExpired)));
    }

    #[tokio::test]
    async fn test_single_session_per_user() {
        let mut config = SessionConfig::default();
        config.single_session_per_user = true;

        let storage = Box::new(InMemorySessionStorage::new());
        let manager = SessionManager::new(config, storage);

        let session1 = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();

        let _session2 = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();

        // First session should be deleted
        let result = manager.get_session(&session1.id).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_cleanup_expired() {
        let mut config = SessionConfig::default();
        config.ttl = Duration::from_millis(100);

        let storage = Box::new(InMemorySessionStorage::new());
        let manager = SessionManager::new(config, storage);

        let _session = manager
            .create_session("user123", HashMap::new())
            .await
            .unwrap();

        // Wait for expiration
        tokio::time::sleep(Duration::from_millis(150)).await;

        let count = manager.cleanup_expired().await.unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn test_session_is_expired() {
        let session = Session {
            id: "test".to_string(),
            user_id: "user123".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() - ChronoDuration::seconds(1),
            last_activity: Utc::now(),
            ip_address: None,
            user_agent: None,
            metadata: HashMap::new(),
            csrf_token: None,
        };

        assert!(session.is_expired());
    }

    #[test]
    fn test_session_is_idle() {
        let session = Session {
            id: "test".to_string(),
            user_id: "user123".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + ChronoDuration::hours(1),
            last_activity: Utc::now() - ChronoDuration::minutes(31),
            ip_address: None,
            user_agent: None,
            metadata: HashMap::new(),
            csrf_token: None,
        };

        assert!(session.is_idle(Duration::from_secs(30 * 60)));
    }

    #[test]
    fn test_session_refresh() {
        let mut session = Session {
            id: "test".to_string(),
            user_id: "user123".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + ChronoDuration::hours(1),
            last_activity: Utc::now() - ChronoDuration::minutes(10),
            ip_address: None,
            user_agent: None,
            metadata: HashMap::new(),
            csrf_token: None,
        };

        let old_expires = session.expires_at;
        session.refresh(Duration::from_secs(3600));

        assert!(session.expires_at > old_expires);
        assert!(session.last_activity > Utc::now() - ChronoDuration::seconds(1));
    }
}