//! # Universal Database Abstraction Layer - Sharding Module
//!
//! This module provides horizontal database scaling through intelligent sharding strategies,
//! query routing, automatic rebalancing, and cross-shard transaction coordination.
//!
//! ## Features
//!
//! - **Multiple Sharding Strategies**: Hash-based, range-based, geo-based, consistent hashing, and composite
//! - **Intelligent Query Routing**: Automatic routing to single or multiple shards with optimization
//! - **Automatic Rebalancing**: Detect imbalances and migrate data with minimal disruption
//! - **Cross-Shard Transactions**: Two-phase commit (2PC) protocol for ACID guarantees
//! - **Distributed Metadata**: Centralized topology and health monitoring
//! - **Result Aggregation**: Efficient aggregation of multi-shard query results
//!
//! ## Architecture
//!
//! The sharding module is organized into several submodules:
//!
//! - `error`: Comprehensive error types for sharding operations
//! - `config`: Configuration structures with builder pattern and presets
//! - `strategies`: Sharding strategy implementations (hash, range, geo, consistent hash, composite)
//! - `router`: Query analysis and routing to appropriate shards
//! - `rebalancer`: Automatic shard rebalancing with minimal disruption
//! - `metadata`: Shard topology and health monitoring
//! - `transaction`: Cross-shard transaction coordination using 2PC
//! - `aggregator`: Result aggregation for multi-shard queries
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use universal_db_sharding::{ShardingContext, ShardingConfig, StrategyType};
//!
//! # async fn example() -> universal_db_sharding::Result<()> {
//! // Create sharding configuration
//! let config = ShardingConfig::builder()
//!     .strategy_type(StrategyType::Hash)
//!     .shard_count(4)
//!     .build()?;
//!
//! // Initialize sharding context
//! let sharding = ShardingContext::new(config).await?;
//!
//! // Route a query
//! let query = "SELECT * FROM users WHERE user_id = 123";
//! let result = sharding.route_query(query).await?;
//!
//! // Begin a cross-shard transaction
//! let tx = sharding.begin_transaction(vec!["shard1", "shard2"]).await?;
//!
//! // Check shard topology
//! let topology = sharding.get_topology().await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Hash-Based Sharding Example
//!
//! ```rust,no_run
//! use universal_db_sharding::{
//!     ShardingConfig, StrategyType, HashFunction, ShardKey
//! };
//!
//! # async fn example() -> universal_db_sharding::Result<()> {
//! // Configure hash-based sharding
//! let config = ShardingConfig::builder()
//!     .strategy_type(StrategyType::Hash)
//!     .shard_count(8)
//!     .hash_function(HashFunction::Murmur3)
//!     .build()?;
//!
//! // Determine shard for a key
//! let key = ShardKey::from_string("user:12345");
//! // Strategy will hash the key and map to one of 8 shards
//! # Ok(())
//! # }
//! ```
//!
//! ## Range-Based Sharding Example
//!
//! ```rust,no_run
//! use universal_db_sharding::{
//!     ShardingConfig, StrategyType, RangeDefinition, Bound
//! };
//!
//! # async fn example() -> universal_db_sharding::Result<()> {
//! // Configure range-based sharding
//! let config = ShardingConfig::builder()
//!     .strategy_type(StrategyType::Range)
//!     .add_range(RangeDefinition {
//!         shard_id: "shard1".to_string(),
//!         min: Bound::Integer(0),
//!         max: Bound::Integer(1000),
//!     })
//!     .add_range(RangeDefinition {
//!         shard_id: "shard2".to_string(),
//!         min: Bound::Integer(1001),
//!         max: Bound::Unbounded,
//!     })
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Geo-Based Sharding Example
//!
//! ```rust,no_run
//! use universal_db_sharding::{
//!     ShardingConfig, StrategyType, RegionDefinition
//! };
//!
//! # async fn example() -> universal_db_sharding::Result<()> {
//! // Configure geo-based sharding for data locality
//! let config = ShardingConfig::builder()
//!     .strategy_type(StrategyType::Geo)
//!     .add_region(RegionDefinition {
//!         name: "us-east".to_string(),
//!         shard_id: "shard-us-east".to_string(),
//!         countries: vec!["US".to_string(), "CA".to_string()],
//!     })
//!     .add_region(RegionDefinition {
//!         name: "eu-west".to_string(),
//!         shard_id: "shard-eu-west".to_string(),
//!         countries: vec!["GB".to_string(), "FR".to_string(), "DE".to_string()],
//!     })
//!     .build()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Query Routing Example
//!
//! ```rust,no_run
//! use universal_db_sharding::{ShardingContext, Query};
//!
//! # async fn example() -> universal_db_sharding::Result<()> {
//! # let sharding = ShardingContext::new(Default::default()).await?;
//! // Single-shard query (with shard key in WHERE clause)
//! let query = "SELECT * FROM users WHERE user_id = 123";
//! let result = sharding.route_query(query).await?;
//!
//! // Multi-shard query (no shard key, broadcasts to all shards)
//! let query = "SELECT COUNT(*) FROM users WHERE age > 18";
//! let result = sharding.route_query(query).await?;
//!
//! // Cross-shard join
//! let query = "SELECT u.*, o.* FROM users u JOIN orders o ON u.id = o.user_id";
//! let result = sharding.route_query(query).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Rebalancing Example
//!
//! ```rust,no_run
//! use universal_db_sharding::ShardingContext;
//!
//! # async fn example() -> universal_db_sharding::Result<()> {
//! # let sharding = ShardingContext::new(Default::default()).await?;
//! // Detect imbalance
//! if let Some(report) = sharding.detect_imbalance().await? {
//!     println!("Imbalance detected: {:?}", report);
//!     
//!     // Create rebalancing plan
//!     let plan = sharding.create_rebalance_plan(&report).await?;
//!     
//!     // Execute rebalancing
//!     sharding.execute_rebalance(&plan).await?;
//!     
//!     // Monitor progress
//!     let progress = sharding.monitor_rebalance_progress().await?;
//!     println!("Rebalancing progress: {}%", progress.percentage);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Cross-Shard Transaction Example
//!
//! ```rust,no_run
//! use universal_db_sharding::ShardingContext;
//!
//! # async fn example() -> universal_db_sharding::Result<()> {
//! # let sharding = ShardingContext::new(Default::default()).await?;
//! // Begin transaction across multiple shards
//! let tx = sharding.begin_transaction(vec!["shard1", "shard2"]).await?;
//!
//! // Execute operations on different shards
//! tx.execute("INSERT INTO users (id, name) VALUES (1, 'Alice')", "shard1").await?;
//! tx.execute("INSERT INTO orders (id, user_id) VALUES (1, 1)", "shard2").await?;
//!
//! // Commit transaction (2PC protocol ensures atomicity)
//! tx.commit().await?;
//! # Ok(())
//! # }
//! ```

#![deny(unsafe_code)]
#![warn(clippy::all, clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::too_many_lines)]

// ============================================================================
// Module Declarations
// ============================================================================

pub mod error;
pub mod config;
pub mod strategies;
pub mod router;
pub mod rebalancer;
pub mod metadata;
pub mod transaction;
pub mod aggregator;

// ============================================================================
// External Crate Imports
// ============================================================================

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

// ============================================================================
// Re-exports
// ============================================================================

// Error types
pub use error::{ShardingError, Result};
pub use error::{StrategyError, RoutingError, RebalancingError, TransactionError, MetadataError};

// Configuration types
pub use config::{ShardingConfig, ShardingConfigBuilder};
pub use config::{StrategyConfig, RebalancingConfig, TransactionConfig, MetadataConfig};
pub use config::{HashConfig, RangeConfig, GeoConfig, ConsistentHashConfig};
pub use config::{StrategyType, HashFunction, ConsistencyLevel, CoordinatorType, MetadataStorage};

// Strategy types
pub use strategies::{ShardKey, ShardId, ShardStatus, KeyType};
pub use strategies::{create_strategy, hash_key};

// Router types
pub use router::{QueryAnalysis, RoutingPlan, JoinStrategy};

// Rebalancer types
pub use rebalancer::{ImbalanceReport, RebalancePlan, Migration, RebalanceProgress, MigrationStatus};

// Metadata types
pub use metadata::{ShardTopology, ShardInfo, HealthStatus, KeyMapping};

// Transaction types
pub use transaction::{TransactionId, PrepareResult, VoteResult};

// Aggregator types
pub use aggregator::{AggFunction, OrderColumn, OrderDirection};

// ============================================================================
// Core Trait Definitions
// ============================================================================

/// Sharding strategy trait for mapping keys to shards
///
/// This trait defines the interface for different sharding strategies. Implementations
/// provide strategy-specific functionality while maintaining a consistent API.
///
/// # Example
///
/// ```rust,no_run
/// use universal_db_sharding::{ShardingStrategy, ShardKey, ShardId};
///
/// # fn example(strategy: &dyn ShardingStrategy) -> universal_db_sharding::Result<()> {
/// let key = ShardKey::from_string("user:12345");
/// let shard = strategy.determine_shard(&key)?;
/// println!("Key maps to shard: {}", shard.id);
/// # Ok(())
/// # }
/// ```
pub trait ShardingStrategy: Send + Sync {
    /// Determine which shard a key belongs to
    ///
    /// # Arguments
    ///
    /// * `key` - Shard key to map
    ///
    /// # Returns
    ///
    /// Shard identifier or an error
    fn determine_shard(&self, key: &ShardKey) -> Result<ShardId>;
    
    /// Get all shard identifiers managed by this strategy
    ///
    /// # Returns
    ///
    /// Vector of all shard IDs
    fn get_all_shards(&self) -> Vec<ShardId>;
    
    /// Add a new shard to the strategy
    ///
    /// # Arguments
    ///
    /// * `shard_id` - Identifier for the new shard
    ///
    /// # Returns
    ///
    /// Ok if shard added successfully, error otherwise
    fn add_shard(&mut self, shard_id: ShardId) -> Result<()>;
    
    /// Remove a shard from the strategy
    ///
    /// # Arguments
    ///
    /// * `shard_id` - Identifier of the shard to remove
    ///
    /// # Returns
    ///
    /// Vector of keys that need to be remapped, or an error
    fn remove_shard(&mut self, shard_id: ShardId) -> Result<Vec<ShardKey>>;
    
    /// Create a rebalancing plan for the current strategy
    ///
    /// # Returns
    ///
    /// Rebalancing plan or an error
    fn rebalance(&mut self) -> Result<RebalancePlan>;
    
    /// Estimate data distribution across shards
    ///
    /// # Returns
    ///
    /// Map of shard ID to estimated percentage of data (0.0 to 1.0)
    fn estimate_distribution(&self) -> HashMap<ShardId, f64>;
    
    /// Get the strategy name
    ///
    /// # Returns
    ///
    /// Strategy name as a string
    fn name(&self) -> &str;
}

/// Query router trait for routing queries to appropriate shards
///
/// This trait defines the interface for query routing and execution across shards.
#[async_trait]
pub trait QueryRouter: Send + Sync {
    /// Analyze and route a query to appropriate shards
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    ///
    /// # Returns
    ///
    /// Routing plan indicating which shards to query, or an error
    async fn route_query(&self, query: &str) -> Result<RoutingPlan>;
    
    /// Execute a query on a single shard
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    /// * `shard` - Target shard identifier
    ///
    /// # Returns
    ///
    /// Query result or an error
    async fn execute_single_shard(&self, query: &str, shard: &ShardId) -> Result<QueryResult>;
    
    /// Execute a query across multiple shards and aggregate results
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    /// * `shards` - Target shard identifiers
    ///
    /// # Returns
    ///
    /// Aggregated query result or an error
    async fn execute_multi_shard(&self, query: &str, shards: &[ShardId]) -> Result<QueryResult>;
    
    /// Execute a cross-shard join query
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string with JOIN clause
    ///
    /// # Returns
    ///
    /// Joined query result or an error
    async fn execute_cross_shard_join(&self, query: &str) -> Result<QueryResult>;
    
    /// Analyze a query without executing it
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    ///
    /// # Returns
    ///
    /// Query analysis information or an error
    async fn analyze_query(&self, query: &str) -> Result<QueryAnalysis>;
}

/// Rebalancer trait for detecting and executing shard rebalancing
///
/// This trait defines the interface for automatic shard rebalancing operations.
#[async_trait]
pub trait Rebalancer: Send + Sync {
    /// Detect imbalance in shard distribution
    ///
    /// # Returns
    ///
    /// Imbalance report if imbalance detected, None otherwise, or an error
    async fn detect_imbalance(&self) -> Result<Option<ImbalanceReport>>;
    
    /// Create a rebalancing plan based on imbalance report
    ///
    /// # Arguments
    ///
    /// * `report` - Imbalance report
    ///
    /// # Returns
    ///
    /// Rebalancing plan or an error
    async fn create_rebalance_plan(&self, report: &ImbalanceReport) -> Result<RebalancePlan>;
    
    /// Execute a rebalancing plan
    ///
    /// # Arguments
    ///
    /// * `plan` - Rebalancing plan to execute
    ///
    /// # Returns
    ///
    /// Ok if rebalancing completed successfully, error otherwise
    async fn execute_rebalance(&self, plan: &RebalancePlan) -> Result<()>;
    
    /// Monitor progress of ongoing rebalancing
    ///
    /// # Returns
    ///
    /// Rebalancing progress information or an error
    async fn monitor_progress(&self) -> Result<RebalanceProgress>;
    
    /// Cancel ongoing rebalancing operation
    ///
    /// # Returns
    ///
    /// Ok if cancellation succeeded, error otherwise
    async fn cancel_rebalance(&self) -> Result<()>;
}

/// Metadata manager trait for shard topology and health monitoring
///
/// This trait defines the interface for managing shard metadata and monitoring.
#[async_trait]
pub trait MetadataManager: Send + Sync {
    /// Get information about a specific shard
    ///
    /// # Arguments
    ///
    /// * `shard_id` - Shard identifier
    ///
    /// # Returns
    ///
    /// Shard information or an error
    async fn get_shard_info(&self, shard_id: &ShardId) -> Result<ShardInfo>;
    
    /// Update the status of a shard
    ///
    /// # Arguments
    ///
    /// * `shard_id` - Shard identifier
    /// * `status` - New shard status
    ///
    /// # Returns
    ///
    /// Ok if status updated, error otherwise
    async fn update_shard_status(&self, shard_id: &ShardId, status: ShardStatus) -> Result<()>;
    
    /// Get the current shard topology
    ///
    /// # Returns
    ///
    /// Shard topology information or an error
    async fn get_topology(&self) -> Result<ShardTopology>;
    
    /// Perform health check on a shard
    ///
    /// # Arguments
    ///
    /// * `shard_id` - Shard identifier
    ///
    /// # Returns
    ///
    /// Health status or an error
    async fn health_check(&self, shard_id: &ShardId) -> Result<HealthStatus>;
    
    /// Get shard for a specific key
    ///
    /// # Arguments
    ///
    /// * `key` - Shard key
    ///
    /// # Returns
    ///
    /// Shard identifier or an error
    async fn get_shard_for_key(&self, key: &ShardKey) -> Result<ShardId>;
    
    /// Update key mapping
    ///
    /// # Arguments
    ///
    /// * `key` - Shard key
    /// * `shard_id` - Target shard identifier
    ///
    /// # Returns
    ///
    /// Ok if mapping updated, error otherwise
    async fn update_key_mapping(&self, key: &ShardKey, shard_id: &ShardId) -> Result<()>;
}

/// Transaction coordinator trait for cross-shard transactions
///
/// This trait defines the interface for coordinating transactions across multiple shards
/// using the two-phase commit (2PC) protocol.
#[async_trait]
pub trait TransactionCoordinator: Send + Sync {
    /// Begin a new cross-shard transaction
    ///
    /// # Arguments
    ///
    /// * `participants` - Shard identifiers participating in the transaction
    ///
    /// # Returns
    ///
    /// Transaction identifier or an error
    async fn begin_transaction(&self, participants: Vec<ShardId>) -> Result<TransactionId>;
    
    /// Execute an operation within a transaction
    ///
    /// # Arguments
    ///
    /// * `tx_id` - Transaction identifier
    /// * `shard_id` - Target shard identifier
    /// * `operation` - SQL operation to execute
    ///
    /// # Returns
    ///
    /// Ok if operation executed, error otherwise
    async fn execute_operation(
        &self,
        tx_id: &TransactionId,
        shard_id: &ShardId,
        operation: &str,
    ) -> Result<()>;
    
    /// Prepare phase of two-phase commit
    ///
    /// # Arguments
    ///
    /// * `tx_id` - Transaction identifier
    ///
    /// # Returns
    ///
    /// Prepare result indicating if all participants are ready, or an error
    async fn prepare(&self, tx_id: &TransactionId) -> Result<PrepareResult>;
    
    /// Commit a transaction
    ///
    /// # Arguments
    ///
    /// * `tx_id` - Transaction identifier
    ///
    /// # Returns
    ///
    /// Ok if transaction committed, error otherwise
    async fn commit(&self, tx_id: &TransactionId) -> Result<()>;
    
    /// Abort a transaction
    ///
    /// # Arguments
    ///
    /// * `tx_id` - Transaction identifier
    ///
    /// # Returns
    ///
    /// Ok if transaction aborted, error otherwise
    async fn abort(&self, tx_id: &TransactionId) -> Result<()>;
}

// ============================================================================
// Core Type Definitions
// ============================================================================

/// Query result from shard execution
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResult {
    /// Result rows
    pub rows: Vec<HashMap<String, serde_json::Value>>,
    
    /// Number of rows affected (for INSERT/UPDATE/DELETE)
    pub rows_affected: u64,
    
    /// Execution time in milliseconds
    pub execution_time_ms: u64,
    
    /// Shard identifiers that were queried
    pub shards_queried: Vec<String>,
}

/// Range boundary for range-based sharding
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Bound {
    /// Integer boundary
    Integer(i64),
    
    /// String boundary
    String(String),
    
    /// Timestamp boundary
    Timestamp(DateTime<Utc>),
    
    /// Unbounded (infinity)
    Unbounded,
}

/// Range definition for range-based sharding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RangeDefinition {
    /// Shard identifier
    pub shard_id: String,
    
    /// Minimum value (inclusive)
    pub min: Bound,
    
    /// Maximum value (exclusive)
    pub max: Bound,
}

/// Region definition for geo-based sharding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionDefinition {
    /// Region name
    pub name: String,
    
    /// Shard identifier for this region
    pub shard_id: String,
    
    /// Country codes in this region
    pub countries: Vec<String>,
}

// ============================================================================
// Sharding Context
// ============================================================================

/// Unified sharding context aggregating all sharding components
///
/// This structure provides a single entry point for all sharding operations,
/// integrating strategy, routing, rebalancing, metadata, and transactions.
///
/// # Example
///
/// ```rust,no_run
/// use universal_db_sharding::{ShardingContext, ShardingConfig};
///
/// # async fn example() -> universal_db_sharding::Result<()> {
/// let config = ShardingConfig::production();
/// let sharding = ShardingContext::new(config).await?;
///
/// // Route and execute queries
/// let result = sharding.route_query("SELECT * FROM users WHERE id = 123").await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ShardingContext {
    /// Sharding configuration
    config: Arc<ShardingConfig>,
    
    /// Sharding strategy
    strategy: Arc<dyn ShardingStrategy>,
    
    /// Query router
    router: Arc<dyn QueryRouter>,
    
    /// Rebalancer
    rebalancer: Option<Arc<dyn Rebalancer>>,
    
    /// Metadata manager
    metadata_manager: Arc<dyn MetadataManager>,
    
    /// Transaction coordinator
    transaction_coordinator: Option<Arc<dyn TransactionCoordinator>>,
}

impl ShardingContext {
    /// Create a new sharding context with the given configuration
    ///
    /// # Arguments
    ///
    /// * `config` - Sharding configuration
    ///
    /// # Returns
    ///
    /// A new sharding context or an error
    ///
    /// # Errors
    ///
    /// Returns an error if any sharding component fails to initialize
    pub async fn new(config: ShardingConfig) -> Result<Self> {
        let config = Arc::new(config);
        
        // Initialize sharding strategy
        let strategy = Arc::new(create_strategy(&config.strategy)?);
        
        // Initialize router (placeholder - will be implemented in router module)
        let router = Arc::new(router::create_router(&config, strategy.clone())?);
        
        // Initialize rebalancer if enabled
        let rebalancer = if config.rebalancing.enabled {
            Some(Arc::new(rebalancer::create_rebalancer(&config, strategy.clone())?) as Arc<dyn Rebalancer>)
        } else {
            None
        };
        
        // Initialize metadata manager
        let metadata_manager = Arc::new(metadata::create_metadata_manager(&config)?);
        
        // Initialize transaction coordinator if enabled
        let transaction_coordinator = if config.transaction.enabled {
            Some(Arc::new(transaction::create_coordinator(&config)?) as Arc<dyn TransactionCoordinator>)
        } else {
            None
        };
        
        Ok(Self {
            config,
            strategy,
            router,
            rebalancer,
            metadata_manager,
            transaction_coordinator,
        })
    }
    
    /// Route and execute a query
    ///
    /// # Arguments
    ///
    /// * `query` - SQL query string
    ///
    /// # Returns
    ///
    /// Query result or an error
    pub async fn route_query(&self, query: &str) -> Result<QueryResult> {
        let plan = self.router.route_query(query).await?;
        
        match plan {
            RoutingPlan::SingleShard(shard) => {
                self.router.execute_single_shard(query, &shard).await
            }
            RoutingPlan::MultiShard(shards) => {
                self.router.execute_multi_shard(query, &shards).await
            }
            RoutingPlan::Broadcast => {
                let all_shards = self.strategy.get_all_shards();
                self.router.execute_multi_shard(query, &all_shards).await
            }
        }
    }
    
    /// Begin a cross-shard transaction
    ///
    /// # Arguments
    ///
    /// * `participants` - Shard identifiers participating in the transaction
    ///
    /// # Returns
    ///
    /// Transaction identifier or an error
    pub async fn begin_transaction(&self, participants: Vec<&str>) -> Result<TransactionId> {
        let coordinator = self.transaction_coordinator.as_ref()
            .ok_or_else(|| ShardingError::Configuration("Transactions not enabled".to_string()))?;
        
        let shard_ids: Vec<ShardId> = participants
            .into_iter()
            .map(|id| ShardId {
                id: id.to_string(),
                node_address: String::new(),
                status: ShardStatus::Online,
            })
            .collect();
        
        coordinator.begin_transaction(shard_ids).await
    }
    
    /// Detect imbalance in shard distribution
    ///
    /// # Returns
    ///
    /// Imbalance report if detected, None otherwise, or an error
    pub async fn detect_imbalance(&self) -> Result<Option<ImbalanceReport>> {
        let rebalancer = self.rebalancer.as_ref()
            .ok_or_else(|| ShardingError::Configuration("Rebalancing not enabled".to_string()))?;
        
        rebalancer.detect_imbalance().await
    }
    
    /// Create a rebalancing plan
    ///
    /// # Arguments
    ///
    /// * `report` - Imbalance report
    ///
    /// # Returns
    ///
    /// Rebalancing plan or an error
    pub async fn create_rebalance_plan(&self, report: &ImbalanceReport) -> Result<RebalancePlan> {
        let rebalancer = self.rebalancer.as_ref()
            .ok_or_else(|| ShardingError::Configuration("Rebalancing not enabled".to_string()))?;
        
        rebalancer.create_rebalance_plan(report).await
    }
    
    /// Execute a rebalancing plan
    ///
    /// # Arguments
    ///
    /// * `plan` - Rebalancing plan
    ///
    /// # Returns
    ///
    /// Ok if rebalancing completed, error otherwise
    pub async fn execute_rebalance(&self, plan: &RebalancePlan) -> Result<()> {
        let rebalancer = self.rebalancer.as_ref()
            .ok_or_else(|| ShardingError::Configuration("Rebalancing not enabled".to_string()))?;
        
        rebalancer.execute_rebalance(plan).await
    }
    
    /// Monitor rebalancing progress
    ///
    /// # Returns
    ///
    /// Rebalancing progress or an error
    pub async fn monitor_rebalance_progress(&self) -> Result<RebalanceProgress> {
        let rebalancer = self.rebalancer.as_ref()
            .ok_or_else(|| ShardingError::Configuration("Rebalancing not enabled".to_string()))?;
        
        rebalancer.monitor_progress().await
    }
    
    /// Get the current shard topology
    ///
    /// # Returns
    ///
    /// Shard topology or an error
    pub async fn get_topology(&self) -> Result<ShardTopology> {
        self.metadata_manager.get_topology().await
    }
    
    /// Get information about a specific shard
    ///
    /// # Arguments
    ///
    /// * `shard_id` - Shard identifier
    ///
    /// # Returns
    ///
    /// Shard information or an error
    pub async fn get_shard_info(&self, shard_id: &str) -> Result<ShardInfo> {
        let shard = ShardId {
            id: shard_id.to_string(),
            node_address: String::new(),
            status: ShardStatus::Online,
        };
        self.metadata_manager.get_shard_info(&shard).await
    }
    
    /// Perform health check on a shard
    ///
    /// # Arguments
    ///
    /// * `shard_id` - Shard identifier
    ///
    /// # Returns
    ///
    /// Health status or an error
    pub async fn health_check(&self, shard_id: &str) -> Result<HealthStatus> {
        let shard = ShardId {
            id: shard_id.to_string(),
            node_address: String::new(),
            status: ShardStatus::Online,
        };
        self.metadata_manager.health_check(&shard).await
    }
    
    /// Get the sharding configuration
    ///
    /// # Returns
    ///
    /// Reference to the sharding configuration
    pub fn config(&self) -> &ShardingConfig {
        &self.config
    }
    
    /// Get the sharding strategy
    ///
    /// # Returns
    ///
    /// Reference to the sharding strategy
    pub fn strategy(&self) -> &Arc<dyn ShardingStrategy> {
        &self.strategy
    }
    
    /// Get the query router
    ///
    /// # Returns
    ///
    /// Reference to the query router
    pub fn router(&self) -> &Arc<dyn QueryRouter> {
        &self.router
    }
    
    /// Get the metadata manager
    ///
    /// # Returns
    ///
    /// Reference to the metadata manager
    pub fn metadata_manager(&self) -> &Arc<dyn MetadataManager> {
        &self.metadata_manager
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sharding_error_display() {
        let error = ShardingError::Configuration("Test error".to_string());
        assert!(error.to_string().contains("Test error"));
    }

    #[test]
    fn test_bound_equality() {
        assert_eq!(Bound::Integer(42), Bound::Integer(42));
        assert_ne!(Bound::Integer(42), Bound::Integer(43));
        assert_eq!(Bound::Unbounded, Bound::Unbounded);
    }

    #[test]
    fn test_query_result_creation() {
        let result = QueryResult {
            rows: vec![],
            rows_affected: 5,
            execution_time_ms: 100,
            shards_queried: vec!["shard1".to_string()],
        };
        
        assert_eq!(result.rows_affected, 5);
        assert_eq!(result.execution_time_ms, 100);
        assert_eq!(result.shards_queried.len(), 1);
    }

    #[test]
    fn test_range_definition_creation() {
        let range = RangeDefinition {
            shard_id: "shard1".to_string(),
            min: Bound::Integer(0),
            max: Bound::Integer(1000),
        };
        
        assert_eq!(range.shard_id, "shard1");
        assert_eq!(range.min, Bound::Integer(0));
        assert_eq!(range.max, Bound::Integer(1000));
    }

    #[test]
    fn test_region_definition_creation() {
        let region = RegionDefinition {
            name: "us-east".to_string(),
            shard_id: "shard-us-east".to_string(),
            countries: vec!["US".to_string(), "CA".to_string()],
        };
        
        assert_eq!(region.name, "us-east");
        assert_eq!(region.countries.len(), 2);
    }
}