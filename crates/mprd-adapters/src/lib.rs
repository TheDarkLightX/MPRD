//! MPRD Adapters
//!
//! Production adapters for executing actions, storing policies, and
//! integrating with external systems.
//!
//! # Executors
//!
//! - `HttpExecutor`: Execute via HTTP endpoint
//! - `IdempotentHttpExecutor`: HTTP endpoint with fail-closed local effect journal
//! - `WebhookExecutor`: Fire-and-forget webhook
//! - `FileExecutor`: Audit trail to file
//! - `CompositeExecutor`: Chain multiple executors
//!
//! # Storage
//!
//! - `IpfsStorage`: Store and retrieve policies from IPFS
//! - `LocalStorage`: File-based policy storage

pub mod dispatch;
pub mod egress;
pub mod executors;
pub mod models_market;
pub mod nli;
pub mod proposers;
mod publication;
pub mod storage;

pub use executors::{
    CompositeExecutor, FileExecutor, HttpExecutor, HttpExecutorConfig, IdempotentHttpExecutor,
    NoOpExecutor, WebhookExecutor,
};

pub use storage::{IpfsConfig, IpfsPolicyStorage, LocalPolicyStorage};

pub use proposers::{HttpProposer, HttpProposerConfig};

pub use nli::{LocalNliProposer, LocalNliProposerConfig, OPERATOR_COMMAND_FIELD_V1};

pub use models_market::{
    FileModelsMarketSnapshotProvider, MarketRoutedProposer, ModelsMarketRoutingConfig,
};
