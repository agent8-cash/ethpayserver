//! Per-store value caps: the largest single invoice and the most a store may
//! invoice in a day, both in the store's invoice currency. `None` means no
//! limit, which is the default. Stored here only; nothing enforces them yet.
//!
//! Decimals travel as strings so nothing rounds them on the way through.

use async_trait::async_trait;
use types::RepositoryResult;
use uuid::Uuid;

/// A store's value caps. `None` in a field means that cap is not set.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StoreLimits {
    pub max_invoice_amount: Option<String>,
    pub daily_volume_cap: Option<String>,
}

#[async_trait]
pub trait StoreLimitsReader: Send + Sync {
    /// The store's caps; both `None` when it has set none.
    async fn get_store_limits(&self, store_id: Uuid) -> RepositoryResult<StoreLimits>;
}

#[async_trait]
pub trait StoreLimitsWriter: Send + Sync {
    /// Replace both caps; a `None` field clears that cap.
    async fn set_store_limits(&self, store_id: Uuid, limits: &StoreLimits) -> RepositoryResult<()>;

    /// Clear both caps.
    async fn clear_store_limits(&self, store_id: Uuid) -> RepositoryResult<()>;
}
