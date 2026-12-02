//! Recording ERC-20 transfers that reached a watched invoice address but
//! were not the token that invoice's payment method actually expects.
//!
//! Detection only. Nothing here is read by payment or invoice state, and
//! nothing here ever marks an invoice paid - the wrong-token sender still
//! has to be made whole some other way, this just makes sure someone finds
//! out it happened.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use types::{InvoiceId, RepositoryResult};

/// How many rows one invoice may accumulate before the oldest is dropped to
/// make room for a new one.
///
/// A bound against a griefer sending unlimited dust transfers to a known
/// invoice address, not a product decision about how many wrong-token sends
/// are plausible - legitimate ones are rare and this is far above that.
pub const MAX_UNRECOGNISED_DEPOSITS_PER_INVOICE: i64 = 20;

/// One ERC-20 transfer to a watched invoice address whose token did not
/// match that invoice's payment method.
#[derive(Debug, Clone)]
pub struct UnrecognisedDeposit {
    pub invoice_id: InvoiceId,
    /// CAIP-2 chain id (e.g. `eip155:11155111`).
    pub chain_id: String,
    pub to_address: String,
    pub token_address: String,
    /// Smallest unit, as a decimal string (matches `PaymentData::amount`'s
    /// own convention for the same reason: `U256` does not fit `i64`/`f64`).
    pub amount: String,
    pub tx_hash: String,
    pub log_index: i32,
    pub from_address: String,
    pub detected_at: DateTime<Utc>,
}

/// Records a wrong-token deposit, deduped and bounded.
#[async_trait]
pub trait UnrecognisedDepositWriter: Send + Sync {
    /// Record one. Deduped on `(chain_id, tx_hash, log_index)` - replaying
    /// the same block (a monitor backfill or resubscribe can do this) must
    /// not create a second row for a transfer already recorded. Bounded per
    /// invoice at [`MAX_UNRECOGNISED_DEPOSITS_PER_INVOICE`]: once an invoice
    /// already has that many rows, the oldest is dropped to make room.
    async fn record_unrecognised_deposit(
        &self,
        deposit: &UnrecognisedDeposit,
    ) -> RepositoryResult<()>;
}

/// Reads the wrong-token deposits recorded against an invoice.
#[async_trait]
pub trait UnrecognisedDepositReader: Send + Sync {
    /// Most-recent-first, so a merchant looking at an invoice sees the
    /// latest wrong-token send first.
    async fn unrecognised_deposits_for_invoice(
        &self,
        invoice_id: &InvoiceId,
    ) -> RepositoryResult<Vec<UnrecognisedDeposit>>;
}
