//! Per-store recurring invoice schedules.
//!
//! A schedule says who to bill, how much and how often. Push-only: the server
//! never pulls funds; a later scheduler issues an invoice each cycle for the
//! customer to pay. Nothing here generates invoices.
//!
//! Lives here rather than in `payserver-commons` for the same reason
//! `settlement_tolerance` does. Amounts travel as decimal strings so nothing
//! rounds them on the way through. Every query is keyed by `store_id` as well
//! as the schedule id, so another store's id reads as not found.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use types::RepositoryResult;
use uuid::Uuid;

#[derive(Clone, PartialEq)]
pub struct RecurringSchedule {
    pub id: Uuid,
    pub store_id: Uuid,
    pub customer_email: String,
    pub amount: String,
    pub currency: String,
    /// `weekly`, `monthly`, `quarterly` or `yearly`.
    pub period: String,
    pub next_due_at: DateTime<Utc>,
    pub lead_days: i16,
    /// `active`, `paused` or `cancelled`.
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// The caller-settable fields of a schedule, already validated.
#[derive(Clone, PartialEq)]
pub struct RecurringScheduleFields {
    pub customer_email: String,
    pub amount: String,
    pub currency: String,
    pub period: String,
    pub next_due_at: DateTime<Utc>,
    pub lead_days: i16,
    pub status: String,
}

#[async_trait]
pub trait RecurringScheduleReader: Send + Sync {
    /// All of the store's schedules, cancelled ones included.
    async fn list_recurring_schedules(
        &self,
        store_id: Uuid,
    ) -> RepositoryResult<Vec<RecurringSchedule>>;

    async fn get_recurring_schedule(
        &self,
        store_id: Uuid,
        schedule_id: Uuid,
    ) -> RepositoryResult<Option<RecurringSchedule>>;
}

#[async_trait]
pub trait RecurringScheduleWriter: Send + Sync {
    async fn create_recurring_schedule(
        &self,
        store_id: Uuid,
        fields: &RecurringScheduleFields,
    ) -> RepositoryResult<RecurringSchedule>;

    /// Overwrite the fields of a schedule that is not cancelled.
    /// `NotFound` if the store has no such schedule, `Conflict` if it is cancelled.
    async fn update_recurring_schedule(
        &self,
        store_id: Uuid,
        schedule_id: Uuid,
        fields: &RecurringScheduleFields,
    ) -> RepositoryResult<RecurringSchedule>;

    /// Soft cancel: the row stays with `status = 'cancelled'`. Cancelling an
    /// already-cancelled schedule succeeds. `NotFound` if the store has no such schedule.
    async fn cancel_recurring_schedule(
        &self,
        store_id: Uuid,
        schedule_id: Uuid,
    ) -> RepositoryResult<()>;
}
