//! Recurring invoice schedule repository implementation.

use async_trait::async_trait;
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::PgDataService;
use crate::{
    RecurringSchedule, RecurringScheduleFields, RecurringScheduleReader, RecurringScheduleWriter,
    RepositoryError, RepositoryResult, sqlx_to_repo_error,
};

const COLUMNS: &str = "id, store_id, customer_email, amount::text AS amount, currency, period, \
                       next_due_at, lead_days, status, created_at, updated_at";

fn from_row(r: &PgRow) -> RecurringSchedule {
    RecurringSchedule {
        id: r.get("id"),
        store_id: r.get("store_id"),
        customer_email: r.get("customer_email"),
        amount: r.get("amount"),
        currency: r.get("currency"),
        period: r.get("period"),
        next_due_at: r.get("next_due_at"),
        lead_days: r.get("lead_days"),
        status: r.get("status"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

#[async_trait]
impl RecurringScheduleReader for PgDataService {
    async fn list_recurring_schedules(
        &self,
        store_id: Uuid,
    ) -> RepositoryResult<Vec<RecurringSchedule>> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM store_recurring_invoice_schedules \
             WHERE store_id = $1 ORDER BY created_at, id"
        ))
        .bind(store_id)
        .fetch_all(&self.pool)
        .await
        .map_err(sqlx_to_repo_error)?;
        Ok(rows.iter().map(from_row).collect())
    }

    async fn get_recurring_schedule(
        &self,
        store_id: Uuid,
        schedule_id: Uuid,
    ) -> RepositoryResult<Option<RecurringSchedule>> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM store_recurring_invoice_schedules \
             WHERE store_id = $1 AND id = $2"
        ))
        .bind(store_id)
        .bind(schedule_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_to_repo_error)?;
        Ok(row.as_ref().map(from_row))
    }
}

#[async_trait]
impl RecurringScheduleWriter for PgDataService {
    async fn create_recurring_schedule(
        &self,
        store_id: Uuid,
        f: &RecurringScheduleFields,
    ) -> RepositoryResult<RecurringSchedule> {
        let row = sqlx::query(&format!(
            "INSERT INTO store_recurring_invoice_schedules \
                 (store_id, customer_email, amount, currency, period, next_due_at, lead_days, status) \
             VALUES ($1, $2, $3::numeric, $4, $5, $6, $7, $8) \
             RETURNING {COLUMNS}"
        ))
        .bind(store_id)
        .bind(&f.customer_email)
        .bind(&f.amount)
        .bind(&f.currency)
        .bind(&f.period)
        .bind(f.next_due_at)
        .bind(f.lead_days)
        .bind(&f.status)
        .fetch_one(&self.pool)
        .await
        .map_err(sqlx_to_repo_error)?;
        Ok(from_row(&row))
    }

    async fn update_recurring_schedule(
        &self,
        store_id: Uuid,
        schedule_id: Uuid,
        f: &RecurringScheduleFields,
    ) -> RepositoryResult<RecurringSchedule> {
        // The status guard is in the WHERE, so a cancel racing this update
        // cannot be undone by it.
        let row = sqlx::query(&format!(
            "UPDATE store_recurring_invoice_schedules SET \
                 customer_email = $3, amount = $4::numeric, currency = $5, period = $6, \
                 next_due_at = $7, lead_days = $8, status = $9, updated_at = NOW() \
             WHERE store_id = $1 AND id = $2 AND status <> 'cancelled' \
             RETURNING {COLUMNS}"
        ))
        .bind(store_id)
        .bind(schedule_id)
        .bind(&f.customer_email)
        .bind(&f.amount)
        .bind(&f.currency)
        .bind(&f.period)
        .bind(f.next_due_at)
        .bind(f.lead_days)
        .bind(&f.status)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_to_repo_error)?;
        if let Some(row) = row {
            return Ok(from_row(&row));
        }
        match self.get_recurring_schedule(store_id, schedule_id).await? {
            Some(_) => Err(RepositoryError::Conflict(
                "recurring schedule is cancelled".to_string(),
            )),
            None => Err(RepositoryError::NotFound(
                "recurring schedule not found".to_string(),
            )),
        }
    }

    async fn cancel_recurring_schedule(
        &self,
        store_id: Uuid,
        schedule_id: Uuid,
    ) -> RepositoryResult<()> {
        let done = sqlx::query(
            "UPDATE store_recurring_invoice_schedules SET status = 'cancelled', \
                 updated_at = CASE WHEN status = 'cancelled' THEN updated_at ELSE NOW() END \
             WHERE store_id = $1 AND id = $2",
        )
        .bind(store_id)
        .bind(schedule_id)
        .execute(&self.pool)
        .await
        .map_err(sqlx_to_repo_error)?;
        if done.rows_affected() == 0 {
            return Err(RepositoryError::NotFound(
                "recurring schedule not found".to_string(),
            ));
        }
        Ok(())
    }
}
