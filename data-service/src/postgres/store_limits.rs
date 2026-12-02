//! Store value caps repository implementation.

use async_trait::async_trait;
use sqlx::Row;
use uuid::Uuid;

use super::PgDataService;
use crate::{
    RepositoryResult, StoreLimits, StoreLimitsReader, StoreLimitsWriter, sqlx_to_repo_error,
};

#[async_trait]
impl StoreLimitsReader for PgDataService {
    async fn get_store_limits(&self, store_id: Uuid) -> RepositoryResult<StoreLimits> {
        let row = sqlx::query(
            "SELECT max_invoice_amount::text AS max_invoice_amount, \
                    daily_volume_cap::text AS daily_volume_cap \
             FROM store_limits WHERE store_id = $1",
        )
        .bind(store_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(sqlx_to_repo_error)?;

        Ok(row
            .map(|r| StoreLimits {
                max_invoice_amount: r.get("max_invoice_amount"),
                daily_volume_cap: r.get("daily_volume_cap"),
            })
            .unwrap_or_default())
    }
}

#[async_trait]
impl StoreLimitsWriter for PgDataService {
    async fn set_store_limits(&self, store_id: Uuid, limits: &StoreLimits) -> RepositoryResult<()> {
        sqlx::query(
            "INSERT INTO store_limits (store_id, max_invoice_amount, daily_volume_cap) \
             VALUES ($1, $2::numeric, $3::numeric) \
             ON CONFLICT (store_id) DO UPDATE \
             SET max_invoice_amount = EXCLUDED.max_invoice_amount, \
                 daily_volume_cap = EXCLUDED.daily_volume_cap, updated_at = NOW()",
        )
        .bind(store_id)
        .bind(limits.max_invoice_amount.as_deref())
        .bind(limits.daily_volume_cap.as_deref())
        .execute(&self.pool)
        .await
        .map_err(sqlx_to_repo_error)?;
        Ok(())
    }

    async fn clear_store_limits(&self, store_id: Uuid) -> RepositoryResult<()> {
        sqlx::query("DELETE FROM store_limits WHERE store_id = $1")
            .bind(store_id)
            .execute(&self.pool)
            .await
            .map_err(sqlx_to_repo_error)?;
        Ok(())
    }
}
