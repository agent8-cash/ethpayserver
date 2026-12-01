//! Postgres implementation of [`UnrecognisedDepositReader`]/[`UnrecognisedDepositWriter`].

use async_trait::async_trait;
use sqlx::Row;
use types::{InvoiceId, RepositoryResult};

use super::PgDataService;
use crate::sqlx_to_repo_error;
use crate::unrecognised_deposit::{
    MAX_UNRECOGNISED_DEPOSITS_PER_INVOICE, UnrecognisedDeposit, UnrecognisedDepositReader,
    UnrecognisedDepositWriter,
};

#[async_trait]
impl UnrecognisedDepositWriter for PgDataService {
    async fn record_unrecognised_deposit(
        &self,
        deposit: &UnrecognisedDeposit,
    ) -> RepositoryResult<()> {
        let mut tx = self.pool.begin().await.map_err(sqlx_to_repo_error)?;

        // `ON CONFLICT DO NOTHING` on the dedupe key: a replayed block (the
        // monitor's own backfill/resubscribe paths can re-read one) must not
        // create a second row for a transfer already recorded.
        let inserted = sqlx::query(
            r#"
            INSERT INTO unrecognised_deposits (
                invoice_id, chain_id, to_address, token_address, amount,
                tx_hash, log_index, from_address, detected_at
            ) VALUES ($1, $2::caip2, $3, $4, $5::numeric, $6, $7, $8, $9)
            ON CONFLICT (chain_id, tx_hash, log_index) DO NOTHING
            "#,
        )
        .bind(deposit.invoice_id.as_str())
        .bind(&deposit.chain_id)
        .bind(&deposit.to_address)
        .bind(&deposit.token_address)
        .bind(&deposit.amount)
        .bind(&deposit.tx_hash)
        .bind(deposit.log_index)
        .bind(&deposit.from_address)
        .bind(deposit.detected_at)
        .execute(&mut *tx)
        .await
        .map_err(sqlx_to_repo_error)?;

        // A duplicate (already recorded) is a no-op, not a trim - trimming
        // on a row that was never inserted would evict an older, genuine
        // deposit to make room for nothing.
        if inserted.rows_affected() > 0 {
            sqlx::query(
                r#"
                DELETE FROM unrecognised_deposits
                WHERE id IN (
                    SELECT id FROM unrecognised_deposits
                    WHERE invoice_id = $1
                    ORDER BY detected_at DESC
                    OFFSET $2
                )
                "#,
            )
            .bind(deposit.invoice_id.as_str())
            .bind(MAX_UNRECOGNISED_DEPOSITS_PER_INVOICE)
            .execute(&mut *tx)
            .await
            .map_err(sqlx_to_repo_error)?;
        }

        tx.commit().await.map_err(sqlx_to_repo_error)?;
        Ok(())
    }
}

#[async_trait]
impl UnrecognisedDepositReader for PgDataService {
    async fn unrecognised_deposits_for_invoice(
        &self,
        invoice_id: &InvoiceId,
    ) -> RepositoryResult<Vec<UnrecognisedDeposit>> {
        let rows = sqlx::query(
            r#"
            SELECT invoice_id, chain_id::text AS chain_id, to_address, token_address,
                   amount::text AS amount, tx_hash, log_index, from_address, detected_at
            FROM unrecognised_deposits
            WHERE invoice_id = $1
            ORDER BY detected_at DESC
            "#,
        )
        .bind(invoice_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(sqlx_to_repo_error)?;

        Ok(rows
            .iter()
            .map(|r| UnrecognisedDeposit {
                invoice_id: InvoiceId(r.get("invoice_id")),
                chain_id: r.get("chain_id"),
                to_address: r.get("to_address"),
                token_address: r.get("token_address"),
                amount: r.get("amount"),
                tx_hash: r.get("tx_hash"),
                log_index: r.get("log_index"),
                from_address: r.get("from_address"),
                detected_at: r.get("detected_at"),
            })
            .collect())
    }
}
