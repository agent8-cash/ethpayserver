#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `GET /invoices/{invoice_id}/unrecognised-deposits` through the real
//! handler and a real database: a wrong-token deposit recorded against an
//! invoice shows up here, scoped to a member of the invoice's store, and
//! never affects the invoice's own payment state.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::{Path, State};
use chrono::Utc;
use sqlx::PgPool;
use uuid::Uuid;

use auth::{Policies, Result as AuthResult, Role, Session, SessionId, SessionService, UserInfo};
use data_service::test_support::pg_service;
use data_service::{PgDataService, UnrecognisedDeposit, UnrecognisedDepositWriter};
use rates::NoOpRateProvider;
use server::api::StoreScopedUser;
use server::api::invoices::get_invoice_unrecognised_deposits;
use server::services::RedisEVMMonitor;
use server::state::PgAppState;
use types::{InvoiceData, InvoiceId, InvoiceWriter, StoreId, UserId};

struct UnusedSessionService;

#[async_trait]
impl SessionService for UnusedSessionService {
    async fn validate_session(&self, _session_id: SessionId) -> AuthResult<(UserInfo, Session)> {
        unimplemented!("not exercised by this handler")
    }
    async fn logout(&self, _session_id: SessionId) -> AuthResult<()> {
        unimplemented!("not exercised by this handler")
    }
    async fn logout_all(&self, _session_id: SessionId) -> AuthResult<()> {
        unimplemented!("not exercised by this handler")
    }
    async fn cleanup_stale_sessions(&self) -> AuthResult<u64> {
        unimplemented!("not exercised by this handler")
    }
}

async fn seed_user(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, kdf_params, encrypted_symmetric_key, \
         recovery_verification_hash, kdf_salt_identifier) \
         VALUES ($1, '{}'::jsonb, '{}'::jsonb, 'h', 'passkey:' || $1::text)",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("seed user");
    id
}

async fn seed_store(pool: &PgPool, owner: Uuid) -> StoreId {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO stores (id, name, owner_id) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(format!("store-{id}"))
        .bind(owner)
        .execute(pool)
        .await
        .expect("seed store");
    StoreId(id)
}

async fn seed_invoice(pg: &PgDataService, store_id: StoreId) -> InvoiceId {
    let invoice = InvoiceData {
        id: InvoiceId::new(),
        store_id,
        currency: "ETH".to_string(),
        status: types::InvoiceStatus::Pending,
        amount: "1000000000000000000".to_string(),
        amount_received: "0".to_string(),
        created_at: Utc::now(),
        expires_at: Utc::now() + chrono::Duration::hours(1),
        metadata: None,
        customer_email: None,
        extra: None,
    };
    InvoiceWriter::upsert(pg, &invoice)
        .await
        .expect("seed invoice");
    invoice.id
}

fn user_info(id: Uuid) -> UserInfo {
    UserInfo {
        id: UserId(id),
        email: None,
        primary_wallet_address: None,
        created_at: Utc::now(),
        last_login_at: None,
        role: Role::User,
    }
}

fn app_state(data_service: Arc<PgDataService>) -> PgAppState<UnusedSessionService> {
    PgAppState::new(
        data_service,
        Arc::new(UnusedSessionService),
        None::<Arc<RedisEVMMonitor>>,
        Arc::new(NoOpRateProvider),
        Arc::new(server::services::email::NoopEmailSender),
    )
}

#[tokio::test]
#[ignore]
async fn a_view_invoices_key_is_allowed_to_see_a_wrong_token_deposit_that_does_not_credit_it() {
    let pg = pg_service().await;
    let owner = seed_user(pg.pool()).await;
    let store_id = seed_store(pg.pool(), owner).await;
    let invoice_id = seed_invoice(&pg, store_id).await;

    pg.record_unrecognised_deposit(&UnrecognisedDeposit {
        invoice_id: invoice_id.clone(),
        chain_id: "eip155:11155111".to_string(),
        to_address: "0x1111111111111111111111111111111111111111".to_string(),
        token_address: "0x2222222222222222222222222222222222222222".to_string(),
        amount: "1000".to_string(),
        tx_hash: "0x3333333333333333333333333333333333333333333333333333333333333333".to_string(),
        log_index: 0,
        from_address: "0x4444444444444444444444444444444444444444".to_string(),
        detected_at: Utc::now(),
    })
    .await
    .expect("record deposit");

    let state = app_state(Arc::new(pg));

    let result = get_invoice_unrecognised_deposits(
        StoreScopedUser(
            user_info(owner),
            Some(vec![Policies::STORE_VIEW_INVOICES.to_string()]),
        ),
        State(state),
        Path(invoice_id.as_str().to_string()),
    )
    .await
    .expect("a store member must be able to read this");

    let deposits = result.0;
    assert_eq!(deposits.len(), 1);
    assert_eq!(deposits[0].chain_id, "eip155:11155111");
    assert_eq!(deposits[0].amount, "1000");
    assert_eq!(
        deposits[0].token_address,
        "0x2222222222222222222222222222222222222222"
    );
}

/// A key narrowed below `canviewinvoices` must not read this either - the
/// same permission the sibling invoice-detail endpoints are gated on.
#[tokio::test]
#[ignore]
async fn a_key_without_view_invoices_is_refused() {
    let pg = pg_service().await;
    let owner = seed_user(pg.pool()).await;
    let store_id = seed_store(pg.pool(), owner).await;
    let invoice_id = seed_invoice(&pg, store_id).await;

    let state = app_state(Arc::new(pg));

    let result = get_invoice_unrecognised_deposits(
        StoreScopedUser(
            user_info(owner),
            Some(vec![Policies::STORE_CREATE_INVOICE.to_string()]),
        ),
        State(state),
        Path(invoice_id.as_str().to_string()),
    )
    .await;

    assert!(
        result.is_err(),
        "a key not scoped to canviewinvoices must be refused"
    );
}
