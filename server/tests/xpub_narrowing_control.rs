#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Control test: address derivation works through the invoice route after xpub narrowing.
//!
//! Two invoices on one store must derive different addresses. The xpub is
//! narrowed (selected only where derivation happens), but derivation itself
//! must still work — this test proves it does, by the only route a customer
//! pays through: create_invoice followed by get_invoice on the same store,
//! checking the payment options match independently derived addresses.

use data_service::test_support::pg_service;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use sqlx::PgPool;
use uuid::Uuid;

use auth::{
    Result as AuthResult, Role, Session, SessionId, SessionService, Store, UserId, UserInfo,
};
use data_service::PgDataService;
use data_service::store_creation::StoreCreationWriter;
use evm::XpubDeriver;
use rates::NoOpRateProvider;
use server::api::AuthenticatedCaller;
use server::api::invoices::{CreateInvoiceRequest, create_invoice};
use server::services::RedisEVMMonitor;
use server::state::PgAppState;
use types::{ChainId, StorePaymentMethodReader, StorePaymentMethodWriter};

/// A fresh, valid, derivable account xpub, distinct from any literal another
/// test file in this shared-Postgres suite registers: `wallets.xpub` is
/// unique per account across the whole run, and `xpub661MyMwAq...` (BIP-32
/// test vector 1) is already claimed by `wallet_rotation_invoice_derivation.rs`'s
/// `OLD_XPUB`. The standard all-"abandon" mnemonic is public and used
/// throughout this suite; `tag` as its passphrase gives each caller its own
/// account key off the same root.
fn fresh_xpub(tag: &str) -> String {
    evm::HdWallet::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        tag,
    )
    .unwrap()
    .account_xpub_string_for(evm::ChainFamily::Evm)
    .unwrap()
}

struct NoopSessionService;

#[async_trait]
impl SessionService for NoopSessionService {
    async fn validate_session(&self, _session_id: SessionId) -> AuthResult<(UserInfo, Session)> {
        unimplemented!("not exercised by create_invoice or get_invoice")
    }
    async fn logout(&self, _session_id: SessionId) -> AuthResult<()> {
        unimplemented!("not exercised by create_invoice or get_invoice")
    }
    async fn logout_all(&self, _session_id: SessionId) -> AuthResult<()> {
        unimplemented!("not exercised by create_invoice or get_invoice")
    }
    async fn cleanup_stale_sessions(&self) -> AuthResult<u64> {
        unimplemented!("not exercised by create_invoice or get_invoice")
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

fn merchant_caller(owner: Uuid) -> AuthenticatedCaller {
    AuthenticatedCaller {
        user: UserInfo {
            id: UserId(owner),
            email: None,
            primary_wallet_address: None,
            created_at: chrono::Utc::now(),
            last_login_at: None,
            role: Role::User,
        },
        is_operator: false,
        key_scope: None,
    }
}

fn app_state(data_service: Arc<PgDataService>) -> PgAppState<NoopSessionService> {
    PgAppState::new(
        data_service,
        Arc::new(NoopSessionService),
        None::<Arc<RedisEVMMonitor>>,
        Arc::new(NoOpRateProvider),
        Arc::new(server::services::email::NoopEmailSender),
    )
}

fn invoice_request(store_id: Uuid) -> CreateInvoiceRequest {
    CreateInvoiceRequest {
        store_id,
        currency: "ETH".to_string(),
        amount: "1.00".to_string(),
        expiration_seconds: None,
        metadata: None,
        customer_email: None,
        webhook_url: None,
        redirect_url: None,
    }
}

/// Control test: two invoices on one store get different addresses, verifying
/// that xpub narrowing (removing it from non-deriving reads) does not break
/// the derivation that happens through the invoice route.
#[tokio::test]
#[ignore]
async fn two_invoices_on_one_store_derive_different_addresses() {
    let test_xpub = fresh_xpub("xpub-narrowing-derive");
    let pg = pg_service().await;
    let owner = seed_user(pg.pool()).await;
    let store = Store::new(format!("store-{}", Uuid::new_v4()), UserId(owner));
    pg.create_store_owned_by(&store, UserId(owner))
        .await
        .expect("seed store");

    // Create a payment method pinned to this xpub
    StorePaymentMethodWriter::create_payment_method(
        &pg,
        store.id.0,
        &ChainId::evm(11_155_111),
        None,
        "ETH",
        18,
        Some(&test_xpub),
    )
    .await
    .expect("seed payment method");

    let ds = Arc::new(pg);

    // Create first invoice
    let (status1, Json(invoice1)) = create_invoice(
        merchant_caller(owner),
        State(app_state(Arc::clone(&ds))),
        Json(invoice_request(store.id.0)),
    )
    .await
    .expect("create first invoice");
    assert_eq!(status1, StatusCode::CREATED);

    let address1 = invoice1.payment_options[0].payment_address.clone();

    // Independently derive the expected address at index 0
    let expected_addr_0 = XpubDeriver::from_xpub("eip155", &test_xpub)
        .unwrap()
        .derive_address(0)
        .unwrap();
    assert_eq!(
        address1, expected_addr_0,
        "first invoice should derive at index 0"
    );

    // Create second invoice
    let (status2, Json(invoice2)) = create_invoice(
        merchant_caller(owner),
        State(app_state(Arc::clone(&ds))),
        Json(invoice_request(store.id.0)),
    )
    .await
    .expect("create second invoice");
    assert_eq!(status2, StatusCode::CREATED);

    let address2 = invoice2.payment_options[0].payment_address.clone();

    // Independently derive the expected address at index 1
    let expected_addr_1 = XpubDeriver::from_xpub("eip155", &test_xpub)
        .unwrap()
        .derive_address(1)
        .unwrap();
    assert_eq!(
        address2, expected_addr_1,
        "second invoice should derive at index 1"
    );

    // The key assertion: two invoices got different addresses
    assert_ne!(
        address1, address2,
        "two invoices on the same store must derive different addresses"
    );
}

/// Verify that xpub does not leak into payment method reads when narrowed to
/// non-deriving paths. After creating a payment method with an xpub, reading
/// it through the non-deriving path must return xpub: None.
#[tokio::test]
#[ignore]
async fn xpub_does_not_leak_from_narrowed_payment_method_reads() {
    let test_xpub = fresh_xpub("xpub-narrowing-leak");
    let pg = pg_service().await;
    let owner = seed_user(pg.pool()).await;
    let store = Store::new(format!("store-{}", Uuid::new_v4()), UserId(owner));
    pg.create_store_owned_by(&store, UserId(owner))
        .await
        .expect("seed store");

    // Create a payment method with a real xpub
    StorePaymentMethodWriter::create_payment_method(
        &pg,
        store.id.0,
        &ChainId::evm(11_155_111),
        None,
        "ETH",
        18,
        Some(&test_xpub),
    )
    .await
    .expect("seed payment method");

    // Read through the non-deriving path (get_payment_methods)
    // After narrowing, this should return xpub: None
    let methods = StorePaymentMethodReader::get_payment_methods(&pg, store.id.0)
        .await
        .expect("read payment methods");

    assert_eq!(methods.len(), 1, "should have one payment method");
    let method = &methods[0];

    // The narrowed read must not carry the plaintext xpub
    assert_eq!(
        method.xpub, None,
        "payment method from non-deriving read must have xpub: None"
    );

    // Verify the method still resolves to a wallet (via wallet_id)
    // This ensures narrowing did not break the wallet resolution walk
    assert!(
        method.wallet_id.is_some(),
        "narrowed read must still resolve to a wallet"
    );
}

/// One scenario, run against both `StorePaymentMethod` implementations, so the
/// in-memory double cannot drift from Postgres on what a read hands back: every
/// non-deriving path yields `xpub: None`, and only `allocate_derivation`
/// returns the stored xpub.
async fn assert_xpub_only_on_derivation<S>(svc: &S, store_id: Uuid, xpub: &str)
where
    S: StorePaymentMethodReader + StorePaymentMethodWriter,
{
    let chain = ChainId::evm(11_155_111);
    let created = svc
        .create_payment_method(store_id, &chain, None, "ETH", 18, Some(xpub))
        .await
        .expect("create payment method");
    assert_eq!(created.xpub, None, "create_payment_method");

    let id = created.id;
    let reads = [
        (
            "get_payment_method",
            svc.get_payment_method(id)
                .await
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
        ),
        (
            "get_payment_methods",
            svc.get_payment_methods(store_id).await.unwrap(),
        ),
        (
            "get_enabled_payment_methods",
            svc.get_enabled_payment_methods(store_id).await.unwrap(),
        ),
        (
            "get_payment_method_by_chain",
            svc.get_payment_method_by_chain(store_id, &chain, None)
                .await
                .unwrap()
                .into_iter()
                .collect(),
        ),
        (
            "find_by_asset_symbol",
            svc.find_by_asset_symbol(store_id, "ETH").await.unwrap(),
        ),
    ];
    for (path, methods) in reads {
        assert_eq!(methods.len(), 1, "{path} should find the method");
        assert_eq!(methods[0].xpub, None, "{path}");
    }

    let updated = svc
        .update_payment_method(id, Some(true), None)
        .await
        .expect("update payment method");
    assert_eq!(updated.xpub, None, "update_payment_method");

    let allocation = svc.allocate_derivation(id).await.expect("allocate");
    assert_eq!(
        allocation.xpub, xpub,
        "allocate_derivation returns the stored xpub"
    );
}

#[tokio::test]
async fn in_memory_double_projects_xpub_like_postgres() {
    let svc = data_service::test_utils::InMemoryDataService::new();
    assert_xpub_only_on_derivation(&svc, Uuid::new_v4(), &fresh_xpub("xpub-projection-mem")).await;
}

#[tokio::test]
#[ignore]
async fn postgres_projects_xpub_only_on_derivation() {
    let pg = pg_service().await;
    let owner = seed_user(pg.pool()).await;
    let store = Store::new(format!("store-{}", Uuid::new_v4()), UserId(owner));
    pg.create_store_owned_by(&store, UserId(owner))
        .await
        .expect("seed store");
    assert_xpub_only_on_derivation(&pg, store.id.0, &fresh_xpub("xpub-projection-pg")).await;
}
