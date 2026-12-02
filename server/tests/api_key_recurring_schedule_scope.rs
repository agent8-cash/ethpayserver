#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Recurring invoice schedules name who gets billed and for how much, so all
//! five handlers sit behind `require_store_settings_permission`. Each is
//! driven here with a real non-admin owner and a real `Some(scope)` in both
//! directions, plus store-id scoping, validation, soft cancel and the FK
//! cascade.

use data_service::test_support::pg_service;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use auth::{
    Policies, Result as AuthResult, Role, Session, SessionId, SessionService, Store, UserId,
    UserInfo,
};
use data_service::PgDataService;
use data_service::store_creation::StoreCreationWriter;
use rates::NoOpRateProvider;
use server::api::StoreScopedUser;
use server::api::stores::{
    CreateRecurringScheduleRequest, UpdateRecurringScheduleRequest, create_recurring_schedule,
    delete_recurring_schedule, get_recurring_schedule, list_recurring_schedules,
    update_recurring_schedule,
};
use server::state::PgAppState;

struct UnusedSessionService;

#[async_trait]
impl SessionService for UnusedSessionService {
    async fn validate_session(&self, _session_id: SessionId) -> AuthResult<(UserInfo, Session)> {
        unimplemented!("not exercised by these handlers")
    }
    async fn logout(&self, _session_id: SessionId) -> AuthResult<()> {
        unimplemented!("not exercised by these handlers")
    }
    async fn logout_all(&self, _session_id: SessionId) -> AuthResult<()> {
        unimplemented!("not exercised by these handlers")
    }
    async fn cleanup_stale_sessions(&self) -> AuthResult<u64> {
        unimplemented!("not exercised by these handlers")
    }
}

type State_ = PgAppState<UnusedSessionService>;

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

fn user(id: Uuid, scope: Option<Vec<String>>) -> StoreScopedUser {
    StoreScopedUser(
        UserInfo {
            id: UserId(id),
            email: None,
            primary_wallet_address: None,
            created_at: Utc::now(),
            last_login_at: None,
            role: Role::User,
        },
        scope,
    )
}

fn settings() -> String {
    Policies::STORE_MODIFY_SETTINGS.to_string()
}

fn invoice_only() -> String {
    Policies::STORE_CREATE_INVOICE.to_string()
}

async fn seed_store(pg: &PgDataService, owner: Uuid) -> Uuid {
    let store = Store::new(format!("store-{}", Uuid::new_v4()), UserId(owner));
    pg.create_store_owned_by(&store, UserId(owner))
        .await
        .expect("seed store owned by user, whose Owner role grants canmodifystoresettings");
    store.id.0
}

/// An owner, one store of theirs, the app state, and a pool for direct SQL.
async fn setup() -> (State_, Uuid, Uuid, PgPool) {
    let pg = pg_service().await;
    let pool = pg.pool().clone();
    let owner = seed_user(&pool).await;
    let store = seed_store(&pg, owner).await;
    let state = PgAppState::new(
        Arc::new(pg),
        Arc::new(UnusedSessionService),
        None,
        Arc::new(NoOpRateProvider),
        Arc::new(server::services::email::NoopEmailSender),
    );
    (state, owner, store, pool)
}

fn valid() -> CreateRecurringScheduleRequest {
    CreateRecurringScheduleRequest {
        customer_email: "customer@example.com".to_string(),
        amount: "25.50".to_string(),
        currency: "usd".to_string(),
        period: "monthly".to_string(),
        next_due_at: Utc::now() + Duration::days(10),
        lead_days: None,
    }
}

/// A valid create request with one field broken.
fn bad(
    what: &'static str,
    edit: impl FnOnce(&mut CreateRecurringScheduleRequest),
) -> (&'static str, CreateRecurringScheduleRequest) {
    let mut req = valid();
    edit(&mut req);
    (what, req)
}

fn no_change() -> UpdateRecurringScheduleRequest {
    UpdateRecurringScheduleRequest {
        customer_email: None,
        amount: None,
        currency: None,
        period: None,
        next_due_at: None,
        lead_days: None,
        status: None,
    }
}

/// Seed a schedule through the real handler with a settings-scoped key.
async fn seed_schedule(state: &State_, owner: Uuid, store: Uuid) -> Uuid {
    let (status, Json(row)) = create_recurring_schedule(
        user(owner, Some(vec![settings()])),
        State(state.clone()),
        Path(store),
        Json(valid()),
    )
    .await
    .expect("seed schedule");
    assert_eq!(status, StatusCode::CREATED);
    row.id
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_modify_settings_can_create_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let (status, Json(row)) = create_recurring_schedule(
        user(owner, Some(vec![settings()])),
        State(state),
        Path(store),
        Json(valid()),
    )
    .await
    .expect("create");
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(row.store_id, store);
    assert_eq!(row.currency, "USD", "currency is upper-cased");
    assert_eq!(row.status, "active");
    assert_eq!(row.lead_days, 3, "lead_days defaults to 3");
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_create_invoice_is_refused_create_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let result = create_recurring_schedule(
        user(owner, Some(vec![invoice_only()])),
        State(state),
        Path(store),
        Json(valid()),
    )
    .await;
    assert_eq!(result.err(), Some(StatusCode::FORBIDDEN));
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_modify_settings_can_list_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let id = seed_schedule(&state, owner, store).await;
    let Json(rows) = list_recurring_schedules(
        user(owner, Some(vec![settings()])),
        State(state),
        Path(store),
    )
    .await
    .expect("list");
    assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![id]);
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_create_invoice_is_refused_list_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let result = list_recurring_schedules(
        user(owner, Some(vec![invoice_only()])),
        State(state),
        Path(store),
    )
    .await;
    assert_eq!(result.err(), Some(StatusCode::FORBIDDEN));
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_modify_settings_can_get_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let id = seed_schedule(&state, owner, store).await;
    let Json(row) = get_recurring_schedule(
        user(owner, Some(vec![settings()])),
        State(state),
        Path((store, id)),
    )
    .await
    .expect("get");
    assert_eq!(row.id, id);
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_create_invoice_is_refused_get_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let id = seed_schedule(&state, owner, store).await;
    let result = get_recurring_schedule(
        user(owner, Some(vec![invoice_only()])),
        State(state),
        Path((store, id)),
    )
    .await;
    assert_eq!(result.err(), Some(StatusCode::FORBIDDEN));
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_modify_settings_can_update_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let id = seed_schedule(&state, owner, store).await;
    let Json(row) = update_recurring_schedule(
        user(owner, Some(vec![settings()])),
        State(state),
        Path((store, id)),
        Json(UpdateRecurringScheduleRequest {
            amount: Some("40".to_string()),
            period: Some("yearly".to_string()),
            lead_days: Some(7),
            status: Some("paused".to_string()),
            ..no_change()
        }),
    )
    .await
    .expect("update");
    assert_eq!(row.period, "yearly");
    assert_eq!(row.lead_days, 7);
    assert_eq!(row.status, "paused");
    assert_eq!(
        row.customer_email, "customer@example.com",
        "absent field kept"
    );
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_create_invoice_is_refused_update_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let id = seed_schedule(&state, owner, store).await;
    let result = update_recurring_schedule(
        user(owner, Some(vec![invoice_only()])),
        State(state),
        Path((store, id)),
        Json(no_change()),
    )
    .await;
    assert_eq!(result.err(), Some(StatusCode::FORBIDDEN));
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_modify_settings_can_delete_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let id = seed_schedule(&state, owner, store).await;
    let result = delete_recurring_schedule(
        user(owner, Some(vec![settings()])),
        State(state),
        Path((store, id)),
    )
    .await;
    assert_eq!(result, Ok(StatusCode::NO_CONTENT));
}

#[tokio::test]
#[ignore]
async fn a_key_scoped_to_create_invoice_is_refused_delete_a_recurring_schedule() {
    let (state, owner, store, _) = setup().await;
    let id = seed_schedule(&state, owner, store).await;
    let result = delete_recurring_schedule(
        user(owner, Some(vec![invoice_only()])),
        State(state),
        Path((store, id)),
    )
    .await;
    assert_eq!(result, Err(StatusCode::FORBIDDEN));
}

/// A key scoped to store A is refused on store B's id (403); with store A's
/// id, store B's schedule is simply not there (404).
#[tokio::test]
#[ignore]
async fn a_key_scoped_to_one_store_is_refused_schedules_on_another() {
    let (state, owner, store_a, _) = setup().await;
    let store_b = seed_store(&state.data_service, owner).await;
    let in_a = seed_schedule(&state, owner, store_a).await;
    let in_b = seed_schedule(&state, owner, store_b).await;
    let scoped_a = || user(owner, Some(vec![format!("{}:{}", settings(), store_a)]));
    let st = || State(state.clone());

    let get = get_recurring_schedule(scoped_a(), st(), Path((store_b, in_b))).await;
    assert_eq!(get.err(), Some(StatusCode::FORBIDDEN));
    let put = update_recurring_schedule(scoped_a(), st(), Path((store_b, in_b)), Json(no_change()));
    assert_eq!(put.await.err(), Some(StatusCode::FORBIDDEN));
    let del = delete_recurring_schedule(scoped_a(), st(), Path((store_b, in_b))).await;
    assert_eq!(del, Err(StatusCode::FORBIDDEN));

    let get = get_recurring_schedule(scoped_a(), st(), Path((store_a, in_b))).await;
    assert_eq!(get.err(), Some(StatusCode::NOT_FOUND));
    let put = update_recurring_schedule(scoped_a(), st(), Path((store_a, in_b)), Json(no_change()));
    assert_eq!(put.await.err(), Some(StatusCode::NOT_FOUND));
    let del = delete_recurring_schedule(scoped_a(), st(), Path((store_a, in_b))).await;
    assert_eq!(del, Err(StatusCode::NOT_FOUND));

    // Store A's own schedule is still reachable with the same key.
    let ok = get_recurring_schedule(scoped_a(), st(), Path((store_a, in_a))).await;
    assert!(ok.is_ok());
}

#[tokio::test]
#[ignore]
async fn create_refuses_invalid_input() {
    let (state, owner, store, _) = setup().await;
    let cases = [
        bad("zero amount", |r| r.amount = "0".into()),
        bad("negative amount", |r| r.amount = "-1".into()),
        bad("non-decimal amount", |r| r.amount = "ten".into()),
        bad("amount finer than the column", |r| {
            r.amount = "1.0000000000000000001".into()
        }),
        bad("email without @", |r| r.customer_email = "nobody".into()),
        bad("email over 320 chars", |r| {
            r.customer_email = format!("{}@example.com", "a".repeat(320));
        }),
        bad("lead_days below 0", |r| r.lead_days = Some(-1)),
        bad("lead_days above 30", |r| r.lead_days = Some(31)),
        bad("unknown period", |r| r.period = "daily".into()),
        bad("next_due_at in the past", |r| {
            r.next_due_at = Utc::now() - Duration::days(1);
        }),
        bad("currency too short", |r| r.currency = "u".into()),
        bad("currency too long", |r| r.currency = "ABCDEFGHIJK".into()),
        bad("currency with symbol", |r| r.currency = "US$".into()),
    ];
    for (what, req) in cases {
        let result = create_recurring_schedule(
            user(owner, Some(vec![settings()])),
            State(state.clone()),
            Path(store),
            Json(req),
        )
        .await;
        assert_eq!(result.err(), Some(StatusCode::BAD_REQUEST), "{what}");
    }
    let Json(rows) = list_recurring_schedules(
        user(owner, Some(vec![settings()])),
        State(state),
        Path(store),
    )
    .await
    .expect("list");
    assert!(rows.is_empty(), "a refused create must insert nothing");
}

#[tokio::test]
#[ignore]
async fn cancel_is_soft_and_idempotent_and_blocks_put() {
    let (state, owner, store, _) = setup().await;
    let id = seed_schedule(&state, owner, store).await;
    let key = || user(owner, Some(vec![settings()]));

    for _ in 0..2 {
        let del = delete_recurring_schedule(key(), State(state.clone()), Path((store, id))).await;
        assert_eq!(del, Ok(StatusCode::NO_CONTENT));
    }
    let Json(rows) = list_recurring_schedules(key(), State(state.clone()), Path(store))
        .await
        .expect("list");
    assert_eq!(rows.len(), 1, "cancel keeps the row");
    assert_eq!(rows[0].status, "cancelled");

    let put = update_recurring_schedule(
        key(),
        State(state),
        Path((store, id)),
        Json(UpdateRecurringScheduleRequest {
            status: Some("active".into()),
            ..no_change()
        }),
    )
    .await;
    assert_eq!(put.err(), Some(StatusCode::CONFLICT));
}

#[tokio::test]
#[ignore]
async fn deleting_a_store_removes_its_schedules() {
    let (state, owner, store, pool) = setup().await;
    seed_schedule(&state, owner, store).await;
    sqlx::query("DELETE FROM stores WHERE id = $1")
        .bind(store)
        .execute(&pool)
        .await
        .expect("delete store");
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM store_recurring_invoice_schedules WHERE store_id = $1",
    )
    .bind(store)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(left, 0);
}
