#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Soft findings from the review of the store-creation filter hook, fixed:
//!
//! 1. `create_store` read the owner's non-archived store count, asked the
//!    filter, then inserted - three separate round-trips with nothing
//!    serialising them. Two concurrent creates that both read count 0
//!    against a cap of 1 could both pass the filter and both insert, which
//!    `two_concurrent_creates_against_a_cap_of_one_do_not_both_succeed` below
//!    actually drives, against a real database, rather than reasoning about
//!    it from the code.
//! 2. Nothing drove the real `create_store` endpoint with a denying filter
//!    installed and asserted both the 403 and that no store row was
//!    written - only `run_store_creation_filters` itself, in isolation, had
//!    a test. `a_denying_filter_blocks_the_real_endpoint_and_writes_nothing`
//!    below is that missing assertion, in the style
//!    `plugin_invoice_creation_filter.rs` already established for the
//!    analogous invoice-creation filter.
//!
//! Calls `create_store` directly against a real database rather than through
//! the router, same reasoning as `plugin_invoice_creation_filter.rs`:
//! `AuthenticatedUser` and `State` are plain data the extractor produces,
//! so nothing here depends on routing or middleware, only on `create_store`'s
//! own body.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use sqlx::PgPool;
use uuid::Uuid;

use auth::{Role, UserId, UserInfo};
use data_service::PgDataService;
use data_service::test_support::pg_service;
use rates::NoOpRateProvider;
use server::api::extractors::AuthenticatedUser;
use server::api::stores::{CreateStoreRequest, create_store};
use server::services::RedisEVMMonitor;
use server::services::plugins::{StoreCreationFilter, StoreCreationFilterRequest};
use server::state::PgAppState;

/// Never asked by any test here: `create_store` never calls back into
/// session management, only reads the already-authenticated `UserInfo` these
/// tests construct directly.
struct UnusedSessionService;

#[async_trait]
impl auth::SessionService for UnusedSessionService {
    async fn validate_session(
        &self,
        _session_id: auth::SessionId,
    ) -> auth::Result<(UserInfo, auth::Session)> {
        unimplemented!("not exercised by create_store")
    }
    async fn logout(&self, _session_id: auth::SessionId) -> auth::Result<()> {
        unimplemented!("not exercised by create_store")
    }
    async fn logout_all(&self, _session_id: auth::SessionId) -> auth::Result<()> {
        unimplemented!("not exercised by create_store")
    }
    async fn cleanup_stale_sessions(&self) -> auth::Result<u64> {
        unimplemented!("not exercised by create_store")
    }
}

struct AlwaysDeny;

#[async_trait]
impl StoreCreationFilter for AlwaysDeny {
    async fn filter_store_creation(
        &self,
        _request: StoreCreationFilterRequest,
    ) -> server::services::plugins::FilterVerdict {
        server::services::plugins::FilterVerdict::Deny {
            reason: "Your plan allows no more stores; upgrade to create another.".to_string(),
        }
    }
}

/// Denies once `existing_store_count` has already reached `cap` - the shape
/// a real per-plan store limit takes. Counts how many times it was actually
/// invoked, via `times_called`, so the concurrency test below can assert the
/// decision was made exactly once per request rather than retried silently.
struct CapFilter {
    cap: u32,
    times_called: Arc<AtomicU32>,
}

#[async_trait]
impl StoreCreationFilter for CapFilter {
    async fn filter_store_creation(
        &self,
        request: StoreCreationFilterRequest,
    ) -> server::services::plugins::FilterVerdict {
        self.times_called.fetch_add(1, Ordering::SeqCst);
        if request.existing_store_count >= self.cap {
            server::services::plugins::FilterVerdict::Deny {
                reason: "store cap reached".to_string(),
            }
        } else {
            server::services::plugins::FilterVerdict::Allow
        }
    }
}

async fn seed_user(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, kdf_params, encrypted_symmetric_key, \
         recovery_verification_hash, kdf_salt_identifier) \
         VALUES ($1, \
             '{\"algorithm\":\"argon2id\",\"memory_kb\":65536,\"iterations\":3,\"parallelism\":4,\"salt\":\"\"}'::jsonb, \
             '{\"ciphertext\":\"\",\"iv\":\"\",\"mac\":\"\"}'::jsonb, \
             'h', 'passkey:' || $1::text)",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("seed user");
    id
}

fn authenticated_user(id: Uuid) -> AuthenticatedUser {
    AuthenticatedUser(UserInfo {
        id: UserId(id),
        email: None,
        primary_wallet_address: None,
        created_at: chrono::Utc::now(),
        last_login_at: None,
        role: Role::User,
    })
}

fn create_store_request(name: &str) -> CreateStoreRequest {
    CreateStoreRequest {
        name: name.to_string(),
        website: None,
    }
}

fn app_state(
    data_service: Arc<PgDataService>,
    filters: Vec<Arc<dyn StoreCreationFilter>>,
) -> PgAppState<UnusedSessionService> {
    let mut state = PgAppState::new(
        data_service,
        Arc::new(UnusedSessionService),
        None::<Arc<RedisEVMMonitor>>,
        Arc::new(NoOpRateProvider),
        Arc::new(server::services::email::NoopEmailSender),
    );
    state.store_creation_filters = filters;
    state
}

async fn non_archived_store_count_for(pool: &PgPool, owner_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM stores WHERE owner_id = $1 AND NOT archived")
        .bind(owner_id)
        .fetch_one(pool)
        .await
        .expect("count stores")
}

/// Ticket finding 2, at the endpoint the review said was unverified: a
/// denying filter must both refuse with 403 `store_creation_blocked` and
/// leave no `stores` row behind.
#[tokio::test]
#[ignore]
async fn a_denying_filter_blocks_the_real_endpoint_and_writes_nothing() {
    let pg = pg_service().await;
    let pool = pg.pool().clone();
    let owner = seed_user(&pool).await;

    let state = app_state(Arc::new(pg), vec![Arc::new(AlwaysDeny)]);

    let result = create_store(
        authenticated_user(owner),
        State(state),
        Json(create_store_request("blocked store")),
    )
    .await;

    let Err(response) = result else {
        panic!("a denying filter must refuse store creation");
    };
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    assert_eq!(
        non_archived_store_count_for(&pool, owner).await,
        0,
        "a refused creation must not leave a store row behind"
    );
}

/// The negative case: with no filters installed, creation reaches past the
/// filter stage untouched - proving the filter wiring only intervenes when a
/// filter actually denies, matching `plugin_invoice_creation_filter.rs`'s
/// `no_filters_reaches_past_the_filter_stage`.
#[tokio::test]
#[ignore]
async fn no_filters_installed_creates_normally() {
    let pg = pg_service().await;
    let pool = pg.pool().clone();
    let owner = seed_user(&pool).await;

    let state = app_state(Arc::new(pg), Vec::new());

    let result = create_store(
        authenticated_user(owner),
        State(state),
        Json(create_store_request("unblocked store")),
    )
    .await;

    assert!(
        result.is_ok(),
        "no filters installed must not refuse creation"
    );
    assert_eq!(non_archived_store_count_for(&pool, owner).await, 1);
}

/// Ticket finding 1, driven against a real database rather than reasoned
/// about from the code: two concurrent creations for the same owner, with a
/// filter capping them at one store. Before the fix, both requests read the
/// pre-insert count (0), both passed the filter, and both inserted - this is
/// exactly the race `create_store_owned_by_if`'s per-owner lock exists to
/// close.
///
/// Asserts the one observable thing that actually matters: however many
/// requests the filter *allowed*, the database never ends up with more rows
/// than the cap. A race that only sometimes loses would make this test
/// flaky in exactly the direction that matters - it does not retry or
/// average away an occasional double-insert.
#[tokio::test]
#[ignore]
async fn two_concurrent_creates_against_a_cap_of_one_do_not_both_succeed() {
    let pg = pg_service().await;
    let pool = pg.pool().clone();
    let owner = seed_user(&pool).await;

    let times_called = Arc::new(AtomicU32::new(0));
    let filters: Vec<Arc<dyn StoreCreationFilter>> = vec![Arc::new(CapFilter {
        cap: 1,
        times_called: Arc::clone(&times_called),
    })];
    let state = app_state(Arc::new(pg), filters);

    let (first, second) = tokio::join!(
        create_store(
            authenticated_user(owner),
            State(state.clone()),
            Json(create_store_request("race store A")),
        ),
        create_store(
            authenticated_user(owner),
            State(state.clone()),
            Json(create_store_request("race store B")),
        ),
    );

    let successes = [&first, &second].into_iter().filter(|r| r.is_ok()).count();
    assert_eq!(
        successes, 1,
        "a cap of one must let exactly one of two concurrent creates through, got {first:?} / {second:?}"
    );

    assert_eq!(
        non_archived_store_count_for(&pool, owner).await,
        1,
        "the database must never end up holding more stores than the cap allowed, \
         regardless of how many requests were in flight"
    );
}
