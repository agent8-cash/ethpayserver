#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `PUT /stores/{id}/webhook` without `rotate_secret` must keep the stored
//! secret: a silent rotation breaks every receiver verifying signatures.
//! The stored row is read back from the database, not from the response.

use data_service::test_support::pg_service;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Json;
use axum::extract::{Path, State};
use sqlx::PgPool;
use uuid::Uuid;

use auth::{
    Result as AuthResult, Role, Session, SessionId, SessionService, Store, UserId, UserInfo,
};
use data_service::PgDataService;
use data_service::store_creation::StoreCreationWriter;
use rates::NoOpRateProvider;
use server::api::StoreScopedUser;
use server::api::stores::{ConfigureWebhookRequest, configure_store_webhook};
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

fn owner(id: Uuid) -> StoreScopedUser {
    StoreScopedUser(
        UserInfo {
            id: UserId(id),
            email: None,
            primary_wallet_address: None,
            created_at: chrono::Utc::now(),
            last_login_at: None,
            role: Role::User,
        },
        None,
    )
}

fn app_state(data_service: Arc<PgDataService>) -> PgAppState<UnusedSessionService> {
    PgAppState::new(
        data_service,
        Arc::new(UnusedSessionService),
        None,
        Arc::new(NoOpRateProvider),
        Arc::new(server::services::email::NoopEmailSender),
    )
}

fn put(url: &str, enabled: bool, rotate_secret: bool) -> Json<ConfigureWebhookRequest> {
    Json(ConfigureWebhookRequest {
        webhook_url: url.to_string(),
        enabled,
        rotate_secret,
    })
}

async fn stored_secret(pool: &PgPool, store_id: Uuid) -> String {
    sqlx::query_scalar("SELECT webhook_secret FROM store_webhooks WHERE store_id = $1")
        .bind(store_id)
        .fetch_one(pool)
        .await
        .expect("stored webhook row")
}

#[tokio::test]
#[ignore]
async fn put_without_rotate_keeps_the_stored_secret() {
    let pg = pg_service().await;
    let pool = pg.pool().clone();
    let user = seed_user(&pool).await;
    let store = Store::new(format!("store-{}", Uuid::new_v4()), UserId(user));
    pg.create_store_owned_by(&store, UserId(user))
        .await
        .expect("seed store");
    let store_id = store.id.0;
    let state = app_state(Arc::new(pg));

    // First configuration mints the secret.
    let first = configure_store_webhook(
        owner(user),
        State(state.clone()),
        Path(store_id),
        put("https://example.com/a", true, false),
    )
    .await
    .expect("first configure");
    let original = stored_secret(&pool, store_id).await;
    assert_eq!(first.0.webhook_secret.as_deref(), Some(original.as_str()));

    // Plain URL / enabled update must not touch it.
    let updated = configure_store_webhook(
        owner(user),
        State(state.clone()),
        Path(store_id),
        put("https://example.com/b", false, false),
    )
    .await
    .expect("update");
    assert_eq!(updated.0.webhook_url, "https://example.com/b");
    assert!(!updated.0.enabled);
    assert_eq!(stored_secret(&pool, store_id).await, original);

    // rotate_secret still rotates.
    let rotated = configure_store_webhook(
        owner(user),
        State(state),
        Path(store_id),
        put("https://example.com/b", true, true),
    )
    .await
    .expect("rotate");
    let new_secret = stored_secret(&pool, store_id).await;
    assert_ne!(new_secret, original);
    assert_eq!(
        rotated.0.webhook_secret.as_deref(),
        Some(new_secret.as_str())
    );
}
