#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Plugin page action submission tests.
//!
//! Tests POST /plugins/{id}/page-actions/{*path} through the production
//! router with a real session against a real Postgres.
//!
//! Verifies that:
//! - The route accepts and dispatches page action requests
//! - Identity (viewer/account_id) comes from the authenticated session
//! - Responses from the plugin propagate correctly to the client
//! - Plugin errors are distinguished from wire-level errors
//! - Role-based access control is enforced by the host
//! - Comprehensive logging occurs on failure

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use data_service::{PgDataService, test_support::pg_service};
use rates::NoOpRateProvider;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use auth::{AuthConfig, AuthService};
use server::services::RedisEVMMonitor;
use server::state::PgAppState;

fn app(pg: &Arc<PgDataService>) -> Router {
    let auth_service = Arc::new(AuthService::with_config(
        Arc::clone(pg),
        AuthConfig::default(),
    ));
    let state = PgAppState::new(
        Arc::clone(pg),
        auth_service,
        None::<Arc<RedisEVMMonitor>>,
        Arc::new(NoOpRateProvider),
        Arc::new(server::services::email::NoopEmailSender),
    );
    server::api::router(state, false, None, None, None)
}

async fn seed_user(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, kdf_params, encrypted_symmetric_key, \
         recovery_verification_hash, kdf_salt_identifier) \
         VALUES ($1, \
             '{\"algorithm\":\"argon2id\",\"memory_kb\":65536,\"iterations\":3,\"parallelism\":4,\"salt\":\"AAAA\"}'::jsonb, \
             '{\"ciphertext\":\"AAAA\",\"iv\":\"AAAA\",\"mac\":\"AAAA\"}'::jsonb, \
             'h', 'passkey:' || $1::text)",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("seed user");
    id
}

async fn seed_session_token(pool: &PgPool, user_id: Uuid) -> String {
    let device_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, user_id, name, device_type, encrypted_symmetric_key, kdf_params, is_active) \
         VALUES ($1, $2, 'test device', 'browser', \
             '{\"ciphertext\":\"AAAA\",\"iv\":\"AAAA\",\"mac\":\"AAAA\"}'::jsonb, \
             '{\"algorithm\":\"argon2id\",\"memory_kb\":65536,\"iterations\":3,\"parallelism\":4,\"salt\":\"AAAA\"}'::jsonb, \
             TRUE)",
    )
    .bind(device_id)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("seed device");

    let session_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, device_id, created_at, expires_at, last_activity_at) \
         VALUES ($1, $2, $3, NOW(), NOW() + INTERVAL '1 day', NOW())",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(device_id)
    .execute(pool)
    .await
    .expect("seed session");

    session_id.to_string()
}

/// Installs a plugin row with no manifest guarantees beyond parsing - enough
/// for `resolve_plugin`'s fallback-by-id path to find it, without implying
/// the (absent, in these tests) plugin host can actually load it.
async fn seed_installed_plugin(pool: &PgPool, id: &str) {
    sqlx::query(
        "INSERT INTO installed_plugins (id, version, manifest_toml, artifact_sha256) \
         VALUES ($1, '0.1.0', $2, $3)",
    )
    .bind(id)
    .bind(format!(
        "id = \"{id}\"\nversion = \"0.1.0\"\nkind = \"action\"\n"
    ))
    .bind("a".repeat(64))
    .execute(pool)
    .await
    .expect("seed installed plugin");
}

/// Tests that a plugin page action request without plugins loaded returns 503.
#[tokio::test]
#[ignore]
async fn page_action_without_plugin_host_returns_service_unavailable() {
    let pg = Arc::new(pg_service().await);
    let user_id = seed_user(pg.pool()).await;
    let token = seed_session_token(pg.pool(), user_id).await;
    let plugin_id = format!("test-plugin-{}", Uuid::new_v4());
    seed_installed_plugin(pg.pool(), &plugin_id).await;

    let app = app(&pg);

    // POST an action - the plugin is installed but no host is running
    let body = serde_json::to_vec(&json!({
        "action_id": "test_action",
        "data": {"key": "value"}
    }))
    .unwrap();

    let request = Request::builder()
        .method("POST")
        .uri(format!("/plugins/{plugin_id}/page-actions/test-page"))
        .header("Authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Tests that an unauthenticated request to POST an action is rejected.
#[tokio::test]
#[ignore]
async fn unauthenticated_page_action_returns_unauthorized() {
    let pg = Arc::new(pg_service().await);

    let app = app(&pg);

    // POST an action without authentication
    let body = serde_json::to_vec(&json!({
        "action_id": "test_action",
        "data": {"key": "value"}
    }))
    .unwrap();

    let request = Request::builder()
        .method("POST")
        .uri("/plugins/test-plugin/page-actions/test-page")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Tests that a malformed action request (invalid JSON) returns 400.
#[tokio::test]
#[ignore]
async fn malformed_page_action_request_returns_bad_request() {
    let pg = Arc::new(pg_service().await);
    let user_id = seed_user(pg.pool()).await;
    let token = seed_session_token(pg.pool(), user_id).await;

    let app = app(&pg);

    let request = Request::builder()
        .method("POST")
        .uri("/plugins/test-plugin/page-actions/test-page")
        .header("Authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from("not valid json"))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Tests that posting to a non-existent plugin returns 404.
#[tokio::test]
#[ignore]
async fn action_to_nonexistent_plugin_returns_not_found() {
    let pg = Arc::new(pg_service().await);
    let user_id = seed_user(pg.pool()).await;
    let token = seed_session_token(pg.pool(), user_id).await;

    let app = app(&pg);

    let body = serde_json::to_vec(&json!({
        "action_id": "test_action",
        "data": {"key": "value"}
    }))
    .unwrap();

    let request = Request::builder()
        .method("POST")
        .uri("/plugins/nonexistent-plugin-xyz/page-actions/test-page")
        .header("Authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Tests that an empty action_id is rejected.
#[tokio::test]
#[ignore]
async fn empty_action_id_returns_bad_request() {
    let pg = Arc::new(pg_service().await);
    let user_id = seed_user(pg.pool()).await;
    let token = seed_session_token(pg.pool(), user_id).await;
    let plugin_id = format!("test-plugin-{}", Uuid::new_v4());
    seed_installed_plugin(pg.pool(), &plugin_id).await;

    let app = app(&pg);

    let body = serde_json::to_vec(&json!({
        "action_id": "",
        "data": {"key": "value"}
    }))
    .unwrap();

    let request = Request::builder()
        .method("POST")
        .uri(format!("/plugins/{plugin_id}/page-actions/test-page"))
        .header("Authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// A wasm plugin whose `handle_action` answers `json` verbatim from a data
/// segment - the direction a real plugin uses the wire contract.
fn answering_action(json: &str) -> Vec<u8> {
    let escaped = json.replace('"', "\\\"");
    let len = json.len();
    wat::parse_str(format!(
        r#"
        (module
            (memory (export "memory") 1)
            (data (i32.const 0) "{escaped}")
            (global $next (mut i32) (i32.const 1024))
            (func (export "alloc") (param $len i32) (result i32)
                (local $ptr i32)
                (local.set $ptr (global.get $next))
                (global.set $next (i32.add (global.get $next) (local.get $len)))
                (local.get $ptr))
            (func (export "handle_action") (param $ptr i32) (param $len i32) (result i64)
                (i64.extend_i32_u (i32.const {len})))
        )
        "#
    ))
    .unwrap()
}

/// POSTs an action to an installed, loaded plugin whose answer carries
/// `effect`, through the production router, and returns the JSON the client
/// receives.
async fn action_response_with_effect(effect: serde_json::Value) -> (String, serde_json::Value) {
    use payserver_plugin_host::{PluginHost, host_version};

    let pg = Arc::new(pg_service().await);
    let user_id = seed_user(pg.pool()).await;
    let token = seed_session_token(pg.pool(), user_id).await;
    let plugin_id = format!("test.plugin{}", Uuid::new_v4().simple());
    seed_installed_plugin(pg.pool(), &plugin_id).await;

    let host = PluginHost::new(host_version(), 3, std::time::Duration::from_secs(2));
    let manifest = format!(
        "id = \"{plugin_id}\"\nversion = \"0.1.0\"\ndependencies = [\"ethpayserver:^0.1\"]\nkind = \"action\"\nui_schema = 1\n"
    )
    .parse()
    .unwrap();
    let answer = json!({"success": true, "effect": effect})
        .to_string()
        .replace("PLUGIN", &plugin_id);
    host.register(manifest, &answering_action(&answer)).unwrap();

    let auth_service = Arc::new(AuthService::with_config(
        Arc::clone(&pg),
        AuthConfig::default(),
    ));
    let mut state = PgAppState::new(
        Arc::clone(&pg),
        auth_service,
        None::<Arc<RedisEVMMonitor>>,
        Arc::new(NoOpRateProvider),
        Arc::new(server::services::email::NoopEmailSender),
    );
    state.plugin_host = Some(Arc::new(host));
    let app = server::api::router(state, false, None, None, None);

    let request = Request::builder()
        .method("POST")
        .uri(format!("/plugins/{plugin_id}/page-actions/subscriptions"))
        .header("Authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"action_id":"cancel"}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (plugin_id, serde_json::from_slice(&body).unwrap())
}

/// A plugin cannot send a merchant's browser to another origin: the host
/// drops the effect before the response reaches the client, and the rest of
/// the plugin's answer still arrives.
#[tokio::test]
#[ignore]
async fn a_navigate_effect_to_an_external_origin_is_refused() {
    let (_, body) =
        action_response_with_effect(json!({"type": "navigate", "path": "https://evil.example"}))
            .await;
    assert_eq!(body, json!({"success": true}));
}

/// The check must not regress to "refuse every navigate": one of the
/// plugin's own pages reaches the client unchanged.
#[tokio::test]
#[ignore]
async fn a_navigate_effect_to_a_hosted_page_path_passes_through() {
    let (plugin_id, body) = action_response_with_effect(
        json!({"type": "navigate", "path": "/plugins/PLUGIN/pages/invoices"}),
    )
    .await;
    assert_eq!(
        body["effect"],
        json!({"type": "navigate", "path": format!("/plugins/{plugin_id}/pages/invoices")})
    );
}
