#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Per-store value caps: `GET/PUT/DELETE /stores/{id}/limits`.
//!
//! Driven through the real router with a real `Authorization: Bearer` key, so
//! the routes, the extractors, the permission guard and the handlers are all
//! on the path. Needs `DATABASE_URL`; runs in CI's `--run-ignored` step.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

use auth::{AuthConfig, AuthService, Store, UserId};
use data_service::PgDataService;
use data_service::store_creation::StoreCreationWriter;
use data_service::test_support::pg_service;
use rates::NoOpRateProvider;
use server::services::RedisEVMMonitor;
use server::state::PgAppState;

struct Merchant {
    user_id: Uuid,
    store_id: Uuid,
    key: String,
}

async fn seed_key(pg: &PgDataService, user_id: Uuid, permissions: Option<Vec<String>>) -> String {
    let key = format!("ak_test_{}", Uuid::new_v4());
    sqlx::query(
        "INSERT INTO api_keys (id, user_id, name, key_hash, key_prefix, permissions) \
         VALUES ($1, $2, 'limits test key', $3, 'ak_test', $4)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(hex::encode(Sha256::digest(key.as_bytes())))
    .bind(permissions)
    .execute(pg.pool())
    .await
    .expect("seed api key");
    key
}

/// A user, a store they own, and an unscoped API key.
async fn seed_merchant(pg: &PgDataService) -> Merchant {
    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, kdf_params, encrypted_symmetric_key, \
         recovery_verification_hash, kdf_salt_identifier) \
         VALUES ($1, \
             '{\"algorithm\":\"argon2id\",\"memory_kb\":65536,\"iterations\":3,\"parallelism\":4,\"salt\":\"\"}'::jsonb, \
             '{\"ciphertext\":\"\",\"iv\":\"\",\"mac\":\"\"}'::jsonb, \
             'h', 'passkey:' || $1::text)",
    )
    .bind(user_id)
    .execute(pg.pool())
    .await
    .expect("seed user");

    let store = Store::new(format!("store-{}", Uuid::new_v4()), UserId(user_id));
    pg.create_store_owned_by(&store, UserId(user_id))
        .await
        .expect("seed store");
    let key = seed_key(pg, user_id, None).await;
    Merchant {
        user_id,
        store_id: store.id.0,
        key,
    }
}

/// The router `main` serves, over the production auth-service type.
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

async fn call(
    app: &Router,
    key: &str,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {key}"));
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).expect("build request"))
        .await
        .expect("router call");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn caps(body: &Value) -> (Value, Value) {
    (
        body["max_invoice_amount"].clone(),
        body["daily_volume_cap"].clone(),
    )
}

#[tokio::test]
#[ignore]
async fn limits_roundtrip_via_router() {
    let pg = Arc::new(pg_service().await);
    let m = seed_merchant(&pg).await;
    let app = app(&pg);
    let uri = format!("/stores/{}/limits", m.store_id);

    // Unset by default: both null.
    let (status, body) = call(&app, &m.key, Method::GET, &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(caps(&body), (Value::Null, Value::Null));

    // Set one; the other stays unset.
    let (status, body) = call(
        &app,
        &m.key,
        Method::PUT,
        &uri,
        Some(json!({ "max_invoice_amount": "250.5" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(&app, &m.key, Method::GET, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["max_invoice_amount"]
            .as_str()
            .map(|s| s.parse::<f64>().unwrap()),
        Some(250.5)
    );
    assert_eq!(body["daily_volume_cap"], Value::Null);

    // Set the other; the first is kept.
    let (status, body) = call(
        &app,
        &m.key,
        Method::PUT,
        &uri,
        Some(json!({ "daily_volume_cap": "10000" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = call(&app, &m.key, Method::GET, &uri, None).await;
    assert_eq!(
        body["max_invoice_amount"]
            .as_str()
            .map(|s| s.parse::<f64>().unwrap()),
        Some(250.5)
    );
    assert_eq!(
        body["daily_volume_cap"]
            .as_str()
            .map(|s| s.parse::<f64>().unwrap()),
        Some(10000.0)
    );

    // DELETE clears both.
    let (status, _) = call(&app, &m.key, Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = call(&app, &m.key, Method::GET, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(caps(&body), (Value::Null, Value::Null));
}

#[tokio::test]
#[ignore]
async fn limits_reject_invalid() {
    let pg = Arc::new(pg_service().await);
    let m = seed_merchant(&pg).await;
    let app = app(&pg);
    let uri = format!("/stores/{}/limits", m.store_id);

    for field in ["max_invoice_amount", "daily_volume_cap"] {
        for bad in ["-1", "0", "abc"] {
            let (status, _) =
                call(&app, &m.key, Method::PUT, &uri, Some(json!({ field: bad }))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}={bad:?}");
        }
    }
    // A valid value next to an invalid one is not half-applied.
    let (status, _) = call(
        &app,
        &m.key,
        Method::PUT,
        &uri,
        Some(json!({ "max_invoice_amount": "5", "daily_volume_cap": "0" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, body) = call(&app, &m.key, Method::GET, &uri, None).await;
    assert_eq!(caps(&body), (Value::Null, Value::Null), "nothing stored");
}

#[tokio::test]
#[ignore]
async fn limits_require_the_store_settings_key_scope() {
    let pg = Arc::new(pg_service().await);
    let m = seed_merchant(&pg).await;
    let app = app(&pg);
    let uri = format!("/stores/{}/limits", m.store_id);
    let body = json!({ "max_invoice_amount": "1" });

    let invoice_only = seed_key(
        &pg,
        m.user_id,
        Some(vec!["ethpay.store.cancreateinvoice".into()]),
    )
    .await;
    for (method, body) in [
        (Method::GET, None),
        (Method::PUT, Some(body.clone())),
        (Method::DELETE, None),
    ] {
        let (status, _) = call(&app, &invoice_only, method.clone(), &uri, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} with an invoice-only key"
        );
    }

    // Positive control: the same user's key scoped to store settings works.
    let settings = seed_key(
        &pg,
        m.user_id,
        Some(vec!["ethpay.store.canmodifystoresettings".into()]),
    )
    .await;
    let (status, _) = call(&app, &settings, Method::PUT, &uri, Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&app, &settings, Method::GET, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&app, &settings, Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore]
async fn limits_cross_tenant_denied() {
    let pg = Arc::new(pg_service().await);
    let a = seed_merchant(&pg).await;
    let b = seed_merchant(&pg).await;
    let app = app(&pg);
    let b_uri = format!("/stores/{}/limits", b.store_id);

    let (status, _) = call(
        &app,
        &b.key,
        Method::PUT,
        &b_uri,
        Some(json!({ "daily_volume_cap": "42" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "B sets its own cap");

    let (status, _) = call(&app, &a.key, Method::GET, &b_uri, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "A must not read B's limits");
    let (status, _) = call(
        &app,
        &a.key,
        Method::PUT,
        &b_uri,
        Some(json!({ "daily_volume_cap": "1000000" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "A must not write B's limits");
    let (status, _) = call(&app, &a.key, Method::DELETE, &b_uri, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "A must not clear B's limits");

    // B's cap is untouched.
    let (_, body) = call(&app, &b.key, Method::GET, &b_uri, None).await;
    assert_eq!(
        body["daily_volume_cap"]
            .as_str()
            .map(|s| s.parse::<f64>().unwrap()),
        Some(42.0)
    );
}
