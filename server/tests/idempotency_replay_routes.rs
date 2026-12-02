#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Every idempotency outcome a client can observe, driven through a
//! `POST /invoices` route behind the real `idempotency::middleware` layer
//! and a real Redis: first request runs and caches, same key + same body
//! replays, same key + different body is 409, a concurrent same key is 425,
//! and a request without the header passes straight through.
//!
//! Needs a real Redis. An unset `TEST_REDIS_URL` returns early, same
//! convention as this crate's other Redis-gated tests; CI's `test` job sets
//! it and runs ignored tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::post;
use server::api::idempotency::{IdempotencyState, is_healthy, middleware};
use tokio::sync::Notify;
use tokio::time::Instant;
use tower::util::ServiceExt;

/// Long enough to pass `extract_scope`'s 32-char minimum.
const SCOPE_TOKEN: &str = "11111111-1111-1111-1111-111111111111";

/// Build the state and wait for its background connect to land, so the
/// first request below is cached rather than passed through unmounted.
async fn connected_state(redis_url: &str) -> Arc<IdempotencyState> {
    let state = Arc::new(IdempotencyState::from_env(redis_url).unwrap());
    let deadline = Instant::now() + Duration::from_secs(10);
    while !is_healthy() {
        assert!(
            Instant::now() < deadline,
            "never connected to TEST_REDIS_URL"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    state
}

fn app(state: Arc<IdempotencyState>, calls: Arc<AtomicUsize>) -> Router {
    Router::new()
        .route(
            "/invoices",
            post(move |body: String| {
                let calls = Arc::clone(&calls);
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        StatusCode::CREATED,
                        [("location", format!("/invoices/inv_{n}"))],
                        format!("{{\"id\":\"inv_{n}\",\"echo\":{body}}}"),
                    )
                }
            }),
        )
        .layer(axum::middleware::from_fn_with_state(state, middleware))
}

fn request(key: Option<&str>, body: &'static str) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri("/invoices")
        .header("authorization", format!("Bearer {SCOPE_TOKEN}"))
        .header("content-type", "application/json");
    if let Some(key) = key {
        b = b.header("idempotency-key", key);
    }
    b.body(Body::from(body)).unwrap()
}

async fn body_of(resp: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

#[tokio::test]
#[ignore = "requires a local Redis instance; set TEST_REDIS_URL, e.g. redis://127.0.0.1:6379"]
async fn invoices_route_caches_replays_and_rejects_key_reuse() {
    let Ok(redis_url) = std::env::var("TEST_REDIS_URL") else {
        eprintln!("SKIPPED: TEST_REDIS_URL is unset");
        return;
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let app = app(connected_state(&redis_url).await, Arc::clone(&calls));
    let key = format!("replay-{}", uuid::Uuid::new_v4());

    // First request: the handler runs and its response is returned as-is.
    let first = app
        .clone()
        .oneshot(request(Some(&key), "{\"a\":1}"))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
    assert!(first.headers().get("idempotency-replayed").is_none());
    let first_location = first.headers().get("location").cloned().unwrap();
    let first_body = body_of(first).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Same key + same body: replayed from cache, handler does not run.
    let replay = app
        .clone()
        .oneshot(request(Some(&key), "{\"a\":1}"))
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CREATED);
    assert_eq!(
        replay.headers().get("idempotency-replayed").unwrap(),
        "true"
    );
    assert_eq!(replay.headers().get("location").unwrap(), &first_location);
    assert_eq!(body_of(replay).await, first_body);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Same key + different body: 409, handler does not run.
    let conflict = app
        .clone()
        .oneshot(request(Some(&key), "{\"a\":2}"))
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // No Idempotency-Key: passes straight through, every time.
    for expected in [2, 3] {
        let resp = app
            .clone()
            .oneshot(request(None, "{\"a\":1}"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert!(resp.headers().get("idempotency-replayed").is_none());
        assert_eq!(calls.load(Ordering::SeqCst), expected);
    }
}

#[tokio::test]
#[ignore = "requires a local Redis instance; set TEST_REDIS_URL, e.g. redis://127.0.0.1:6379"]
async fn invoices_route_rejects_a_concurrent_same_key_with_425() {
    let Ok(redis_url) = std::env::var("TEST_REDIS_URL") else {
        eprintln!("SKIPPED: TEST_REDIS_URL is unset");
        return;
    };
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let app = {
        let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
        Router::new()
            .route(
                "/invoices",
                post(move || {
                    let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
                    async move {
                        entered.notify_one();
                        release.notified().await;
                        (StatusCode::CREATED, "{\"id\":\"inv_slow\"}")
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                connected_state(&redis_url).await,
                middleware,
            ))
    };
    let key = format!("inflight-{}", uuid::Uuid::new_v4());

    let slow = tokio::spawn(app.clone().oneshot(request(Some(&key), "{}")));
    entered.notified().await;

    let concurrent = app
        .clone()
        .oneshot(request(Some(&key), "{}"))
        .await
        .unwrap();
    assert_eq!(concurrent.status().as_u16(), 425);

    release.notify_one();
    let first = slow.await.unwrap().unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
}
