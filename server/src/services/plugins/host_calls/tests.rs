//! A non-HTTP caller can use the idempotent-replay cache.
//!
//! This module lives outside `api/` and imports nothing from `crate::api`:
//! that it compiles at all is half the assertion. The other half is a real
//! round trip through Redis keyed by a plain string scope.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::idempotency::{
    CACHE_PREFIX, CachedResponse, LOCK_PREFIX, LockAcquisition, ReplayLookup, acquire_lock,
    cache_lookup, cache_store, compute_hash, release_lock, validate_key_str,
};

#[tokio::test]
#[ignore = "requires a local Redis instance; set TEST_REDIS_URL, e.g. redis://127.0.0.1:6379"]
async fn idempotency_seam_is_reachable_from_services() {
    let Ok(redis_url) = std::env::var("TEST_REDIS_URL") else {
        eprintln!("SKIPPED idempotency_seam_is_reachable_from_services: TEST_REDIS_URL is unset");
        return;
    };
    let client = redis::Client::open(redis_url).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let scope = format!("plugin-seam-test-{nonce}");
    let key = validate_key_str("host-call-key").expect("a plain ascii key is valid");
    assert!(validate_key_str("").is_none());
    let cache_key = format!("{CACHE_PREFIX}:{scope}:{key}");
    let lock_key = format!("{LOCK_PREFIX}:{scope}:{key}");
    let request_hash = compute_hash("invoice_create", "plugin", br#"{"amount":"1"}"#);

    assert!(matches!(
        cache_lookup(&mut conn, &cache_key, &request_hash).await,
        ReplayLookup::Miss
    ));
    assert!(matches!(
        acquire_lock(&mut conn, &lock_key).await,
        LockAcquisition::Acquired
    ));
    assert!(matches!(
        acquire_lock(&mut conn, &lock_key).await,
        LockAcquisition::InFlight
    ));

    let stored = CachedResponse {
        request_hash: request_hash.clone(),
        status: 201,
        body: br#"{"id":"inv-1"}"#.to_vec(),
        headers: vec![("content-type".into(), "application/json".into())],
    };
    cache_store(&mut conn, &cache_key, &lock_key, 60, &stored).await;

    match cache_lookup(&mut conn, &cache_key, &request_hash).await {
        ReplayLookup::Replay(cached) => {
            assert_eq!(cached.status, 201);
            assert_eq!(cached.body, stored.body);
            assert_eq!(cached.headers, stored.headers);
        }
        _ => panic!("same scope + key + hash must replay"),
    }
    let other_hash = compute_hash("invoice_create", "plugin", br#"{"amount":"2"}"#);
    assert!(matches!(
        cache_lookup(&mut conn, &cache_key, &other_hash).await,
        ReplayLookup::Conflict
    ));

    // cache_store released the lock, so a fresh claim on the key succeeds.
    assert!(matches!(
        acquire_lock(&mut conn, &lock_key).await,
        LockAcquisition::Acquired
    ));
    release_lock(&mut conn, &lock_key).await;
    let _: () = redis::cmd("DEL")
        .arg(&cache_key)
        .query_async(&mut conn)
        .await
        .unwrap();
}
