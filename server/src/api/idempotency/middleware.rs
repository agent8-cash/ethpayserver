//! The middleware entry point.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use super::IdempotencyState;
use super::cache::{
    CachedResponse, LockAcquisition, ReplayLookup, acquire_lock, cache_lookup, cache_store,
    release_lock,
};
use super::config::{CACHE_PREFIX, LOCK_PREFIX, MAX_REQUEST_BODY, MAX_RESPONSE_BODY};
use super::headers::collect_cacheable_headers;
use super::key::{compute_hash, extract_scope, validate_key};
use super::response::{
    build_replay_response, conflict_response, in_flight_response, invalid_key_response,
    redis_unavailable_response,
};

/// Run the downstream handler, then cache the response if it's a 2xx.
/// In all exit paths the in-flight lock is released.
async fn handle_and_cache(
    mut conn: redis::aio::MultiplexedConnection,
    cache_key: String,
    lock_key: String,
    request_hash: String,
    ttl_secs: u64,
    req: Request,
    next: Next,
) -> Response {
    let response = next.run(req).await;

    if !response.status().is_success() {
        release_lock(&mut conn, &lock_key).await;
        return response;
    }

    let (resp_parts, resp_body) = response.into_parts();
    let resp_bytes = match axum::body::to_bytes(resp_body, MAX_RESPONSE_BODY).await {
        Ok(b) => b,
        Err(_) => {
            release_lock(&mut conn, &lock_key).await;
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let entry = CachedResponse {
        request_hash,
        status: resp_parts.status.as_u16(),
        body: resp_bytes.to_vec(),
        headers: collect_cacheable_headers(&resp_parts.headers),
    };
    cache_store(&mut conn, &cache_key, &lock_key, ttl_secs, &entry).await;

    Response::from_parts(resp_parts, Body::from(resp_bytes))
}

/// Handle the lock acquisition and proceed with request processing.
#[allow(clippy::too_many_arguments)]
async fn process_with_lock(
    mut conn: redis::aio::MultiplexedConnection,
    parts: axum::http::request::Parts,
    body_bytes: axum::body::Bytes,
    cache_key: String,
    lock_key: String,
    request_hash: String,
    ttl_secs: u64,
    next: Next,
) -> Response {
    match acquire_lock(&mut conn, &lock_key).await {
        LockAcquisition::Acquired => {
            let req = Request::from_parts(parts, Body::from(body_bytes));
            handle_and_cache(conn, cache_key, lock_key, request_hash, ttl_secs, req, next).await
        }
        LockAcquisition::InFlight => in_flight_response(),
        LockAcquisition::Error(e) => {
            tracing::error!(error = %e, "Redis error during idempotency lock acquisition");
            redis_unavailable_response()
        }
    }
}

/// Idempotency middleware.
///
/// Only activates when the `Idempotency-Key` header is present on a POST request.
/// Passes through all other requests unchanged.
pub async fn middleware(
    State(state): State<Arc<IdempotencyState>>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() != Method::POST {
        return next.run(req).await;
    }
    let Some(key_header) = req.headers().get("idempotency-key").cloned() else {
        return next.run(req).await;
    };
    let Some(key_str) = validate_key(&key_header) else {
        return invalid_key_response();
    };
    // Missing auth — let the handler's auth extractor reject the request.
    let Some(scope) = extract_scope(&req) else {
        return next.run(req).await;
    };
    // Redis isn't connected yet (boot retry still in progress, see
    // `IdempotencyState::from_env`) or never has been - same fallback as a
    // live connection whose GET/SET fails: pass through unchanged, without
    // paying to buffer a body we won't use.
    let Some(mut conn) = state.connection() else {
        tracing::warn!("idempotency Redis not yet connected, falling through");
        super::record_health(false);
        return next.run(req).await;
    };

    let (parts, body) = req.into_parts();
    let body_bytes = match axum::body::to_bytes(body, MAX_REQUEST_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").into_response();
        }
    };
    let request_hash = compute_hash(parts.method.as_str(), parts.uri.path(), &body_bytes);

    let cache_key = format!("{CACHE_PREFIX}:{scope}:{key_str}");
    let lock_key = format!("{LOCK_PREFIX}:{scope}:{key_str}");

    match cache_lookup(&mut conn, &cache_key, &request_hash).await {
        ReplayLookup::Replay(cached) => return build_replay_response(&cached),
        ReplayLookup::Conflict => return conflict_response(),
        ReplayLookup::Miss => {}
        ReplayLookup::Error(e) => {
            tracing::error!(error = %e, "Redis GET failed for idempotency cache");
            return redis_unavailable_response();
        }
    }

    process_with_lock(
        conn,
        parts,
        body_bytes,
        cache_key,
        lock_key,
        request_hash,
        state.ttl_secs,
        next,
    )
    .await
}
