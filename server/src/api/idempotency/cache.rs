//! Redis-backed response cache and the in-flight lock.

//!
//! This is the transport-neutral half of idempotency: it knows Redis keys,
//! request hashes and cached bytes, never an HTTP request or response, so a
//! non-HTTP caller (a plugin host call) composes `acquire_lock` ->
//! `cache_lookup` -> `cache_store` the same way the HTTP middleware does.

use serde::{Deserialize, Serialize};

use super::config::LOCK_TTL_SECS;

/// Cached response stored in Redis.
#[derive(Serialize, Deserialize)]
pub(crate) struct CachedResponse {
    /// SHA-256 hash of the original request (method + path + body).
    pub(crate) request_hash: String,
    /// HTTP status code.
    pub(crate) status: u16,
    /// Response body bytes.
    pub(crate) body: Vec<u8>,
    /// Response headers as (name, value) pairs. Non-UTF8 values are dropped on cache.
    #[serde(default)]
    pub(crate) headers: Vec<(String, String)>,
}
/// Outcome of a cache GET.
pub(crate) enum ReplayLookup {
    /// Same key + same body → replay the cached response.
    Replay(CachedResponse),
    /// Same key + different body → 409.
    Conflict,
    /// No cached entry (or entry was malformed and treated as miss).
    Miss,
    /// Redis unreachable — caller should fall through to the live handler.
    Error(redis::RedisError),
}

/// Look up a cached response and classify it against the current request hash.
pub(crate) async fn cache_lookup(
    conn: &mut redis::aio::MultiplexedConnection,
    cache_key: &str,
    request_hash: &str,
) -> ReplayLookup {
    let cached: Option<Vec<u8>> = match redis::cmd("GET").arg(cache_key).query_async(conn).await {
        Ok(v) => v,
        Err(e) => {
            super::record_health(false);
            return ReplayLookup::Error(e);
        }
    };
    super::record_health(true);
    let Some(bytes) = cached else {
        return ReplayLookup::Miss;
    };
    let Ok(entry) = serde_json::from_slice::<CachedResponse>(&bytes) else {
        // Malformed cache entry — treat as miss so the handler runs fresh.
        return ReplayLookup::Miss;
    };
    if entry.request_hash == request_hash {
        ReplayLookup::Replay(entry)
    } else {
        ReplayLookup::Conflict
    }
}

/// Outcome of a lock acquisition attempt.
pub(crate) enum LockAcquisition {
    /// Lock acquired successfully — proceed with request.
    Acquired,
    /// Another request is in-flight with the same idempotency key.
    InFlight,
    /// Redis operation failed — cannot proceed safely with idempotent request.
    Error(redis::RedisError),
}

/// Try to acquire the in-flight lock via `SET NX EX`. On Redis errors,
/// returns `LockAcquisition::Error` rather than allowing the request to
/// proceed unsafely — invoices must be protected by strict idempotency.
pub(crate) async fn acquire_lock(
    conn: &mut redis::aio::MultiplexedConnection,
    lock_key: &str,
) -> LockAcquisition {
    match redis::cmd("SET")
        .arg(lock_key)
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(LOCK_TTL_SECS)
        .query_async::<Option<String>>(conn)
        .await
    {
        Ok(Some(_)) => {
            super::record_health(true);
            LockAcquisition::Acquired
        }
        Ok(None) => {
            super::record_health(true);
            LockAcquisition::InFlight
        }
        Err(e) => {
            tracing::warn!(error = %e, "Redis SET NX failed for idempotency lock");
            super::record_health(false);
            LockAcquisition::Error(e)
        }
    }
}

/// Release the in-flight lock. Best-effort — errors are ignored because the
/// lock will self-expire via TTL.
pub(crate) async fn release_lock(conn: &mut redis::aio::MultiplexedConnection, lock_key: &str) {
    let _: Result<(), _> = redis::cmd("DEL").arg(lock_key).query_async(conn).await;
}

/// Store `cached` under `cache_key` for `ttl_secs`, then release the
/// in-flight lock. Best-effort like `release_lock`: a failed SETEX only
/// means the next retry runs the handler again.
pub(crate) async fn cache_store(
    conn: &mut redis::aio::MultiplexedConnection,
    cache_key: &str,
    lock_key: &str,
    ttl_secs: u64,
    cached: &CachedResponse,
) {
    if let Ok(json) = serde_json::to_vec(cached) {
        let _: Result<(), _> = redis::cmd("SETEX")
            .arg(cache_key)
            .arg(ttl_secs)
            .arg(&json)
            .query_async(conn)
            .await;
    }
    release_lock(conn, lock_key).await;
}
