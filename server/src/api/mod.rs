//! Unified API for ethpayserver.
//!
//! This module combines all API endpoints from different crates into a single router.

use std::sync::Arc;

use axum::{
    Router,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use auth::AuthenticationService;

use crate::state::PgAppState;

pub mod account_notices;
pub mod admin;
pub mod api_key_deprecation;
pub mod api_key_hash;
pub mod api_key_permissions;
pub mod api_key_rate_limit;
pub mod api_key_scope;
pub mod auth_freshness;
pub mod checkout;
pub mod dashboard;
pub mod entitlements;
pub mod extractors;
pub mod health;
pub mod http_metrics;
pub mod idempotency;
pub mod invoices;
mod openapi;
pub mod payouts;
pub mod plugins;
pub mod rate_limit;
pub mod rates;
pub mod refunds;
mod router;
pub mod standing_warning;
pub mod stores;
pub mod users;
pub mod webhook_deliveries;
pub mod ws;

pub use extractors::{
    AdminAuth, AuthenticatedCaller, AuthenticatedUser, FreshlyAuthenticatedUser, MerchantReader,
    StandingPusher, StoreScopedUser,
};
pub use openapi::ApiDoc;

/// A status, optionally with a reason the caller can read.
///
/// Handlers mostly return bare `StatusCode`, and that stays true:
/// `From<StatusCode>` gives an empty reason, so `?` on existing permission and
/// lookup helpers is unchanged and those responses keep exactly the shape they
/// had. What this adds is somewhere for a refusal's own words to travel, for
/// the cases where the status alone does not say enough - originally so a
/// repository conflict could say what it refused (see `stores::repository_error`),
/// now shared with the invoice/payment filter builders for the same reason:
/// a bare 400 and a bare "store_id required" 400 are indistinguishable on the
/// wire, which is exactly the ambiguity that burned the client once.
#[derive(Debug)]
pub struct ApiErr(StatusCode, String);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        // An empty reason stays a bare status, which is what every handler here
        // returned before and what `From<StatusCode>` produces.
        //
        // Note what this does NOT fix: both branches send an empty body, so the
        // client still Displays a reasonless error as "HTTP error 404: ",
        // trailing colon and all. The difference is only that the bare branch
        // sends no `content-type` for a body that does not exist. Filling the
        // reason is what removes the colon, and that is the caller's job.
        if self.1.is_empty() {
            self.0.into_response()
        } else {
            (self.0, self.1).into_response()
        }
    }
}

impl From<StatusCode> for ApiErr {
    fn from(status: StatusCode) -> Self {
        Self(status, String::new())
    }
}

impl From<(StatusCode, String)> for ApiErr {
    fn from((status, reason): (StatusCode, String)) -> Self {
        Self(status, reason)
    }
}

/// Create the unified API router.
///
/// Mounts every route group from the `router` submodule in a fixed order, then
/// adds the cross-cutting layers (rate limits, Swagger, response headers,
/// metrics).
pub fn router<A>(
    state: PgAppState<A>,
    enable_swagger: bool,
    rate_limiters: Option<Arc<rate_limit::RateLimitState>>,
    idempotency: Option<Arc<idempotency::IdempotencyState>>,
    api_key_rate_limiter: Option<Arc<api_key_rate_limit::ApiKeyRateLimitState>>,
) -> Router
where
    A: AuthenticationService + 'static,
{
    use router::*;

    // Combine all routes
    let mut app = Router::new()
        .merge(health_routes(&state))
        .nest("/checkout", checkout_routes(&state))
        .nest("/stores", store_routes(&state))
        .nest("/wallets", wallet_routes(&state))
        .nest("/invoices", invoice_routes(&state, idempotency))
        .nest("/payments", payment_routes(&state))
        .merge(ws_route(&state))
        .nest("/rates", rates_routes(&state))
        .nest("/plugins", plugin_routes(&state))
        .nest("/dashboard", dashboard_routes(&state))
        .nest("/users", user_routes(&state))
        .nest("/admin", admin_routes(&state))
        .nest("/auth", auth_routes(&state))
        .nest("/evm", evm_routes(&state));

    // Apply per-API-key rate limiting (runs after IP-tier, both must pass)
    if let Some(api_key_limiter) = api_key_rate_limiter {
        app = app.layer(axum::middleware::from_fn_with_state(
            api_key_limiter,
            api_key_rate_limit::middleware,
        ));
    }

    // Apply IP-tier rate limiting middleware if configured
    if let Some(limiters) = rate_limiters {
        app = app.layer(axum::middleware::from_fn_with_state(
            limiters,
            rate_limit::middleware,
        ));
    }

    // Add Swagger UI if enabled
    if enable_swagger {
        // Merge all API docs
        let mut openapi = ApiDoc::openapi();
        let evm_openapi = evm::api::EvmApiDoc::openapi();
        let auth_openapi = auth::AuthApiDoc::openapi();

        // Merge paths from EVM API
        for (path, item) in evm_openapi.paths.paths {
            openapi.paths.paths.insert(format!("/evm{}", path), item);
        }

        // Merge paths from Auth API
        for (path, item) in auth_openapi.paths.paths {
            openapi.paths.paths.insert(format!("/auth{}", path), item);
        }

        // Merge schemas from EVM API
        if let Some(evm_components) = evm_openapi.components {
            let components = openapi.components.get_or_insert_with(Default::default);
            for (name, schema) in evm_components.schemas {
                components.schemas.insert(name, schema);
            }
        }

        // Merge schemas from Auth API
        if let Some(auth_components) = auth_openapi.components {
            let components = openapi.components.get_or_insert_with(Default::default);
            for (name, schema) in auth_components.schemas {
                components.schemas.insert(name, schema);
            }
        }

        app = app.merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", openapi));
    }

    // API-key deprecation response header — runs on every response so any
    // handler that was reached via a deprecated-but-in-grace key gets the
    // `X-API-Key-Deprecated` header stamped automatically.
    app = app.layer(axum::middleware::from_fn(api_key_deprecation::middleware));

    // Expiry warning header — stamped on responses to authenticated requests
    // from an account whose paid period is about to end.
    app = app.layer(axum::middleware::from_fn_with_state(
        Arc::new(standing_warning::StandingWarningState::new(
            state.data_service.clone(),
        )),
        standing_warning::middleware,
    ));

    // HTTP request metrics (innermost layer = runs closest to handlers)
    app = app.layer(axum::middleware::from_fn(http_metrics::middleware));

    app
}

/// The loopback metrics listener's router: unauthenticated `/metrics` and
/// nothing else. `server.rs` serves this on `METRICS_HOST:METRICS_PORT`, and
/// the integration test serves the same function, so the test cannot drift
/// from the shipped wiring.
pub fn metrics_router<A>(state: PgAppState<A>) -> Router
where
    A: Send + Sync + 'static,
{
    with_sentry_performance_tracing(
        Router::new()
            .route(
                "/metrics",
                axum::routing::get(health::prometheus_metrics_unauthenticated::<A>),
            )
            .with_state(state),
    )
}

/// Bind the loopback metrics listener on `addr` (`METRICS_HOST:METRICS_PORT`).
///
/// A bind failure is returned, not swallowed: `server.rs` propagates it and
/// the process exits before serving the API. That is intended. Degrading
/// instead would leave a server taking invoices with no `/metrics`, which
/// Prometheus sees only as a failed scrape, indistinguishable from the
/// process being down, while the API looks healthy. Failing at boot makes the
/// conflict loud at deploy time. The error names the address and
/// `METRICS_PORT` so the operator knows which listener to move.
pub async fn bind_metrics_listener(addr: &str) -> anyhow::Result<tokio::net::TcpListener> {
    use anyhow::Context as _;
    tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind metrics listener on {addr} (set METRICS_PORT)"))
}

/// Add every outer HTTP layer `bin/server.rs::main` puts on top of
/// [`router`]: request tracing, permissive CORS, then the Sentry
/// performance-tracing pair (a transaction per request, named from the
/// matched route pattern via `tower-axum-matched-path` rather than the raw
/// request URI — without it, every distinct invoice/store/etc. id mints its
/// own transaction name, unbounded cardinality and an unreadable performance
/// page).
///
/// Pulled out of `main` so the integration test in
/// `server/tests/sentry_transaction_naming.rs` calls this exact function, in
/// the exact order it adds these layers, instead of hand-copying `.layer()`
/// calls. An earlier version of this function added only the two Sentry
/// layers and left `TraceLayer`/`CorsLayer` inline in `main`, ahead of it —
/// so the test exercised a router `main` never actually serves, and a future
/// layer inserted between the two call sites in `main` would have regressed
/// route-pattern naming with nothing to catch it. There is now only one call
/// site for the full stack, in `main` and in the test alike.
pub fn with_sentry_performance_tracing(router: Router) -> Router {
    let router = router
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .layer(
            tower_http::cors::CorsLayer::new()
                .allow_origin(tower_http::cors::Any)
                .allow_methods(tower_http::cors::Any)
                .allow_headers(tower_http::cors::Any),
        );
    // Axum runs middleware in the reverse order it's `.layer()`-ed, so
    // `NewSentryLayer` must be added last to end up outermost of
    // `SentryHttpLayer`, per sentry-tower's documented ordering.
    router
        .layer(sentry::integrations::tower::SentryHttpLayer::new().enable_transaction())
        .layer(sentry::integrations::tower::NewSentryLayer::<
            axum::extract::Request,
        >::new_from_top())
}
