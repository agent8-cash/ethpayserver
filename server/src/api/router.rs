//! Route groups for [`super::router`], one function per API area.
//!
//! `router()` composes these in a fixed order; registration order inside each
//! group is unchanged from when they were one function.

use std::sync::Arc;

use axum::{
    Router,
    routing::{delete, get, patch, post, put},
};

use auth::AuthenticationService;

use super::{
    account_notices, admin, checkout, dashboard, entitlements, health, idempotency, invoices,
    payouts, plugins, rates, refunds, stores, users, webhook_deliveries, ws,
};
use crate::state::PgAppState;

/// Health endpoints with AppState
pub(super) fn health_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/health", get(health::health_check::<A>))
        .route("/health/live", get(health::liveness))
        .route("/health/ready", get(health::readiness::<A>))
        .route("/health/deep", get(health::deep_health::<A>))
        .route("/health/chains", get(health::chains_health::<A>))
        .route("/metrics", get(health::prometheus_metrics::<A>))
        .with_state(state.clone())
}

/// Store endpoints
pub(super) fn store_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/", get(stores::list_stores::<A>))
        .route("/", post(stores::create_store::<A>))
        .route("/{store_id}", get(stores::get_store::<A>))
        .route("/{store_id}", put(stores::update_store::<A>))
        .route("/{store_id}", delete(stores::delete_store::<A>))
        .route("/{store_id}/unarchive", post(stores::unarchive_store::<A>))
        .route("/{store_id}/invites", post(stores::create_store_invite::<A>))
        .route("/{store_id}/members", get(stores::list_store_members::<A>))
        .route("/{store_id}/members", post(stores::add_store_member::<A>))
        .route(
            "/{store_id}/members/{user_id}",
            put(stores::update_store_member::<A>),
        )
        .route(
            "/{store_id}/members/{user_id}",
            delete(stores::remove_store_member::<A>),
        )
        .route("/{store_id}/wallet", get(stores::get_store_wallet::<A>))
        .route("/{store_id}/wallet", put(stores::configure_store_wallet::<A>))
        .route("/{store_id}/wallet", delete(stores::delete_store_wallet::<A>))
        .route("/{store_id}/wallet/rotate", post(stores::rotate_store_wallet_audited::<A>))
        .route("/{store_id}/settings", get(stores::get_store_settings::<A>))
        .route("/{store_id}/settings", patch(stores::update_store_settings::<A>))
        .route("/{store_id}/webhook", get(stores::get_store_webhook::<A>))
        .route("/{store_id}/webhook", put(stores::configure_store_webhook::<A>))
        .route("/{store_id}/webhook", delete(stores::delete_store_webhook::<A>))
        .route("/{store_id}/webhook/rotate", post(stores::rotate_store_webhook_secret::<A>))
        // Payment methods
        .route("/{store_id}/payment-methods", get(stores::list_payment_methods::<A>))
        .route("/{store_id}/payment-methods", post(stores::create_payment_method::<A>))
        .route("/{store_id}/payment-methods/{method_id}", get(stores::get_payment_method::<A>))
        .route("/{store_id}/payment-methods/{method_id}", put(stores::update_payment_method::<A>))
        .route("/{store_id}/payment-methods/{method_id}", delete(stores::delete_payment_method::<A>))
        // Token Policy
        .route("/{store_id}/token-policy", get(stores::get_token_policy::<A>))
        .route("/{store_id}/token-policy", put(stores::set_token_policy::<A>))
        .route("/{store_id}/token-policy", delete(stores::delete_token_policy::<A>))
        // Settlement tolerance
        .route("/{store_id}/settlement-tolerance", get(stores::get_settlement_tolerance::<A>))
        .route("/{store_id}/settlement-tolerance", put(stores::set_settlement_tolerance::<A>))
        .route("/{store_id}/settlement-tolerance", delete(stores::delete_settlement_tolerance::<A>))
        // Payouts
        .route("/{store_id}/payouts", get(payouts::list_payouts::<A>))
        .route("/{store_id}/payouts", post(payouts::create_payout::<A>))
        .route("/{store_id}/payouts/{payout_id}", get(payouts::get_payout::<A>))
        // The merchant makes the payout from their own wallet, then records it
        // here; this server has no spending key and never broadcasts.
        .route(
            "/{store_id}/payouts/{payout_id}/settle",
            post(payouts::settle_payout::<A>),
        )
        // Releases the invoice claim a payout holds, so a payout recorded by
        // mistake does not lock that money out of every later payout.
        .route(
            "/{store_id}/payouts/{payout_id}/abandon",
            post(payouts::abandon_payout::<A>),
        )
        // Webhook deliveries
        .route(
            "/{store_id}/webhook-deliveries",
            get(webhook_deliveries::list_deliveries_for_store::<A>),
        )
        .route(
            "/{store_id}/webhook-deliveries/{delivery_id}/replay",
            post(webhook_deliveries::replay_delivery::<A>),
        )
        .with_state(state.clone())
}

/// Invoice endpoints (with idempotency middleware on POST)
pub(super) fn invoice_routes<A>(
    state: &PgAppState<A>,
    idempotency: Option<Arc<idempotency::IdempotencyState>>,
) -> Router
where
    A: AuthenticationService + 'static,
{
    let mut invoice_routes = Router::new()
        .route("/", get(invoices::list_invoices::<A>))
        .route("/", post(invoices::create_invoice::<A>))
        .route("/export.csv", get(invoices::export_invoices_csv::<A>))
        .route(
            "/by-tx/{chain_id}/{tx_hash}",
            get(invoices::lookup_by_tx_hash::<A>),
        )
        .route("/{invoice_id}", get(invoices::get_invoice::<A>))
        .route(
            "/{invoice_id}/payments",
            get(invoices::get_invoice_payments::<A>),
        )
        .route(
            "/{invoice_id}/status",
            get(invoices::get_invoice_status::<A>),
        )
        .route(
            "/{invoice_id}/settlement-allowance",
            get(invoices::get_invoice_settlement_allowance::<A>),
        )
        .route("/{invoice_id}/cancel", post(invoices::cancel_invoice::<A>))
        .route("/{invoice_id}/refund", post(refunds::create_refund::<A>))
        .route("/{invoice_id}/refunds", get(refunds::list_refunds::<A>))
        .route(
            "/{invoice_id}/webhook-deliveries",
            get(webhook_deliveries::list_deliveries_for_invoice::<A>),
        )
        .with_state(state.clone());

    if let Some(idem) = idempotency {
        invoice_routes = invoice_routes.layer(axum::middleware::from_fn_with_state(
            idem,
            idempotency::middleware,
        ));
    }
    invoice_routes
}

/// Wallet endpoints (cross-store)
pub(super) fn wallet_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/", get(stores::list_wallets::<A>))
        .route("/", post(stores::create_wallet::<A>))
        .route("/{wallet_id}", get(stores::get_wallet_by_id::<A>))
        .route("/{wallet_id}", patch(stores::update_wallet::<A>))
        .route("/{wallet_id}", delete(stores::delete_wallet::<A>))
        .route("/{wallet_id}/xpub", get(stores::export_wallet_xpub::<A>))
        .route(
            "/{wallet_id}/addresses",
            get(stores::list_wallet_addresses::<A>),
        )
        .with_state(state.clone())
}

/// Payment endpoints (store-scoped)
pub(super) fn payment_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/", get(invoices::list_payments::<A>))
        .route("/export.csv", get(invoices::export_payments_csv::<A>))
        .route("/ledger.csv", get(invoices::export_ledger_csv::<A>))
        .route("/{payment_id}", get(invoices::get_payment::<A>))
        .with_state(state.clone())
}

/// WebSocket endpoint for real-time updates
pub(super) fn ws_route<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/ws", get(ws::ws_handler::<A>))
        .with_state(state.clone())
}

/// Rates endpoint
pub(super) fn rates_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/", get(rates::get_rate::<A>))
        .with_state(state.clone())
}

/// Plugin static pages. Same route for merchant and admin views - the
/// handler resolves the viewer from the authenticated identity.
pub(super) fn plugin_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        // What the client puts in its navigation. Declared in each plugin's
        // manifest, so building a menu runs no plugin code.
        .route("/", get(plugins::list_plugin_pages::<A>))
        // Fetch a plugin page
        .route("/{id}/pages/{*path}", get(plugins::get_page::<A>))
        // Submit an action from a plugin page. Separate route prefix to avoid
        // collision with the catch-all render path; any route must not follow
        // a greedy wildcard.
        .route("/{id}/page-actions/{*path}", post(plugins::handle_page_action::<A>))
        // Core, not a plugin's: the standing gates invoice creation, so it is
        // stored by the host and lands whether or not any plugin is loaded.
        .route("/entitlements", entitlements::route::<A>())
        // Core too, for the same reason capability 7 itself is host-side: a
        // plugin cannot hold a recipient address, and this route is how a
        // service with a clock reaches it without one.
        .route("/account-notices", account_notices::route::<A>())
        .with_state(state.clone())
}

/// Dashboard endpoint
pub(super) fn dashboard_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/stats", get(dashboard::get_stats::<A>))
        .route("/analytics", get(dashboard::get_analytics::<A>))
        .with_state(state.clone())
}

/// User endpoints (API keys)
pub(super) fn user_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        // Refuses while the account's stores hold payments, payouts or refunds:
        // `users` cascades through `stores` into `invoices` and `payments`, so
        // deleting a merchant who traded would erase their financial history.
        .route("/me", delete(users::delete_account::<A>))
        // Email change (sensitive - see server/src/api/users/email.rs).
        // Set/change and remove require a fresh passkey or wallet login
        // (`FreshlyAuthenticatedUser`); confirm is unauthenticated by design
        // and gated on the verification token alone.
        .route("/me/email", post(users::request_email_change::<A>))
        .route("/me/email", delete(users::remove_email::<A>))
        .route("/me/email/status", get(users::get_email_status::<A>))
        .route("/me/standing", get(users::get_standing::<A>))
        // Owner-only read of a store's key-rotation history.
        .route(
            "/me/stores/{store_id}/wallet-rotations",
            get(users::get_wallet_rotations::<A>),
        )
        // Enrols the caller and creates an invoice: a POST, never a link.
        .route("/me/signup", post(users::signup::<A>))
        // Read-only: the plans a merchant may pass to `/me/signup`.
        .route("/me/plans", get(users::list_plans::<A>))
        .route(
            "/me/email/confirm",
            post(users::confirm_email_change::<A>),
        )
        // Redeeming a store invite is what creates the membership.
        .route("/me/invites/accept", post(stores::accept_store_invite::<A>))
        .route("/api-keys", get(users::list_api_keys::<A>))
        .route("/api-keys", post(users::create_api_key::<A>))
        .route("/api-keys/{id}", delete(users::revoke_api_key::<A>))
        .route(
            "/api-keys/{id}",
            axum::routing::patch(users::update_api_key::<A>),
        )
        .route(
            "/api-keys/{id}/rotate",
            axum::routing::post(users::rotate_api_key::<A>),
        )
        .route("/wallets", get(users::list_wallet_credentials::<A>))
        // Device enrollment (sensitive - see server/src/api/users/devices.rs).
        // Requires a fresh passkey or wallet login (`FreshlyAuthenticatedUser`),
        // same bar as the email-change endpoints above.
        .route("/me/devices", post(users::add_device::<A>))
        .route(
            "/wallets/{id}/reauth-challenge",
            axum::routing::post(users::create_wallet_reauth_challenge::<A>),
        )
        .route(
            "/wallets/{id}/primary",
            axum::routing::patch(users::set_primary_wallet_credential::<A>),
        )
        .with_state(state.clone())
}

/// Admin endpoints (ServerAdmin only)
pub(super) fn admin_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/users", get(admin::list_users::<A>))
        .route("/users/{id}", delete(admin::delete_user_account::<A>))
        .route("/users/{id}/stores", get(admin::list_user_stores::<A>))
        .route("/stores", get(admin::list_stores::<A>))
        .route("/stores/{id}", delete(admin::hard_delete_store::<A>))
        .route(
            "/users/{id}/role",
            axum::routing::patch(admin::update_user_role::<A>),
        )
        .route(
            "/users/{id}/lock",
            axum::routing::post(admin::lock_user::<A>),
        )
        .route(
            "/users/{id}/unlock",
            axum::routing::post(admin::unlock_user::<A>),
        )
        .route("/settings", get(admin::get_settings::<A>))
        .route("/settings", axum::routing::put(admin::update_settings::<A>))
        .route("/safe-mode", get(admin::get_safe_mode::<A>))
        .route(
            "/plugins",
            get(admin::plugins::list_plugins::<A>).post(admin::plugins::install_plugin::<A>),
        )
        .route(
            "/plugins/{id}",
            delete(admin::plugins::uninstall_plugin::<A>),
        )
        .route(
            "/plugins/{id}/enable",
            post(admin::plugins::enable_plugin::<A>),
        )
        .route(
            "/plugins/{id}/disable",
            post(admin::plugins::disable_plugin::<A>),
        )
        .route(
            "/plugins/{id}/events",
            get(admin::plugins::plugin_events::<A>),
        )
        .route(
            "/plugins/{id}/accounts/{account_id}/cancel-subscription",
            post(admin::plugins::cancel_plugin_subscription::<A>),
        )
        .with_state(state.clone())
}

/// Auth API from auth crate (with optional CAPTCHA provider)
pub(super) fn auth_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    let auth_state = match state.captcha_provider.clone() {
        Some(captcha) => auth::api::AuthState::with_captcha(state.auth_service.clone(), captcha),
        None => auth::api::AuthState::new(state.auth_service.clone()),
    };
    auth::api::router(auth_state)
}

/// EVM API has its own state
pub(super) fn evm_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    evm::api::router(state.to_evm_state())
}

/// Public checkout endpoints (no auth required)
pub(super) fn checkout_routes<A>(state: &PgAppState<A>) -> Router
where
    A: AuthenticationService + 'static,
{
    Router::new()
        .route("/{invoice_id}", get(checkout::get_checkout::<A>))
        .route("/ws", get(checkout::checkout_ws_handler::<A>))
        .with_state(state.clone())
}
