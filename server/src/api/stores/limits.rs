//! Store value caps endpoints: get, set, delete.
//!
//! Two opt-in caps per store, in the store's invoice currency: the largest
//! single invoice and the most it may invoice in a day. Unset means no limit.
//! Invalid values are refused, never clamped. Nothing enforces the caps yet.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use bigdecimal::{BigDecimal, Zero};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use auth::repository::StoreRepository;
use auth::{SessionService, StoreId};
use data_service::{StoreLimits, StoreLimitsReader, StoreLimitsWriter};

use super::super::extractors::StoreScopedUser;
use super::require_store_settings_permission;
use crate::state::PgAppState;

/// Digits the column (`NUMERIC(78,18)`) holds left of the point.
const MAX_INTEGER_DIGITS: u64 = 60;
const MAX_SCALE: i64 = 18;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StoreLimitsResponse {
    pub store_id: Uuid,
    /// Largest single invoice, as a decimal string; `null` = no limit.
    pub max_invoice_amount: Option<String>,
    /// Most the store may invoice in a day, as a decimal string; `null` = no limit.
    pub daily_volume_cap: Option<String>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SetStoreLimitsRequest {
    /// Positive decimal string. Omitted or `null` leaves the current value.
    #[serde(default)]
    pub max_invoice_amount: Option<String>,
    /// Positive decimal string. Omitted or `null` leaves the current value.
    #[serde(default)]
    pub daily_volume_cap: Option<String>,
}

fn response(store_id: Uuid, limits: StoreLimits) -> StoreLimitsResponse {
    StoreLimitsResponse {
        store_id,
        max_invoice_amount: limits.max_invoice_amount,
        daily_volume_cap: limits.daily_volume_cap,
    }
}

/// A cap must be a positive decimal the column can hold exactly.
fn parse_cap(raw: &str) -> Result<String, StatusCode> {
    let value = BigDecimal::from_str(raw.trim()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let (_, scale) = value.as_bigint_and_exponent();
    let integer_digits = value.digits().saturating_sub(scale.max(0) as u64);
    if value <= BigDecimal::zero() || scale > MAX_SCALE || integer_digits > MAX_INTEGER_DIGITS {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(value.to_string())
}

async fn authorize_store_limits<A>(
    state: &PgAppState<A>,
    user: &auth::UserInfo,
    key_scope: Option<&[String]>,
    store_id: Uuid,
) -> Result<(), StatusCode>
where
    A: SessionService + 'static,
{
    // The scope is checked, not dropped: lifting a cap is store-settings
    // authority like any other.
    require_store_settings_permission(state, user, key_scope, store_id).await?;
    state
        .data_service
        .get_store(StoreId(store_id))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(())
}

/// Get a store's value caps.
#[utoipa::path(
    get,
    path = "/stores/{store_id}/limits",
    tag = "stores",
    security(("bearer_auth" = [])),
    params(
        ("store_id" = Uuid, Path, description = "Store ID")
    ),
    responses(
        (status = 200, description = "The store's caps", body = StoreLimitsResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Store not found"),
    )
)]
pub async fn get_store_limits<A>(
    StoreScopedUser(user, key_scope): StoreScopedUser,
    State(state): State<PgAppState<A>>,
    Path(store_id): Path<Uuid>,
) -> Result<Json<StoreLimitsResponse>, StatusCode>
where
    A: SessionService + 'static,
{
    authorize_store_limits(&state, &user, key_scope.as_deref(), store_id).await?;
    let limits = StoreLimitsReader::get_store_limits(&*state.data_service, store_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(response(store_id, limits)))
}

/// Set either or both of a store's value caps.
#[utoipa::path(
    put,
    path = "/stores/{store_id}/limits",
    tag = "stores",
    security(("bearer_auth" = [])),
    params(
        ("store_id" = Uuid, Path, description = "Store ID")
    ),
    request_body = SetStoreLimitsRequest,
    responses(
        (status = 200, description = "Caps set", body = StoreLimitsResponse),
        (status = 400, description = "A cap is zero, negative, or not a decimal"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Store not found"),
    )
)]
pub async fn set_store_limits<A>(
    StoreScopedUser(user, key_scope): StoreScopedUser,
    State(state): State<PgAppState<A>>,
    Path(store_id): Path<Uuid>,
    Json(req): Json<SetStoreLimitsRequest>,
) -> Result<Json<StoreLimitsResponse>, StatusCode>
where
    A: SessionService + 'static,
{
    authorize_store_limits(&state, &user, key_scope.as_deref(), store_id).await?;

    // Validate both before writing either, so a bad value changes nothing.
    let max_invoice_amount = req
        .max_invoice_amount
        .as_deref()
        .map(parse_cap)
        .transpose()?;
    let daily_volume_cap = req.daily_volume_cap.as_deref().map(parse_cap).transpose()?;

    let current = StoreLimitsReader::get_store_limits(&*state.data_service, store_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let limits = StoreLimits {
        max_invoice_amount: max_invoice_amount.or(current.max_invoice_amount),
        daily_volume_cap: daily_volume_cap.or(current.daily_volume_cap),
    };
    StoreLimitsWriter::set_store_limits(&*state.data_service, store_id, &limits)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(response(store_id, limits)))
}

/// Clear both of a store's value caps.
#[utoipa::path(
    delete,
    path = "/stores/{store_id}/limits",
    tag = "stores",
    security(("bearer_auth" = [])),
    params(
        ("store_id" = Uuid, Path, description = "Store ID")
    ),
    responses(
        (status = 204, description = "Both caps cleared"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Store not found"),
    )
)]
pub async fn delete_store_limits<A>(
    StoreScopedUser(user, key_scope): StoreScopedUser,
    State(state): State<PgAppState<A>>,
    Path(store_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode>
where
    A: SessionService + 'static,
{
    authorize_store_limits(&state, &user, key_scope.as_deref(), store_id).await?;
    StoreLimitsWriter::clear_store_limits(&*state.data_service, store_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::parse_cap;

    #[test]
    fn parse_cap_accepts_positive_decimals_and_refuses_the_rest() {
        assert_eq!(parse_cap("100.50").unwrap(), "100.50");
        assert!(parse_cap("0.000000000000000001").is_ok());
        for bad in [
            "0",
            "-1",
            "abc",
            "",
            "0.0000000000000000001",
            &"9".repeat(61),
        ] {
            assert!(parse_cap(bad).is_err(), "{bad:?} must be refused");
        }
    }
}
