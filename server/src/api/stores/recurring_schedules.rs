//! Store recurring invoice schedule endpoints: list, create, get, update, cancel.
//!
//! A schedule is inert data: nothing here issues an invoice, sends a notice
//! or charges anyone. Invalid input is refused with 400, never clamped.
//! `customer_email` is personal data: never log a request or a schedule.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use bigdecimal::{BigDecimal, Zero};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use auth::repository::StoreRepository;
use auth::{SessionService, StoreId};
use data_service::{
    RecurringSchedule, RecurringScheduleFields, RecurringScheduleReader, RecurringScheduleWriter,
    RepositoryError,
};

use super::super::extractors::StoreScopedUser;
use super::require_store_settings_permission;
use crate::state::PgAppState;

// Each limit below matches a CHECK / column width in the
// `recurring_invoice_schedules` migration.
const PERIODS: [&str; 4] = ["weekly", "monthly", "quarterly", "yearly"];
const MAX_EMAIL_LEN: usize = 320;
const MAX_LEAD_DAYS: i64 = 30;
const DEFAULT_LEAD_DAYS: i64 = 3;
/// `NUMERIC(78,18)`: more fractional digits would be rounded by the database.
const MAX_SCALE: i64 = 18;
const MAX_INTEGER_DIGITS: i64 = 78 - MAX_SCALE;

#[derive(Serialize, utoipa::ToSchema)]
pub struct RecurringScheduleResponse {
    pub id: Uuid,
    pub store_id: Uuid,
    pub customer_email: String,
    /// Decimal string.
    pub amount: String,
    pub currency: String,
    /// `weekly`, `monthly`, `quarterly` or `yearly`.
    pub period: String,
    pub next_due_at: DateTime<Utc>,
    pub lead_days: i16,
    /// `active`, `paused` or `cancelled`.
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<RecurringSchedule> for RecurringScheduleResponse {
    fn from(s: RecurringSchedule) -> Self {
        Self {
            id: s.id,
            store_id: s.store_id,
            customer_email: s.customer_email,
            amount: s.amount,
            currency: s.currency,
            period: s.period,
            next_due_at: s.next_due_at,
            lead_days: s.lead_days,
            status: s.status,
            created_at: s.created_at,
            updated_at: s.updated_at,
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct CreateRecurringScheduleRequest {
    pub customer_email: String,
    /// Positive decimal string, e.g. `"25.00"`.
    pub amount: String,
    pub currency: String,
    pub period: String,
    /// Must not be in the past.
    pub next_due_at: DateTime<Utc>,
    /// Days before `next_due_at` the invoice is issued, 0..=30. Default 3.
    pub lead_days: Option<i64>,
}

/// Every field optional; an absent field is left unchanged.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateRecurringScheduleRequest {
    pub customer_email: Option<String>,
    pub amount: Option<String>,
    pub currency: Option<String>,
    pub period: Option<String>,
    pub next_due_at: Option<DateTime<Utc>>,
    pub lead_days: Option<i64>,
    /// `active` or `paused`. Cancel with DELETE.
    pub status: Option<String>,
}

fn bad() -> StatusCode {
    StatusCode::BAD_REQUEST
}

fn repo_status(err: RepositoryError) -> StatusCode {
    match err {
        RepositoryError::Conflict(_) => StatusCode::CONFLICT,
        RepositoryError::NotFound(_) => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Checks every field; returns them normalised (currency upper-cased).
fn validate(f: RecurringScheduleFields) -> Result<RecurringScheduleFields, StatusCode> {
    let amount = BigDecimal::from_str(f.amount.trim()).map_err(|_| bad())?;
    let (_, scale) = amount.as_bigint_and_exponent();
    let integer_digits = amount.digits() as i64 - scale;
    if amount <= BigDecimal::zero() || scale > MAX_SCALE || integer_digits > MAX_INTEGER_DIGITS {
        return Err(bad());
    }
    if !f.customer_email.contains('@') || f.customer_email.len() > MAX_EMAIL_LEN {
        return Err(bad());
    }
    let currency = f.currency.to_uppercase();
    if !(2..=10).contains(&currency.len())
        || !currency
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Err(bad());
    }
    if !PERIODS.contains(&f.period.as_str()) {
        return Err(bad());
    }
    if !(0..=MAX_LEAD_DAYS).contains(&i64::from(f.lead_days)) {
        return Err(bad());
    }
    Ok(RecurringScheduleFields {
        amount: f.amount.trim().to_string(),
        currency,
        ..f
    })
}

fn lead_days(raw: i64) -> Result<i16, StatusCode> {
    if (0..=MAX_LEAD_DAYS).contains(&raw) {
        Ok(raw as i16)
    } else {
        Err(bad())
    }
}

async fn authorize_schedule_access<A>(
    state: &PgAppState<A>,
    user: &auth::UserInfo,
    key_scope: Option<&[String]>,
    store_id: Uuid,
) -> Result<(), StatusCode>
where
    A: SessionService + 'static,
{
    // A schedule names who gets billed and for how much: store-settings
    // authority, scope-checked like webhooks and settlement tolerance.
    require_store_settings_permission(state, user, key_scope, store_id).await?;
    state
        .data_service
        .get_store(StoreId(store_id))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(())
}

/// List a store's recurring invoice schedules, cancelled ones included.
#[utoipa::path(
    get,
    path = "/stores/{store_id}/recurring-schedules",
    tag = "stores",
    security(("bearer_auth" = [])),
    params(("store_id" = Uuid, Path, description = "Store ID")),
    responses(
        (status = 200, description = "The store's schedules", body = [RecurringScheduleResponse]),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Store not found"),
    )
)]
pub async fn list_recurring_schedules<A>(
    StoreScopedUser(user, key_scope): StoreScopedUser,
    State(state): State<PgAppState<A>>,
    Path(store_id): Path<Uuid>,
) -> Result<Json<Vec<RecurringScheduleResponse>>, StatusCode>
where
    A: SessionService + 'static,
{
    authorize_schedule_access(&state, &user, key_scope.as_deref(), store_id).await?;
    let rows = RecurringScheduleReader::list_recurring_schedules(&*state.data_service, store_id)
        .await
        .map_err(repo_status)?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

/// Create a recurring invoice schedule.
#[utoipa::path(
    post,
    path = "/stores/{store_id}/recurring-schedules",
    tag = "stores",
    security(("bearer_auth" = [])),
    params(("store_id" = Uuid, Path, description = "Store ID")),
    request_body = CreateRecurringScheduleRequest,
    responses(
        (status = 201, description = "Schedule created", body = RecurringScheduleResponse),
        (status = 400, description = "Invalid field"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Store not found"),
    )
)]
pub async fn create_recurring_schedule<A>(
    StoreScopedUser(user, key_scope): StoreScopedUser,
    State(state): State<PgAppState<A>>,
    Path(store_id): Path<Uuid>,
    Json(req): Json<CreateRecurringScheduleRequest>,
) -> Result<(StatusCode, Json<RecurringScheduleResponse>), StatusCode>
where
    A: SessionService + 'static,
{
    authorize_schedule_access(&state, &user, key_scope.as_deref(), store_id).await?;
    if req.next_due_at < Utc::now() {
        return Err(bad());
    }
    let fields = validate(RecurringScheduleFields {
        customer_email: req.customer_email,
        amount: req.amount,
        currency: req.currency,
        period: req.period,
        next_due_at: req.next_due_at,
        lead_days: lead_days(req.lead_days.unwrap_or(DEFAULT_LEAD_DAYS))?,
        status: "active".to_string(),
    })?;
    let row =
        RecurringScheduleWriter::create_recurring_schedule(&*state.data_service, store_id, &fields)
            .await
            .map_err(repo_status)?;
    Ok((StatusCode::CREATED, Json(row.into())))
}

/// Get one recurring invoice schedule.
#[utoipa::path(
    get,
    path = "/stores/{store_id}/recurring-schedules/{schedule_id}",
    tag = "stores",
    security(("bearer_auth" = [])),
    params(
        ("store_id" = Uuid, Path, description = "Store ID"),
        ("schedule_id" = Uuid, Path, description = "Schedule ID"),
    ),
    responses(
        (status = 200, description = "The schedule", body = RecurringScheduleResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Store or schedule not found"),
    )
)]
pub async fn get_recurring_schedule<A>(
    StoreScopedUser(user, key_scope): StoreScopedUser,
    State(state): State<PgAppState<A>>,
    Path((store_id, schedule_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RecurringScheduleResponse>, StatusCode>
where
    A: SessionService + 'static,
{
    authorize_schedule_access(&state, &user, key_scope.as_deref(), store_id).await?;
    RecurringScheduleReader::get_recurring_schedule(&*state.data_service, store_id, schedule_id)
        .await
        .map_err(repo_status)?
        .map(|s| Json(s.into()))
        .ok_or(StatusCode::NOT_FOUND)
}

/// Update a schedule's fields, or pause / resume it. A cancelled schedule is 409.
#[utoipa::path(
    put,
    path = "/stores/{store_id}/recurring-schedules/{schedule_id}",
    tag = "stores",
    security(("bearer_auth" = [])),
    params(
        ("store_id" = Uuid, Path, description = "Store ID"),
        ("schedule_id" = Uuid, Path, description = "Schedule ID"),
    ),
    request_body = UpdateRecurringScheduleRequest,
    responses(
        (status = 200, description = "Schedule updated", body = RecurringScheduleResponse),
        (status = 400, description = "Invalid field"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Store or schedule not found"),
        (status = 409, description = "Schedule is cancelled"),
    )
)]
pub async fn update_recurring_schedule<A>(
    StoreScopedUser(user, key_scope): StoreScopedUser,
    State(state): State<PgAppState<A>>,
    Path((store_id, schedule_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateRecurringScheduleRequest>,
) -> Result<Json<RecurringScheduleResponse>, StatusCode>
where
    A: SessionService + 'static,
{
    authorize_schedule_access(&state, &user, key_scope.as_deref(), store_id).await?;
    let current = RecurringScheduleReader::get_recurring_schedule(
        &*state.data_service,
        store_id,
        schedule_id,
    )
    .await
    .map_err(repo_status)?
    .ok_or(StatusCode::NOT_FOUND)?;
    if current.status == "cancelled" {
        return Err(StatusCode::CONFLICT);
    }
    let status = req.status.unwrap_or(current.status);
    if status != "active" && status != "paused" {
        return Err(bad());
    }
    let fields = validate(RecurringScheduleFields {
        customer_email: req.customer_email.unwrap_or(current.customer_email),
        amount: req.amount.unwrap_or(current.amount),
        currency: req.currency.unwrap_or(current.currency),
        period: req.period.unwrap_or(current.period),
        next_due_at: req.next_due_at.unwrap_or(current.next_due_at),
        lead_days: match req.lead_days {
            Some(raw) => lead_days(raw)?,
            None => current.lead_days,
        },
        status,
    })?;
    let row = RecurringScheduleWriter::update_recurring_schedule(
        &*state.data_service,
        store_id,
        schedule_id,
        &fields,
    )
    .await
    .map_err(repo_status)?;
    Ok(Json(row.into()))
}

/// Cancel a schedule. Soft: the row stays with `status = "cancelled"`. Idempotent.
#[utoipa::path(
    delete,
    path = "/stores/{store_id}/recurring-schedules/{schedule_id}",
    tag = "stores",
    security(("bearer_auth" = [])),
    params(
        ("store_id" = Uuid, Path, description = "Store ID"),
        ("schedule_id" = Uuid, Path, description = "Schedule ID"),
    ),
    responses(
        (status = 204, description = "Schedule cancelled"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Store or schedule not found"),
    )
)]
pub async fn delete_recurring_schedule<A>(
    StoreScopedUser(user, key_scope): StoreScopedUser,
    State(state): State<PgAppState<A>>,
    Path((store_id, schedule_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, StatusCode>
where
    A: SessionService + 'static,
{
    authorize_schedule_access(&state, &user, key_scope.as_deref(), store_id).await?;
    RecurringScheduleWriter::cancel_recurring_schedule(&*state.data_service, store_id, schedule_id)
        .await
        .map_err(repo_status)?;
    Ok(StatusCode::NO_CONTENT)
}
