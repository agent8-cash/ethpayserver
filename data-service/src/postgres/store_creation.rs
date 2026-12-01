//! The transactional half of [`crate::store_creation`].
//!
//! Each statement takes a connection rather than `&self`, so the same SQL serves
//! both the standalone trait methods (against a pool connection) and the atomic
//! path (against a transaction) — the same arrangement as
//! [`crate::postgres::invoice_creation`], and for the same reason: two copies of
//! an insert drift apart.

use async_trait::async_trait;
use auth::{Store, StoreRole, UserStore};
use futures::future::BoxFuture;
use sqlx::PgConnection;

use crate::store_creation::{StoreCreationError, StoreCreationWriter};

use super::PgDataService;
use super::auth::sqlx_to_auth_error;
use super::auth::store::StoreRoleRow;

/// Insert the store row.
pub(super) async fn insert_store(
    conn: &mut PgConnection,
    store: &Store,
) -> Result<(), StoreCreationError> {
    sqlx::query(
        r#"
        INSERT INTO stores (id, name, website, owner_id, archived, created_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(store.id.0)
    .bind(&store.name)
    .bind(&store.website)
    .bind(store.owner_id.0)
    .bind(store.archived)
    .bind(store.created_at)
    .execute(&mut *conn)
    .await
    .map_err(sqlx_to_auth_error)?;
    Ok(())
}

/// Serialise store creation for one owner, so a recount taken right after
/// this (inside the same transaction) reflects any creation already
/// committed for them, rather than racing it. Xact-scoped: released
/// automatically on commit or rollback, same as [`super::wallet::lock_account`]'s
/// equivalent for wallet creation, which this mirrors.
pub(super) async fn lock_store_creation(
    conn: &mut PgConnection,
    owner_id: uuid::Uuid,
) -> Result<(), StoreCreationError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('store:create'), hashtext($1::text))")
        .bind(owner_id)
        .execute(conn)
        .await
        .map_err(sqlx_to_auth_error)?;
    Ok(())
}

/// Count `owner_id`'s current non-archived stores. Must be called after
/// [`lock_store_creation`], on the same connection, for the count to mean
/// anything under concurrency - a plain count without the lock is exactly
/// the race this exists to close.
pub(super) async fn count_non_archived_stores_for_owner(
    conn: &mut PgConnection,
    owner_id: uuid::Uuid,
) -> Result<u32, StoreCreationError> {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM stores WHERE owner_id = $1 AND NOT archived")
            .bind(owner_id)
            .fetch_one(conn)
            .await
            .map_err(sqlx_to_auth_error)?;
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

/// Look up a global default role by name.
pub(super) async fn default_role_by_name(
    conn: &mut PgConnection,
    name: &str,
) -> Result<Option<StoreRole>, StoreCreationError> {
    let row = sqlx::query_as::<_, StoreRoleRow>(
        "SELECT id, store_id, role, permissions FROM store_roles \
         WHERE store_id IS NULL AND role = $1",
    )
    .bind(name)
    .fetch_optional(&mut *conn)
    .await
    .map_err(sqlx_to_auth_error)?;

    Ok(row.map(|r| r.try_into()).transpose()?)
}

/// Insert the membership row.
pub(super) async fn insert_user_store(
    conn: &mut PgConnection,
    user_store: &UserStore,
) -> Result<(), StoreCreationError> {
    sqlx::query(
        r#"
        INSERT INTO user_stores (user_id, store_id, store_role_id)
        VALUES ($1, $2, $3)
        "#,
    )
    .bind(user_store.user_id.0)
    .bind(user_store.store_id.0)
    .bind(user_store.store_role_id.0)
    .execute(&mut *conn)
    .await
    .map_err(sqlx_to_auth_error)?;
    Ok(())
}

#[async_trait]
impl StoreCreationWriter for PgDataService {
    async fn create_store_owned_by(
        &self,
        store: &Store,
        owner_id: auth::UserId,
    ) -> Result<UserStore, StoreCreationError> {
        let mut tx = self.pool.begin().await.map_err(sqlx_to_auth_error)?;

        insert_store(&mut tx, store).await?;

        // Inside the transaction on purpose. A missing Owner role is the failure
        // that surfaced this bug, and resolving it before opening the transaction
        // would fix only that one ordering while leaving the membership write
        // free to fail with the store already committed.
        let role = default_role_by_name(&mut tx, "Owner")
            .await?
            .ok_or(StoreCreationError::MissingOwnerRole)?;

        let user_store = UserStore::new(owner_id, store.id, role.id);
        insert_user_store(&mut tx, &user_store).await?;

        // Dropping `tx` without this rolls everything back, which is what every
        // `?` above relies on.
        tx.commit().await.map_err(sqlx_to_auth_error)?;
        Ok(user_store)
    }

    async fn create_store_owned_by_if(
        &self,
        store: &Store,
        owner_id: auth::UserId,
        decide: Box<dyn FnOnce(u32) -> BoxFuture<'static, Result<(), String>> + Send>,
    ) -> Result<UserStore, StoreCreationError> {
        let mut tx = self.pool.begin().await.map_err(sqlx_to_auth_error)?;

        // Locked before the count, held until commit or the early return
        // below rolls everything back - a second, concurrent call for the
        // same owner blocks here until this one is fully decided, so its own
        // count always reflects whatever this one did.
        lock_store_creation(&mut tx, owner_id.0).await?;
        let existing_store_count = count_non_archived_stores_for_owner(&mut tx, owner_id.0).await?;

        // Dropping `tx` here (via `?`) rolls back - including the lock,
        // which is xact-scoped - without writing anything.
        decide(existing_store_count)
            .await
            .map_err(StoreCreationError::Denied)?;

        insert_store(&mut tx, store).await?;

        let role = default_role_by_name(&mut tx, "Owner")
            .await?
            .ok_or(StoreCreationError::MissingOwnerRole)?;

        let user_store = UserStore::new(owner_id, store.id, role.id);
        insert_user_store(&mut tx, &user_store).await?;

        tx.commit().await.map_err(sqlx_to_auth_error)?;
        Ok(user_store)
    }
}
