use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    model::{Credentials, NewUser, Role, UpdateUserRequest, User},
    repo,
};
use crate::{error::AppError, http::extract::VerifiedUser, modules::auth, state::AppState};

/// `email` must already be normalized. Uniqueness is left to the index, which has no race.
pub async fn create(conn: &mut PgConnection, user: NewUser) -> Result<User, AppError> {
    repo::insert(conn, &user)
        .await
        .map_err(|error| match error.as_database_error() {
            Some(db) if db.constraint() == Some("users_email_key") => {
                AppError::Conflict("email_taken")
            }
            _ => error.into(),
        })
}

pub async fn credentials_by_email(
    conn: &mut PgConnection,
    email: &str,
) -> Result<Option<Credentials>, AppError> {
    Ok(repo::credentials_by_email(conn, email).await?)
}

/// Blocks changes to the user until the transaction ends, so a session cannot be created
/// just after a concurrent deactivation or password change has revoked all of them.
pub async fn lock_credentials(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<Credentials>, AppError> {
    Ok(repo::credentials_for_share(conn, id).await?)
}

pub async fn get(state: &AppState, id: Uuid) -> Result<User, AppError> {
    repo::find(&mut *state.db.acquire().await?, id)
        .await?
        .ok_or(AppError::NotFound)
}

pub async fn rename(state: &AppState, id: Uuid, name: &str) -> Result<User, AppError> {
    repo::update_name(&mut *state.db.acquire().await?, id, name)
        .await?
        .ok_or(AppError::NotFound)
}

pub async fn password_hash(conn: &mut PgConnection, id: Uuid) -> Result<Option<String>, AppError> {
    Ok(repo::password_hash(conn, id).await?)
}

/// Returns `false` if the stored hash is no longer `old`.
pub async fn replace_password_hash(
    conn: &mut PgConnection,
    id: Uuid,
    old: &str,
    new: &str,
) -> Result<bool, AppError> {
    Ok(repo::replace_password_hash(conn, id, old, new).await?)
}

/// Returns up to `limit + 1` users, so the caller can tell whether another page exists.
pub async fn list(
    state: &AppState,
    before: Option<Uuid>,
    limit: u32,
) -> Result<Vec<User>, AppError> {
    Ok(repo::list(
        &mut *state.db.acquire().await?,
        before,
        i64::from(limit) + 1,
    )
    .await?)
}

pub async fn update_access(
    state: &AppState,
    admin: &VerifiedUser,
    id: Uuid,
    request: UpdateUserRequest,
) -> Result<User, AppError> {
    if request.role.is_none() && request.is_active.is_none() {
        return Err(AppError::invalid_field(
            "body",
            "must contain role or is_active",
        ));
    }
    if id == admin.id && (request.role == Some(Role::User) || request.is_active == Some(false)) {
        return Err(AppError::Conflict("cannot_modify_self"));
    }
    let mut tx = state.db.begin().await?;
    // The extractor's check may be out of date by now: the body can arrive much later, and another
    // administrator may be removing this one. Check again while both rows are locked.
    repo::lock(&mut tx, &[admin.id, id]).await?;
    match auth::verify_session(&mut tx, admin.session_id, admin.id).await? {
        Some(Role::Admin) => {}
        Some(Role::User) => return Err(AppError::Forbidden),
        None => return Err(AppError::Unauthorized("unauthenticated")),
    }
    let user = repo::update_access(&mut tx, id, request.role, request.is_active)
        .await?
        .ok_or(AppError::NotFound)?;
    auth::revoke_all_sessions(&mut tx, id).await?;
    tx.commit().await?;
    Ok(user)
}
