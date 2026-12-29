use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    model::{Credentials, NewUser, User},
    repo,
};
use crate::error::AppError;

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
