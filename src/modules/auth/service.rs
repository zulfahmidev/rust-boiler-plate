use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    model::{LoginRequest, RegisterRequest, TokenPair},
    repo,
    token::RefreshToken,
};
use crate::{
    error::AppError,
    modules::users::{
        self,
        model::{NewUser, Role, User},
    },
    state::AppState,
};

const INVALID_CREDENTIALS: AppError = AppError::Unauthorized("invalid_credentials");

pub async fn register(state: &AppState, request: RegisterRequest) -> Result<User, AppError> {
    // Hash before taking a connection: it is slow, and the pool is small.
    let password_hash = state.passwords.hash(request.password).await?;
    let user = NewUser {
        email: request.email,
        name: request.name,
        password_hash,
        role: Role::User,
    };
    users::create(&mut *state.db.acquire().await?, user).await
}

/// Every failure looks the same and costs one hash, so accounts cannot be probed.
pub async fn login(state: &AppState, request: LoginRequest) -> Result<TokenPair, AppError> {
    let found = {
        let mut conn = state.db.acquire().await?;
        users::credentials_by_email(&mut conn, &request.email).await?
    };
    let hash = found.as_ref().map(|user| user.password_hash.clone());
    let matches = state.passwords.verify(request.password, hash).await?;
    let user = found
        .filter(|user| matches && user.is_active)
        .ok_or(INVALID_CREDENTIALS)?;

    let mut tx = state.db.begin().await?;
    // The user may have changed while the password was being verified.
    let current = users::lock_credentials(&mut tx, user.user_id)
        .await?
        .filter(|current| current.is_active && current.password_hash == user.password_hash)
        .ok_or(INVALID_CREDENTIALS)?;
    let session_id =
        repo::insert_session(&mut tx, current.user_id, state.config.auth.refresh_ttl).await?;
    let pair = issue_pair(state, &mut tx, current.user_id, session_id, current.role).await?;
    tx.commit().await?;
    Ok(pair)
}

async fn issue_pair(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
    session_id: Uuid,
    role: Role,
) -> Result<TokenPair, AppError> {
    let refresh = RefreshToken::generate()?;
    repo::insert_refresh_token(conn, session_id, &RefreshToken::hash(refresh.expose())).await?;
    Ok(TokenPair {
        access_token: state.tokens.issue(user_id, session_id, role)?,
        refresh_token: refresh.expose().to_owned(),
        token_type: "Bearer",
        expires_in: state.config.auth.access_ttl.as_secs(),
    })
}
