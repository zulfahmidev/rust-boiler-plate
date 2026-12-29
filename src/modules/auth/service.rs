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
const INVALID_REFRESH_TOKEN: AppError = AppError::Unauthorized("invalid_refresh_token");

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

pub async fn refresh(state: &AppState, raw_token: &str) -> Result<TokenPair, AppError> {
    let mut tx = state.db.begin().await?;
    let record = repo::lock_by_token(&mut tx, &RefreshToken::hash(raw_token))
        .await?
        .filter(|record| record.usable)
        .ok_or(INVALID_REFRESH_TOKEN)?;

    if !repo::mark_used(&mut tx, record.token_id).await? {
        // Reuse means the token was copied: someone else holds its successor. The revocation
        // must be committed before failing, or returning the error would roll it back.
        repo::revoke_session(&mut tx, record.session_id).await?;
        tx.commit().await?;
        tracing::warn!(session_id = %record.session_id, "refresh token reused, session revoked");
        return Err(INVALID_REFRESH_TOKEN);
    }

    let pair = issue_pair(
        state,
        &mut tx,
        record.user_id,
        record.session_id,
        record.role,
    )
    .await?;
    tx.commit().await?;
    Ok(pair)
}

/// Succeeds even for unknown tokens: the caller is logged out either way.
pub async fn logout(state: &AppState, raw_token: &str) -> Result<(), AppError> {
    let mut conn = state.db.acquire().await?;
    Ok(repo::revoke_by_token(&mut conn, &RefreshToken::hash(raw_token)).await?)
}

/// Call this in the same transaction as the change that makes existing sessions invalid.
pub async fn revoke_all_sessions(conn: &mut PgConnection, user_id: Uuid) -> Result<(), AppError> {
    Ok(repo::revoke_all_sessions(conn, user_id).await?)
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
