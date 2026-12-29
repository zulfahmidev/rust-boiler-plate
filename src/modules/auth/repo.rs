use std::time::Duration;

use sqlx::PgConnection;
use uuid::Uuid;

use crate::modules::users::model::Role;

pub async fn insert_session(
    conn: &mut PgConnection,
    user_id: Uuid,
    ttl: Duration,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar!(
        "INSERT INTO sessions (user_id, expires_at)
         VALUES ($1, now() + make_interval(secs => $2)) RETURNING id",
        user_id,
        ttl.as_secs_f64(),
    )
    .fetch_one(conn)
    .await
}

pub async fn insert_refresh_token(
    conn: &mut PgConnection,
    session_id: Uuid,
    hash: &[u8; 32],
) -> sqlx::Result<()> {
    sqlx::query!(
        "INSERT INTO refresh_tokens (session_id, token_hash) VALUES ($1, $2)",
        session_id,
        hash.as_slice()
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A refresh token together with the state that decides whether it may be used.
pub struct TokenRecord {
    pub token_id: Uuid,
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub role: Role,
    pub usable: bool,
}

/// Locks the session, so concurrent refreshes of the same session run one after another.
pub async fn lock_by_token(
    conn: &mut PgConnection,
    hash: &[u8; 32],
) -> sqlx::Result<Option<TokenRecord>> {
    sqlx::query_as!(
        TokenRecord,
        r#"SELECT t.id AS token_id, s.id AS session_id, u.id AS user_id, u.role AS "role: Role",
                  (s.revoked_at IS NULL AND s.expires_at > now() AND u.is_active) AS "usable!"
           FROM refresh_tokens t
           JOIN sessions s ON s.id = t.session_id
           JOIN users u ON u.id = s.user_id
           WHERE t.token_hash = $1
           FOR UPDATE OF s"#,
        hash.as_slice(),
    )
    .fetch_optional(conn)
    .await
}

/// Returns `false` if the token had already been used.
pub async fn mark_used(conn: &mut PgConnection, token_id: Uuid) -> sqlx::Result<bool> {
    let result = sqlx::query!(
        "UPDATE refresh_tokens SET used_at = now() WHERE id = $1 AND used_at IS NULL",
        token_id
    )
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn revoke_session(conn: &mut PgConnection, session_id: Uuid) -> sqlx::Result<()> {
    sqlx::query!(
        "UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        session_id
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn revoke_by_token(conn: &mut PgConnection, hash: &[u8; 32]) -> sqlx::Result<()> {
    sqlx::query!(
        "UPDATE sessions SET revoked_at = now()
         WHERE revoked_at IS NULL AND id = (SELECT session_id FROM refresh_tokens WHERE token_hash = $1)",
        hash.as_slice(),
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn revoke_all_sessions(conn: &mut PgConnection, user_id: Uuid) -> sqlx::Result<()> {
    sqlx::query!(
        "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        user_id
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The user's current role, if the session is live and the account is active.
pub async fn live_session_role(
    conn: &mut PgConnection,
    session_id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<Option<Role>> {
    sqlx::query_scalar!(
        r#"SELECT u.role AS "role: Role"
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.id = $1 AND u.id = $2 AND u.is_active AND s.revoked_at IS NULL AND s.expires_at > now()"#,
        session_id,
        user_id,
    )
    .fetch_optional(conn)
    .await
}
