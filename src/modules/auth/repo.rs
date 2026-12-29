use std::time::Duration;

use sqlx::PgConnection;
use uuid::Uuid;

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
