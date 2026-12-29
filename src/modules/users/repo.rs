use sqlx::PgConnection;
use uuid::Uuid;

use super::model::{Credentials, NewUser, Role, User};

pub async fn insert(conn: &mut PgConnection, user: &NewUser) -> sqlx::Result<User> {
    sqlx::query_as!(
        User,
        r#"INSERT INTO users (email, name, password_hash, role)
           VALUES ($1, $2, $3, $4)
           RETURNING id, email, name, role AS "role: Role", is_active, created_at, updated_at"#,
        user.email,
        user.name,
        user.password_hash,
        user.role as Role,
    )
    .fetch_one(conn)
    .await
}

pub async fn credentials_by_email(
    conn: &mut PgConnection,
    email: &str,
) -> sqlx::Result<Option<Credentials>> {
    sqlx::query_as!(
        Credentials,
        r#"SELECT id AS user_id, password_hash, role AS "role: Role", is_active
           FROM users WHERE lower(email) = $1"#,
        email,
    )
    .fetch_optional(conn)
    .await
}

pub async fn credentials_for_share(
    conn: &mut PgConnection,
    id: Uuid,
) -> sqlx::Result<Option<Credentials>> {
    sqlx::query_as!(
        Credentials,
        r#"SELECT id AS user_id, password_hash, role AS "role: Role", is_active
           FROM users WHERE id = $1 FOR SHARE"#,
        id,
    )
    .fetch_optional(conn)
    .await
}
