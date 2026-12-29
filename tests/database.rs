mod common;

use std::{sync::atomic::Ordering, time::Duration};

use app::{
    config::{DatabaseConfig, MigrateConfig},
    db,
    error::AppError,
};
use common::{TestApp, unreachable_pool};
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

fn url(options: &PgConnectOptions) -> secrecy::SecretString {
    options.to_url_lossy().to_string().into()
}

#[sqlx::test]
async fn ready_is_200_with_database(pool: PgPool) {
    assert_eq!(TestApp::new(pool).get("/health/ready").await.status, 200);
}

#[sqlx::test]
async fn ready_is_503_when_shutting_down(pool: PgPool) {
    let app = TestApp::new(pool);
    app.state.ready.store(false, Ordering::Relaxed);
    app.get("/health/ready")
        .await
        .assert_problem(503, "unavailable");
    assert_eq!(app.get("/health/live").await.status, 200);
}

#[tokio::test]
async fn ready_is_503_when_database_unreachable() {
    TestApp::new(unreachable_pool())
        .get("/health/ready")
        .await
        .assert_problem(503, "unavailable");
}

#[sqlx::test]
async fn exhausted_pool_is_503(options: PgPoolOptions, connect: PgConnectOptions) {
    let pool = options
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(100))
        .connect_with(connect)
        .await
        .unwrap();
    let app = TestApp::new(pool.clone());
    let held = pool.acquire().await.unwrap();
    app.get("/health/ready")
        .await
        .assert_problem(503, "unavailable");
    // Readiness turns every error into 503, so an ordinary endpoint has to prove the mapping.
    app.try_login("ann@example.com", "any password")
        .await
        .assert_problem(503, "unavailable");
    drop(held);
    assert_eq!(app.get("/health/ready").await.status, 200);
}

#[sqlx::test]
async fn connection_has_statement_timeout(_: PgPoolOptions, connect: PgConnectOptions) {
    let config = DatabaseConfig {
        url: url(&connect),
        max_connections: 2,
        acquire_timeout: Duration::from_secs(3),
        statement_timeout: Duration::from_millis(100),
    };
    let pool = db::connect(&config).await.unwrap();
    let error = sqlx::query("SELECT pg_sleep(5)")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(error.as_database_error().unwrap().code().unwrap(), "57014");
    assert!(matches!(AppError::from(error), AppError::Unavailable));
    pool.close().await;
}

#[sqlx::test(migrations = false)]
async fn migration_connection_has_lock_timeout(_: PgPoolOptions, connect: PgConnectOptions) {
    let config = MigrateConfig {
        url: url(&connect),
        lock_timeout: Duration::from_secs(5),
    };
    let mut conn = db::migration_connection(&config).await.unwrap();
    let show = async |conn: &mut sqlx::PgConnection, sql: &'static str| -> String {
        sqlx::query_scalar(sql).fetch_one(conn).await.unwrap()
    };
    assert_eq!(show(&mut conn, "SHOW lock_timeout").await, "5s");
    assert_eq!(show(&mut conn, "SHOW statement_timeout").await, "0");
}

#[sqlx::test(migrations = false)]
async fn migrate_is_repeatable(_: PgPoolOptions, connect: PgConnectOptions) {
    let config = MigrateConfig {
        url: url(&connect),
        lock_timeout: Duration::from_secs(5),
    };
    db::migrate(&config).await.unwrap();
    db::migrate(&config).await.unwrap();
    let mut conn = db::migration_connection(&config).await.unwrap();
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(users, 0);
}

const INSERT: &str = "INSERT INTO users (email, name, password_hash) VALUES ($1, 'n', 'h')";

#[sqlx::test]
async fn emails_are_unique_ignoring_case(pool: PgPool) {
    sqlx::query(INSERT)
        .bind("a@example.com")
        .execute(&pool)
        .await
        .unwrap();
    let error = sqlx::query(INSERT)
        .bind("A@Example.com")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(error.as_database_error().unwrap().is_unique_violation());
}

#[sqlx::test]
async fn dropped_transaction_persists_nothing(pool: PgPool) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(INSERT)
        .bind("a@example.com")
        .execute(&mut *tx)
        .await
        .unwrap();
    drop(tx);
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
}
