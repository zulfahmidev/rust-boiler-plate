mod common;

use app::modules::users::model::Role;
use axum::http::Method;
use common::{PASSWORD, TestApp, Tokens};
use serde_json::{Value, json};
use sqlx::PgPool;

const ME: &str = "/api/v1/users/me";
const CHANGE_PASSWORD: &str = "/api/v1/users/me/password";
const NEW_PASSWORD: &str = "a different passphrase";

async fn logged_in(pool: PgPool) -> (TestApp, Tokens) {
    let app = TestApp::new(pool);
    app.register("ann@example.com").await;
    let tokens = app.login("ann@example.com").await;
    (app, tokens)
}

fn change(current: &str, new: &str) -> Option<Value> {
    Some(json!({ "current_password": current, "new_password": new }))
}

#[sqlx::test]
async fn me_requires_valid_token(pool: PgPool) {
    let expired = TestApp::with(pool.clone(), &[("ACCESS_TOKEN_TTL_SECS", "1")]);
    let id = expired.register("ann@example.com").await.parse().unwrap();
    let old = expired
        .state
        .tokens
        .issue(id, uuid::Uuid::now_v7(), Role::User)
        .unwrap();
    assert_eq!(
        expired.call(Method::GET, ME, Some(&old), None).await.status,
        200,
        "control"
    );
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    for token in [None, Some("garbage"), Some(old.as_str())] {
        let response = expired.call(Method::GET, ME, token, None).await;
        response.assert_problem(401, "unauthenticated");
        assert_eq!(response.headers["www-authenticate"], "Bearer");
    }
}

#[sqlx::test]
async fn me_returns_profile(pool: PgPool) {
    let (app, tokens) = logged_in(pool).await;
    let response = app.call(Method::GET, ME, Some(&tokens.access), None).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body["email"], "ann@example.com");
    assert!(!response.body.to_string().contains("password"));
}

#[sqlx::test]
async fn patch_me_updates_only_name(pool: PgPool) {
    let (app, tokens) = logged_in(pool).await;
    let before = app
        .call(Method::GET, ME, Some(&tokens.access), None)
        .await
        .body;
    let body = json!({ "name": " Ann B ", "role": "admin", "email": "x@example.com" });
    let after = app
        .call(Method::PATCH, ME, Some(&tokens.access), Some(body))
        .await;
    assert_eq!(after.status, 200, "{}", after.body);
    assert_eq!(after.body["name"], "Ann B");
    for field in ["role", "email", "created_at"] {
        assert_eq!(after.body[field], before[field]);
    }
    assert_ne!(after.body["updated_at"], before["updated_at"]);
}

#[sqlx::test]
async fn password_change_revokes_all_sessions(pool: PgPool) {
    let (app, first) = logged_in(pool).await;
    let second = app.login("ann@example.com").await;
    let body = change(PASSWORD, NEW_PASSWORD);
    assert_eq!(
        app.call(Method::POST, CHANGE_PASSWORD, Some(&first.access), body)
            .await
            .status,
        204
    );
    for tokens in [first, second] {
        app.refresh(&tokens.refresh)
            .await
            .assert_problem(401, "invalid_refresh_token");
    }
    app.try_login("ann@example.com", PASSWORD)
        .await
        .assert_problem(401, "invalid_credentials");
    assert_eq!(
        app.try_login("ann@example.com", NEW_PASSWORD).await.status,
        200
    );
}

#[sqlx::test]
async fn wrong_current_password_is_422(pool: PgPool) {
    let (app, tokens) = logged_in(pool).await;
    let body = change("not the password", NEW_PASSWORD);
    let response = app
        .call(Method::POST, CHANGE_PASSWORD, Some(&tokens.access), body)
        .await;
    response.assert_problem(422, "validation_failed");
    assert_eq!(response.body["errors"][0]["field"], "current_password");
    assert_eq!(
        app.refresh(&tokens.refresh).await.status,
        200,
        "sessions survive a failed attempt"
    );
}

#[sqlx::test]
async fn password_change_rejects_revoked_session(pool: PgPool) {
    let (app, tokens) = logged_in(pool).await;
    app.logout(&tokens.refresh).await;
    let body = change(PASSWORD, NEW_PASSWORD);
    let response = app
        .call(Method::POST, CHANGE_PASSWORD, Some(&tokens.access), body)
        .await;
    response.assert_problem(401, "unauthenticated");
}

#[sqlx::test]
async fn parallel_password_changes_apply_once(pool: PgPool) {
    let (app, tokens) = logged_in(pool).await;
    let call = |new| {
        app.call(
            Method::POST,
            CHANGE_PASSWORD,
            Some(&tokens.access),
            change(PASSWORD, new),
        )
    };
    let (a, b) = tokio::join!(call("first new passphrase"), call("second new passphrase"));
    let succeeded = [&a, &b].iter().filter(|r| r.status == 204).count();
    assert_eq!(succeeded, 1, "{} {}", a.status, b.status);
}
