mod common;

use app::modules::auth::token::RefreshToken;
use axum::http::StatusCode;
use common::{PASSWORD, TestApp};
use serde_json::{Value, json};
use sqlx::PgPool;

const REGISTER: &str = "/api/v1/auth/register";

fn registration(email: &str) -> Value {
    json!({ "email": email, "name": "Ann", "password": PASSWORD })
}

#[sqlx::test]
async fn register_returns_201_without_password_fields(pool: PgPool) {
    let response = TestApp::new(pool)
        .post(REGISTER, registration("  Ann@Example.com "))
        .await;
    assert_eq!(response.status, 201);
    assert_eq!(response.body["email"], "ann@example.com");
    assert_eq!(response.body["role"], "user");
    assert_eq!(response.body["is_active"], true);
    assert!(response.body["created_at"].as_str().unwrap().contains('T'));
    assert!(!response.body.to_string().contains("password"));
}

#[sqlx::test]
async fn register_ignores_role_in_body(pool: PgPool) {
    let mut body = registration("ann@example.com");
    body["role"] = "admin".into();
    assert_eq!(
        TestApp::new(pool).post(REGISTER, body).await.body["role"],
        "user"
    );
}

#[sqlx::test]
async fn parallel_registration_creates_one_user(pool: PgPool) {
    let app = TestApp::new(pool);
    let call = || app.post(REGISTER, registration("ann@example.com"));
    let (a, b, c, d, e, f, g, h) = tokio::join!(
        call(),
        call(),
        call(),
        call(),
        call(),
        call(),
        call(),
        call()
    );
    let responses = [a, b, c, d, e, f, g, h];
    assert_eq!(
        responses
            .iter()
            .filter(|r| r.status == StatusCode::CREATED)
            .count(),
        1
    );
    for response in responses.iter().filter(|r| r.status != StatusCode::CREATED) {
        response.assert_problem(409, "email_taken");
    }
}

#[sqlx::test]
async fn invalid_fields_are_listed_in_422(pool: PgPool) {
    let body = json!({ "email": "nope", "name": "   ", "password": "short" });
    let response = TestApp::new(pool).post(REGISTER, body).await;
    response.assert_problem(422, "validation_failed");
    let mut fields: Vec<_> = response.body["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["email", "name", "password"]);
}

#[sqlx::test]
async fn length_limits_are_enforced(pool: PgPool) {
    let app = TestApp::new(pool);
    for (field, accepted, rejected) in [
        ("name", "é".repeat(100), "é".repeat(101)),
        ("password", "é".repeat(12), "é".repeat(11)),
        ("password", "é".repeat(128), "é".repeat(129)),
    ] {
        let mut body = registration(&format!("u{}@example.com", uuid::Uuid::now_v7().simple()));
        body[field] = rejected.into();
        app.post(REGISTER, body.clone())
            .await
            .assert_problem(422, "validation_failed");
        body[field] = accepted.into();
        assert_eq!(app.post(REGISTER, body).await.status, 201, "{field}");
    }
}

#[sqlx::test]
async fn nul_characters_are_422(pool: PgPool) {
    let app = TestApp::new(pool);
    for (field, value) in [
        ("email", "a\0nn@example.com"),
        ("name", "A\0nn"),
        ("password", "correct\0horse battery"),
    ] {
        let mut body = registration("ann@example.com");
        body[field] = value.into();
        let response = app.post(REGISTER, body).await;
        response.assert_problem(422, "validation_failed");
        assert_eq!(response.body["errors"][0]["field"], field);
    }
    app.try_login("a\0@example.com", PASSWORD)
        .await
        .assert_problem(422, "validation_failed");
    app.try_login("ann@example.com", "x\0")
        .await
        .assert_problem(422, "validation_failed");
}

#[sqlx::test]
async fn login_accepts_other_casing_and_spaces(pool: PgPool) {
    let app = TestApp::new(pool);
    let id = app.register("ann@example.com").await;
    let response = app.try_login("  ANN@example.COM ", PASSWORD).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body["token_type"], "Bearer");
    assert_eq!(response.body["expires_in"], 900);
    assert_eq!(response.headers["cache-control"], "no-store");
    let claims = app
        .state
        .tokens
        .verify(response.body["access_token"].as_str().unwrap())
        .unwrap();
    assert_eq!(claims.sub.to_string(), id);
}

#[sqlx::test]
async fn login_failures_are_identical(pool: PgPool) {
    let app = TestApp::new(pool.clone());
    app.register("ann@example.com").await;
    app.register("off@example.com").await;
    sqlx::query("UPDATE users SET is_active = false WHERE email = 'off@example.com'")
        .execute(&pool)
        .await
        .unwrap();

    let mut bodies = Vec::new();
    for (email, password) in [
        ("nobody@example.com", PASSWORD),
        ("ann@example.com", "wrong password!"),
        ("off@example.com", PASSWORD),
    ] {
        let mut response = app.try_login(email, password).await;
        response.assert_problem(401, "invalid_credentials");
        response.body["request_id"].take();
        bodies.push(response.body);
    }
    assert!(bodies.windows(2).all(|pair| pair[0] == pair[1]));
}

#[sqlx::test]
async fn refresh_token_is_stored_only_as_hash(pool: PgPool) {
    let app = TestApp::new(pool.clone());
    app.register("ann@example.com").await;
    let tokens = app.login("ann@example.com").await;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM refresh_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, RefreshToken::hash(&tokens.refresh));
}
