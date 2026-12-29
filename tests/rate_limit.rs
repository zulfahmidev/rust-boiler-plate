mod common;

use std::net::SocketAddr;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, header},
};
use common::{PASSWORD, TestApp, TestResponse};
use serde_json::json;
use sqlx::PgPool;

fn app(pool: PgPool, extra: &[(&str, &str)]) -> TestApp {
    let mut overrides = vec![("AUTH_RATE_LIMIT_PER_MINUTE", "10")];
    overrides.extend(extra);
    TestApp::with(pool, &overrides)
}

async fn login_from(app: &TestApp, ip: &str, email: &str, forwarded: Option<&str>) -> TestResponse {
    let peer: SocketAddr = format!("{ip}:40000").parse().unwrap();
    let mut request = Request::post("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(ConnectInfo(peer));
    if let Some(value) = forwarded {
        request = request.header("x-forwarded-for", value);
    }
    let body = json!({ "email": email, "password": "wrong password" }).to_string();
    app.send(request.body(Body::from(body)).unwrap()).await
}

#[sqlx::test]
async fn eleventh_login_is_429_with_retry_after(pool: PgPool) {
    let app = app(pool, &[]);
    for n in 0..10 {
        let email = format!("u{n}@example.com");
        login_from(&app, "10.0.0.1", &email, None)
            .await
            .assert_problem(401, "invalid_credentials");
    }
    let response = login_from(&app, "10.0.0.1", "u11@example.com", None).await;
    response.assert_problem(429, "rate_limited");
    let retry: u64 = response.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    login_from(&app, "10.0.0.2", "u11@example.com", None)
        .await
        .assert_problem(401, "invalid_credentials");
}

#[sqlx::test]
async fn email_limit_applies_across_ips(pool: PgPool) {
    let app = app(pool, &[]);
    for n in 0..10 {
        let response = login_from(&app, &format!("10.0.1.{n}"), "ann@example.com", None).await;
        response.assert_problem(401, "invalid_credentials");
    }
    login_from(&app, "10.0.1.99", " ANN@example.com", None)
        .await
        .assert_problem(429, "rate_limited");
}

#[sqlx::test]
async fn register_and_refresh_are_limited(pool: PgPool) {
    for path in ["/api/v1/auth/register", "/api/v1/auth/refresh"] {
        let app = app(pool.clone(), &[]);
        for _ in 0..10 {
            assert_eq!(app.post(path, json!({})).await.status, 422);
        }
        app.post(path, json!({}))
            .await
            .assert_problem(429, "rate_limited");
    }
}

#[sqlx::test]
async fn other_routes_are_not_limited(pool: PgPool) {
    let app = app(pool, &[]);
    for _ in 0..30 {
        assert_eq!(app.get("/health/live").await.status, 200);
        assert_eq!(app.logout("unknown").await.status, 204);
    }
}

#[sqlx::test]
async fn forwarded_header_ignored_by_default(pool: PgPool) {
    let app = app(pool, &[]);
    for n in 0..11 {
        let forwarded = format!("1.1.1.{n}");
        let response = login_from(
            &app,
            "10.0.0.1",
            &format!("u{n}@example.com"),
            Some(&forwarded),
        )
        .await;
        assert_eq!(response.status, if n < 10 { 401 } else { 429 });
    }
}

#[sqlx::test]
async fn trusted_proxy_separates_clients_despite_spoofing(pool: PgPool) {
    let app = app(pool, &[("TRUST_PROXY_HEADERS", "true")]);
    for n in 0..11 {
        let forwarded = format!("6.6.6.{n}, 2.2.2.2");
        let response = login_from(
            &app,
            "10.0.0.1",
            &format!("u{n}@example.com"),
            Some(&forwarded),
        )
        .await;
        assert_eq!(response.status, if n < 10 { 401 } else { 429 });
    }
    let other = login_from(&app, "10.0.0.1", "x@example.com", Some("3.3.3.3")).await;
    assert_eq!(other.status, 401);
}

#[sqlx::test]
async fn password_change_is_limited_per_user_across_ips(pool: PgPool) {
    let app = app(pool, &[]);
    app.register("ann@example.com").await;
    let tokens = app.login("ann@example.com").await;
    let body =
        json!({ "current_password": "wrong password", "new_password": PASSWORD }).to_string();
    let attempt = async |n: u8| {
        let request = Request::post("/api/v1/users/me/password")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", tokens.access))
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 2, n], 40000))));
        app.send(request.body(Body::from(body.clone())).unwrap())
            .await
    };
    for n in 0..10 {
        attempt(n).await.assert_problem(422, "validation_failed");
    }
    attempt(99).await.assert_problem(429, "rate_limited");
}
