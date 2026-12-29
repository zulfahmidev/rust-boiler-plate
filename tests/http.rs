mod common;

use axum::{
    body::Body,
    http::{Method, Request, header},
};
use common::{TestApp, unreachable_pool};

fn app() -> TestApp {
    TestApp::new(unreachable_pool())
}

fn live(header: &str, value: &str) -> Request<Body> {
    Request::get("/health/live")
        .header(header, value)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn live_returns_200_without_database() {
    assert_eq!(app().get("/health/live").await.status, 200);
}

#[tokio::test]
async fn unknown_route_is_problem_404() {
    app().get("/nope").await.assert_problem(404, "not_found");
}

#[tokio::test]
async fn wrong_method_is_problem_405() {
    let response = app().call(Method::DELETE, "/health/live", None, None).await;
    response.assert_problem(405, "method_not_allowed");
    assert!(response.headers.contains_key(header::ALLOW));
}

#[tokio::test]
async fn valid_client_request_id_is_echoed() {
    let response = app().send(live("x-request-id", "client_id-42")).await;
    assert_eq!(response.headers["x-request-id"], "client_id-42");
}

#[tokio::test]
async fn invalid_request_id_is_replaced() {
    let long = "a".repeat(129);
    for bad in [long.as_str(), "has space", "a/b", ""] {
        let response = app().send(live("x-request-id", bad)).await;
        let id = response.headers["x-request-id"].to_str().unwrap();
        assert!(uuid::Uuid::parse_str(id).is_ok(), "{bad:?} became {id:?}");
    }
}

#[tokio::test]
async fn cors_allows_only_listed_origin() {
    let app = TestApp::with(
        unreachable_pool(),
        &[("CORS_ALLOWED_ORIGINS", "https://ok.example")],
    );
    let allowed = app.send(live("origin", "https://ok.example")).await;
    assert_eq!(
        allowed.headers["access-control-allow-origin"],
        "https://ok.example"
    );
    let denied = app.send(live("origin", "https://evil.example")).await;
    assert!(!denied.headers.contains_key("access-control-allow-origin"));
}

#[tokio::test]
async fn docs_follow_configuration() {
    let on = TestApp::with(unreachable_pool(), &[("DOCS_ENABLED", "true")]);
    assert_eq!(on.get("/docs/openapi.json").await.status, 200);
    let off = TestApp::with(unreachable_pool(), &[("DOCS_ENABLED", "false")]);
    off.get("/docs/openapi.json")
        .await
        .assert_problem(404, "not_found");
}
