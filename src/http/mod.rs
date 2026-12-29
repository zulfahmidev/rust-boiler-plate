//! Router assembly and HTTP concerns shared by every module.

pub mod extract;
mod middleware;
mod openapi;
pub mod pagination;
pub mod rate_limit;

use axum::{Router, extract::DefaultBodyLimit, http::StatusCode, middleware::from_fn};
use tower_http::{catch_panic::CatchPanicLayer, timeout::TimeoutLayer};
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_swagger_ui::SwaggerUi;

use crate::{
    config::HttpConfig,
    error::AppError,
    modules::{auth, health, users},
    state::AppState,
};

/// New modules are registered here.
pub fn router(state: AppState) -> Router {
    let config = state.config.clone();
    let (routes, openapi) = OpenApiRouter::with_openapi(openapi::ApiDoc::openapi())
        .merge(health::router())
        .nest("/api/v1", auth::router(&state).merge(users::router()))
        .split_for_parts();

    let mut router = routes.with_state(state);
    if config.http.docs_enabled {
        router = router.merge(SwaggerUi::new("/docs").url("/docs/openapi.json", openapi));
    }
    with_middleware(router, &config.http)
}

/// Applies the shared middleware. Order matters: the first layer added is the innermost.
pub fn with_middleware(router: Router, config: &HttpConfig) -> Router {
    router
        .fallback(async || AppError::NotFound)
        .method_not_allowed_fallback(async || AppError::MethodNotAllowed)
        .layer(DefaultBodyLimit::max(config.body_limit))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            config.request_timeout,
        ))
        .layer(CatchPanicLayer::custom(middleware::on_panic))
        .layer(middleware::cors(&config.cors_origins))
        .layer(from_fn(middleware::request_context))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::{
        body::Body,
        http::{Request, Response, StatusCode, header},
        routing::{get, post},
    };
    use garde::Validate;
    use http_body_util::BodyExt;
    use serde::Deserialize;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;
    use crate::{
        config::CorsOrigins,
        error::AppError,
        http::extract::{ApiPath, ApiQuery, ValidJson},
    };

    #[derive(Deserialize, Validate)]
    struct Input {
        #[garde(length(chars, min = 3))]
        name: String,
    }

    #[derive(Deserialize)]
    struct Filter {
        limit: Option<u32>,
    }

    async fn panics() -> StatusCode {
        panic!("secret panic text")
    }

    fn app() -> Router {
        let config = HttpConfig {
            addr: ([127, 0, 0, 1], 0).into(),
            request_timeout: Duration::from_millis(50),
            body_limit: 64,
            cors_origins: CorsOrigins::None,
            docs_enabled: false,
            shutdown_delay: Duration::ZERO,
            drain_timeout: Duration::from_secs(1),
        };
        let routes = Router::new()
            .route("/panic", get(panics))
            .route(
                "/internal",
                get(|| async { AppError::Internal(anyhow::anyhow!("secret cause")) }),
            )
            .route("/slow", get(|| tokio::time::sleep(Duration::from_secs(5))))
            .route("/items/{id}", get(|_: ApiPath<uuid::Uuid>| async {}))
            .route(
                "/items",
                get(|ApiQuery(f): ApiQuery<Filter>| async move { format!("{:?}", f.limit) }),
            )
            .route(
                "/input",
                post(|ValidJson(input): ValidJson<Input>| async move { input.name }),
            );
        with_middleware(routes, &config)
    }

    async fn send(request: Request<Body>) -> (StatusCode, String) {
        let response: Response<Body> = app().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    async fn fetch(path: &str) -> (StatusCode, String) {
        send(Request::get(path).body(Body::empty()).unwrap()).await
    }

    async fn submit(content_type: &str, body: impl Into<String>) -> (StatusCode, String) {
        let request = Request::post("/input").header(header::CONTENT_TYPE, content_type);
        send(request.body(Body::from(body.into())).unwrap()).await
    }

    #[track_caller]
    fn assert_code((status, body): &(StatusCode, String), expected: u16, code: &str) {
        assert_eq!(status.as_u16(), expected, "{body}");
        let body: Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["code"], code);
        assert!(body["request_id"].is_string());
    }

    #[tokio::test]
    async fn panic_is_problem_500_without_details() {
        let response = fetch("/panic").await;
        assert_code(&response, 500, "internal_error");
        assert!(!response.1.contains("secret"));
    }

    #[tokio::test]
    async fn internal_error_hides_details() {
        let response = fetch("/internal").await;
        assert_code(&response, 500, "internal_error");
        assert!(!response.1.contains("secret"));
    }

    #[tokio::test]
    async fn slow_handler_is_problem_503() {
        assert_code(&fetch("/slow").await, 503, "unavailable");
    }

    #[tokio::test]
    async fn oversized_body_is_413() {
        let body = format!(r#"{{"name":"{}"}}"#, "x".repeat(100));
        assert_code(
            &submit("application/json", body).await,
            413,
            "body_too_large",
        );
    }

    #[tokio::test]
    async fn malformed_json_is_400() {
        assert_code(
            &submit("application/json", "{").await,
            400,
            "malformed_json",
        );
    }

    #[tokio::test]
    async fn wrong_content_type_is_415() {
        assert_code(
            &submit("text/plain", "{}").await,
            415,
            "unsupported_media_type",
        );
    }

    #[tokio::test]
    async fn validation_errors_name_the_field() {
        let response = submit("application/json", r#"{"name":"x"}"#).await;
        assert_code(&response, 422, "validation_failed");
        assert!(response.1.contains(r#""field":"name""#), "{}", response.1);
        assert_code(
            &submit("application/json", "{}").await,
            422,
            "validation_failed",
        );
    }

    #[tokio::test]
    async fn malformed_path_and_query_are_400() {
        assert_code(&fetch("/items/not-a-uuid").await, 400, "invalid_path");
        assert_code(&fetch("/items?limit=abc").await, 400, "invalid_query");
    }
}
