#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::{collections::HashMap, net::SocketAddr};

use app::{config::ServeConfig, http, state::AppState};
use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

pub struct TestApp {
    pub router: Router,
    pub state: AppState,
}

pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl TestResponse {
    #[track_caller]
    pub fn assert_problem(&self, status: u16, code: &str) {
        assert_eq!(self.status.as_u16(), status, "{}", self.body);
        assert_eq!(
            self.headers[header::CONTENT_TYPE],
            "application/problem+json"
        );
        assert_eq!(self.body["status"], status);
        assert_eq!(self.body["code"], code);
        assert_eq!(
            self.body["request_id"],
            self.headers["x-request-id"].to_str().unwrap()
        );
    }
}

pub fn config(overrides: &[(&str, &str)]) -> ServeConfig {
    let mut vars: HashMap<String, String> = [
        ("DATABASE_URL", "postgres://unused@127.0.0.1:1/unused"),
        ("JWT_SECRET", "test-secret-test-secret-test-secret"),
        ("ARGON2_MEMORY_KIB", "8"),
        ("ARGON2_ITERATIONS", "1"),
        ("AUTH_RATE_LIMIT_PER_MINUTE", "100000"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    vars.extend(
        overrides
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string())),
    );
    ServeConfig::from_vars(&vars).unwrap()
}

/// A pool that never connects, for tests that must not depend on a database.
pub fn unreachable_pool() -> PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(200))
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap()
}

impl TestApp {
    pub fn new(pool: PgPool) -> Self {
        Self::with(pool, &[])
    }

    pub fn with(pool: PgPool, overrides: &[(&str, &str)]) -> Self {
        let state = AppState::new(config(overrides), pool).unwrap();
        Self {
            router: http::router(state.clone()),
            state,
        }
    }

    pub async fn send(&self, mut request: Request<Body>) -> TestResponse {
        if request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .is_none()
        {
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        }
        let response = self.router.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        TestResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> TestResponse {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        self.send(request.body(body).unwrap()).await
    }

    pub async fn get(&self, path: &str) -> TestResponse {
        self.call(Method::GET, path, None, None).await
    }

    pub async fn post(&self, path: &str, body: Value) -> TestResponse {
        self.call(Method::POST, path, None, Some(body)).await
    }
}

pub const PASSWORD: &str = "correct horse battery";

pub struct Tokens {
    pub access: String,
    pub refresh: String,
}

impl From<TestResponse> for Tokens {
    #[track_caller]
    fn from(response: TestResponse) -> Self {
        assert_eq!(response.status, 200, "{}", response.body);
        let token = |name: &str| response.body[name].as_str().unwrap().to_owned();
        Self {
            access: token("access_token"),
            refresh: token("refresh_token"),
        }
    }
}

impl TestApp {
    /// Registers a user and returns its ID.
    pub async fn register(&self, email: &str) -> String {
        let body = serde_json::json!({ "email": email, "name": "Test User", "password": PASSWORD });
        let response = self.post("/api/v1/auth/register", body).await;
        assert_eq!(response.status, 201, "{}", response.body);
        response.body["id"].as_str().unwrap().to_owned()
    }

    pub async fn try_login(&self, email: &str, password: &str) -> TestResponse {
        self.post(
            "/api/v1/auth/login",
            serde_json::json!({ "email": email, "password": password }),
        )
        .await
    }

    pub async fn login(&self, email: &str) -> Tokens {
        self.try_login(email, PASSWORD).await.into()
    }
}

impl TestApp {
    pub async fn refresh(&self, token: &str) -> TestResponse {
        self.post(
            "/api/v1/auth/refresh",
            serde_json::json!({ "refresh_token": token }),
        )
        .await
    }

    pub async fn logout(&self, token: &str) -> TestResponse {
        self.post(
            "/api/v1/auth/logout",
            serde_json::json!({ "refresh_token": token }),
        )
        .await
    }
}
