use std::sync::atomic::Ordering;

use axum::{extract::State, http::StatusCode};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    error::{AppError, Problem},
    state::AppState,
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(live))
        .routes(routes!(ready))
}

/// The process is running. Deliberately ignores the database, so an outage does not cause restarts.
#[utoipa::path(get, path = "/health/live", tag = "health", responses((status = 200)))]
async fn live() -> StatusCode {
    StatusCode::OK
}

/// This instance can serve traffic: the database answers and shutdown has not begun.
#[utoipa::path(
    get,
    path = "/health/ready",
    tag = "health",
    responses((status = 200), (status = 503, body = Problem, content_type = "application/problem+json"))
)]
async fn ready(State(state): State<AppState>) -> Result<StatusCode, AppError> {
    if !state.ready.load(Ordering::Relaxed) {
        return Err(AppError::Unavailable);
    }
    sqlx::query_scalar!("SELECT 1")
        .fetch_one(&state.db)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "readiness check failed");
            AppError::Unavailable
        })?;
    Ok(StatusCode::OK)
}
