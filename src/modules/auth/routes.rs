use axum::{
    Json,
    extract::State,
    http::{HeaderName, StatusCode, header},
    middleware::from_fn_with_state,
};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    model::{ChangePasswordRequest, LoginRequest, RefreshRequest, RegisterRequest, TokenPair},
    service,
};
use crate::{
    error::{AppError, Problem},
    http::{
        extract::{ValidJson, VerifiedUser},
        rate_limit::limit_by_ip,
    },
    modules::users::model::User,
    state::AppState,
};

type NoStore<T> = ([(HeaderName, &'static str); 1], T);

pub fn router(state: &AppState) -> OpenApiRouter<AppState> {
    let limited = OpenApiRouter::new()
        .routes(routes!(register))
        .routes(routes!(login))
        .routes(routes!(refresh))
        .routes(routes!(change_password))
        .route_layer(from_fn_with_state(state.clone(), limit_by_ip));
    OpenApiRouter::new().routes(routes!(logout)).merge(limited)
}

/// Tokens must not end up in any cache.
fn no_store<T>(body: T) -> NoStore<T> {
    ([(header::CACHE_CONTROL, "no-store")], body)
}

#[utoipa::path(
    post,
    path = "/auth/register",
    tag = "auth",
    request_body = RegisterRequest,
    responses(
        (status = 201, body = User),
        (status = 409, description = "`email_taken`", body = Problem, content_type = "application/problem+json"),
        (status = 422, body = Problem, content_type = "application/problem+json"),
    )
)]
async fn register(
    State(state): State<AppState>,
    ValidJson(request): ValidJson<RegisterRequest>,
) -> Result<(StatusCode, Json<User>), AppError> {
    Ok((
        StatusCode::CREATED,
        Json(service::register(&state, request).await?),
    ))
}

#[utoipa::path(
    post,
    path = "/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, body = TokenPair),
        (status = 401, description = "`invalid_credentials`", body = Problem, content_type = "application/problem+json"),
        (status = 429, body = Problem, content_type = "application/problem+json"),
    )
)]
async fn login(
    State(state): State<AppState>,
    ValidJson(request): ValidJson<LoginRequest>,
) -> Result<NoStore<Json<TokenPair>>, AppError> {
    state.auth_limiter.check_email(&request.email)?;
    Ok(no_store(Json(service::login(&state, request).await?)))
}

/// Exchange a refresh token for a new pair. Each token works once: using one twice, even in
/// parallel, revokes the session.
#[utoipa::path(
    post,
    path = "/auth/refresh",
    tag = "auth",
    request_body = RefreshRequest,
    responses(
        (status = 200, body = TokenPair),
        (status = 401, description = "`invalid_refresh_token`", body = Problem, content_type = "application/problem+json"),
    )
)]
async fn refresh(
    State(state): State<AppState>,
    ValidJson(request): ValidJson<RefreshRequest>,
) -> Result<NoStore<Json<TokenPair>>, AppError> {
    Ok(no_store(Json(
        service::refresh(&state, &request.refresh_token).await?,
    )))
}

/// Revoke the session. Access tokens already issued stay valid until they expire.
#[utoipa::path(post, path = "/auth/logout", tag = "auth", request_body = RefreshRequest, responses((status = 204)))]
async fn logout(
    State(state): State<AppState>,
    ValidJson(request): ValidJson<RefreshRequest>,
) -> Result<StatusCode, AppError> {
    service::logout(&state, &request.refresh_token).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Change the password and sign out everywhere, including the current session.
#[utoipa::path(
    post,
    path = "/users/me/password",
    tag = "users",
    security(("bearer" = [])),
    request_body = ChangePasswordRequest,
    responses(
        (status = 204),
        (status = 401, body = Problem, content_type = "application/problem+json"),
        (status = 422, body = Problem, content_type = "application/problem+json"),
        (status = 429, body = Problem, content_type = "application/problem+json"),
    )
)]
async fn change_password(
    State(state): State<AppState>,
    user: VerifiedUser,
    ValidJson(request): ValidJson<ChangePasswordRequest>,
) -> Result<StatusCode, AppError> {
    state.auth_limiter.check_user(user.id)?;
    service::change_password(&state, user.id, request).await?;
    Ok(StatusCode::NO_CONTENT)
}
