use axum::{Json, extract::State};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use super::{
    model::{UpdateProfileRequest, UpdateUserRequest, User},
    service,
};
use crate::{
    error::{AppError, Problem},
    http::{
        extract::{AdminUser, ApiPath, ApiQuery, CurrentUser, ValidJson},
        pagination::{Page, PageQuery},
    },
    state::AppState,
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(me, update_me))
        .routes(routes!(list))
        .routes(routes!(get_user, update_user))
}

#[utoipa::path(
    get,
    path = "/users/me",
    tag = "users",
    security(("bearer" = [])),
    responses(
        (status = 200, body = User),
        (status = 401, body = Problem, content_type = "application/problem+json"),
    )
)]
async fn me(State(state): State<AppState>, user: CurrentUser) -> Result<Json<User>, AppError> {
    Ok(Json(service::get(&state, user.id).await?))
}

#[utoipa::path(
    patch,
    path = "/users/me",
    tag = "users",
    security(("bearer" = [])),
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, body = User),
        (status = 401, body = Problem, content_type = "application/problem+json"),
        (status = 422, body = Problem, content_type = "application/problem+json"),
    )
)]
async fn update_me(
    State(state): State<AppState>,
    user: CurrentUser,
    ValidJson(request): ValidJson<UpdateProfileRequest>,
) -> Result<Json<User>, AppError> {
    Ok(Json(service::rename(&state, user.id, &request.name).await?))
}

#[utoipa::path(
    get,
    path = "/users",
    tag = "admin",
    security(("bearer" = [])),
    params(PageQuery),
    responses(
        (status = 200, body = Page<User>),
        (status = 401, body = Problem, content_type = "application/problem+json"),
        (status = 403, body = Problem, content_type = "application/problem+json"),
    )
)]
async fn list(
    State(state): State<AppState>,
    _: AdminUser,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<User>>, AppError> {
    let page = query.parse()?;
    let users = service::list(&state, page.before, page.limit).await?;
    Ok(Json(Page::from_overfetched(users, page.limit, |user| {
        user.id
    })))
}

#[utoipa::path(
    get,
    path = "/users/{id}",
    tag = "admin",
    security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses(
        (status = 200, body = User),
        (status = 401, body = Problem, content_type = "application/problem+json"),
        (status = 403, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
    )
)]
async fn get_user(
    State(state): State<AppState>,
    _: AdminUser,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<User>, AppError> {
    Ok(Json(service::get(&state, id).await?))
}

/// Change a user's role or status, and sign them out everywhere.
#[utoipa::path(
    patch,
    path = "/users/{id}",
    tag = "admin",
    security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    request_body = UpdateUserRequest,
    responses(
        (status = 200, body = User),
        (status = 401, body = Problem, content_type = "application/problem+json"),
        (status = 403, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`cannot_modify_self`", body = Problem, content_type = "application/problem+json"),
    )
)]
async fn update_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ApiPath(id): ApiPath<Uuid>,
    ValidJson(request): ValidJson<UpdateUserRequest>,
) -> Result<Json<User>, AppError> {
    Ok(Json(
        service::update_access(&state, admin.id, id, request).await?,
    ))
}
