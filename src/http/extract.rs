//! Extractors whose rejections are problem responses.

use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, Path, Query, Request, rejection::JsonRejection},
    http::{StatusCode, header, request::Parts},
};
use garde::Validate;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::{
    error::{AppError, FieldError},
    modules::{
        auth::{self, token::Claims},
        users::model::Role,
    },
    state::AppState,
};

/// A JSON body that has passed its `garde` rules.
pub struct ValidJson<T>(pub T);
pub struct ApiPath<T>(pub T);
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequest<S> for ValidJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Validate<Context = ()>,
{
    type Rejection = AppError;

    async fn from_request(request: Request, state: &S) -> Result<Self, AppError> {
        let Json(value) = Json::<T>::from_request(request, state)
            .await
            .map_err(json_error)?;
        value.validate().map_err(|report| {
            let errors = report.iter().map(|(path, error)| FieldError {
                field: path.to_string(),
                message: error.message().to_owned(),
            });
            AppError::Validation(errors.collect())
        })?;
        Ok(Self(value))
    }
}

fn json_error(rejection: JsonRejection) -> AppError {
    match rejection {
        JsonRejection::JsonDataError(_) => {
            AppError::invalid_field("body", "has a missing field or a wrong type")
        }
        JsonRejection::MissingJsonContentType(_) => AppError::UnsupportedMediaType,
        other if other.status() == StatusCode::PAYLOAD_TOO_LARGE => AppError::BodyTooLarge,
        _ => AppError::BadRequest("malformed_json"),
    }
}

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, AppError> {
        match Path::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(_) => Err(AppError::BadRequest("invalid_path")),
        }
    }
}

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, AppError> {
        match Query::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(_) => Err(AppError::BadRequest("invalid_query")),
        }
    }
}

const UNAUTHENTICATED: AppError = AppError::Unauthorized("unauthenticated");

/// The caller according to the access token alone. Cheap, but it lags behind logout and
/// deactivation by up to the token lifetime. Use [`VerifiedUser`] for sensitive actions.
pub struct CurrentUser {
    pub id: Uuid,
    pub session_id: Uuid,
}

/// The caller, with the session, account status, and role checked in the database.
pub struct VerifiedUser {
    pub id: Uuid,
    pub session_id: Uuid,
    pub role: Role,
}

/// A [`VerifiedUser`] who is an administrator right now.
pub struct AdminUser(pub VerifiedUser);

fn claims(parts: &Parts, state: &AppState) -> Result<Claims, AppError> {
    parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .and_then(|(_, token)| state.tokens.verify(token.trim()))
        .ok_or(UNAUTHENTICATED)
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        let claims = claims(parts, state)?;
        Ok(Self {
            id: claims.sub,
            session_id: claims.sid,
        })
    }
}

impl FromRequestParts<AppState> for VerifiedUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        let claims = claims(parts, state)?;
        let mut conn = state.db.acquire().await?;
        let role = auth::verify_session(&mut conn, claims.sid, claims.sub)
            .await?
            .ok_or(UNAUTHENTICATED)?;
        Ok(Self {
            id: claims.sub,
            session_id: claims.sid,
            role,
        })
    }
}

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        let user = VerifiedUser::from_request_parts(parts, state).await?;
        if user.role == Role::Admin {
            Ok(Self(user))
        } else {
            Err(AppError::Forbidden)
        }
    }
}
