//! The application error type and its RFC 9457 representation.

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use utoipa::ToSchema;

/// `&'static str` values are stable, machine-readable codes that clients may rely on.
#[derive(Debug)]
pub enum AppError {
    BadRequest(&'static str),
    Unauthorized(&'static str),
    Forbidden,
    NotFound,
    MethodNotAllowed,
    Conflict(&'static str),
    BodyTooLarge,
    UnsupportedMediaType,
    Validation(Vec<FieldError>),
    RateLimited {
        retry_after_secs: u64,
    },
    Unavailable,
    /// Logged in full, but never described to the client.
    Internal(anyhow::Error),
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FieldError {
    pub field: String,
    pub message: String,
}

/// Body of every error response. The middleware fills in `request_id`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Problem {
    pub r#type: &'static str,
    pub title: &'static str,
    pub status: u16,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FieldError>,
    pub request_id: String,
}

impl Problem {
    pub fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            r#type: "about:blank",
            title: status.canonical_reason().unwrap_or("Error"),
            status: status.as_u16(),
            code,
            errors: Vec::new(),
            request_id: String::new(),
        }
    }
}

impl AppError {
    pub fn invalid_field(field: &str, message: &str) -> Self {
        Self::Validation(vec![FieldError {
            field: field.into(),
            message: message.into(),
        }])
    }

    fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::BadRequest(code) => (StatusCode::BAD_REQUEST, code),
            Self::Unauthorized(code) => (StatusCode::UNAUTHORIZED, code),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::MethodNotAllowed => (StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
            Self::Conflict(code) => (StatusCode::CONFLICT, code),
            Self::BodyTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
            Self::UnsupportedMediaType => {
                (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
            }
            Self::Validation(_) => (StatusCode::UNPROCESSABLE_ENTITY, "validation_failed"),
            Self::RateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        }
    }
}

impl IntoResponse for AppError {
    /// Attaches a [`Problem`] to the response; the middleware renders it with the request ID.
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        let mut problem = Problem::new(status, code);
        let mut response = status.into_response();
        match self {
            Self::Internal(error) => {
                tracing::error!(error = format!("{error:#}"), "internal error")
            }
            Self::Validation(errors) => problem.errors = errors,
            Self::RateLimited { retry_after_secs } => {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, retry_after_secs.into());
            }
            Self::Unauthorized(_) => {
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            }
            _ => {}
        }
        response.extensions_mut().insert(problem);
        response
    }
}

impl From<anyhow::Error> for AppError {
    fn from(error: anyhow::Error) -> Self {
        Self::Internal(error)
    }
}

impl From<sqlx::Error> for AppError {
    fn from(error: sqlx::Error) -> Self {
        /// Raised when `statement_timeout` cancels a query.
        const QUERY_CANCELED: &str = "57014";
        let timed_out = match &error {
            sqlx::Error::PoolTimedOut => true,
            sqlx::Error::Database(db) => db.code().as_deref() == Some(QUERY_CANCELED),
            _ => false,
        };
        if timed_out {
            tracing::warn!(%error, "database is overloaded");
            Self::Unavailable
        } else {
            Self::Internal(error.into())
        }
    }
}
