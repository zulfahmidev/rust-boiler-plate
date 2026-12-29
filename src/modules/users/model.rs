use garde::Validate;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::validation::{deserialize_trimmed, no_nul};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum Role {
    User,
    Admin,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub role: Role,
    pub is_active: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// What authentication needs to know about a user. Never serialized.
pub struct Credentials {
    pub user_id: Uuid,
    pub password_hash: String,
    pub role: Role,
    pub is_active: bool,
}

pub struct NewUser {
    pub email: String,
    pub name: String,
    pub password_hash: String,
    pub role: Role,
}

#[derive(Deserialize, Validate, ToSchema)]
pub struct UpdateProfileRequest {
    #[serde(deserialize_with = "deserialize_trimmed")]
    #[garde(length(chars, min = 1, max = 100), custom(no_nul))]
    pub name: String,
}

/// Omitted fields stay unchanged.
#[derive(Deserialize, Validate, ToSchema)]
pub struct UpdateUserRequest {
    #[garde(skip)]
    pub role: Option<Role>,
    #[garde(skip)]
    pub is_active: Option<bool>,
}
