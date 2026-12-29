use garde::Validate;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::validation::{
    deserialize_email, deserialize_trimmed, existing_password, new_password, no_nul,
};

#[derive(Deserialize, Validate, ToSchema)]
pub struct RegisterRequest {
    #[serde(deserialize_with = "deserialize_email")]
    #[garde(email, length(chars, max = 254), custom(no_nul))]
    pub email: String,
    #[serde(deserialize_with = "deserialize_trimmed")]
    #[garde(length(chars, min = 1, max = 100), custom(no_nul))]
    pub name: String,
    #[garde(custom(new_password))]
    #[schema(value_type = String, format = Password, min_length = 12, max_length = 128)]
    pub password: SecretString,
}

#[derive(Deserialize, Validate, ToSchema)]
pub struct LoginRequest {
    #[serde(deserialize_with = "deserialize_email")]
    #[garde(length(chars, max = 254), custom(no_nul))]
    pub email: String,
    #[garde(custom(existing_password))]
    #[schema(value_type = String, format = Password)]
    pub password: SecretString,
}

#[derive(Deserialize, Validate, ToSchema)]
pub struct RefreshRequest {
    #[garde(length(bytes, max = 128))]
    #[schema(value_type = String)]
    pub refresh_token: String,
}

#[derive(Serialize, ToSchema)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    #[schema(example = "Bearer")]
    pub token_type: &'static str,
    /// Lifetime of the access token in seconds.
    pub expires_in: u64,
}
