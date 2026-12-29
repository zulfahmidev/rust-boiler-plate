//! Normalization and `garde` rules shared by request types.

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer};

const PASSWORD_CHARS: std::ops::RangeInclusive<usize> = 12..=128;

pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

pub fn deserialize_email<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    String::deserialize(deserializer).map(|raw| normalize_email(&raw))
}

pub fn deserialize_trimmed<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    String::deserialize(deserializer).map(|raw| raw.trim().to_owned())
}

/// PostgreSQL text cannot contain NUL, so reject it before it becomes a database error.
pub fn no_nul(value: &str, _: &()) -> garde::Result {
    if value.contains('\0') {
        Err(garde::Error::new("must not contain NUL characters"))
    } else {
        Ok(())
    }
}

pub fn new_password(value: &SecretString, context: &()) -> garde::Result {
    if !PASSWORD_CHARS.contains(&value.expose_secret().chars().count()) {
        return Err(garde::Error::new("must be 12 to 128 characters long"));
    }
    no_nul(value.expose_secret(), context)
}

/// For existing passwords: the minimum length may have changed since they were set.
pub fn existing_password(value: &SecretString, context: &()) -> garde::Result {
    if value.expose_secret().chars().count() > *PASSWORD_CHARS.end() {
        return Err(garde::Error::new("must be at most 128 characters long"));
    }
    no_nul(value.expose_secret(), context)
}
