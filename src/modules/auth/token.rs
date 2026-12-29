//! Access tokens (JWT) and refresh tokens (opaque random values).

use anyhow::Context;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{config::AuthConfig, modules::users::model::Role};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub sid: Uuid,
    pub role: Role,
    pub iss: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Clone)]
pub struct TokenIssuer {
    encoding: EncodingKey,
    decoding: DecodingKey,
    validation: Validation,
    issuer: String,
    audience: String,
    ttl_secs: i64,
}

impl TokenIssuer {
    pub fn new(config: &AuthConfig) -> anyhow::Result<Self> {
        let secret = config.jwt_secret.expose_secret().as_bytes();
        // The token's own `alg` header is never trusted: only HS256 is accepted.
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0;
        validation.set_issuer(&[&config.issuer]);
        validation.set_audience(&[&config.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        Ok(Self {
            encoding: EncodingKey::from_secret(secret)?,
            decoding: DecodingKey::from_secret(secret)?,
            validation,
            issuer: config.issuer.clone(),
            audience: config.audience.clone(),
            ttl_secs: config.access_ttl.as_secs().try_into()?,
        })
    }

    pub fn issue(&self, user_id: Uuid, session_id: Uuid, role: Role) -> anyhow::Result<String> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let claims = Claims {
            sub: user_id,
            sid: session_id,
            role,
            iss: self.issuer.clone(),
            aud: self.audience.clone(),
            iat: now,
            exp: now.saturating_add(self.ttl_secs),
        };
        Ok(jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &self.encoding,
        )?)
    }

    pub fn verify(&self, token: &str) -> Option<Claims> {
        jsonwebtoken::decode(token, &self.decoding, &self.validation)
            .ok()
            .map(|data| data.claims)
    }
}

/// 32 random bytes. Only the hash is stored, so a database leak does not expose usable tokens.
pub struct RefreshToken(String);

impl RefreshToken {
    pub fn generate() -> anyhow::Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).context("operating system random source failed")?;
        Ok(Self(BASE64_URL_SAFE_NO_PAD.encode(bytes)))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// A fast hash is enough: the input has 256 bits of entropy, unlike a password.
    pub fn hash(raw: &str) -> [u8; 32] {
        Sha256::digest(raw.as_bytes()).into()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use jsonwebtoken::encode;

    use super::*;
    use crate::config::Argon2Params;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn config(secret: &str, issuer: &str, audience: &str) -> AuthConfig {
        AuthConfig {
            jwt_secret: secret.into(),
            issuer: issuer.into(),
            audience: audience.into(),
            access_ttl: Duration::from_secs(900),
            refresh_ttl: Duration::from_secs(3600),
            argon2: Argon2Params {
                memory_kib: 8,
                iterations: 1,
                parallelism: 1,
            },
            hash_concurrency: 1,
        }
    }

    fn issuer() -> TokenIssuer {
        TokenIssuer::new(&config(SECRET, "iss", "aud")).unwrap()
    }

    fn claims(expires_in: i64) -> Claims {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        Claims {
            sub: Uuid::now_v7(),
            sid: Uuid::now_v7(),
            role: Role::User,
            iss: "iss".into(),
            aud: "aud".into(),
            iat: now - 1000,
            exp: now + expires_in,
        }
    }

    fn sign(algorithm: Algorithm, claims: &Claims) -> String {
        encode(
            &Header::new(algorithm),
            claims,
            &EncodingKey::from_secret(SECRET.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn issued_token_round_trips() {
        let (user, session) = (Uuid::now_v7(), Uuid::now_v7());
        let token = issuer().issue(user, session, Role::Admin).unwrap();
        let claims = issuer().verify(&token).unwrap();
        assert_eq!(
            (claims.sub, claims.sid, claims.role),
            (user, session, Role::Admin)
        );
        assert_eq!(claims.exp - claims.iat, 900);
    }

    #[test]
    fn expired_token_is_rejected_without_leeway() {
        assert!(
            issuer()
                .verify(&sign(Algorithm::HS256, &claims(60)))
                .is_some()
        );
        assert!(
            issuer()
                .verify(&sign(Algorithm::HS256, &claims(-1)))
                .is_none()
        );
    }

    #[test]
    fn foreign_tokens_are_rejected() {
        for other in [
            config("another-secret-another-secret-xx", "iss", "aud"),
            config(SECRET, "other", "aud"),
            config(SECRET, "iss", "other"),
        ] {
            let token = TokenIssuer::new(&other)
                .unwrap()
                .issue(Uuid::now_v7(), Uuid::now_v7(), Role::User)
                .unwrap();
            assert!(issuer().verify(&token).is_none());
        }
        assert!(issuer().verify("garbage").is_none());
    }

    #[test]
    fn other_algorithms_are_rejected() {
        assert!(
            issuer()
                .verify(&sign(Algorithm::HS256, &claims(60)))
                .is_some(),
            "control"
        );
        assert!(
            issuer()
                .verify(&sign(Algorithm::HS512, &claims(60)))
                .is_none()
        );
        let encode_part = |json: String| BASE64_URL_SAFE_NO_PAD.encode(json);
        let header = encode_part(r#"{"alg":"none","typ":"JWT"}"#.into());
        let body = encode_part(serde_json::to_string(&claims(60)).unwrap());
        assert!(issuer().verify(&format!("{header}.{body}.")).is_none());
    }

    #[test]
    fn refresh_tokens_are_random_and_hashed_with_sha256() {
        let (a, b) = (
            RefreshToken::generate().unwrap(),
            RefreshToken::generate().unwrap(),
        );
        assert_eq!(BASE64_URL_SAFE_NO_PAD.decode(a.expose()).unwrap().len(), 32);
        assert_ne!(a.expose(), b.expose());
        // SHA-256("abc"), from FIPS 180-4.
        assert_eq!(RefreshToken::hash("abc")[..4], [0xba, 0x78, 0x16, 0xbf]);
    }
}
