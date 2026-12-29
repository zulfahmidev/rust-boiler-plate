use std::sync::{Arc, atomic::AtomicBool};

use sqlx::PgPool;

use crate::{
    config::ServeConfig,
    http::rate_limit::AuthLimiter,
    modules::auth::{password::PasswordHasher, token::TokenIssuer},
};

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<ServeConfig>,
    /// Cleared when shutdown begins so load balancers stop routing here.
    pub ready: Arc<AtomicBool>,
    pub passwords: PasswordHasher,
    pub tokens: TokenIssuer,
    pub auth_limiter: Arc<AuthLimiter>,
}

impl AppState {
    pub fn new(config: ServeConfig, db: PgPool) -> anyhow::Result<Self> {
        Ok(Self {
            passwords: PasswordHasher::new(&config.auth.argon2, config.auth.hash_concurrency)?,
            tokens: TokenIssuer::new(&config.auth)?,
            auth_limiter: Arc::new(AuthLimiter::new(&config.rate_limit)),
            db,
            config: Arc::new(config),
            ready: Arc::new(AtomicBool::new(true)),
        })
    }
}
