use std::sync::{Arc, atomic::AtomicBool};

use sqlx::PgPool;

use crate::config::ServeConfig;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<ServeConfig>,
    /// Cleared when shutdown begins so load balancers stop routing here.
    pub ready: Arc<AtomicBool>,
}

impl AppState {
    pub fn new(config: ServeConfig, db: PgPool) -> anyhow::Result<Self> {
        Ok(Self {
            db,
            config: Arc::new(config),
            ready: Arc::new(AtomicBool::new(true)),
        })
    }
}
