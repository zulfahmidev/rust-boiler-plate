use tracing_subscriber::{EnvFilter, fmt, prelude::*};

use crate::config::Environment;

/// Installs the global subscriber: JSON in production, text in development.
/// `RUST_LOG` overrides the default `info` level.
pub fn init(env: Environment) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let registry = tracing_subscriber::registry().with(filter);
    match env {
        Environment::Production => registry
            .with(fmt::layer().json().with_span_list(false))
            .init(),
        Environment::Development => registry.with(fmt::layer()).init(),
    }
}
