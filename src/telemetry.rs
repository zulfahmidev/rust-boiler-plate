use std::collections::HashMap;

use anyhow::Context;
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

use crate::config::Environment;

/// Installs the global subscriber: JSON in production, text in development.
pub fn init(vars: &HashMap<String, String>) -> anyhow::Result<()> {
    let registry = tracing_subscriber::registry().with(filter(vars)?);
    match Environment::from_vars(vars)? {
        // Without the span list, which would repeat the fields of the current span.
        Environment::Production => registry
            .with(fmt::layer().json().with_span_list(false))
            .init(),
        Environment::Development => registry.with(fmt::layer()).init(),
    }
    Ok(())
}

/// Reads the loaded variables, not the process environment, so `RUST_LOG` also works in `.env`.
fn filter(vars: &HashMap<String, String>) -> anyhow::Result<EnvFilter> {
    let directives = vars
        .get("RUST_LOG")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    EnvFilter::try_new(directives.unwrap_or("info")).context("RUST_LOG is invalid")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(value: &str) -> HashMap<String, String> {
        HashMap::from([("RUST_LOG".to_owned(), value.to_owned())])
    }

    #[test]
    fn level_comes_from_the_loaded_variables() {
        assert_eq!(filter(&HashMap::new()).unwrap().to_string(), "info");
        assert_eq!(filter(&vars("error")).unwrap().to_string(), "error");
    }

    #[test]
    fn invalid_level_is_an_error() {
        let error = filter(&vars("app=loud")).unwrap_err().to_string();
        assert!(error.contains("RUST_LOG"), "{error}");
    }
}
