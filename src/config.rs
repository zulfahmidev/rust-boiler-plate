//! Typed configuration, validated once at startup.
//!
//! Errors name the offending variable but never echo its value, which may be a secret.

use std::{
    collections::HashMap, net::SocketAddr, num::NonZeroU32, path::Path, str::FromStr,
    time::Duration,
};

use axum::http::HeaderValue;
use secrecy::SecretString;

/// Published in `.env.example`, so production refuses it.
pub const EXAMPLE_JWT_SECRET: &str = "development-only-secret-change-me-please";
const MIN_JWT_SECRET_BYTES: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{name} is invalid: {reason}")]
    Invalid {
        name: &'static str,
        reason: &'static str,
    },
    #[error("could not read .env: check that every line is KEY=value")]
    DotEnv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Development,
    Production,
}

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub env: Environment,
    pub database: DatabaseConfig,
    pub http: HttpConfig,
    pub auth: AuthConfig,
    pub rate_limit: RateLimitConfig,
}

#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub url: SecretString,
    pub max_connections: u32,
    pub acquire_timeout: Duration,
    pub statement_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub addr: SocketAddr,
    pub request_timeout: Duration,
    pub body_limit: usize,
    pub cors_origins: CorsOrigins,
    pub docs_enabled: bool,
    pub shutdown_delay: Duration,
    pub drain_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsOrigins {
    None,
    Any,
    List(Vec<HeaderValue>),
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub jwt_secret: SecretString,
    pub issuer: String,
    pub audience: String,
    pub access_ttl: Duration,
    pub refresh_ttl: Duration,
    pub argon2: Argon2Params,
    pub hash_concurrency: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub per_minute: NonZeroU32,
    pub trust_proxy_headers: bool,
    pub trusted_proxy_hops: usize,
}

#[derive(Debug, Clone)]
pub struct MigrateConfig {
    pub url: SecretString,
    pub lock_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct CreateAdminConfig {
    pub database: DatabaseConfig,
    pub argon2: Argon2Params,
}

type Vars = HashMap<String, String>;

impl ServeConfig {
    pub fn from_vars(vars: &Vars) -> Result<Self, ConfigError> {
        let env = Environment::from_vars(vars)?;
        Ok(Self {
            env,
            database: DatabaseConfig::from_vars(vars)?,
            http: HttpConfig::from_vars(vars, env)?,
            auth: AuthConfig::from_vars(vars, env)?,
            rate_limit: RateLimitConfig {
                per_minute: parse(
                    vars,
                    "AUTH_RATE_LIMIT_PER_MINUTE",
                    NonZeroU32::MIN.saturating_add(9),
                )?,
                trust_proxy_headers: parse(vars, "TRUST_PROXY_HEADERS", false)?,
                trusted_proxy_hops: positive(vars, "TRUSTED_PROXY_HOPS", 1)?,
            },
        })
    }
}

impl MigrateConfig {
    pub fn from_vars(vars: &Vars) -> Result<Self, ConfigError> {
        let url = match get(vars, "MIGRATION_DATABASE_URL") {
            Some(url) => url,
            None => required(vars, "DATABASE_URL")?,
        };
        Ok(Self {
            url: url.into(),
            lock_timeout: seconds(vars, "MIGRATION_LOCK_TIMEOUT_SECS", 5)?,
        })
    }
}

impl CreateAdminConfig {
    pub fn from_vars(vars: &Vars) -> Result<Self, ConfigError> {
        Ok(Self {
            database: DatabaseConfig::from_vars(vars)?,
            argon2: Argon2Params::from_vars(vars)?,
        })
    }
}

impl Environment {
    pub fn from_vars(vars: &Vars) -> Result<Self, ConfigError> {
        match get(vars, "APP_ENV") {
            None | Some("development") => Ok(Self::Development),
            Some("production") => Ok(Self::Production),
            Some(_) => Err(invalid("APP_ENV", "expected development or production")),
        }
    }
}

impl DatabaseConfig {
    fn from_vars(vars: &Vars) -> Result<Self, ConfigError> {
        Ok(Self {
            url: required(vars, "DATABASE_URL")?.into(),
            max_connections: positive(vars, "DB_MAX_CONNECTIONS", 10)?,
            acquire_timeout: seconds(vars, "DB_ACQUIRE_TIMEOUT_SECS", 3)?,
            statement_timeout: seconds(vars, "DB_STATEMENT_TIMEOUT_SECS", 5)?,
        })
    }
}

impl HttpConfig {
    fn from_vars(vars: &Vars, env: Environment) -> Result<Self, ConfigError> {
        let production = env == Environment::Production;
        let cors_origins = CorsOrigins::from_vars(vars)?;
        if production && cors_origins == CorsOrigins::Any {
            return Err(invalid(
                "CORS_ALLOWED_ORIGINS",
                "wildcard is not allowed in production",
            ));
        }
        Ok(Self {
            addr: parse(vars, "HTTP_ADDR", SocketAddr::from(([127, 0, 0, 1], 3000)))?,
            request_timeout: seconds(vars, "REQUEST_TIMEOUT_SECS", 15)?,
            body_limit: positive(vars, "BODY_LIMIT_BYTES", 1024 * 1024)?,
            cors_origins,
            docs_enabled: parse(vars, "DOCS_ENABLED", !production)?,
            // Zero is meaningful here: it skips the delay.
            shutdown_delay: Duration::from_secs(parse(
                vars,
                "SHUTDOWN_DELAY_SECS",
                if production { 5 } else { 0 },
            )?),
            drain_timeout: seconds(vars, "DRAIN_TIMEOUT_SECS", 20)?,
        })
    }
}

impl CorsOrigins {
    fn from_vars(vars: &Vars) -> Result<Self, ConfigError> {
        const NAME: &str = "CORS_ALLOWED_ORIGINS";
        match get(vars, NAME) {
            None => Ok(Self::None),
            Some("*") => Ok(Self::Any),
            Some(list) => list
                .split(',')
                .map(|origin| match origin.trim() {
                    "" | "*" => Err(invalid(
                        NAME,
                        "expected `*` alone or a comma-separated list of origins",
                    )),
                    origin => HeaderValue::from_str(origin)
                        .map_err(|_| invalid(NAME, "contains an invalid origin")),
                })
                .collect::<Result<_, _>>()
                .map(Self::List),
        }
    }
}

impl AuthConfig {
    fn from_vars(vars: &Vars, env: Environment) -> Result<Self, ConfigError> {
        let secret = required(vars, "JWT_SECRET")?;
        if env == Environment::Production {
            if secret.len() < MIN_JWT_SECRET_BYTES {
                return Err(invalid(
                    "JWT_SECRET",
                    "must be at least 32 bytes in production",
                ));
            }
            if secret == EXAMPLE_JWT_SECRET {
                return Err(invalid(
                    "JWT_SECRET",
                    "the example secret is not allowed in production",
                ));
            }
        }
        Ok(Self {
            jwt_secret: secret.into(),
            issuer: get(vars, "JWT_ISSUER")
                .unwrap_or(env!("CARGO_PKG_NAME"))
                .to_owned(),
            audience: get(vars, "JWT_AUDIENCE")
                .unwrap_or(env!("CARGO_PKG_NAME"))
                .to_owned(),
            access_ttl: seconds(vars, "ACCESS_TOKEN_TTL_SECS", 15 * 60)?,
            refresh_ttl: seconds(vars, "REFRESH_TOKEN_TTL_SECS", 30 * 24 * 60 * 60)?,
            argon2: Argon2Params::from_vars(vars)?,
            hash_concurrency: positive(vars, "HASH_CONCURRENCY", 4)?,
        })
    }
}

impl Argon2Params {
    fn from_vars(vars: &Vars) -> Result<Self, ConfigError> {
        Ok(Self {
            memory_kib: positive(vars, "ARGON2_MEMORY_KIB", 19456)?,
            iterations: positive(vars, "ARGON2_ITERATIONS", 2)?,
            parallelism: positive(vars, "ARGON2_PARALLELISM", 1)?,
        })
    }
}

/// Reads the process environment and, in development only, `.env` from the working directory.
/// Process variables take precedence over the file.
pub fn load_vars() -> Result<Vars, ConfigError> {
    let process: Vars = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    let path = Path::new(".env");
    if Environment::from_vars(&process)? == Environment::Production || !path.exists() {
        return Ok(process);
    }
    let mut vars = dotenvy::from_path_iter(path)
        .and_then(Iterator::collect::<Result<Vars, _>>)
        // The underlying error quotes the line, which may hold a secret.
        .map_err(|_| ConfigError::DotEnv)?;
    vars.extend(process);
    Ok(vars)
}

fn invalid(name: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::Invalid { name, reason }
}

/// Blank values count as unset, so `KEY=` in `.env` falls back to the default.
fn get<'a>(vars: &'a Vars, name: &str) -> Option<&'a str> {
    vars.get(name)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

fn required<'a>(vars: &'a Vars, name: &'static str) -> Result<&'a str, ConfigError> {
    get(vars, name).ok_or(ConfigError::Missing(name))
}

fn parse<T: FromStr>(vars: &Vars, name: &'static str, default: T) -> Result<T, ConfigError> {
    match get(vars, name) {
        None => Ok(default),
        Some(value) => value
            .parse()
            .map_err(|_| invalid(name, "could not be parsed")),
    }
}

fn positive<T: FromStr + Default + PartialEq>(
    vars: &Vars,
    name: &'static str,
    default: T,
) -> Result<T, ConfigError> {
    let value = parse(vars, name, default)?;
    if value == T::default() {
        Err(invalid(name, "must be greater than zero"))
    } else {
        Ok(value)
    }
}

fn seconds(vars: &Vars, name: &'static str, default: u64) -> Result<Duration, ConfigError> {
    positive(vars, name, default).map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    fn vars(extra: &[(&str, &str)]) -> Vars {
        [
            ("DATABASE_URL", "postgres://app:db-password@localhost/app"),
            ("JWT_SECRET", "0123456789abcdef0123456789abcdef"),
        ]
        .iter()
        .chain(extra)
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    fn error(extra: &[(&str, &str)]) -> String {
        ServeConfig::from_vars(&vars(extra))
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn missing_database_url_names_the_variable() {
        let mut vars = vars(&[]);
        vars.remove("DATABASE_URL");
        let error = ServeConfig::from_vars(&vars).unwrap_err().to_string();
        assert_eq!(error, "DATABASE_URL is required");
    }

    #[test]
    fn invalid_number_names_the_variable() {
        let error = error(&[("DB_MAX_CONNECTIONS", "lots")]);
        assert!(error.contains("DB_MAX_CONNECTIONS"), "{error}");
        assert!(!error.contains("lots"), "{error}");
    }

    #[test]
    fn debug_never_prints_secrets() {
        let output = format!("{:?}", ServeConfig::from_vars(&vars(&[])).unwrap());
        assert!(!output.contains("db-password"), "{output}");
        assert!(!output.contains("0123456789abcdef"), "{output}");
    }

    #[test]
    fn production_rejects_short_jwt_secret() {
        let short = "x".repeat(31);
        let error = error(&[("APP_ENV", "production"), ("JWT_SECRET", &short)]);
        assert!(error.contains("JWT_SECRET"), "{error}");
        let enough = "x".repeat(32);
        assert!(
            ServeConfig::from_vars(&vars(&[("APP_ENV", "production"), ("JWT_SECRET", &enough)]))
                .is_ok()
        );
    }

    #[test]
    fn production_rejects_example_jwt_secret() {
        let error = error(&[
            ("APP_ENV", "production"),
            ("JWT_SECRET", EXAMPLE_JWT_SECRET),
        ]);
        assert!(error.contains("JWT_SECRET"), "{error}");
        assert!(include_str!("../.env.example").contains(EXAMPLE_JWT_SECRET));
    }

    #[test]
    fn production_rejects_wildcard_cors() {
        let error = error(&[("APP_ENV", "production"), ("CORS_ALLOWED_ORIGINS", "*")]);
        assert!(error.contains("CORS_ALLOWED_ORIGINS"), "{error}");
    }

    #[test]
    fn development_allows_wildcard_cors() {
        let config = ServeConfig::from_vars(&vars(&[("CORS_ALLOWED_ORIGINS", "*")])).unwrap();
        assert_eq!(config.http.cors_origins, CorsOrigins::Any);
    }

    #[test]
    fn wildcard_mixed_with_origins_is_rejected() {
        let error = error(&[("CORS_ALLOWED_ORIGINS", "https://a.example,*")]);
        assert!(error.contains("CORS_ALLOWED_ORIGINS"), "{error}");
    }

    #[test]
    fn migrate_does_not_need_jwt_secret() {
        let mut vars = vars(&[("MIGRATION_DATABASE_URL", "")]);
        vars.remove("JWT_SECRET");
        let config = MigrateConfig::from_vars(&vars).unwrap();
        assert!(config.url.expose_secret().contains("db-password"));
        assert_eq!(config.lock_timeout, Duration::from_secs(5));
    }

    #[test]
    fn default_argon2_meets_owasp_minimum() {
        let config = ServeConfig::from_vars(&vars(&[])).unwrap();
        let expected = Argon2Params {
            memory_kib: 19456,
            iterations: 2,
            parallelism: 1,
        };
        assert_eq!(config.auth.argon2, expected);
    }

    #[test]
    fn docs_and_shutdown_delay_follow_the_environment() {
        let dev = ServeConfig::from_vars(&vars(&[])).unwrap();
        assert!(dev.http.docs_enabled && dev.http.shutdown_delay.is_zero());
        let prod = ServeConfig::from_vars(&vars(&[("APP_ENV", "production")])).unwrap();
        assert!(!prod.http.docs_enabled);
        assert_eq!(prod.http.shutdown_delay, Duration::from_secs(5));
    }

    #[test]
    fn zero_values_are_rejected() {
        for name in [
            "DB_MAX_CONNECTIONS",
            "DB_ACQUIRE_TIMEOUT_SECS",
            "DB_STATEMENT_TIMEOUT_SECS",
            "REQUEST_TIMEOUT_SECS",
            "BODY_LIMIT_BYTES",
            "DRAIN_TIMEOUT_SECS",
            "ACCESS_TOKEN_TTL_SECS",
            "REFRESH_TOKEN_TTL_SECS",
            "HASH_CONCURRENCY",
            "AUTH_RATE_LIMIT_PER_MINUTE",
            "TRUSTED_PROXY_HOPS",
        ] {
            let error = error(&[(name, "0")]);
            assert!(error.contains(name), "{name}: {error}");
        }
    }
}
