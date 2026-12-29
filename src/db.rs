use std::{str::FromStr, time::Duration};

use anyhow::Context;
use secrecy::ExposeSecret;
use sqlx::{
    ConnectOptions, Connection, PgConnection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::config::{DatabaseConfig, MigrateConfig};

pub async fn connect(config: &DatabaseConfig) -> Result<PgPool, sqlx::Error> {
    let options = PgConnectOptions::from_str(config.url.expose_secret())?
        .options([("statement_timeout", milliseconds(config.statement_timeout))]);
    PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(config.acquire_timeout)
        .connect_with(options)
        .await
}

/// Migrations may run long, but must not queue behind a lock and block all other traffic.
pub async fn migration_connection(config: &MigrateConfig) -> Result<PgConnection, sqlx::Error> {
    PgConnectOptions::from_str(config.url.expose_secret())?
        .options([("lock_timeout", milliseconds(config.lock_timeout))])
        .connect()
        .await
}

/// Applies pending migrations, which are embedded in the binary.
pub async fn migrate(config: &MigrateConfig) -> anyhow::Result<()> {
    let mut conn = migration_connection(config)
        .await
        .context("could not connect to the database")?;
    sqlx::migrate!()
        .run(&mut conn)
        .await
        .context("migration failed")?;
    conn.close().await?;
    Ok(())
}

fn milliseconds(duration: Duration) -> String {
    format!("{}ms", duration.as_millis())
}
