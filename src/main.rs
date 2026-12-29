use app::{config, db, telemetry};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "HTTP API backend")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the configuration and run the HTTP server
    Serve,
    /// Apply pending database migrations
    Migrate,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let vars = config::load_vars()?;
    match cli.command {
        Command::Serve => {
            let config = config::ServeConfig::from_vars(&vars)?;
            telemetry::init(config.env);
            tracing::info!(addr = %config.http.addr, "configuration is valid");
        }
        Command::Migrate => {
            telemetry::init(config::Environment::from_vars(&vars)?);
            db::migrate(&config::MigrateConfig::from_vars(&vars)?).await?;
            tracing::info!("database is up to date");
        }
    }
    Ok(())
}
