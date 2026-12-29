use app::{config, telemetry};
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
    }
    Ok(())
}
