use std::io::{BufRead, IsTerminal};

use anyhow::{Context, bail, ensure};
use app::{
    config, db,
    error::AppError,
    http,
    modules::{
        auth::{self, model::RegisterRequest, password::PasswordHasher},
        users::model::Role,
    },
    server,
    state::AppState,
    telemetry,
    validation::normalize_email,
};
use clap::{Parser, Subcommand};
use garde::Validate;
use secrecy::SecretString;
use tokio::net::TcpListener;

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
    /// Create an administrator; the password is read from a prompt or from stdin
    CreateAdmin {
        #[arg(long)]
        email: String,
        #[arg(long)]
        name: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let vars = config::load_vars()?;
    match cli.command {
        Command::Serve => {
            let config = config::ServeConfig::from_vars(&vars)?;
            telemetry::init(config.env);
            serve(config).await?;
        }
        Command::Migrate => {
            telemetry::init(config::Environment::from_vars(&vars)?);
            db::migrate(&config::MigrateConfig::from_vars(&vars)?).await?;
            tracing::info!("database is up to date");
        }
        Command::CreateAdmin { email, name } => {
            telemetry::init(config::Environment::from_vars(&vars)?);
            create_admin(&config::CreateAdminConfig::from_vars(&vars)?, &email, &name).await?;
        }
    }
    Ok(())
}

async fn serve(config: config::ServeConfig) -> anyhow::Result<()> {
    let shutdown = server::shutdown_signal()?;
    let pool = db::connect(&config.database)
        .await
        .context("could not connect to the database")?;
    let listener = TcpListener::bind(config.http.addr)
        .await
        .context("could not bind HTTP_ADDR")?;
    let state = AppState::new(config, pool)?;
    tokio::spawn(server::evict_rate_limits(state.clone()));
    tracing::info!(addr = %listener.local_addr()?, "listening");
    server::run(listener, http::router(state.clone()), state, shutdown).await
}

async fn create_admin(
    config: &config::CreateAdminConfig,
    email: &str,
    name: &str,
) -> anyhow::Result<()> {
    let request = RegisterRequest {
        email: normalize_email(email),
        name: name.trim().to_owned(),
        password: read_password()?,
    };
    if let Err(report) = request.validate() {
        bail!("invalid input:\n{report}");
    }
    let pool = db::connect(&config.database)
        .await
        .context("could not connect to the database")?;
    let passwords = PasswordHasher::new(&config.argon2, 1)?;
    match auth::create_account(&pool, &passwords, request, Role::Admin).await {
        Ok(user) => println!("Created administrator {} ({})", user.email, user.id),
        Err(AppError::Conflict(_)) => bail!("{email} is already registered; it was not changed"),
        Err(error) => bail!("could not create the administrator: {error:?}"),
    }
    Ok(())
}

/// Never an argument: those show up in shell history and process listings.
fn read_password() -> anyhow::Result<SecretString> {
    if std::io::stdin().is_terminal() {
        let password = rpassword::prompt_password("Password: ")?;
        ensure!(
            password == rpassword::prompt_password("Repeat password: ")?,
            "passwords do not match"
        );
        return Ok(password.into());
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}
