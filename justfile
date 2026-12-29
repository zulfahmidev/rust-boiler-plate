set dotenv-load

# List the recipes
default:
    @just --list

# Start PostgreSQL and wait until it is ready
db:
    docker compose up -d --wait db

# Apply pending migrations
migrate:
    SQLX_OFFLINE=true cargo run -- migrate

# Run the API
serve:
    cargo run -- serve

# Run all tests; needs the database
test:
    cargo test

# Refresh the committed query metadata after changing SQL
prepare:
    cargo sqlx prepare -- --all-targets

# Everything CI checks, except the image build
check:
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo sqlx prepare --check -- --all-targets
    cargo deny check
