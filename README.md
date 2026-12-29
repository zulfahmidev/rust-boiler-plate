# Rust + PostgreSQL backend boilerplate

A starting point for HTTP APIs: authentication, users, health checks, migrations, tests, and
the operational safeguards that are hard to add later. Built with Axum and SQLx.

## Quick start

You need [rustup](https://rustup.rs), a C compiler, and Docker.

```sh
cp .env.example .env
docker compose up -d --wait db
SQLX_OFFLINE=true cargo run -- migrate
cargo run -- serve
```

The API listens on <http://127.0.0.1:3000>, with interactive documentation at
<http://127.0.0.1:3000/docs/>. Create an administrator with:

```sh
cargo run -- create-admin --email admin@example.com --name Admin
```

The password is read from a prompt, or from stdin when piped. To run everything in containers
instead, use `docker compose --profile app up --build`.

## Commands

| Task | Command | With [just](https://just.systems) |
|---|---|---|
| Start PostgreSQL | `docker compose up -d --wait db` | `just db` |
| Apply migrations | `SQLX_OFFLINE=true cargo run -- migrate` | `just migrate` |
| Run the API | `cargo run -- serve` | `just serve` |
| Run all tests | `cargo test` | `just test` |
| Refresh query metadata | `cargo sqlx prepare -- --all-targets` | `just prepare` |
| Run the CI checks | see `justfile` | `just check` |

Two of them need extra tools:

```sh
cargo install sqlx-cli --version 0.9.1 --no-default-features --features rustls,postgres
cargo install cargo-deny --locked --version 0.22.3
```

SQLx checks queries against the database in `DATABASE_URL` while compiling, or against the
committed `.sqlx` directory when `SQLX_OFFLINE=true`. Migrating needs the latter: until the
migrations have run, the database does not have the tables the queries refer to. After changing SQL, run the refresh command
and commit the result. Each test creates its own temporary database, so the role in
`DATABASE_URL` must be allowed to create databases.

## Structure

```text
src/
  main.rs         commands: serve, migrate, create-admin
  config.rs       validated configuration
  error.rs        the error type and its responses
  http/           router, middleware, extractors, pagination, rate limits
  modules/        one directory per feature
migrations/       applied in order, embedded in the binary
tests/            run the full router against real PostgreSQL
```

Inside a module, `routes` handles HTTP, `service` holds rules and transactions, and `repo` holds
SQL. Three rules keep modules independent:

- `service` and `repo` do not import Axum, and `routes` does not run SQL.
- `repo` is private; other modules call the functions exported by `mod.rs`.
- `repo` functions take a connection, so callers can combine them in one transaction.

### Add a module

1. Add a migration such as `migrations/0003_orders.sql`, then run
   `SQLX_OFFLINE=true cargo run -- migrate`.
2. Copy the shape of `src/modules/users` and declare the module in `src/modules/mod.rs`.
3. Merge its router in `src/http/mod.rs`.
4. Pick an extractor for each route: `CurrentUser` trusts the access token, `VerifiedUser` also
   checks the session and account in the database, and `AdminUser` requires an administrator.
5. Add tests, refresh the query metadata, and update the route list in `tests/openapi.rs`.

### Rename the project

Change `name` in `Cargo.toml`. The default `JWT_ISSUER` and `JWT_AUDIENCE` follow it.

## Configuration

Settings come from environment variables and are checked at startup. `.env` is read only in
development, and variables that are already set take precedence over it.

| Variable | Default | Notes |
|---|---|---|
| `APP_ENV` | `development` | or `production`, which the image sets |
| `DATABASE_URL` | required | |
| `MIGRATION_DATABASE_URL` | `DATABASE_URL` | role that may change the schema |
| `HTTP_ADDR` | `127.0.0.1:3000` | image: `0.0.0.0:3000` |
| `DB_MAX_CONNECTIONS` | 10 | per instance |
| `DB_ACQUIRE_TIMEOUT_SECS` | 3 | |
| `DB_STATEMENT_TIMEOUT_SECS` | 5 | does not apply to migrations |
| `MIGRATION_LOCK_TIMEOUT_SECS` | 5 | |
| `REQUEST_TIMEOUT_SECS` | 15 | |
| `BODY_LIMIT_BYTES` | 1048576 | |
| `CORS_ALLOWED_ORIGINS` | none | comma-separated; `*` only in development |
| `DOCS_ENABLED` | development only | |
| `SHUTDOWN_DELAY_SECS` | 0, production: 5 | time for load balancers to notice |
| `DRAIN_TIMEOUT_SECS` | 20 | |
| `JWT_SECRET` | required by `serve` | production: at least 32 bytes, e.g. `openssl rand -hex 32` |
| `JWT_ISSUER`, `JWT_AUDIENCE` | package name | |
| `ACCESS_TOKEN_TTL_SECS` | 900 | |
| `REFRESH_TOKEN_TTL_SECS` | 2592000 | counted from login, not extended by refreshing |
| `ARGON2_MEMORY_KIB`, `ARGON2_ITERATIONS`, `ARGON2_PARALLELISM` | 19456, 2, 1 | OWASP minimum |
| `HASH_CONCURRENCY` | 4 | hashes running at once |
| `AUTH_RATE_LIMIT_PER_MINUTE` | 10 | per IP, per email for login, per user for password changes |
| `TRUST_PROXY_HEADERS` | false | see below |
| `TRUSTED_PROXY_HOPS` | 1 | proxies in front of the API |
| `RUST_LOG` | `info` | |

## Client behaviour to know about

- **Refresh one at a time.** A refresh token works once. Using it twice, even in parallel, is
  treated as theft and revokes the session.
- **Logout is not instant everywhere.** Access tokens already issued work until they expire, at
  most 15 minutes by default. Password changes and admin endpoints check the session every time.
- **Handle errors by `code`.** Errors are `application/problem+json`. `code` is stable; `title`
  is for people. Quote `request_id`, also sent as `x-request-id`, when reporting a problem.

There is no email delivery, so there is no email verification or password reset yet.

## Production

### Migrations

Run `app migrate` as a separate step before deploying; `serve` never changes the schema. Old and
new versions run side by side during a deployment, so split breaking changes into steps that
work with both (expand, then contract):

1. Add the new column or table, keeping the old one.
2. Deploy code that writes both, and backfill existing rows in batches.
3. Deploy code that uses only the new one.
4. Remove the old one in a later migration.

Migrations only go forward: fix a mistake with a new one, and never edit one that has been
applied. Create indexes on large tables concurrently, alone in a file that starts with
`-- no-transaction`:

```sql
-- no-transaction
CREATE INDEX CONCURRENTLY orders_user_id_idx ON orders (user_id);
```

This waits for older transactions to finish, and `MIGRATION_LOCK_TIMEOUT_SECS` applies to that wait
too, so raise it for this run. If the build fails, drop the invalid index it leaves behind before
trying again.

### Database roles

The API does not need permission to change the schema. Before the first migration, prepare
a restricted role. Run this as a database administrator, where `app_owner` is the role that runs
migrations:

```sql
CREATE ROLE app_api LOGIN PASSWORD 'change-me';
GRANT USAGE ON SCHEMA public TO app_api;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_api;
```

After the first migration, protect the migration history:

```sql
REVOKE INSERT, UPDATE, DELETE ON _sqlx_migrations FROM app_api;
```

If tables already exist, first run
`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_api;`.
Then set `DATABASE_URL` to `app_api` and `MIGRATION_DATABASE_URL` to `app_owner`.

### Behind a proxy

Without configuration, every client appears to have the proxy's address and shares one rate
limit. Set `TRUST_PROXY_HEADERS=true` and `TRUSTED_PROXY_HOPS` to the number of proxies that
append to `X-Forwarded-For`. Do this only if clients cannot reach the API directly; otherwise
they can forge their address.

Rate limits are kept in memory, so each instance counts separately.

### Your responsibilities

- **Backups:** set them up, and test restoring them.
- **Reverse proxy:** put one in front of the API to terminate TLS and to time out clients that send
  their headers slowly, which the API itself does not do.
- **Database TLS:** use `sslmode=verify-full` for the database.
- **Expired sessions:** delete them periodically, for example daily:

  ```sql
  DELETE FROM sessions WHERE expires_at < now() - interval '7 days';
  ```

- **Probes:** use `/health/live` for restarts and `/health/ready` for routing. Allow at least
  `SHUTDOWN_DELAY_SECS + DRAIN_TIMEOUT_SECS` seconds, plus a margin, before force-killing.
