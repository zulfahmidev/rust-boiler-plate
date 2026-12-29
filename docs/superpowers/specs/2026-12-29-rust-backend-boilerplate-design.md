# Design: Rust + PostgreSQL Backend Boilerplate

- Date: 2026-12-29
- Status: approved on 2026-12-29
- **[proposed]** marks a designer's call that has not been discussed individually with the project owner.

## 1. Purpose

A starting point for new HTTP API backends: clone it, rename it, and start writing business features. Decisions that are expensive to fix later (security, migrations, errors, observability, testing) are already made properly.

The project owner asked for an architecture that follows best practice based on independent research, not one modelled on earlier projects. The first project to use it has not been named, so the boilerplate assumes no particular business domain.

**It succeeds if:**

1. Following the README is enough to get from clone to a running API, with no hidden steps.
2. Adding a module only takes copying the shape of `users` and registering it in one place.
3. Every mitigation in section 10 has a test or CI check, or is stated to be an operational responsibility.

**Non-goals:** Redis, message queues, multi-tenancy, microservices, a frontend, email delivery (including email verification and password reset), OAuth/social login, MFA, and Kubernetes/Terraform manifests.

**It fails if:** simple features need many intermediary files, abstractions exist with a single implementation "just in case", or the example code is unsafe to copy.

## 2. Approaches

| Approach | Trade-offs |
|---|---|
| **A. Feature modules, single crate (chosen by the project owner)** | Changes to a feature stay in one place. Boundaries rely on Rust visibility and review. |
| B. Full hexagonal | Strict domain isolation, but a lot of plumbing for a database that is rarely replaced. |
| C. Multi-crate workspace | The compiler enforces boundaries, but it is too heavy to start with. Modules from A can move into crates later if needed. |

Architecture rules:

- `routes` handles HTTP, `service` handles business rules and transactions, `repo` handles SQL.
- `service` and `repo` do not import Axum. `routes` does not run SQL.
- Other modules are reached only through functions exported by `mod.rs`; `repo` is private to its module.
- `repo` functions take a connection (`&mut PgConnection`) so they can be combined in one transaction.
- A trait is introduced only when there is more than one real implementation.

## 3. Stack

Stable versions were checked on crates.io on 2026-12-29.

| Need | Choice |
|---|---|
| Language | Rust edition 2024, toolchain 1.100.1 pinned in `rust-toolchain.toml` |
| HTTP | axum 0.8, tower-http 0.7, tokio 1 |
| Database | PostgreSQL 18, sqlx 0.9 (rustls, checked macros, `.sqlx` committed) |
| OpenAPI | utoipa 6, utoipa-axum 0.3, utoipa-swagger-ui 10 |
| Validation | garde 0.23 |
| Auth | jsonwebtoken 12, argon2 0.6 |
| Configuration | figment 0.11, secrecy 0.10; dotenvy for development only |
| CLI | clap 4 |
| Errors | thiserror 2 |
| Logging | tracing, tracing-subscriber |
| Rate limiting | governor 0.10; tower_governor 0.8 if it fits |

Minor versions and other small crates are left to the builder. If a crate turns out to be incompatible, use the closest alternative and record why.

OpenTelemetry is not included **[proposed]**. JSON logs with a request ID are enough to start with, and `tracing` allows adding it later without changing feature code.

## 4. Structure

```text
src/
  main.rs            # CLI: serve | migrate | create-admin
  lib.rs             # assembles the application; used by main and tests
  config.rs  error.rs  telemetry.rs  db.rs  state.rs
  http/              # router, middleware, extractors, pagination
  modules/
    health/
    auth/            # routes, service, repo, model, password, token
    users/           # routes, service, repo, model
migrations/
tests/
.sqlx/
.github/workflows/ci.yml
Dockerfile  compose.yaml  justfile  deny.toml  .env.example  README.md
```

The `justfile` **[proposed]** wraps everyday commands. The README also lists the underlying commands, so `just` is optional.

## 5. Configuration

- Configuration comes from environment variables. `.env` is read only when `APP_ENV=development`, which is also the default. The Docker image sets `APP_ENV=production`.
- All values are validated at startup. An error stops the process and names the variable, without printing secret values.
- Each command requires only the configuration it uses; `migrate` does not need the JWT secret.
- In production, the application refuses to start if the JWT secret is shorter than 32 bytes or equals the example value, or if CORS uses a wildcard.
- `MIGRATION_DATABASE_URL` is optional, so the application role does not need DDL privileges. It falls back to `DATABASE_URL`. Development uses a single role; the README provides the `GRANT` and `ALTER DEFAULT PRIVILEGES` SQL for separate production roles **[proposed]**.

Defaults **[proposed]**, all configurable: 10 pool connections, 3 s `acquire_timeout`, 5 s `statement_timeout`, 15 s request timeout, 1 MiB body limit, 15-minute access tokens, 30-day refresh tokens.

## 6. API

The prefix is `/api/v1`, except for health and documentation. JSON uses `snake_case`; times use RFC 3339 in UTC.

| Method and path | Access | Behaviour |
|---|---|---|
| `GET /health/live` | public | 200 while the process is alive; does not touch the database |
| `GET /health/ready` | public | 200 if the database is reachable and shutdown has not begun; otherwise 503 |
| `POST /auth/register` | public | Creates a user with role `user`; 201; does not log in automatically |
| `POST /auth/login` | public | Returns an access token and a refresh token |
| `POST /auth/refresh` | refresh token | Rotates the token |
| `POST /auth/logout` | refresh token | Revokes that token's session; always 204 |
| `GET /users/me` | authenticated | Own profile |
| `PATCH /users/me` | authenticated | Updates `name` |
| `POST /users/me/password` | authenticated | Requires the current password; revokes all sessions |
| `GET /users` | admin | List with cursor pagination |
| `GET /users/{id}` | admin | User details |
| `PATCH /users/{id}` | admin | Updates `role` or `is_active`; revokes all of that user's sessions |

- Success responses return the resource directly, without an envelope. Lists return `{"items": [...], "next_cursor": "..." | null}`, newest first; `limit` defaults to 20 with a maximum of 100.
- Errors use `application/problem+json` (RFC 9457) plus a stable `code` and a `request_id`. Validation errors include a list of fields.
- Status codes: 400 malformed JSON, 401 unauthenticated, 403 forbidden, 404, 405, 409 conflict, 413 body too large, 415, 422 validation, 429, 500, 503 pool exhausted or timeout.
- Admins cannot demote or deactivate themselves (409).
- Swagger UI at `/docs` is on in development and off in production by default.

## 7. Data

**users:** `id uuid` (default `uuidv7()`, built into PostgreSQL 18), `email text`, `name text`, `password_hash text`, `role text` with CHECK `user|admin`, `is_active boolean`, `created_at` and `updated_at timestamptz`. Unique index on `lower(email)`. The application trims and lowercases emails before storing them.

**sessions:** `id uuid`, `user_id` (FK, `ON DELETE CASCADE`), `created_at`, `expires_at`, nullable `revoked_at`. One login is one session.

**refresh_tokens:** `id uuid`, `session_id` (FK, `ON DELETE CASCADE`), unique `token_hash bytea`, `created_at`, nullable `used_at`.

Uniqueness is guaranteed by constraints, not by checking first and inserting afterwards. A unique email violation maps to 409. Users are not deleted; deactivation uses `is_active`. Expired session cleanup is provided as SQL in the README, not as an automatic job **[proposed]**.

## 8. Authentication

- **Access token:** an HS256 JWT containing `sub`, `sid`, `role`, `iss`, `aud`, `iat`, `exp`. The algorithm is fixed during verification. HS256 was chosen because the same application issues and verifies tokens.
- **Refresh token:** 32 random bytes from a CSPRNG, sent in the JSON body. The database stores only its SHA-256 hash; a fast hash is safe here because the token has high entropy.
- **Rotation:** in one transaction, the token is marked used with `UPDATE ... WHERE used_at IS NULL`, then a new token is created. The session lifetime is not extended; the 30 days count from login.
- **Reuse:** presenting a used token revokes its session. The revocation must be **committed** before the 401 response is sent, and must not be rolled back because of the error.
- **Parallel refresh:** there is no grace period. Two simultaneous refreshes with the same token revoke the session, so clients must serialize refreshes. The README states this.
- **Revocation:** an access token already issued stays valid until `exp`, at most 15 minutes. Admin endpoints and password changes check `is_active`, `role`, and session status directly in the database.
- **Passwords:** 12–128 characters with no composition rules. Argon2id with m=19456 KiB, t=2, p=1 (the OWASP minimum), run through `spawn_blocking` with a semaphore. The semaphore permit is moved into the closure, because blocking work continues even if the request is cancelled.
- **Failed login:** the same message is used for an unknown email, a wrong password, and an inactive account. Unknown emails are still verified against a dummy hash so timing is similar. Registration still reveals whether an email exists through its 409; this is accepted because there is no email flow.
- **First admin:** `create-admin --email --name`, with the password read from a prompt or stdin, never an argument. If the email already exists, the command fails clearly and does not promote that account, because someone else may have registered it **[proposed]**.
- **Rate limiting:** login, register, and refresh are limited per IP; login is also limited per email. The default is 10 requests per minute **[proposed]**. Counters live in memory, so limits apply per instance. The IP comes from the connection unless `TRUST_PROXY_HEADERS=true` is deliberately enabled behind a trusted proxy. When enabled, `X-Forwarded-For` is read from the right according to `TRUSTED_PROXY_HOPS` (default 1), never from the leftmost value, which clients can spoof **[proposed]**.

## 9. Operations

- **Migrations:** `migrate` is separate from `serve`; `serve` never changes the schema. Migrations use a 5 s `lock_timeout` and do not use the application's `statement_timeout`. Fixes are made with forward migrations, without `down` files. `CREATE INDEX CONCURRENTLY` goes in its own file with `-- no-transaction`.
- **Shutdown:** after SIGTERM or SIGINT, readiness becomes 503, the server waits for a configurable delay (default 5 s; 0 in development), stops accepting connections, drains requests for up to 20 s, then closes the pool.
- **Logging:** JSON in production, text in development. Each request logs its ID, method, route, status, and duration. Bodies, `Authorization` headers, passwords, and tokens are not logged. A client's `x-request-id` is accepted only if its format is valid.
- **Docker:** a multi-stage build with `SQLX_OFFLINE=true`, a small final image, and a non-root user. `compose.yaml` runs PostgreSQL 18 for development; the API service is available through a separate profile.
- **CI (GitHub Actions) [proposed]:** parallel jobs for fmt and clippy (`-D warnings`), tests with PostgreSQL 18, `cargo sqlx prepare --check`, `cargo deny check`, and an image build. There is no automatic deployment.

## 10. Mitigations and evidence

| Risk | Mitigation | Evidence |
|---|---|---|
| Invalid configuration | Startup validation | Config unit tests |
| Secrets in logs | `SecretString`, no body logging | Test of `Debug` output |
| Tables locked by migrations | `lock_timeout`, expand–contract | Test of the `lock_timeout` value; README guidance |
| Pool exhaustion or hanging queries | Pool limits and timeouts | Test that an exhausted pool returns 503 |
| Request dropped mid-transaction | SQLx transactions, rollback on drop | Test that an uncommitted transaction stores nothing |
| Duplicate emails from a race | Unique index | Parallel registration test: one 201, the rest 409 |
| Stolen refresh token | Rotation, reuse detection | Reuse and parallel refresh tests |
| Password hashing exhausts CPU/RAM | Semaphore, rate limiting | 429 test; concurrency limit unit test |
| Internal details leak | Central error mapping | Test that 500 responses contain no details |
| Broken access control | Authenticated and admin extractors | 401 and 403 tests for every protected endpoint |
| Deployments cut off requests | Graceful shutdown | Test that a slow request completes |
| SQL does not match the schema | SQLx macros | `sqlx prepare --check` in CI |
| Vulnerable dependencies | `Cargo.lock`, `cargo-deny` | CI |
| Data loss | Outside the boilerplate | README: backups and restore tests are operational duties |

## 11. Testing

- Unit tests cover pure logic: config, tokens, passwords, validation, cursors.
- Integration tests run the full router with `#[sqlx::test]`, which creates a separate database for each test on real PostgreSQL. The database is not mocked.
- Tests use lighter Argon2 parameters. A dedicated test ensures the production defaults do not fall below the OWASP minimum.

## 12. Environment constraints

- The local `psql` is version 14, whose support ended on 12 November 2026. The development database uses PostgreSQL 18 through Docker.
- Docker Desktop must be started before implementation and integration tests; its daemon was not running when this document was written.
- `sqlx-cli` is not installed and is needed to update `.sqlx`.
- The project owner approved `git init` and local commits. Nothing is pushed to a remote.

## 13. Left to the builder

Internal function and type names, middleware order, finer file splits, supporting crates, and the base image, as long as the behaviour above is met. The default package name is `rust-boiler-plate`; the README explains how to change it.

## 14. Language

Decided by the project owner: everything in the project is in English, including code, comments, logs, CLI output, API messages, documentation, and commit messages. Only the conversation with the owner is in Indonesian.

## 15. References

- [SQLx changelog](https://github.com/transact-rs/sqlx/blob/main/CHANGELOG.md)
- [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [RFC 9700, OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700.txt)
- [RFC 9457, Problem Details](https://www.rfc-editor.org/rfc/rfc9457.html)
- [Supported PostgreSQL versions](https://www.postgresql.org/support/versioning/)
