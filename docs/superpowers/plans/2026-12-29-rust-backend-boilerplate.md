# Rust Backend Boilerplate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a reusable Rust + PostgreSQL HTTP API with auth, users, health checks, and the operational safeguards in the spec.

**Architecture:** One crate (library plus thin binary) split into feature modules. `routes` owns HTTP, `service` owns rules and transactions, `repo` owns SQL. Integration tests drive the full router against real PostgreSQL.

**Tech Stack:** Rust 1.100.1, axum 0.8, sqlx 0.9, PostgreSQL 18, utoipa 6, garde 0.23, jsonwebtoken 12, argon2 0.6, governor 0.10.

**Spec:** `docs/superpowers/specs/2026-12-29-rust-backend-boilerplate-design.md`

## Global Constraints

- Everything in the repository is in English, including commit messages.
- `service` and `repo` never import axum; `routes` never runs SQL; `repo` is private to its module.
- `repo` functions take `&mut PgConnection`. No trait with a single implementation.
- All SQL uses `query!`/`query_as!`/`query_scalar!`; `.sqlx` is committed whenever a query changes.
- API prefix `/api/v1`, except `/health/*` and `/docs`. JSON is `snake_case`; times are RFC 3339 UTC.
- Every error response is `application/problem+json` with `type`, `title`, `status`, `code`, `request_id`; `detail` and `errors` where useful.
- No secret, password, token, `Authorization` header, or body is logged.
- `unsafe_code = "forbid"`; clippy runs with `-D warnings`; no `unwrap`/`expect` outside tests without a stated invariant.
- Local commits only; never push. Each commit ends with the Claude co-author line.

## Review Focus

1. A NUL character (`\u0000`) in `name`, `email`, or `password`: 422, never a PostgreSQL error surfacing as 500. (Task 5)
2. Login using different email casing or surrounding spaces than at registration: succeeds. (Task 5)
3. A deactivated user holding a valid refresh token: 401, no new tokens. (Task 6)
4. A malformed cursor, UUID path segment, or query value: a 4xx problem response, not 500 or plain text. (Task 8)
5. A panicking handler: a 500 problem response with no panic text, and the server keeps running. (Task 2)

## File Map

| File | Responsibility |
|---|---|
| `src/main.rs` | clap CLI: `serve`, `migrate`, `create-admin` |
| `src/lib.rs` | module declarations |
| `src/config.rs` | typed, validated configuration per command |
| `src/error.rs` | `AppError` and problem responses |
| `src/telemetry.rs` | subscriber setup |
| `src/db.rs` | pools and migration runner |
| `src/state.rs` | `AppState` |
| `src/server.rs` | listener and graceful shutdown |
| `src/http/{mod,middleware,extract,pagination,rate_limit,openapi}.rs` | router assembly and shared HTTP concerns |
| `src/modules/health/mod.rs` | liveness and readiness |
| `src/modules/auth/{mod,routes,service,repo,model,password,token}.rs` | sessions, tokens, passwords |
| `src/modules/users/{mod,routes,service,repo,model}.rs` | user profiles and administration |
| `tests/common/mod.rs` | `TestApp` and request helpers |

`POST /users/me/password` is implemented in `auth`, which owns passwords and sessions. `users` owns the `users` table and exports the functions `auth` needs.

---

### Task 1: Crate, configuration, telemetry

**Files:** Create `Cargo.toml`, `rust-toolchain.toml`, `.env.example`, `src/{main,lib,config,telemetry}.rs`

**Interfaces produced:**

```rust
pub enum Environment { Development, Production }
pub struct ServeConfig { pub env: Environment, pub database: DatabaseConfig, pub http: HttpConfig, pub auth: AuthConfig, pub rate_limit: RateLimitConfig }
pub struct DatabaseConfig { pub url: SecretString, pub max_connections: u32, pub acquire_timeout: Duration, pub statement_timeout: Duration }
pub struct HttpConfig { pub addr: SocketAddr, pub request_timeout: Duration, pub body_limit: usize, pub cors_origins: CorsOrigins, pub docs_enabled: bool, pub shutdown_delay: Duration, pub drain_timeout: Duration }
pub enum CorsOrigins { None, Any, List(Vec<HeaderValue>) }
pub struct AuthConfig { pub jwt_secret: SecretString, pub issuer: String, pub audience: String, pub access_ttl: Duration, pub refresh_ttl: Duration, pub argon2: Argon2Params, pub hash_concurrency: usize }
pub struct Argon2Params { pub memory_kib: u32, pub iterations: u32, pub parallelism: u32 }
pub struct RateLimitConfig { pub per_minute: NonZeroU32, pub trust_proxy_headers: bool, pub trusted_proxy_hops: usize }
impl ServeConfig { pub fn from_vars(vars: &HashMap<String, String>) -> Result<Self, ConfigError>; }
pub struct MigrateConfig { pub url: SecretString, pub lock_timeout: Duration }   // same from_vars
pub struct CreateAdminConfig { pub database: DatabaseConfig, pub argon2: Argon2Params } // same from_vars
pub fn load_vars() -> Result<HashMap<String, String>, ConfigError>;               // reads .env in development only
pub fn init(env: Environment);                                                    // telemetry
```

| Variable | Default |
|---|---|
| `APP_ENV` | `development` |
| `DATABASE_URL` | required |
| `MIGRATION_DATABASE_URL` | `DATABASE_URL` |
| `HTTP_ADDR` | `127.0.0.1:3000` (image: `0.0.0.0:3000`) |
| `DB_MAX_CONNECTIONS` / `DB_ACQUIRE_TIMEOUT_SECS` / `DB_STATEMENT_TIMEOUT_SECS` | 10 / 3 / 5 |
| `MIGRATION_LOCK_TIMEOUT_SECS` | 5 |
| `REQUEST_TIMEOUT_SECS` / `BODY_LIMIT_BYTES` | 15 / 1048576 |
| `CORS_ALLOWED_ORIGINS` | empty (none); comma-separated, or `*` |
| `DOCS_ENABLED` | true in development, false in production |
| `SHUTDOWN_DELAY_SECS` / `DRAIN_TIMEOUT_SECS` | 0 in development, 5 in production / 20 |
| `JWT_SECRET` | required for `serve` |
| `JWT_ISSUER` / `JWT_AUDIENCE` | `rust-boiler-plate` |
| `ACCESS_TOKEN_TTL_SECS` / `REFRESH_TOKEN_TTL_SECS` | 900 / 2592000 |
| `ARGON2_MEMORY_KIB` / `ARGON2_ITERATIONS` / `ARGON2_PARALLELISM` | 19456 / 2 / 1 |
| `HASH_CONCURRENCY` | 4 |
| `AUTH_RATE_LIMIT_PER_MINUTE` | 10 |
| `TRUST_PROXY_HEADERS` / `TRUSTED_PROXY_HOPS` | false / 1 |

- [ ] **Step 1: Write failing tests in `config.rs`:** `missing_database_url_names_the_variable`; `invalid_number_names_the_variable`; `debug_never_prints_secrets` (Debug output contains neither the DB password nor JWT secret); `production_rejects_short_jwt_secret` (31 bytes fails, 32 passes); `production_rejects_example_jwt_secret`; `production_rejects_wildcard_cors`; `development_allows_wildcard_cors`; `migrate_does_not_need_jwt_secret`; `default_argon2_meets_owasp_minimum` (exactly 19456/2/1); `zero_values_are_rejected` for pool size, timeouts, limits, and concurrency.
- [ ] **Step 2:** Run `cargo test config`; expect failures.
- [ ] **Step 3:** Implement. `ConfigError` messages carry the variable name and never the value. figment merges defaults with the supplied map.
- [ ] **Step 4:** Run `cargo test config` (all pass) and `cargo clippy --all-targets -- -D warnings`.
- [ ] **Step 5:** Commit `feat: add crate skeleton and validated configuration`.

### Task 2: HTTP shell and errors

**Files:** Create `src/{error,state}.rs`, `src/http/{mod,middleware,extract,openapi}.rs`, `src/modules/{mod,health/mod}.rs`, `tests/common/mod.rs`, `tests/http.rs`

**Interfaces produced:**

```rust
pub enum AppError { BadRequest(&'static str), Unauthorized(&'static str), Forbidden, NotFound, Conflict(&'static str), Validation(Vec<FieldError>), RateLimited { retry_after_secs: u64 }, Unavailable, Internal(anyhow::Error) }
pub struct FieldError { pub field: String, pub message: String }
impl From<sqlx::Error> for AppError;            // PoolTimedOut and SQLSTATE 57014 -> Unavailable; others -> Internal
#[derive(Clone)] pub struct AppState { pub db: PgPool, pub config: Arc<ServeConfig>, pub ready: Arc<AtomicBool> }
pub fn router(state: AppState) -> Router;       // http::router
pub struct ValidJson<T>(pub T);                 // JSON body, then garde validation
pub struct ApiPath<T>(pub T);  pub struct ApiQuery<T>(pub T);
```

`&'static str` values are the stable `code`. Generic codes: `malformed_json`, `invalid_path`, `invalid_query`, `unsupported_media_type`, `body_too_large`, `method_not_allowed`, `not_found`, `validation_failed`, `unauthenticated`, `forbidden`, `rate_limited`, `unavailable`, `internal_error`.

- [ ] **Step 1: Write failing tests.** These use `connect_lazy`, so no database is needed: `live_returns_200_without_database`; `unknown_route_is_problem_404`; `wrong_method_is_problem_405`; `valid_client_request_id_is_echoed`; `invalid_request_id_is_replaced` (129 characters, or characters outside `[A-Za-z0-9_-]`); `problem_request_id_matches_header`; `cors_allows_only_listed_origin`; `docs_absent_when_disabled`. Unit tests with a small router using the same middleware: `panic_is_problem_500_without_details`; `internal_error_hides_details`; `slow_handler_is_problem_503`; `oversized_body_is_413`; `malformed_json_is_400`; `wrong_content_type_is_415`.
- [ ] **Step 2:** Run `cargo test`; expect failures.
- [ ] **Step 3:** Implement. Outer to inner: request ID, trace, problem finalizer (adds `request_id`), CORS, panic catcher, timeout, body limit. The trace span records method, matched route, status, and duration only.
- [ ] **Step 4:** Run `cargo test` and clippy; both pass.
- [ ] **Step 5:** Commit `feat: add http shell with problem responses`.

### Task 3: Database, migrations, readiness

**Files:** Create `compose.yaml`, `src/db.rs`, `migrations/0001_users.sql`, `migrations/0002_sessions.sql`, `tests/database.rs`; modify `src/main.rs`, health module

**Interfaces produced:**

```rust
pub async fn connect(config: &DatabaseConfig) -> Result<PgPool, sqlx::Error>;  // statement_timeout set per connection
pub async fn migrate(config: &MigrateConfig) -> anyhow::Result<()>;            // one connection, lock_timeout, embedded migrations
```

Schema is exactly spec section 7. Also add indexes on `sessions(user_id)` and `refresh_tokens(session_id)`, and `CHECK (octet_length(token_hash) = 32)`. `updated_at` is set by the `UPDATE` queries, not a trigger. Compose maps PostgreSQL to `127.0.0.1:5432`, with a health check and a named volume mounted at `/var/lib/postgresql` (the PostgreSQL 18 image layout).

- [ ] **Step 1: Write failing tests** with `#[sqlx::test]`: `ready_is_200_with_database`; `ready_is_503_when_shutting_down`; `ready_is_503_when_database_unreachable`; `exhausted_pool_is_503` (pool of 1, connection held, short acquire timeout); `connection_has_statement_timeout`; `migration_connection_has_lock_timeout`; `emails_are_unique_ignoring_case`; `dropped_transaction_persists_nothing`.
- [ ] **Step 2:** Start the database with `docker compose up -d --wait db`, run `cargo test --test database`; expect failures.
- [ ] **Step 3:** Implement, including the `migrate` subcommand. Readiness runs `SELECT 1`.
- [ ] **Step 4:** Tests pass; `cargo run -- migrate` succeeds twice in a row.
- [ ] **Step 5:** Commit `feat: add database pool, migrations, and readiness`.

### Task 4: Password and token primitives

**Files:** Create `src/modules/auth/{mod,password,token}.rs`; modify `src/state.rs`

**Interfaces produced:**

```rust
#[derive(Clone)] pub struct PasswordHasher;     // holds Arc<Semaphore>, params, dummy hash
impl PasswordHasher {
    pub fn new(params: &Argon2Params, concurrency: usize) -> anyhow::Result<Self>;
    pub async fn hash(&self, password: SecretString) -> anyhow::Result<String>;
    pub async fn verify(&self, password: SecretString, hash: Option<String>) -> anyhow::Result<bool>; // None verifies the dummy hash, returns false
}
#[derive(Clone)] pub struct TokenIssuer;
pub struct Claims { pub sub: Uuid, pub sid: Uuid, pub role: Role, pub iss: String, pub aud: String, pub iat: i64, pub exp: i64 }
impl TokenIssuer {
    pub fn new(config: &AuthConfig) -> Self;
    pub fn issue(&self, user_id: Uuid, session_id: Uuid, role: Role) -> anyhow::Result<String>;
    pub fn verify(&self, token: &str) -> Option<Claims>;   // HS256 only, zero leeway
}
pub struct RefreshToken;                        // 32 OS-random bytes, base64url without padding
impl RefreshToken { pub fn generate() -> Self; pub fn expose(&self) -> &str; pub fn hash(raw: &str) -> [u8; 32]; }
```

`Role { User, Admin }` lives in `users/model.rs`, created here. `AppState` gains `passwords: PasswordHasher` and `tokens: TokenIssuer`.

- [ ] **Step 1: Write failing unit tests:** correct and wrong password; `missing_hash_returns_false`; `hash_uses_configured_parameters` (`m=19456,t=2,p=1` in the PHC string); `concurrency_never_exceeds_limit`; `cancelled_hash_keeps_its_permit_until_done`; token round trip; expired, wrong issuer, wrong audience, wrong secret, `alg: none`, and HS512 tokens all return `None`; refresh tokens decode to 32 bytes and two differ.
- [ ] **Step 2:** Run `cargo test auth`; expect failures.
- [ ] **Step 3:** Implement; the owned permit moves into the `spawn_blocking` closure.
- [ ] **Step 4:** Tests and clippy pass.
- [ ] **Step 5:** Commit `feat: add password hashing and token primitives`.

### Task 5: Registration and login

**Files:** Create `src/modules/auth/{routes,service,repo,model}.rs`, `src/modules/users/{mod,service,repo,model}.rs`, `tests/auth.rs`

**Interfaces produced:**

```rust
// users (exported)
pub struct User { pub id: Uuid, pub email: String, pub name: String, pub role: Role, pub is_active: bool, pub created_at: OffsetDateTime, pub updated_at: OffsetDateTime }
pub struct Credentials { pub user_id: Uuid, pub password_hash: String, pub role: Role, pub is_active: bool }
pub struct NewUser { pub email: String, pub name: String, pub password_hash: String, pub role: Role }
pub fn normalize_email(raw: &str) -> String;
pub async fn create(conn: &mut PgConnection, user: NewUser) -> Result<User, AppError>;     // duplicate -> Conflict("email_taken")
pub async fn credentials_by_email(conn: &mut PgConnection, email: &str) -> Result<Option<Credentials>, AppError>;
// auth
pub struct TokenPair { pub access_token: String, pub refresh_token: String, pub token_type: &'static str /* "Bearer" */, pub expires_in: u64 }
```

Requests: register `{email, name, password}`; login `{email, password}`. Emails are normalized before validation, at most 254 characters. `name` is trimmed, 1–100 characters. `password` is 12–128 characters. All reject NUL; login checks only the maximum length and NUL for the password. Failed login is `Unauthorized("invalid_credentials")`.

- [ ] **Step 1: Write failing tests:** `register_returns_201_without_password_fields`; `register_ignores_role_in_body`; `parallel_registration_creates_one_user` (8 requests: one 201, seven 409); `invalid_fields_are_listed_in_422`; `nul_characters_are_422` for each field; `login_accepts_other_casing_and_spaces`; `login_failures_are_identical` (unknown email, wrong password, inactive: same status, code, and detail); `refresh_token_is_stored_only_as_hash`.
- [ ] **Step 2:** Run `cargo test --test auth`; expect failures.
- [ ] **Step 3:** Implement. Hash and verify outside any transaction or held connection; login inserts the session and token in one transaction.
- [ ] **Step 4:** Run `cargo sqlx prepare -- --all-targets`; tests and clippy pass.
- [ ] **Step 5:** Commit `feat: add registration and login`.

### Task 6: Refresh and logout

**Files:** Modify `src/modules/auth/{routes,service,repo}.rs`, `tests/auth.rs`

**Interfaces produced:** `pub async fn revoke_all_sessions(conn: &mut PgConnection, user_id: Uuid) -> Result<(), AppError>` exported from `auth`. Both endpoints take `{refresh_token}`. Every refresh failure is `Unauthorized("invalid_refresh_token")`.

Rotation algorithm, in one transaction:

1. Find the token by hash, joined to its session and user, locking the session row with `FOR UPDATE`. Not found: 401.
2. Session revoked or expired, or user inactive: 401.
3. `UPDATE refresh_tokens SET used_at = now() WHERE id = $1 AND used_at IS NULL`. If no row changed, set `sessions.revoked_at`, **commit**, then return 401.
4. Insert the new token, commit, and issue an access token with the user's current role.

- [ ] **Step 1: Write failing tests:** `refresh_rotates_token`; `reuse_revokes_session_and_persists` (the newest token then fails too, and `revoked_at` is set); `parallel_refresh_revokes_session` (one 200, one 401, then the new token fails); `refresh_does_not_extend_session`; `expired_session_is_401`; `inactive_user_cannot_refresh`; `logout_revokes_session`; `logout_is_204_for_unknown_token`.
- [ ] **Step 2:** Run them; expect failures.
- [ ] **Step 3:** Implement as above.
- [ ] **Step 4:** Refresh `.sqlx`; tests and clippy pass.
- [ ] **Step 5:** Commit `feat: add refresh rotation and logout`.

### Task 7: Authenticated user endpoints

**Files:** Create `src/modules/users/routes.rs`, `tests/users.rs`; modify `src/http/extract.rs`, auth `routes`/`service`/`repo`

**Interfaces produced:**

```rust
pub struct CurrentUser { pub id: Uuid, pub session_id: Uuid }   // JWT only
pub struct VerifiedUser { pub id: Uuid, pub session_id: Uuid, pub role: Role } // also checks user and session in the database
pub struct AdminUser(pub VerifiedUser);                         // VerifiedUser with Role::Admin, otherwise 403
pub async fn verify_session(conn: &mut PgConnection, claims: &Claims) -> Result<Option<Role>, AppError>; // auth
```

Password change takes `{current_password, new_password}`, uses `VerifiedUser`, and returns 204. A wrong current password is 422 on `current_password`. The update applies only if the stored hash is still the one that was verified; otherwise it returns 409 `password_changed`.

- [ ] **Step 1: Write failing tests:** `me_requires_valid_token` (missing, malformed, expired: 401 with `WWW-Authenticate: Bearer`); `me_returns_profile`; `patch_me_updates_only_name` (extra `role` is ignored, `updated_at` advances); `password_change_revokes_all_sessions`; `wrong_current_password_is_422`; `password_change_rejects_revoked_session`.
- [ ] **Step 2:** Run `cargo test --test users`; expect failures.
- [ ] **Step 3:** Implement; the password update and revocation share one transaction.
- [ ] **Step 4:** Refresh `.sqlx`; tests and clippy pass.
- [ ] **Step 5:** Commit `feat: add profile and password endpoints`.

### Task 8: Administration and pagination

**Files:** Create `src/http/pagination.rs`, `tests/admin.rs`; modify users `routes`/`service`/`repo`, `src/main.rs`

**Interfaces produced:**

```rust
pub struct PageQuery { pub limit: Option<u32>, pub cursor: Option<String> }   // default 20, range 1..=100
pub struct Page<T> { pub items: Vec<T>, pub next_cursor: Option<String> }
pub fn encode_cursor(id: Uuid) -> String;  pub fn decode_cursor(raw: &str) -> Result<Uuid, AppError>; // base64url; BadRequest("invalid_cursor")
```

List by `id DESC` (UUIDv7 is time-ordered), fetching `limit + 1`. `PATCH /users/{id}` accepts optional `role` and `is_active`; an empty patch is 422. Changing one's own role to `user` or deactivating oneself is `Conflict("cannot_modify_self")`.

- [ ] **Step 1: Write failing tests:** `admin_endpoints_reject_anonymous_and_users` (401 and 403 for all three); `demoted_admin_token_is_rejected_immediately`; `pagination_visits_every_user_once` (25 users, limit 10); `limit_out_of_range_is_422` (0 and 101); `malformed_inputs_are_400` (cursor, UUID path, non-numeric limit); `unknown_user_is_404`; `patch_revokes_target_sessions`; `admin_cannot_demote_or_deactivate_self`; `create_admin_creates_admin`; `create_admin_does_not_promote_existing_user`.
- [ ] **Step 2:** Run `cargo test --test admin`; expect failures.
- [ ] **Step 3:** Implement. `create-admin` applies the registration validation, prompts without echo on a terminal, and otherwise reads one line from stdin.
- [ ] **Step 4:** Refresh `.sqlx`; tests and clippy pass.
- [ ] **Step 5:** Commit `feat: add user administration`.

### Task 9: Rate limiting

**Files:** Create `src/http/rate_limit.rs`, `tests/rate_limit.rs`; modify `src/state.rs`, auth routes

**Interfaces produced:**

```rust
pub struct AuthLimiter;     // governor keyed limiters: by IP, by normalized email
impl AuthLimiter { pub fn new(config: &RateLimitConfig) -> Self; pub fn check_ip(&self, ip: IpAddr) -> Result<(), AppError>; pub fn check_email(&self, email: &str) -> Result<(), AppError>; pub fn evict_stale(&self); }
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, config: &RateLimitConfig) -> IpAddr;
```

With trust enabled, join all `X-Forwarded-For` values and take entry number `trusted_proxy_hops` from the right. If it is missing or invalid, use the peer address. IPv6 keys use the /64 prefix. `serve` calls `evict_stale` every minute.

- [ ] **Step 1: Write failing tests:** `eleventh_login_is_429_with_retry_after`; `email_limit_applies_across_ips`; `register_and_refresh_are_limited`; `other_routes_are_not_limited`; `forwarded_header_ignored_by_default`; `spoofed_leftmost_ip_is_ignored`; `hop_count_selects_from_right`; `ipv6_same_64_shares_limit`.
- [ ] **Step 2:** Run them; expect failures.
- [ ] **Step 3:** Implement; the per-IP check runs before the body is parsed. Other test suites configure a high limit.
- [ ] **Step 4:** Tests and clippy pass.
- [ ] **Step 5:** Commit `feat: rate limit authentication endpoints`.

### Task 10: Server lifecycle

**Files:** Create `src/server.rs`, `tests/shutdown.rs`; modify `src/main.rs`

**Interfaces produced:** `pub async fn run(listener: TcpListener, app: Router, state: AppState, shutdown: impl Future<Output = ()> + Send + 'static) -> anyhow::Result<()>`

Order: signal, `ready = false`, wait `shutdown_delay`, stop accepting, drain for at most `drain_timeout`, close the pool.

- [ ] **Step 1: Write failing tests:** `in_flight_request_completes`; `readiness_fails_during_delay`; `drain_timeout_bounds_shutdown` (a stuck request does not block exit).
- [ ] **Step 2:** Run them; expect failures.
- [ ] **Step 3:** Implement, serving with connection info; `serve` handles SIGINT and SIGTERM and logs its address.
- [ ] **Step 4:** Tests pass. Run `serve`, check `/health/ready` with curl, send SIGTERM, and see exit code 0.
- [ ] **Step 5:** Commit `feat: add graceful shutdown`.

### Task 11: Packaging, CI, documentation

**Files:** Create `Dockerfile`, `.dockerignore`, `deny.toml`, `justfile`, `.github/workflows/ci.yml`, `README.md`; modify `compose.yaml`, `src/http/openapi.rs`

- [ ] **Step 1:** Add the test `openapi_lists_every_route` (all 12 spec endpoints, with bearer security on protected ones); make it pass.
- [ ] **Step 2:** Write the Dockerfile: dependency caching, `--locked`, `SQLX_OFFLINE=true`, slim Debian runtime, numeric non-root user, `APP_ENV=production`, default command `serve`. Add the `api` service under the compose profile `app`, running after a one-shot `migrate` service.
- [ ] **Step 3:** Write CI with parallel jobs: `lint`, `test` (PostgreSQL 18 service), `sqlx` (prepare check), `deny`, `image`. Use read-only permissions and actions pinned by commit SHA.
- [ ] **Step 4:** Write the README: quick start, commands, configuration table, adding a module, renaming the package, migration rules (expand–contract, concurrent indexes), role grants, session cleanup SQL, serialized refresh, per-instance limits, proxy setup, backup duty.
- [ ] **Step 5:** Verify: `cargo fmt --check`; clippy; full tests; `cargo sqlx prepare --check -- --all-targets`; `cargo deny check`; image build; `docker run --rm --entrypoint id <image> -u` is not 0; follow the README from a clean clone through register, login, refresh, and logout.
- [ ] **Step 6:** Commit `feat: add packaging, ci, and documentation`.
