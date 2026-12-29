mod common;

use std::{
    collections::HashSet,
    io::Write,
    process::{Command, Output, Stdio},
};

use axum::http::Method;
use common::{PASSWORD, TestApp, TestResponse, Tokens};
use serde_json::{Value, json};
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

const USERS: &str = "/api/v1/users";

struct Admin {
    app: TestApp,
    id: String,
    tokens: Tokens,
}

impl Admin {
    async fn new(pool: &PgPool) -> Self {
        let app = TestApp::new(pool.clone());
        let id = app.register("admin@example.com").await;
        sqlx::query("UPDATE users SET role = 'admin'")
            .execute(pool)
            .await
            .unwrap();
        let tokens = app.login("admin@example.com").await;
        Self { app, id, tokens }
    }

    async fn get(&self, path: &str) -> TestResponse {
        self.app
            .call(Method::GET, path, Some(&self.tokens.access), None)
            .await
    }

    async fn patch(&self, id: &str, body: Value) -> TestResponse {
        self.app
            .call(
                Method::PATCH,
                &format!("{USERS}/{id}"),
                Some(&self.tokens.access),
                Some(body),
            )
            .await
    }
}

#[sqlx::test]
async fn admin_endpoints_reject_anonymous_and_users(pool: PgPool) {
    let app = TestApp::new(pool);
    let id = app.register("ann@example.com").await;
    let tokens = app.login("ann@example.com").await;
    let one = format!("{USERS}/{id}");
    for (method, path, body) in [
        (Method::GET, USERS, None),
        (Method::GET, one.as_str(), None),
        (
            Method::PATCH,
            one.as_str(),
            Some(json!({ "role": "admin" })),
        ),
    ] {
        app.call(method.clone(), path, None, body.clone())
            .await
            .assert_problem(401, "unauthenticated");
        app.call(method, path, Some(&tokens.access), body)
            .await
            .assert_problem(403, "forbidden");
    }
}

#[sqlx::test]
async fn demoted_admin_token_is_rejected_immediately(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    assert_eq!(admin.get(USERS).await.status, 200);
    sqlx::query("UPDATE users SET role = 'user'")
        .execute(&pool)
        .await
        .unwrap();
    admin.get(USERS).await.assert_problem(403, "forbidden");
}

#[sqlx::test]
async fn pagination_visits_every_user_once(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    sqlx::query(
        "INSERT INTO users (email, name, password_hash)
         SELECT 'u' || n || '@example.com', 'n', 'h' FROM generate_series(1, 24) n",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (mut seen, mut sizes) = (Vec::new(), Vec::new());
    let mut path = format!("{USERS}?limit=10");
    loop {
        let page = admin.get(&path).await;
        assert_eq!(page.status, 200, "{}", page.body);
        let items = page.body["items"].as_array().unwrap();
        sizes.push(items.len());
        seen.extend(
            items
                .iter()
                .map(|user| user["id"].as_str().unwrap().to_owned()),
        );
        match page.body["next_cursor"].as_str() {
            Some(cursor) => path = format!("{USERS}?limit=10&cursor={cursor}"),
            None => break,
        }
    }
    assert_eq!(sizes, [10, 10, 5]);
    assert_eq!(seen.iter().collect::<HashSet<_>>().len(), 25);
    assert!(seen.is_sorted_by(|a, b| a > b), "newest first");
}

#[sqlx::test]
async fn exact_page_has_no_next_cursor(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    let page = admin.get(&format!("{USERS}?limit=1")).await;
    assert_eq!(page.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(page.body["next_cursor"], Value::Null);
}

#[sqlx::test]
async fn limit_out_of_range_is_422(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    for limit in ["0", "101"] {
        let response = admin.get(&format!("{USERS}?limit={limit}")).await;
        response.assert_problem(422, "validation_failed");
        assert_eq!(response.body["errors"][0]["field"], "limit");
    }
}

#[sqlx::test]
async fn malformed_inputs_are_400(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    for cursor in ["!!", "c2hvcnQ"] {
        admin
            .get(&format!("{USERS}?cursor={cursor}"))
            .await
            .assert_problem(400, "invalid_cursor");
    }
    admin
        .get(&format!("{USERS}?limit=ten"))
        .await
        .assert_problem(400, "invalid_query");
    admin
        .get(&format!("{USERS}/not-a-uuid"))
        .await
        .assert_problem(400, "invalid_path");
}

#[sqlx::test]
async fn unknown_user_is_404(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    let id = uuid::Uuid::now_v7().to_string();
    admin
        .get(&format!("{USERS}/{id}"))
        .await
        .assert_problem(404, "not_found");
    admin
        .patch(&id, json!({ "is_active": false }))
        .await
        .assert_problem(404, "not_found");
}

#[sqlx::test]
async fn patch_updates_target_and_revokes_its_sessions(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    let id = admin.app.register("ann@example.com").await;
    let tokens = admin.app.login("ann@example.com").await;

    let response = admin.patch(&id, json!({ "role": "admin" })).await;
    assert_eq!(
        (response.status.as_u16(), &response.body["role"]),
        (200, &json!("admin"))
    );
    assert_eq!(response.body["is_active"], true);
    admin
        .app
        .refresh(&tokens.refresh)
        .await
        .assert_problem(401, "invalid_refresh_token");

    let response = admin.patch(&id, json!({ "is_active": false })).await;
    assert_eq!(
        (&response.body["role"], &response.body["is_active"]),
        (&json!("admin"), &json!(false))
    );
    admin
        .app
        .try_login("ann@example.com", PASSWORD)
        .await
        .assert_problem(401, "invalid_credentials");
    assert_eq!(
        admin.app.refresh(&admin.tokens.refresh).await.status,
        200,
        "admin session is untouched"
    );
}

#[sqlx::test]
async fn invalid_patches_are_422(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    for body in [json!({}), json!({ "role": "root" })] {
        admin
            .patch(&admin.id, body)
            .await
            .assert_problem(422, "validation_failed");
    }
}

#[sqlx::test]
async fn admin_cannot_demote_or_deactivate_self(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    for body in [json!({ "role": "user" }), json!({ "is_active": false })] {
        admin
            .patch(&admin.id, body)
            .await
            .assert_problem(409, "cannot_modify_self");
    }
    assert_eq!(admin.get(USERS).await.status, 200);
}

fn create_admin(connect: &PgConnectOptions, email: &str, password: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_app"))
        .args(["create-admin", "--email", email, "--name", "Root"])
        .env("DATABASE_URL", connect.to_url_lossy().to_string())
        .env("ARGON2_MEMORY_KIB", "8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{password}").unwrap();
    child.wait_with_output().unwrap()
}

#[sqlx::test]
async fn create_admin_creates_admin(options: PgPoolOptions, connect: PgConnectOptions) {
    let output = create_admin(&connect, " Root@Example.com ", PASSWORD);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let app = TestApp::new(options.connect_with(connect).await.unwrap());
    let tokens = app.login("root@example.com").await;
    assert_eq!(
        app.call(Method::GET, USERS, Some(&tokens.access), None)
            .await
            .status,
        200
    );
}

#[sqlx::test]
async fn create_admin_does_not_promote_existing_user(
    options: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let app = TestApp::new(options.connect_with(connect.clone()).await.unwrap());
    app.register("ann@example.com").await;
    let output = create_admin(&connect, "ann@example.com", PASSWORD);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("already registered"), "{stderr}");
    let tokens = app.login("ann@example.com").await;
    app.call(Method::GET, USERS, Some(&tokens.access), None)
        .await
        .assert_problem(403, "forbidden");
}

#[sqlx::test]
async fn create_admin_validates_input(_: PgPoolOptions, connect: PgConnectOptions) {
    let output = create_admin(&connect, "root@example.com", "short");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("password"));
}

/// The caller's rights can change between the first check and the update, for example while the
/// request body is still arriving.
#[sqlx::test]
async fn deactivated_admin_cannot_restore_access_with_a_pending_request(pool: PgPool) {
    let admin = Admin::new(&pool).await;
    let (send_body, body_ready) = tokio::sync::oneshot::channel::<()>();
    let body = futures_util::stream::once(async move {
        body_ready.await.unwrap();
        Ok::<_, std::io::Error>(r#"{"role":"admin","is_active":true}"#)
    });
    let request = axum::http::Request::patch(format!("{USERS}/{}", admin.id))
        .header("authorization", format!("Bearer {}", admin.tokens.access))
        .header("content-type", "application/json")
        .body(axum::body::Body::from_stream(body))
        .unwrap();
    let deactivate = async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        sqlx::query("UPDATE users SET is_active = false, role = 'user'")
            .execute(&pool)
            .await
            .unwrap();
        send_body.send(()).unwrap();
    };
    let (response, ()) = tokio::join!(admin.app.send(request), deactivate);
    response.assert_problem(401, "unauthenticated");
    let active: bool = sqlx::query_scalar("SELECT is_active FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!active);
}

#[sqlx::test]
async fn admins_cannot_demote_each_other_at_once(pool: PgPool) {
    let app = TestApp::new(pool.clone());
    let (a, b) = (
        app.register("a@example.com").await,
        app.register("b@example.com").await,
    );
    for round in 0..5 {
        sqlx::query("UPDATE users SET role = 'admin'")
            .execute(&pool)
            .await
            .unwrap();
        let (as_a, as_b) = (
            app.login("a@example.com").await,
            app.login("b@example.com").await,
        );
        let demote = async |id: &str, token: &str| {
            let path = format!("{USERS}/{id}");
            app.call(
                Method::PATCH,
                &path,
                Some(token),
                Some(json!({ "role": "user" })),
            )
            .await
            .status
        };
        let (first, second) = tokio::join!(demote(&b, &as_a.access), demote(&a, &as_b.access));
        let admins: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE role = 'admin'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(admins, 1, "round {round}: {first} {second}");
    }
}
