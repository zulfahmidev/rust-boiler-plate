mod common;

use common::{TestApp, unreachable_pool};
use serde_json::Value;

/// Method, path, and whether a bearer token is required.
const ROUTES: [(&str, &str, bool); 12] = [
    ("get", "/health/live", false),
    ("get", "/health/ready", false),
    ("post", "/api/v1/auth/register", false),
    ("post", "/api/v1/auth/login", false),
    ("post", "/api/v1/auth/refresh", false),
    ("post", "/api/v1/auth/logout", false),
    ("get", "/api/v1/users/me", true),
    ("patch", "/api/v1/users/me", true),
    ("post", "/api/v1/users/me/password", true),
    ("get", "/api/v1/users", true),
    ("get", "/api/v1/users/{id}", true),
    ("patch", "/api/v1/users/{id}", true),
];

#[tokio::test]
async fn openapi_lists_every_route() {
    let app = TestApp::with(unreachable_pool(), &[("DOCS_ENABLED", "true")]);
    let document = app.get("/docs/openapi.json").await.body;
    let paths = document["paths"].as_object().unwrap();
    let documented: usize = paths
        .values()
        .map(|operations| operations.as_object().unwrap().len())
        .sum();
    assert_eq!(documented, ROUTES.len());
    for (method, path, protected) in ROUTES {
        let operation = &paths[path][method];
        assert!(operation.is_object(), "{method} {path}");
        let secured = operation["security"]
            .as_array()
            .is_some_and(|s| s.iter().any(|r| r["bearer"] != Value::Null));
        assert_eq!(secured, protected, "{method} {path}");
    }
    assert_eq!(
        document["components"]["securitySchemes"]["bearer"]["scheme"],
        "bearer"
    );
    assert_eq!(app.get("/docs/").await.status, 200);
}

#[tokio::test]
async fn protected_routes_reject_anonymous_requests() {
    let app = TestApp::new(unreachable_pool());
    for (method, path, _) in ROUTES.iter().filter(|(_, _, protected)| *protected) {
        let method = method.to_uppercase().parse().unwrap();
        let path = path.replace("{id}", "00000000-0000-0000-0000-000000000000");
        app.call(method, &path, None, None)
            .await
            .assert_problem(401, "unauthenticated");
    }
}
