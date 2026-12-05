//! Every `/api/v1/admin/*` route the access, resources and releases crates register refuses a
//! signed-in non-operator, except the release routes an app publisher may use. The route list is
//! read from the crates' operator OpenAPI documents, which the server's own test
//! (`openapi::tests`) holds equal to the mounted routes, so a new route is covered here without
//! editing this file. The router is the real one: the three crates' routes behind the access
//! session layer (CSRF and `Origin`) and the kernel origin resolver, on a real PostgreSQL
//! (`MW_TEST_DATABASE_URL`). Sessions are rows in `sessions`, presented by cookie.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    middleware::from_fn_with_state,
};
use kernel::{Config, Kernel, context::resolve_origin};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions, types::Uuid};
use tower::ServiceExt;

const DEFAULT_DB: &str = "postgres://postgres:dev@127.0.0.1:55432/mw_server";
const METHODS: &[&str] = &["get", "post", "put", "patch", "delete"];
/// The Operator extractor's refusal (kernel `context::Operator`).
const OPERATOR_FIX: &str = "This route needs an operator; ask an operator to make you one.";

/// Routes a publisher of `{app}` may call (docs/HTTP-ROUTES.md: "operator or app publisher").
/// Every other admin route is operator-only.
const PUBLISHER: &[(&str, &str)] = &[
    ("get", "/api/v1/admin/apps/{app}/releases"),
    ("post", "/api/v1/admin/apps/{app}/releases"),
    ("post", "/api/v1/admin/apps/{app}/activate"),
    ("post", "/api/v1/admin/apps/{app}/releases/{release}/retire"),
];

/// A fresh, migrated database for this test alone. The checksum test rewrites
/// `_sqlx_migrations`, so a shared database would fail sibling tests' migrations.
async fn database() -> PgPool {
    let server_url = std::env::var("MW_TEST_DATABASE_URL").unwrap_or_else(|_| DEFAULT_DB.into());
    let name = format!("mw_admin_{}", Uuid::new_v4().simple());
    let url = kernel::test_db::create_isolated_database(&server_url, &name).await;
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .expect("connect to the test database");
    kernel::MIGRATOR.run(&pool).await.expect("migrations");
    pool
}

struct Env {
    kernel: Kernel,
    router: Router,
    host: String,
}

async fn env(suffix: &str) -> Env {
    let dir = std::env::temp_dir().join(format!("mw-server-wiring-{suffix}"));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let host = format!("console-{suffix}.localhost");
    let toml = format!(
        r#"
        listen = "127.0.0.1:0"
        database_url = "env:MW_TEST_UNUSED"
        artifacts_dir = "{dir}/artifacts"
        staging_dir = "{dir}/staging"
        console_dir = "{dir}"
        connection_secrets_dir = "{dir}"
        dev_insecure_cookies = true
        [oidc]
        issuer = "http://127.0.0.1:9"
        client_id = "middleware-test"
        [[origins]]
        host = "{host}"
        kind = "management"
        public_url = "http://{host}"
        "#,
        dir = dir.display(),
    );
    let path = dir.join("middleware.toml");
    std::fs::write(&path, toml).expect("write config");
    let config = Config::load(&path).expect("config");
    let kernel = Kernel {
        config: Arc::new(config),
        db: database().await,
    };
    let access = access::init(kernel.clone()).await.expect("access init");
    let (resources, _res_handle) = resources::init(kernel.clone()).await.expect("resources init");
    let (releases, _handle) = releases::init(kernel.clone()).await.expect("releases init");
    let router = Router::new()
        .merge(access)
        .merge(resources)
        .merge(releases.bounded)
        .merge(releases.upload)
        .layer(from_fn_with_state(kernel.clone(), access::session_layer))
        .layer(from_fn_with_state(kernel.clone(), resolve_origin))
        .with_state(kernel.clone());
    Env { kernel, router, host }
}

struct Login {
    cookie: String,
    csrf: String,
}

impl Env {
    async fn principal(&self, subject: &str, operator: bool) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO principals (id, issuer, subject, is_operator) VALUES ($1, 'http://127.0.0.1:9', $2, $3)",
        )
        .bind(id)
        .bind(subject)
        .bind(operator)
        .execute(&self.kernel.db)
        .await
        .expect("principal");
        id
    }

    /// A management session for `principal` on this origin, as the login callback stores one.
    async fn login(&self, principal: Uuid) -> Login {
        let token = Uuid::new_v4().simple().to_string();
        let csrf = Uuid::new_v4().simple().to_string();
        sqlx::query(
            "INSERT INTO sessions (id, token_hash, principal_id, kind, host, csrf_token, expires_at)
             VALUES ($1, $2, $3, 'management', $4, $5, now() + interval '1 hour')",
        )
        .bind(Uuid::now_v7())
        .bind(kernel::sha256_hex(&token))
        .bind(principal)
        .bind(&self.host)
        .bind(&csrf)
        .execute(&self.kernel.db)
        .await
        .expect("session");
        let name = self.kernel.config.cookie_name("__Host-mw_session");
        Login {
            cookie: format!("{name}={token}"),
            csrf,
        }
    }

    /// One request with the session cookie, its CSRF token and this origin's `Origin`, so only
    /// the route's own authorization can refuse it.
    async fn call(&self, login: &Login, method: &str, path: &str) -> (StatusCode, Value) {
        let upload = method == "post" && path.ends_with("/releases");
        let (content_type, body) = if upload {
            ("application/gzip", Body::from("not an archive"))
        } else if method == "get" {
            ("application/json", Body::empty())
        } else {
            ("application/json", Body::from(json!({}).to_string()))
        };
        let req = Request::builder()
            .method(method.to_ascii_uppercase().as_str())
            .uri(path)
            .header("host", &self.host)
            .header("origin", format!("http://{}", self.host))
            .header("cookie", &login.cookie)
            .header("x-csrf-token", &login.csrf)
            .header("content-type", content_type)
            .body(body)
            .expect("request");
        let res = self.router.clone().oneshot(req).await.expect("response");
        let status = res.status();
        let bytes = to_bytes(res.into_body(), 1 << 20).await.expect("body");
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

/// `(method, path template)` of every documented admin route of the three crates.
fn admin_routes() -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for doc in [
        access::openapi::operator(),
        resources::openapi::operator(),
        releases::openapi::operator(),
    ] {
        let v = serde_json::to_value(doc).expect("document");
        for (path, item) in v["paths"].as_object().expect("paths") {
            if !path.starts_with("/api/v1/admin/") {
                continue;
            }
            for m in METHODS {
                if item.get(*m).is_some() {
                    out.insert(((*m).to_owned(), path.clone()));
                }
            }
        }
    }
    out
}

/// A concrete path: `{app}` is `app`, any other parameter a fresh id (valid as a UUID too).
fn concrete(template: &str, app: &str) -> String {
    let id = Uuid::now_v7().to_string();
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let close = open + rest[open..].find('}').expect("closing brace");
        out.push_str(&rest[..open]);
        out.push_str(if &rest[open + 1..close] == "app" { app } else { &id });
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

#[tokio::test]
async fn admin_routes_refuse_non_operators_except_publisher_release_routes() {
    let suffix = format!("w{}", &Uuid::new_v4().simple().to_string()[..10]);
    let env = env(&suffix).await;
    let (own, other) = (format!("{suffix}own"), format!("{suffix}other"));
    for app in [&own, &other] {
        sqlx::query("INSERT INTO apps (id, display_name) VALUES ($1, 'Wiring test app')")
            .bind(app)
            .execute(&env.kernel.db)
            .await
            .expect("app");
    }
    let publisher = env.principal(&format!("{suffix}-publisher"), false).await;
    sqlx::query("INSERT INTO app_publishers (app_id, principal_id) VALUES ($1, $2)")
        .bind(&own)
        .bind(publisher)
        .execute(&env.kernel.db)
        .await
        .expect("publisher");
    let user = env.login(publisher).await;
    let operator = env.principal(&format!("{suffix}-operator"), true).await;
    let operator = env.login(operator).await;

    let routes = admin_routes();
    assert!(
        routes.len() > 30,
        "the documents list the admin routes: {routes:?}"
    );
    let publisher_routes: BTreeSet<(String, String)> = PUBLISHER
        .iter()
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
    let stale: Vec<_> = publisher_routes.difference(&routes).collect();
    assert!(stale.is_empty(), "publisher routes no crate documents: {stale:?}");

    // Control: the harness lets an operator through, so the refusals below are the routes' own.
    let (status, body) = env.call(&operator, "get", "/api/v1/admin/usage").await;
    assert_eq!(status, StatusCode::OK, "operator control: {body}");

    let mut wrong = Vec::new();
    for (method, template) in &routes {
        if publisher_routes.contains(&(method.clone(), template.clone())) {
            // A publisher passes the publisher check on its own app (what follows may refuse
            // the empty request, never with 401 or 403) and is refused on another app.
            let (status, body) = env.call(&user, method, &concrete(template, &own)).await;
            let listed = method != "get" || status == StatusCode::OK;
            if !listed || matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                wrong.push(format!("{method} {template} as publisher: {status} {body}"));
            }
            // The `{}` body would fail validation (422) on a route that parsed it before
            // authorizing, so 403 here also proves the check comes first.
            let (status, body) = env.call(&user, method, &concrete(template, &other)).await;
            if status != StatusCode::FORBIDDEN || body["error"]["code"] != "forbidden" {
                wrong.push(format!("{method} {template} on another app: {status} {body}"));
            }
        } else {
            let (status, body) = env.call(&user, method, &concrete(template, &own)).await;
            let refused = status == StatusCode::FORBIDDEN
                && body["error"]["code"] == "forbidden"
                && body["error"]["fix"] == OPERATOR_FIX;
            if !refused {
                wrong.push(format!("{method} {template}: {status} {body}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "admin routes whose non-operator result is wrong:\n{}",
        wrong.join("\n")
    );
}

#[tokio::test]
async fn legacy_migration_2014_checksum_upgrades_cleanly_while_tampering_fails() {
    let db = database().await;

    // Decode exact historical SHA-384 checksum of migration 2014 before its comment edit.
    let hex_str =
        "6e6849a57b0e6445225082824b6afc71fa4b53bba9a2717870e8d98da24367c205e319e5397fc648690bb7183656b48e";
    let legacy_2014: Vec<u8> = (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).expect("hex byte"))
        .collect();
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 2014")
        .bind(legacy_2014.as_slice())
        .execute(&db)
        .await
        .expect("seed legacy checksum");

    let mut conn = db.acquire().await.expect("conn");
    kernel::reconcile_legacy_checksums(&mut conn, &kernel::MIGRATOR)
        .await
        .expect("reconcile legacy checksum");
    kernel::MIGRATOR
        .run(&mut *conn)
        .await
        .expect("migrator accepts reconciled 2014");

    let tampered = vec![0xAAu8; 48];
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 2014")
        .bind(tampered.as_slice())
        .execute(&mut *conn)
        .await
        .expect("seed tampered checksum");
    kernel::reconcile_legacy_checksums(&mut conn, &kernel::MIGRATOR)
        .await
        .expect("reconcile leaves tampered checksum alone");
    assert!(
        kernel::MIGRATOR.run(&mut *conn).await.is_err(),
        "tampered checksum must fail validation"
    );

    let valid = kernel::MIGRATOR
        .iter()
        .find(|m| m.version == 2014)
        .expect("2014")
        .checksum
        .as_ref()
        .to_vec();
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 2014")
        .bind(valid.as_slice())
        .execute(&mut *conn)
        .await
        .expect("restore checksum");
}
