use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
    middleware::from_fn_with_state,
};
use kernel::{Kernel, config::Config, context::resolve_origin, sha256_hex};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions, types::Uuid};
use tower::ServiceExt;

use crate::model_fixture;

const DEFAULT_DB: &str = "postgres://postgres:dev@127.0.0.1:55432/mw_openai_gateway";
const CSRF: &str = "test-csrf-token";

pub(super) struct Harness {
    pub(super) db: PgPool,
    router: Router,
    pub(super) mgmt_host: String,
    app_a: String,
    pub(super) app_a_host: String,
    pub(super) app_b_host: String,
    pub(super) preview_host: String,
    pub(super) user_id: Uuid,
    pub(super) op_cookie: String,
    pub(super) model_id: String,
    pub(super) hidden_model_id: String,
}

pub(super) async fn setup() -> Harness {
    let url = std::env::var("MW_TEST_DATABASE_URL").unwrap_or_else(|_| DEFAULT_DB.into());
    kernel::test_db::create_database(&url, false).await;
    let db = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .expect("connect test db");
    kernel::MIGRATOR.run(&db).await.expect("migrations");

    let tag = &Uuid::new_v4().simple().to_string()[..10];
    let dir = std::env::temp_dir().join(format!("kg-openai-test-{tag}"));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let secret = dir.join("control-url");
    std::fs::write(&secret, &url).expect("write control secret");

    let mgmt_host = format!("console-{tag}.localhost");
    let app_a = format!("appa-{tag}");
    let app_b = format!("appb-{tag}");
    let app_a_host = format!("{app_a}.localhost");
    let app_b_host = format!("{app_b}.localhost");
    let preview_host = format!("preview-{tag}.localhost");

    let mut cfg: Config = serde_json::from_value(json!({
        "listen": "127.0.0.1:0",
        "database_url": format!("file:{}", secret.display()),
        "artifacts_dir": dir,
        "staging_dir": dir,
        "console_dir": dir,
        "connection_secrets_dir": dir,
        "dev_insecure_cookies": true,
        "dev_fixture_providers": true,
        "oidc": { "issuer": "http://localhost:9090", "client_id": "test" },
        "origins": [
            { "host": mgmt_host, "kind": "management", "public_url": format!("http://{mgmt_host}") },
            { "host": app_a_host, "kind": "app", "app": app_a, "public_url": format!("http://{app_a_host}") },
            { "host": app_b_host, "kind": "app", "app": app_b, "public_url": format!("http://{app_b_host}") },
            { "host": preview_host, "kind": "preview", "public_url": format!("http://{preview_host}") }
        ]
    }))
    .expect("test config");
    cfg.limits.min_free_disk_bytes = 1;
    cfg.validate().expect("valid config");

    let kernel = Kernel {
        config: Arc::new(cfg),
        db: db.clone(),
    };
    let access_routes = access::init(kernel.clone()).await.expect("access init");
    let (resource_routes, _res_handle) = resources::init(kernel.clone()).await.expect("resources init");
    let (releases_routes, _handle) = releases::init(kernel.clone()).await.expect("releases init");
    let router = Router::new()
        .merge(access_routes)
        .merge(resource_routes)
        .merge(releases_routes.bounded)
        .layer(from_fn_with_state(
            access::ApiKeyAuthState::new(kernel.clone()),
            access::api_key_layer,
        ))
        .layer(from_fn_with_state(kernel.clone(), access::session_layer))
        .layer(from_fn_with_state(kernel.clone(), resolve_origin))
        .with_state(kernel);

    let (fixture_addr, _rec) = model_fixture::spawn("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("spawn model fixture");

    let (op_id, user_id) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, is_op) in [(op_id, true), (user_id, false)] {
        sqlx::query("INSERT INTO principals (id, issuer, subject, is_operator) VALUES ($1, 'http://localhost:9090', $2, $3)")
            .bind(id)
            .bind(format!("sub-{id}"))
            .bind(is_op)
            .execute(&db)
            .await
            .expect("insert principal");
    }

    let op_tok = format!("sess-{tag}");
    sqlx::query("INSERT INTO sessions (id, token_hash, principal_id, kind, host, csrf_token, expires_at) VALUES ($1, $2, $3, 'management', $4, $5, now() + interval '1 hour')")
        .bind(Uuid::new_v4())
        .bind(sha256_hex(&op_tok))
        .bind(op_id)
        .bind(&mgmt_host)
        .bind(CSRF)
        .execute(&db)
        .await
        .expect("insert session");

    sqlx::query("INSERT INTO apps (id, display_name, enabled) VALUES ($1, $1, true), ($2, $2, true)")
        .bind(&app_a)
        .bind(&app_b)
        .execute(&db)
        .await
        .expect("apps");
    sqlx::query("INSERT INTO user_app_access (principal_id, app_id) VALUES ($1, $2)")
        .bind(user_id)
        .bind(&app_a)
        .execute(&db)
        .await
        .expect("user_app_access");

    let model_id = format!("gpt-fixture-{tag}");
    let hidden_model_id = format!("hidden-fixture-{tag}");
    let h = Harness {
        db,
        router,
        mgmt_host,
        app_a,
        app_a_host,
        app_b_host,
        preview_host,
        user_id,
        op_cookie: format!("mw_session={op_tok}"),
        model_id: model_id.clone(),
        hidden_model_id: hidden_model_id.clone(),
    };

    let model_cfg = json!({
        "provider": "http_fixture",
        "endpoint": format!("http://{fixture_addr}"),
        "generate": { "model": "fixture-gen" },
        "embed": { "model": "fixture-embed", "version": "1", "dimensions": 8 },
        "pricing": { "input_micros_per_mtok": 1_000_000, "output_micros_per_mtok": 2_000_000 }
    });
    for id in [&model_id, &hidden_model_id] {
        let (s, v) = h
            .admin(
                Method::POST,
                "/api/v1/admin/resources",
                json!({ "id": id, "kind": "model", "display_name": id, "config": model_cfg }),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "create resource {id}: {v}");
    }

    sqlx::query("INSERT INTO app_resource_grants (app_id, resource_id, operation) VALUES ($1,$2,'model.generate'),($1,$2,'model.embed'),($1,$3,'model.generate')")
        .bind(&h.app_a).bind(&model_id).bind(&hidden_model_id).execute(&h.db).await.expect("app grants");
    sqlx::query("INSERT INTO user_resource_grants (principal_id, resource_id, operation) VALUES ($1,$2,'model.generate'),($1,$2,'model.embed')")
        .bind(user_id).bind(&model_id).execute(&h.db).await.expect("user grants");

    let (bs, bv) = h
        .admin(
            Method::PUT,
            &format!("/api/v1/admin/budgets/{}", h.app_a),
            json!({ "token_limit": 100_000, "cost_limit_micros": 1_000_000, "max_concurrent": 4 }),
        )
        .await;
    assert_eq!(bs, StatusCode::OK, "budget: {bv}");
    h
}

impl Harness {
    pub(super) async fn send(&self, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let resp = self.router.clone().oneshot(req).await.expect("infallible");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 1 << 22).await.expect("body");
        (status, headers, bytes.to_vec())
    }

    pub(super) fn build_req(
        &self,
        method: Method,
        host: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: Option<Value>,
    ) -> Request<Body> {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, host)
            .extension(axum::extract::ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))));
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        }
        .expect("request")
    }

    pub(super) async fn admin(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let origin = format!("http://{}", self.mgmt_host);
        let headers = [
            ("cookie", self.op_cookie.as_str()),
            ("x-csrf-token", CSRF),
            ("origin", origin.as_str()),
        ];
        let (s, _, bytes) = self
            .send(self.build_req(
                method,
                &self.mgmt_host,
                path,
                &headers,
                (!body.is_null()).then_some(body),
            ))
            .await;
        (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    pub(super) async fn create_key(&self, name: &str, extra: Value) -> (String, String) {
        let mut payload = json!({ "name": name, "app_id": self.app_a, "principal_id": self.user_id });
        if let (Some(dst), Some(src)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        let (s, v) = self.admin(Method::POST, "/api/v1/admin/api-keys", payload).await;
        assert_eq!(s, StatusCode::CREATED, "create key {name}: {v}");
        let id = v["id"].as_str().expect("key id").to_owned();
        let token = v["token"].as_str().expect("plaintext token").to_owned();
        assert!(token.starts_with("kkp_") && token.contains('.'), "token: {token}");
        (id, token)
    }

    pub(super) async fn v1(
        &self,
        method: Method,
        host: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let auth = bearer.map(|t| format!("Bearer {t}"));
        let headers: Vec<(&str, &str)> = auth.iter().map(|a| ("authorization", a.as_str())).collect();
        self.send(self.build_req(method, host, path, &headers, body))
            .await
    }
}
