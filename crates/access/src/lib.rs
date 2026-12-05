//! Identity and administration: OIDC login, host-bound sessions, CSRF, operator and publisher
//! roles, the app and grant registry, and audit reads. See docs/ARCHITECTURE.md.

mod admin_apps;
mod admin_audit;
mod admin_grants;
mod admin_groups;
mod api_key_auth;
mod api_keys;
mod grant_spec;
mod login;
mod oidc;
pub mod openapi;
mod principal_disable;
mod principals;
mod ratelimit;
mod session;

use std::sync::Arc;

use axum::{
    Router,
    routing::{delete, get, patch, post},
};
use kernel::Kernel;

pub use admin_apps::ensure_app;
pub use api_key_auth::{ApiKeyAuthState, api_key_layer};
pub use principals::bootstrap_operator;
pub use session::session_layer;

/// State for this crate's handlers.
#[derive(Clone)]
pub(crate) struct AccessState {
    pub kernel: Kernel,
    pub oidc: Arc<oidc::Oidc>,
    pub limiter: Arc<ratelimit::RateLimiter>,
    /// Sign-in starts per client (`limits.login_starts_burst`): with the defaults one client (an
    /// IPv4 address or an IPv6 /64) holds at most about 10 open flows, so filling the host ceiling
    /// of 10,000 takes about a thousand clients at once.
    pub login_starts: Arc<ratelimit::RateLimiter>,
}

/// Build the access routes. Resolves the OIDC client secret now so a missing secret stops
/// startup; the issuer itself is discovered lazily, so a briefly unavailable issuer does not.
pub async fn init(kernel: Kernel) -> Result<Router<Kernel>, String> {
    let oidc = oidc::Oidc::new(&kernel.config).await?;
    principals::apply_bootstrap(&kernel)
        .await
        .map_err(|e| format!("cannot apply bootstrap operators: {e}"))?;
    let limits = &kernel.config.limits;
    let login_starts = ratelimit::RateLimiter::new(
        limits.login_starts_burst,
        1,
        std::time::Duration::from_secs(kernel::config::LOGIN_START_REFILL_SECS),
    );
    let state = AccessState {
        kernel,
        oidc: Arc::new(oidc),
        limiter: Arc::default(),
        login_starts: Arc::new(login_starts),
    };
    Ok(Router::new()
        .route("/auth/login", get(login::login))
        .route("/auth/callback", get(login::callback))
        .route("/auth/logout", post(login::logout))
        .route("/_mw/auth/login", get(login::login))
        .route("/_mw/auth/callback", get(login::callback))
        .route("/_mw/auth/logout", post(login::logout))
        .route("/api/v1/me", get(principals::me))
        .route("/api/v1/admin/principals", get(principals::list))
        .route("/api/v1/admin/principals/{id}", patch(principals::update))
        .route(
            "/api/v1/admin/principals/{id}/disable",
            post(principal_disable::disable),
        )
        .route(
            "/api/v1/admin/principals/{id}/enable",
            post(principal_disable::enable),
        )
        .route(
            "/api/v1/admin/api-keys",
            get(api_keys::list).post(api_keys::create),
        )
        .route("/api/v1/admin/api-keys/{id}/revoke", post(api_keys::revoke))
        .route(
            "/api/v1/admin/apps",
            get(admin_apps::list).post(admin_apps::create),
        )
        .route("/api/v1/admin/apps/{app}", patch(admin_apps::update))
        .route(
            "/api/v1/admin/groups",
            get(admin_groups::list).post(admin_groups::create),
        )
        .route(
            "/api/v1/admin/groups/{id}",
            patch(admin_groups::update).delete(admin_groups::remove),
        )
        .route(
            "/api/v1/admin/groups/{id}/members",
            get(admin_groups::list_members).post(admin_groups::add_member),
        )
        .route(
            "/api/v1/admin/groups/{id}/members/{principal_id}",
            delete(admin_groups::remove_member),
        )
        .route(
            "/api/v1/admin/grants",
            get(admin_grants::list)
                .post(admin_grants::create)
                .delete(admin_grants::remove),
        )
        .route("/api/v1/admin/audit", get(admin_audit::list))
        .route("/api/v1/admin/audit/export", post(admin_audit::export))
        .with_state(state))
}

/// Delete expired sessions and login flows, and audit events older than `retention_days`, in
/// bounded batches.
pub async fn prune(kernel: &Kernel) {
    let l = &kernel.config.limits;
    let batch = i64::from(l.retention_batch);
    let days = i32::try_from(l.retention_days).unwrap_or(i32::MAX);
    // `ctid = ANY(ARRAY(...))` runs the bounded select once and deletes only its rows (a TID
    // scan), where `id IN (subquery)` can hash-join a scan of the whole table per batch. Expired
    // and revoked sessions are separate statements so each uses its own index.
    let statements = [
        (
            "sessions",
            "DELETE FROM sessions WHERE ctid = ANY(ARRAY(SELECT ctid FROM sessions
               WHERE expires_at < now() LIMIT $1))",
        ),
        (
            "sessions",
            "DELETE FROM sessions WHERE ctid = ANY(ARRAY(SELECT ctid FROM sessions
               WHERE revoked_at < now() - interval '1 day' LIMIT $1))",
        ),
        (
            "login_flows",
            "DELETE FROM login_flows WHERE ctid = ANY(ARRAY(SELECT ctid FROM login_flows
               WHERE expires_at < now() LIMIT $1))",
        ),
        (
            "audit_events",
            "DELETE FROM audit_events WHERE ctid = ANY(ARRAY(SELECT ctid FROM audit_events
               WHERE at < now() - make_interval(days => $2) LIMIT $1))",
        ),
    ];
    // Batches repeat until one comes back short, so the backlog drains however fast rows arrive;
    // each statement stops after this long so one hourly run has a finite cost.
    const PRUNE_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);
    for (table, sql) in statements {
        let deadline = std::time::Instant::now() + PRUNE_BUDGET;
        loop {
            let q = sqlx::query(sql).bind(batch);
            let q = if table == "audit_events" { q.bind(days) } else { q };
            match q.execute(&kernel.db).await {
                Ok(r) if (r.rows_affected() as i64) < batch => break,
                Ok(_) if std::time::Instant::now() >= deadline => {
                    tracing::warn!(
                        table,
                        "access prune hit its time budget; the rest waits for the next run"
                    );
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, table, "access prune failed");
                    break;
                }
            }
        }
    }
}

/// 256 random bits, URL-safe base64 without padding.
pub(crate) fn random_token() -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}
