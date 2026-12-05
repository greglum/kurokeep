//! Login, callback and logout on management (`/auth/*`) and app (`/_mw/auth/*`) origins.
//! Only origins with login enabled serve them (`OriginConfig::login_enabled`); others answer 404.
//! Preview origins have no login; preview sessions come from one-time preview tokens.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use kernel::{
    ApiError, ApiResult, Code, Params,
    audit::{self, Event, Outcome},
    config::OriginKind,
    context::{RequestCtx, SessionKind},
    sha256_hex,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    AccessState,
    oidc::pkce_challenge,
    principals::upsert_login,
    random_token,
    session::{
        LOGIN_COOKIE, SESSION_COOKIE, clear_session_cookie, host_cookie, insert_session, read_cookie,
        session_cookie,
    },
};

/// Ceiling on unexpired login flows per origin host, so anonymous sign-in starts have a fixed row
/// cost and a flood on one host cannot refuse sign-in on another (the management console).
/// Rows are small, and the per-client start limit (`limits.login_starts_burst`) means filling it
/// takes about a thousand addresses at once, not a few dozen.
const MAX_OPEN_FLOWS_PER_HOST: i64 = 10_000;

/// Anonymous callback refusals since start. They are logged, not audited: an audit row per
/// unauthenticated request would let anyone write to the audit table at will.
static ANON_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// The origin kind a path family belongs to: platform (`/_mw`) paths are app-origin routes.
fn expected_kind(uri: &Uri) -> OriginKind {
    if releases::is_platform(uri.path()) {
        OriginKind::App
    } else {
        OriginKind::Management
    }
}

/// The route's path family must match the origin kind, and the origin must have login enabled.
fn require_kind(ctx: &RequestCtx, uri: &Uri) -> ApiResult<()> {
    if ctx.origin.kind == expected_kind(uri) && ctx.origin.login_enabled() {
        Ok(())
    } else {
        Err(ctx.err(Code::NotFound))
    }
}

fn callback_url(ctx: &RequestCtx) -> String {
    let path = match ctx.origin.kind {
        OriginKind::App => "/_mw/auth/callback",
        _ => "/auth/callback",
    };
    format!("{}{path}", ctx.origin.public_url.trim_end_matches('/'))
}

/// A same-origin relative path: one leading `/`, no scheme or authority, no backslash or
/// control characters.
pub(crate) fn valid_return_to(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 2048
        && !path.contains('\\')
        && path.bytes().all(|b| (0x21..0x7f).contains(&b))
}

fn redirect(status: StatusCode, location: &str) -> ApiResult<Response> {
    let value = HeaderValue::from_str(location).map_err(|_| ApiError::internal("bad redirect"))?;
    Ok((
        status,
        [
            (header::LOCATION, value),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response())
}

#[derive(Deserialize)]
pub(crate) struct LoginQuery {
    return_to: Option<String>,
}

pub(crate) async fn login(
    State(st): State<AccessState>,
    ctx: RequestCtx,
    uri: Uri,
    Params(q): Params<LoginQuery>,
) -> ApiResult<Response> {
    require_kind(&ctx, &uri)?;
    st.limiter.check(&ctx)?;
    st.login_starts.check(&ctx)?;
    let return_to = q.return_to.unwrap_or_else(|| "/".into());
    if !valid_return_to(&return_to) {
        return Err(ApiError::validation(
            "return_to must be a relative path on this origin.",
        ));
    }
    let discovery = st.oidc.discovery().await?;
    let (state, nonce, verifier, binding) = (random_token(), random_token(), random_token(), random_token());
    let config = &st.kernel.config;
    let ttl = kernel::config::LOGIN_FLOW_TTL_SECS;
    let inserted = sqlx::query(
        "INSERT INTO login_flows (state_hash, binding_hash, nonce, pkce_verifier, return_to, host, kind, app_id, expires_at)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(secs => $9)
          WHERE (SELECT count(*) FROM login_flows WHERE host = $6 AND expires_at > now()) < $10",
    )
    .bind(sha256_hex(&state))
    .bind(sha256_hex(&binding))
    .bind(&nonce)
    .bind(&verifier)
    .bind(&return_to)
    .bind(&ctx.origin.host)
    .bind(SessionKind::from(ctx.origin.kind))
    .bind(ctx.app_id())
    .bind(ttl as f64)
    .bind(MAX_OPEN_FLOWS_PER_HOST)
    .execute(&st.kernel.db)
    .await?;
    if inserted.rows_affected() == 0 {
        tracing::warn!(host = %ctx.origin.host, "open login flow ceiling reached; refusing new sign-in starts");
        return Err(ApiError::with_message(
            Code::Overloaded,
            "Sign-in is busy. Try again shortly.",
        ));
    }
    let location = st.oidc.authorize_url(
        &discovery,
        &callback_url(&ctx),
        &state,
        &nonce,
        &pkce_challenge(&verifier),
    )?;
    let mut response = redirect(StatusCode::FOUND, &location)?;
    response.headers_mut().append(
        header::SET_COOKIE,
        host_cookie(config, config.cookie_name(LOGIN_COOKIE), &binding, ttl),
    );
    Ok(response)
}

#[derive(Deserialize)]
pub(crate) struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Flow {
    binding_hash: String,
    nonce: String,
    pkce_verifier: String,
    return_to: String,
    host: String,
    kind: SessionKind,
    app_id: Option<String>,
}

/// Every failed callback also clears the login binding cookie, so a stale flow cannot linger.
pub(crate) async fn callback(
    State(st): State<AccessState>,
    ctx: RequestCtx,
    uri: Uri,
    headers: HeaderMap,
    Params(q): Params<CallbackQuery>,
) -> Response {
    let config = st.kernel.config.clone();
    match callback_inner(st, ctx, uri, headers, q).await {
        Ok(r) => r,
        Err(e) => {
            let mut r = e.into_response();
            r.headers_mut().append(
                header::SET_COOKIE,
                host_cookie(&config, config.cookie_name(LOGIN_COOKIE), "", 0),
            );
            r
        }
    }
}

async fn callback_inner(
    st: AccessState,
    ctx: RequestCtx,
    uri: Uri,
    headers: HeaderMap,
    q: CallbackQuery,
) -> ApiResult<Response> {
    require_kind(&ctx, &uri)?;
    st.limiter.check(&ctx)?;
    let config = &st.kernel.config;
    let refuse = |reason: &'static str| {
        let total = ANON_REFUSALS.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(reason, host = %ctx.origin.host, request_id = %ctx.id, total, "sign-in callback refused");
        ApiError::with_message(Code::Unauthenticated, "Sign-in failed. Start again.")
    };
    let (Some(code), Some(state)) = (q.code, q.state) else {
        let reason = if q.error.is_some() {
            "issuer_error"
        } else {
            "missing_code"
        };
        return Err(refuse(reason));
    };
    let Some(binding) = read_cookie(&headers, config.cookie_name(LOGIN_COOKIE)) else {
        return Err(refuse("missing_binding"));
    };
    // Consume the flow first: whatever happens next, this state cannot be used again. Only the
    // browser holding the binding cookie can consume it, so a leaked state cannot burn it.
    let flow: Option<Flow> = sqlx::query_as(
        "DELETE FROM login_flows WHERE state_hash = $1 AND binding_hash = $2 AND host = $3 AND expires_at > now()
         RETURNING binding_hash, nonce, pkce_verifier, return_to, host, kind, app_id",
    )
    .bind(sha256_hex(&state))
    .bind(sha256_hex(&binding))
    .bind(&ctx.origin.host)
    .fetch_optional(&st.kernel.db)
    .await?;
    let Some(flow) = flow else {
        return Err(refuse("unknown_state"));
    };
    let bound = flow.binding_hash == sha256_hex(&binding)
        && flow.host == ctx.origin.host
        && flow.app_id.as_deref() == ctx.app_id()
        && flow.kind == SessionKind::from(ctx.origin.kind);
    if !bound {
        return Err(refuse("flow_mismatch"));
    }
    let claims = match st
        .oidc
        .exchange(&code, &flow.pkce_verifier, &callback_url(&ctx), &flow.nonce)
        .await
    {
        Ok(c) => c,
        Err(e) if e.code == Code::Unauthenticated => return Err(refuse("token_rejected")),
        Err(e) => return Err(e),
    };
    let display = claims.name.as_deref().or(claims.email.as_deref());
    let synced_groups = st.oidc.extract_groups(&claims);
    let mut tx = st.kernel.db.begin().await?;
    let kind = SessionKind::from(ctx.origin.kind);
    if let Some(app) = ctx.app_id() {
        // Check and share-lock the app before inserting a principal so a disabled app never
        // writes and rolls back a nonexistent principal UUID into the refusal audit log.
        let enabled: Option<bool> = sqlx::query_scalar("SELECT enabled FROM apps WHERE id = $1 FOR SHARE")
            .bind(app)
            .fetch_optional(&mut *tx)
            .await?;
        if enabled != Some(true) {
            let existing_principal: Option<uuid::Uuid> =
                sqlx::query_scalar("SELECT id FROM principals WHERE issuer = $1 AND subject = $2")
                    .bind(st.oidc.issuer())
                    .bind(&claims.sub)
                    .fetch_optional(&mut *tx)
                    .await?;
            drop(tx);
            let event = Event {
                actor: existing_principal,
                action: "auth.login",
                target_kind: "app",
                target_id: app,
                outcome: Outcome::Refused,
                request_id: Some(ctx.id),
                detail: json!({ "reason": "app_disabled" }),
            };
            if let Err(e) = audit::record(&st.kernel.db, event).await {
                tracing::warn!(error = %e, action = "auth.login", "audit write failed");
            }
            return Err(ctx.err(Code::Forbidden));
        }
    }
    let (principal, disabled) = upsert_login(&mut tx, config, st.oidc.issuer(), &claims.sub, display).await?;
    if disabled {
        // Roll back the login refresh: a disabled principal gets no session and no group sync.
        drop(tx);
        let event = Event {
            actor: Some(principal),
            action: "auth.login",
            target_kind: "origin",
            target_id: &ctx.origin.host,
            outcome: Outcome::Refused,
            request_id: Some(ctx.id),
            detail: json!({ "reason": "principal_disabled" }),
        };
        if let Err(e) = audit::record(&st.kernel.db, event).await {
            tracing::warn!(error = %e, action = "auth.login", "audit write failed");
        }
        return Err(ctx
            .err(Code::Forbidden)
            .fix("An operator disabled this account; ask an operator to enable it."));
    }
    if let Some(groups) = synced_groups {
        sync_oidc_groups(&mut tx, principal, ctx.id, &groups).await?;
    }
    // Signing in again on this host replaces the session the browser presented.
    if let Some(old) = read_cookie(&headers, config.cookie_name(SESSION_COOKIE)) {
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE token_hash = $1 AND host = $2 AND revoked_at IS NULL")
            .bind(sha256_hex(&old))
            .bind(&ctx.origin.host)
            .execute(&mut *tx)
            .await?;
    }
    let (token, _csrf) = insert_session(&mut tx, principal, kind, ctx.app_id(), &ctx.origin.host).await?;
    let event = Event::success(
        principal,
        ctx.id,
        "auth.login",
        ("origin", &ctx.origin.host),
        json!({ "kind": kind }),
    );
    audit::record(&mut *tx, event).await?;
    tx.commit().await?;
    let mut response = redirect(StatusCode::FOUND, &flow.return_to)?;
    let h = response.headers_mut();
    h.append(header::SET_COOKIE, session_cookie(config, &token));
    h.append(
        header::SET_COOKIE,
        host_cookie(config, config.cookie_name(LOGIN_COOKIE), "", 0),
    );
    Ok(response)
}

/// Reconcile a principal's `source = 'oidc'` group memberships against pre-created `groups`.
/// Manual memberships (`source = 'manual'`) are never removed or overwritten, unknown claim values
/// never create groups, and operator/publisher flags are never touched.
async fn sync_oidc_groups(
    tx: &mut sqlx::PgConnection,
    principal: uuid::Uuid,
    request_id: uuid::Uuid,
    claimed_ids: &[String],
) -> ApiResult<()> {
    let removed: Vec<String> = sqlx::query_scalar(
        "DELETE FROM group_members
          WHERE principal_id = $1
            AND source = 'oidc'
            AND NOT (group_id = ANY($2))
          RETURNING group_id",
    )
    .bind(principal)
    .bind(claimed_ids)
    .fetch_all(&mut *tx)
    .await?;
    let added: Vec<String> = sqlx::query_scalar(
        "INSERT INTO group_members (group_id, principal_id, source)
         SELECT g.id, $1, 'oidc'
           FROM groups g
          WHERE g.id = ANY($2)
         ON CONFLICT (group_id, principal_id) DO NOTHING
         RETURNING group_id",
    )
    .bind(principal)
    .bind(claimed_ids)
    .fetch_all(&mut *tx)
    .await?;
    if !removed.is_empty() || !added.is_empty() {
        let target = principal.to_string();
        audit::record(
            &mut *tx,
            Event::success(
                principal,
                request_id,
                "group_sync.oidc",
                ("principal", &target),
                json!({ "added": added, "removed": removed }),
            ),
        )
        .await?;
    }
    Ok(())
}

/// Revoke the current session, clear the cookie and answer `{redirect}`: the issuer's
/// RP-initiated logout URL when it offers one, else `/`. The caller navigates the browser there.
/// A `fetch` that followed a redirect would reach the issuer without its cookies and leave the
/// issuer session signed in. CSRF was already checked by the session layer.
pub(crate) async fn logout(
    State(st): State<AccessState>,
    ctx: RequestCtx,
    uri: Uri,
    session: axum::Extension<Option<kernel::context::Session>>,
) -> ApiResult<Response> {
    require_kind(&ctx, &uri)?;
    st.limiter.check(&ctx)?;
    let config = &st.kernel.config;
    if let Some(s) = &session.0 {
        let mut tx = st.kernel.db.begin().await?;
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
            .bind(s.id)
            .execute(&mut *tx)
            .await?;
        let session_id = s.id.to_string();
        let event = Event::success(
            s.principal.id,
            ctx.id,
            "auth.logout",
            ("session", &session_id),
            json!({}),
        );
        audit::record(&mut *tx, event).await?;
        tx.commit().await?;
    }
    let home = format!("{}/", ctx.origin.public_url.trim_end_matches('/'));
    let location = st.oidc.end_session_url(&home).await.unwrap_or_else(|| "/".into());
    let mut response = Json(json!({ "redirect": location })).into_response();
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.append(header::SET_COOKIE, clear_session_cookie(config));
    Ok(response)
}
