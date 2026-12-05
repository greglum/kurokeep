//! Virtual API key bearer verification, origin binding, and per-key RPM rate limiting for `/v1/*` and `/mcp`.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};
use kernel::{
    Kernel,
    api_key::{ApiKeyAuth, GatewaySurface, classify_path, gateway_error_response as gateway_err},
    audit::{self, Actor},
    authz::Operation,
    config::OriginKind,
    context::{Principal, RequestCtx},
    ratelimit::TokenBuckets,
    sha256_hex,
};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::session::constant_time_eq;

const MAX_KEY_BUCKETS: usize = 10_000;

/// Shared state for `/v1/*` and `/mcp` API key verification and per-key RPM limiting.
#[derive(Clone)]
pub struct ApiKeyAuthState {
    kernel: Kernel,
    buckets: Arc<TokenBuckets<Uuid>>,
    auth_fail_audit: Arc<TokenBuckets<Uuid>>,
}

impl ApiKeyAuthState {
    pub fn new(kernel: Kernel) -> Self {
        Self {
            kernel,
            buckets: Arc::new(TokenBuckets::new(MAX_KEY_BUCKETS, Duration::from_secs(60))),
            auth_fail_audit: Arc::new(TokenBuckets::new(MAX_KEY_BUCKETS, Duration::from_secs(60))),
        }
    }

    fn take_rpm(&self, key_id: Uuid, rpm: i32, now: Instant) -> Result<(), u64> {
        let cap = rpm.max(1).unsigned_abs();
        self.buckets.take(key_id, cap, cap, now)
    }

    fn allow_fail_audit(&self, key_id: Uuid, now: Instant) -> bool {
        self.auth_fail_audit.take(key_id, 5, 5, now).is_ok()
    }

    async fn record_auth_failure(&self, row: &KeyRow, prefix: &str, request_id: Uuid, reason: &str) {
        if !self.allow_fail_audit(row.id, Instant::now()) {
            tracing::warn!(
                key_prefix = prefix,
                reason,
                "throttled api_key.auth failure audit write"
            );
            return;
        }
        audit::refused_by(
            &self.kernel.db,
            Actor::Principal {
                id: row.principal_id,
                request: request_id,
            },
            "api_key.auth",
            ("api_key", prefix),
            json!({ "reason": reason }),
        )
        .await;
    }
}

#[derive(sqlx::FromRow)]
struct KeyRow {
    id: Uuid,
    secret_hash: String,
    app_id: String,
    app_enabled: bool,
    scopes: Vec<String>,
    rpm_limit: Option<i32>,
    tpm_limit: Option<i32>,
    monthly_budget_micros: Option<i64>,
    expires_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    last_used_stale: bool,
    principal_id: Uuid,
    issuer: String,
    subject: String,
    display_name: Option<String>,
    is_operator: bool,
    principal_disabled: bool,
}

fn parse_raw_token(token: &str) -> Option<(&str, &str)> {
    let (prefix, secret) = token.split_once('.')?;
    let suffix = prefix
        .strip_prefix("kkp_")
        .or_else(|| prefix.strip_prefix("kgk_"))?;
    let prefix_ok = suffix.len() == 8
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let secret_ok = (16..=128).contains(&secret.len()) && secret.is_ascii();
    (prefix_ok && secret_ok).then_some((token, prefix))
}

fn parse_bearer_token(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    parse_raw_token(trimmed[7..].trim())
}

fn extract_gateway_token(headers: &HeaderMap, surface: GatewaySurface) -> Result<(&str, &str), &'static str> {
    let mut bearer: Option<(&str, &str)> = None;
    for val in headers.get_all(header::AUTHORIZATION) {
        let raw = val.to_str().map_err(|_| "Invalid or missing API key.")?;
        let parsed = parse_bearer_token(raw).ok_or("Invalid or missing API key.")?;
        if let Some(prev) = bearer {
            if !constant_time_eq(prev.0.as_bytes(), parsed.0.as_bytes()) {
                return Err("Conflicting API key headers.");
            }
        } else {
            bearer = Some(parsed);
        }
    }

    let mut x_api_key: Option<(&str, &str)> = None;
    if surface == GatewaySurface::Anthropic {
        for val in headers.get_all("x-api-key") {
            let raw = val.to_str().map_err(|_| "Invalid API key.")?;
            let parsed = parse_raw_token(raw.trim()).ok_or("Invalid API key.")?;
            if let Some(prev) = x_api_key {
                if !constant_time_eq(prev.0.as_bytes(), parsed.0.as_bytes()) {
                    return Err("Conflicting API key headers.");
                }
            } else {
                x_api_key = Some(parsed);
            }
        }
    }

    match (bearer, x_api_key) {
        (Some(b), Some(x)) => {
            if !constant_time_eq(b.0.as_bytes(), x.0.as_bytes()) {
                return Err("Conflicting API key headers.");
            }
            Ok(b)
        }
        (Some(b), None) => Ok(b),
        (None, Some(x)) => Ok(x),
        (None, None) => Err("Invalid or missing API key."),
    }
}

/// Authenticate `Authorization: Bearer kkp_...` (or legacy `kgk_...`) on `/v1/*` and `/mcp`
/// requests, plus `x-api-key` on Anthropic `/v1/messages`, enforcing origin binding and RPM caps.
pub async fn api_key_layer(State(state): State<ApiKeyAuthState>, mut req: Request, next: Next) -> Response {
    let Some(surface) = classify_path(req.uri().path()) else {
        return next.run(req).await;
    };
    let Some(ctx) = req.extensions().get::<RequestCtx>().cloned() else {
        return gateway_err(
            surface,
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "internal",
            "Missing request context.",
        );
    };
    if ctx.origin.kind == OriginKind::Preview {
        return gateway_err(
            surface,
            StatusCode::NOT_FOUND,
            "invalid_request_error",
            "not_found",
            "Not found.",
        );
    }
    let (token, prefix) = match extract_gateway_token(req.headers(), surface) {
        Ok(pair) => pair,
        Err(msg) => {
            return gateway_err(
                surface,
                StatusCode::UNAUTHORIZED,
                "authentication_error",
                "invalid_api_key",
                msg,
            );
        }
    };

    let row: Option<KeyRow> = match sqlx::query_as(
        "SELECT k.id, k.secret_hash, k.app_id, a.enabled AS app_enabled,
                k.scopes, k.rpm_limit, k.tpm_limit, k.monthly_budget_micros, k.expires_at, k.revoked_at,
                (k.last_used_at IS NULL OR k.last_used_at < now() - interval '60 seconds') AS last_used_stale,
                p.id AS principal_id, p.issuer, p.subject, p.display_name, p.is_operator,
                p.disabled_at IS NOT NULL AS principal_disabled
           FROM api_keys k
           JOIN principals p ON p.id = k.principal_id
           JOIN apps a ON a.id = k.app_id
          WHERE k.key_prefix = $1",
    )
    .bind(prefix)
    .fetch_optional(&state.kernel.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "api_key lookup failed");
            return gateway_err(
                surface,
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                "unavailable",
                "Service unavailable.",
            );
        }
    };

    let Some(row) = row else {
        return gateway_err(
            surface,
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "invalid_api_key",
            "Invalid API key.",
        );
    };

    let candidate_hash = sha256_hex(token);
    if !constant_time_eq(candidate_hash.as_bytes(), row.secret_hash.as_bytes()) {
        state
            .record_auth_failure(&row, prefix, ctx.id, "bad_secret")
            .await;
        return gateway_err(
            surface,
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "invalid_api_key",
            "Invalid API key.",
        );
    }

    if row.revoked_at.is_some() {
        state.record_auth_failure(&row, prefix, ctx.id, "revoked").await;
        return gateway_err(
            surface,
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "api_key_revoked",
            "This API key has been revoked.",
        );
    }

    if row.expires_at.is_some_and(|exp| exp <= OffsetDateTime::now_utc()) {
        state.record_auth_failure(&row, prefix, ctx.id, "expired").await;
        return gateway_err(
            surface,
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "api_key_expired",
            "This API key has expired.",
        );
    }

    if row.principal_disabled {
        state
            .record_auth_failure(&row, prefix, ctx.id, "principal_disabled")
            .await;
        return gateway_err(
            surface,
            StatusCode::FORBIDDEN,
            "permission_error",
            "principal_disabled",
            "The person this API key belongs to is disabled.",
        );
    }

    if !row.app_enabled {
        state
            .record_auth_failure(&row, prefix, ctx.id, "app_disabled")
            .await;
        return gateway_err(
            surface,
            StatusCode::FORBIDDEN,
            "permission_error",
            "app_disabled",
            "The application bound to this API key is disabled.",
        );
    }

    if ctx.origin.kind == OriginKind::App && ctx.app_id() != Some(row.app_id.as_str()) {
        state
            .record_auth_failure(&row, prefix, ctx.id, "origin_mismatch")
            .await;
        return gateway_err(
            surface,
            StatusCode::FORBIDDEN,
            "permission_error",
            "origin_mismatch",
            "This API key cannot be used on this application origin.",
        );
    }

    if let Some(rpm) = row.rpm_limit
        && let Err(retry_after) = state.take_rpm(row.id, rpm, Instant::now())
    {
        let mut resp = gateway_err(
            surface,
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_error",
            "rate_limit_exceeded",
            "Rate limit exceeded for this API key.",
        );
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }

    if row.last_used_stale
        && let Err(e) = sqlx::query("UPDATE api_keys SET last_used_at = now() WHERE id = $1")
            .bind(row.id)
            .execute(&state.kernel.db)
            .await
    {
        tracing::warn!(error = %e, "api_key last_used_at update failed");
    }

    let scopes = row
        .scopes
        .iter()
        .filter_map(|s| Operation::parse(s))
        .collect::<Vec<_>>();
    let auth = ApiKeyAuth {
        id: row.id,
        principal: Principal {
            id: row.principal_id,
            issuer: row.issuer,
            subject: row.subject,
            display_name: row.display_name,
            is_operator: row.is_operator,
        },
        app_id: row.app_id,
        scopes,
        tpm_limit: row.tpm_limit,
        monthly_budget_micros: row.monthly_budget_micros,
    };
    req.extensions_mut().insert(Some(auth));
    next.run(req).await
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn fail_audit_bucket_throttles_burst_and_refills_slowly() {
        let buckets = TokenBuckets::new(16, Duration::from_secs(60));
        let key_id = Uuid::new_v4();
        let t0 = Instant::now();
        for _ in 0..5 {
            assert!(buckets.take(key_id, 5, 5, t0).is_ok());
        }
        assert!(buckets.take(key_id, 5, 5, t0).is_err());
        assert!(buckets.take(key_id, 5, 5, t0 + Duration::from_secs(13)).is_ok());
    }

    #[test]
    fn extract_gateway_token_enforces_anthropic_x_api_key_and_conflict_rules() {
        let tok1 = "kkp_abcdefgh.secret_token_1234567890";
        let tok2 = "kkp_ijklmnop.other_secret_token_9876";

        let mut h = HeaderMap::new();
        h.insert("x-api-key", HeaderValue::from_static(tok1));
        assert_eq!(
            extract_gateway_token(&h, GatewaySurface::Anthropic),
            Ok((tok1, "kkp_abcdefgh"))
        );
        assert!(extract_gateway_token(&h, GatewaySurface::OpenAi).is_err());
        assert!(extract_gateway_token(&h, GatewaySurface::Mcp).is_err());

        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok1}")).expect("hv"),
        );
        assert_eq!(
            extract_gateway_token(&h, GatewaySurface::Anthropic),
            Ok((tok1, "kkp_abcdefgh"))
        );

        let mut conflict = HeaderMap::new();
        conflict.insert("x-api-key", HeaderValue::from_static(tok1));
        conflict.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok2}")).expect("hv"),
        );
        assert_eq!(
            extract_gateway_token(&conflict, GatewaySurface::Anthropic),
            Err("Conflicting API key headers.")
        );

        let mut dup_x = HeaderMap::new();
        dup_x.append("x-api-key", HeaderValue::from_static(tok1));
        dup_x.append("x-api-key", HeaderValue::from_static(tok2));
        assert_eq!(
            extract_gateway_token(&dup_x, GatewaySurface::Anthropic),
            Err("Conflicting API key headers.")
        );
        assert_eq!(
            kernel::api_key::classify_path("/v1/messages/count_tokens"),
            Some(GatewaySurface::Anthropic)
        );
    }
}
