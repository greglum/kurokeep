//! Principals: login upsert, bootstrap operators, `/me`, and the operator-managed list.

use axum::{Json, extract::State, http::header};
use kernel::{
    ApiError, ApiResult, Body, Code, Config, Kernel, Params, PathArgs,
    audit::{self, Event, Outcome},
    context::{ManagementSession, Operator, RequestCtx},
    page_limit,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::AccessState;

fn is_bootstrap(config: &Config, issuer: &str, subject: &str) -> bool {
    config
        .bootstrap_operators
        .iter()
        .any(|p| p.issuer.trim_end_matches('/') == issuer && p.subject == subject)
}

/// Insert or refresh the principal for `(issuer, subject)` on login. A configured bootstrap
/// operator is created as an operator on first login; later logins leave the flag alone. An
/// operator's demotion holds only for principals not in `bootstrap_operators`: every start runs
/// `apply_bootstrap`, which promotes the listed principals again. Returns the id and whether an
/// operator has disabled the principal; the caller refuses sign-in for a disabled one. The upsert
/// locks the row, so a concurrent disable either sees this login's session or this login sees it.
pub(crate) async fn upsert_login(
    conn: &mut PgConnection,
    config: &Config,
    issuer: &str,
    subject: &str,
    display_name: Option<&str>,
) -> ApiResult<(Uuid, bool)> {
    let display = display_name.map(|d| d.chars().take(200).collect::<String>());
    let bootstrap = is_bootstrap(config, issuer, subject);
    let (id, inserted, disabled): (Uuid, bool, bool) = sqlx::query_as(
        "INSERT INTO principals (id, issuer, subject, display_name, is_operator, last_login_at)
         VALUES ($1, $2, $3, $4, $5, now())
         ON CONFLICT (issuer, subject) DO UPDATE
            SET display_name = EXCLUDED.display_name,
                last_login_at = now()
         RETURNING id, (xmax = 0), disabled_at IS NOT NULL",
    )
    .bind(Uuid::now_v7())
    .bind(issuer)
    .bind(subject)
    .bind(display)
    .bind(bootstrap)
    .fetch_one(&mut *conn)
    .await?;
    if bootstrap && inserted {
        audit::record(&mut *conn, bootstrap_event(&id.to_string(), "config")).await?;
    }
    Ok((id, disabled))
}

/// At startup, mark existing principals listed in `bootstrap_operators` as operators.
pub(crate) async fn apply_bootstrap(kernel: &Kernel) -> Result<(), sqlx::Error> {
    for p in &kernel.config.bootstrap_operators {
        let issuer = p.issuer.trim_end_matches('/');
        let mut tx = kernel.db.begin().await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "UPDATE principals SET is_operator = true
              WHERE issuer = $1 AND subject = $2 AND NOT is_operator RETURNING id",
        )
        .bind(issuer)
        .bind(&p.subject)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(id) = id {
            audit::record(&mut *tx, bootstrap_event(&id.to_string(), "config")).await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

fn bootstrap_event<'a>(target: &'a str, source: &str) -> Event<'a> {
    Event {
        actor: None,
        action: "principal.bootstrap_operator",
        target_kind: "principal",
        target_id: target,
        outcome: Outcome::Success,
        request_id: None,
        detail: json!({ "source": source }),
    }
}

/// CLI `bootstrap-operator`: create the principal if needed and make it an operator.
pub async fn bootstrap_operator(kernel: &Kernel, issuer: &str, subject: &str) -> Result<Uuid, String> {
    let issuer = issuer.trim_end_matches('/');
    if issuer.is_empty() || subject.is_empty() {
        return Err("issuer and subject are required".into());
    }
    let run = async {
        let mut tx = kernel.db.begin().await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO principals (id, issuer, subject, is_operator) VALUES ($1, $2, $3, true)
             ON CONFLICT (issuer, subject) DO UPDATE SET is_operator = true RETURNING id",
        )
        .bind(Uuid::now_v7())
        .bind(issuer)
        .bind(subject)
        .fetch_one(&mut *tx)
        .await?;
        audit::record(&mut *tx, bootstrap_event(&id.to_string(), "cli")).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(id)
    };
    run.await.map_err(|e| format!("cannot bootstrap operator: {e}"))
}

#[utoipa::path(get, path = "/api/v1/me", tag = "session", responses((status = 200, description = "Principal, operator flag, publisher apps and CSRF token", body = serde_json::Value), (status = "4XX", description = "Refused: stable error code, with `field` and `fix` where known", body = kernel::openapi::ErrorBody), (status = "5XX", description = "Unavailable or internal error", body = kernel::openapi::ErrorBody)))]
pub(crate) async fn me(
    State(st): State<AccessState>,
    ManagementSession(s): ManagementSession,
) -> ApiResult<([(header::HeaderName, &'static str); 1], Json<Value>)> {
    let apps: Vec<String> =
        sqlx::query_scalar("SELECT app_id FROM app_publishers WHERE principal_id = $1 ORDER BY app_id")
            .bind(s.principal.id)
            .fetch_all(&st.kernel.db)
            .await?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "principal": s.principal,
            "is_operator": s.principal.is_operator,
            "publisher_apps": apps,
            "csrf_token": s.csrf_token,
        })),
    ))
}

#[derive(Deserialize)]
pub(crate) struct ListQuery {
    limit: Option<i64>,
    cursor: Option<Uuid>,
}

#[utoipa::path(get, path = "/api/v1/admin/principals", tag = "principals", responses((status = 200, description = "Paged principals", body = serde_json::Value), (status = "4XX", description = "Refused: stable error code, with `field` and `fix` where known", body = kernel::openapi::ErrorBody), (status = "5XX", description = "Unavailable or internal error", body = kernel::openapi::ErrorBody)))]
pub(crate) async fn list(
    State(st): State<AccessState>,
    _op: Operator,
    Params(q): Params<ListQuery>,
) -> ApiResult<Json<Value>> {
    let limit = page_limit(q.limit);
    let rows: Vec<(Uuid, Value)> = sqlx::query_as(
        "SELECT id, jsonb_build_object('id', id, 'issuer', issuer, 'subject', subject,
                'display_name', display_name, 'is_operator', is_operator, 'last_login_at', last_login_at,
                'disabled_at', disabled_at)
           FROM principals WHERE ($1::uuid IS NULL OR id > $1) ORDER BY id LIMIT $2",
    )
    .bind(q.cursor)
    .bind(limit)
    .fetch_all(&st.kernel.db)
    .await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|r| r.0))
        .flatten();
    let items: Vec<Value> = rows.into_iter().map(|r| r.1).collect();
    Ok(Json(json!({ "items": items, "next_cursor": next })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrincipalPatch {
    is_operator: bool,
}

/// Change the operator flag. Removing the last operator is refused.
#[utoipa::path(patch, path = "/api/v1/admin/principals/{id}", tag = "principals", params(("id" = String, Path)), request_body = serde_json::Value, responses((status = 200, description = "The updated principal", body = serde_json::Value), (status = "4XX", description = "Refused: stable error code, with `field` and `fix` where known", body = kernel::openapi::ErrorBody), (status = "5XX", description = "Unavailable or internal error", body = kernel::openapi::ErrorBody)))]
pub(crate) async fn update(
    State(st): State<AccessState>,
    ctx: RequestCtx,
    Operator(actor): Operator,
    PathArgs(id): PathArgs<Uuid>,
    Body(patch): Body<PrincipalPatch>,
) -> ApiResult<Json<Value>> {
    let mut tx = st.kernel.db.begin().await?;
    // Lock every enabled operator row in primary-key order so concurrent updates cannot deadlock
    // or pass the last-operator check together. A disabled operator cannot act, so it does not
    // count toward the last operator.
    let operators: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM principals WHERE is_operator AND disabled_at IS NULL ORDER BY id FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?;
    let target = id.to_string();
    let action = "principal.update";
    if !operators.contains(&actor.principal.id) {
        drop(tx);
        let detail = json!({ "is_operator": patch.is_operator, "reason": "actor_not_operator" });
        audit::refused(
            &st.kernel.db,
            actor.principal.id,
            ctx.id,
            action,
            ("principal", &target),
            detail,
        )
        .await;
        return Err(ctx.err(Code::Forbidden));
    }
    if !patch.is_operator && operators == [id] {
        drop(tx);
        let detail = json!({ "is_operator": false, "reason": "last_operator" });
        audit::refused(
            &st.kernel.db,
            actor.principal.id,
            ctx.id,
            action,
            ("principal", &target),
            detail,
        )
        .await;
        return Err(ApiError::with_message(
            Code::Conflict,
            "At least one operator must remain.",
        ));
    }
    let updated = sqlx::query("UPDATE principals SET is_operator = $2 WHERE id = $1")
        .bind(id)
        .bind(patch.is_operator)
        .execute(&mut *tx)
        .await?;
    if updated.rows_affected() == 0 {
        return Err(ctx.err(Code::NotFound));
    }
    let detail = json!({ "is_operator": patch.is_operator });
    let event = Event::success(actor.principal.id, ctx.id, action, ("principal", &target), detail);
    audit::record(&mut *tx, event).await?;
    tx.commit().await?;
    Ok(Json(json!({ "id": id, "is_operator": patch.is_operator })))
}
