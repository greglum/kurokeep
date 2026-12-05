//! Disable and re-enable a principal. A disabled principal cannot sign in, and its sessions,
//! preview access and API keys are refused until an operator enables it again. Disabling ends
//! its sessions in the same transaction; its keys stay unrevoked, so enabling restores them.
//! Paid operations it started stay as they are and can still be reconciled.

use axum::{Json, extract::State};
use kernel::{
    ApiError, ApiResult, Code, PathArgs,
    audit::{self, Event},
    context::{Operator, RequestCtx},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::AccessState;

#[utoipa::path(post, path = "/api/v1/admin/principals/{id}/disable", tag = "principals", params(("id" = String, Path)), responses((status = 200, description = "`{id, disabled_at, sessions_ended}`", body = serde_json::Value), (status = "4XX", description = "Refused: stable error code, with `field` and `fix` where known", body = kernel::openapi::ErrorBody), (status = "5XX", description = "Unavailable or internal error", body = kernel::openapi::ErrorBody)))]
pub(crate) async fn disable(
    State(st): State<AccessState>,
    ctx: RequestCtx,
    op: Operator,
    PathArgs(id): PathArgs<Uuid>,
) -> ApiResult<Json<Value>> {
    set_disabled(st, ctx, op, id, true).await
}

#[utoipa::path(post, path = "/api/v1/admin/principals/{id}/enable", tag = "principals", params(("id" = String, Path)), responses((status = 200, description = "`{id, disabled_at: null, sessions_ended: 0}`", body = serde_json::Value), (status = "4XX", description = "Refused: stable error code, with `field` and `fix` where known", body = kernel::openapi::ErrorBody), (status = "5XX", description = "Unavailable or internal error", body = kernel::openapi::ErrorBody)))]
pub(crate) async fn enable(
    State(st): State<AccessState>,
    ctx: RequestCtx,
    op: Operator,
    PathArgs(id): PathArgs<Uuid>,
) -> ApiResult<Json<Value>> {
    set_disabled(st, ctx, op, id, false).await
}

async fn set_disabled(
    st: AccessState,
    ctx: RequestCtx,
    Operator(actor): Operator,
    id: Uuid,
    disable: bool,
) -> ApiResult<Json<Value>> {
    let action = if disable {
        "principal.disable"
    } else {
        "principal.enable"
    };
    let target = id.to_string();
    let (db, actor_id, request_id, target_id) = (&st.kernel.db, actor.principal.id, ctx.id, target.as_str());
    let refuse = move |reason: &'static str| async move {
        let detail = json!({ "reason": reason });
        audit::refused(db, actor_id, request_id, action, ("principal", target_id), detail).await;
    };
    if disable && id == actor.principal.id {
        refuse("self").await;
        return Err(ApiError::with_message(
            Code::Conflict,
            "You cannot disable yourself. Ask another operator.",
        ));
    }
    let mut tx = st.kernel.db.begin().await?;
    // Lock every enabled operator row in primary-key order, as the operator flag update does, so
    // two operators disabling each other at once cannot both pass and leave no operator.
    let operators: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM principals WHERE is_operator AND disabled_at IS NULL ORDER BY id FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?;
    if !operators.contains(&actor.principal.id) {
        drop(tx);
        refuse("actor_not_operator").await;
        return Err(ctx.err(Code::Forbidden));
    }
    let sql = if disable {
        "UPDATE principals SET disabled_at = coalesce(disabled_at, now()) WHERE id = $1
         RETURNING to_jsonb(disabled_at)"
    } else {
        "UPDATE principals SET disabled_at = NULL WHERE id = $1 RETURNING to_jsonb(disabled_at)"
    };
    let disabled_at: Option<Option<Value>> =
        sqlx::query_scalar(sql).bind(id).fetch_optional(&mut *tx).await?;
    let Some(disabled_at) = disabled_at else {
        return Err(ctx.err(Code::NotFound));
    };
    let sessions_ended = if disable {
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE principal_id = $1 AND revoked_at IS NULL")
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected()
    } else {
        0
    };
    let detail = json!({ "sessions_ended": sessions_ended });
    let event = Event::success(actor.principal.id, ctx.id, action, ("principal", &target), detail);
    audit::record(&mut *tx, event).await?;
    tx.commit().await?;
    Ok(Json(json!({
        "id": id,
        "disabled_at": disabled_at,
        "sessions_ended": sessions_ended,
    })))
}
