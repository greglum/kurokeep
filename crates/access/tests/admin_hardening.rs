//! Regression tests for Wave 30 access hardening against real PostgreSQL:
//! 1. `/api/v1/me` emits `cache-control: no-store`, and first-login bootstrap writes an audit row.
//! 2. `admin_groups` keyset pagination (`list` and `list_members`), idempotent `add_member`, and
//!    lock-ordered group deletion with `group_app_access`.
//! 3. `admin_apps` rejects NUL/oversized cursors and invalid app IDs with bounded `"invalid"`
//!    audit refusals, and concurrent `ensure_app` calls succeed without conflict.
//! 4. Disabling a principal ends its sessions and refuses sign-in, both audited; enabling it lets
//!    it sign in again. API key refusal is checked in server/tests/openai_gateway.rs.

mod support;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Map, Value, json};
use support::env;
use tokio::sync::Barrier;
use tower::ServiceExt;
use uuid::Uuid;

async fn principal_id(e: &support::Env, cookie: &str) -> Uuid {
    e.get(&e.mgmt, "/api/v1/me", cookie).await.body["principal"]["id"]
        .as_str()
        .expect("principal id")
        .parse()
        .expect("uuid")
}

#[tokio::test]
async fn me_sets_cache_control_no_store_and_first_login_bootstrap_writes_audit() {
    let e = env().await;
    let op = e.login(&e.mgmt, "operator-1").await;
    let op_id = principal_id(&e, &op.cookie).await;

    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/me")
        .header(header::HOST, &e.mgmt)
        .header(header::COOKIE, &op.cookie)
        .body(Body::empty())
        .expect("request");
    let res = e.router.clone().oneshot(req).await.expect("response");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let details: Vec<Value> = sqlx::query_scalar(
        "SELECT detail FROM audit_events
          WHERE action = 'principal.bootstrap_operator'
            AND target_kind = 'principal'
            AND target_id = $1
            AND outcome = 'success'",
    )
    .bind(op_id.to_string())
    .fetch_all(&e.kernel.db)
    .await
    .expect("bootstrap audit");
    assert_eq!(details, vec![json!({ "source": "config" })]);

    // A second login updates last_login_at without writing a duplicate bootstrap audit row.
    let _op2 = e.login(&e.mgmt, "operator-1").await;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE action = 'principal.bootstrap_operator'
            AND target_kind = 'principal'
            AND target_id = $1",
    )
    .bind(op_id.to_string())
    .fetch_one(&e.kernel.db)
    .await
    .expect("bootstrap count");
    assert_eq!(count, 1);

    let user = e.login(&e.mgmt, "user-1").await;
    let user_id = principal_id(&e, &user.cookie).await;
    let user_boot: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE action = 'principal.bootstrap_operator'
            AND target_kind = 'principal'
            AND target_id = $1",
    )
    .bind(user_id.to_string())
    .fetch_one(&e.kernel.db)
    .await
    .expect("non-bootstrap count");
    assert_eq!(user_boot, 0);
}

#[tokio::test]
async fn groups_pagination_members_idempotent_add_and_delete_lock_order() {
    let e = env().await;
    let op = e.login(&e.mgmt, "operator-1").await;
    let u1 = principal_id(&e, &e.login(&e.mgmt, "user-1").await.cookie).await;
    let u2 = principal_id(&e, &e.login(&e.mgmt, "user-2").await.cookie).await;
    let (min_uid, max_uid) = if u1 < u2 { (u1, u2) } else { (u2, u1) };

    let g1 = format!("ga-{}", e.suffix);
    let g2 = format!("gb-{}", e.suffix);
    for (id, name) in [(&g1, "Group A"), (&g2, "Group B")] {
        let r = e
            .mutate(
                Method::POST,
                &e.mgmt,
                "/api/v1/admin/groups",
                &op,
                json!({ "id": id, "display_name": name }),
            )
            .await;
        assert_eq!(r.status, 201, "create {id}: {:?}", r.body);
    }

    let long_cursor = "a".repeat(65);
    for bad in ["%00", "has%20space", long_cursor.as_str()] {
        let r = e
            .get(&e.mgmt, &format!("/api/v1/admin/groups?cursor={bad}"), &op.cookie)
            .await;
        assert_eq!((r.status, r.code()), (422, "validation_failed"), "cursor={bad}");
    }

    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            Some(c) => format!("/api/v1/admin/groups?limit=1&cursor={c}"),
            None => "/api/v1/admin/groups?limit=1".to_owned(),
        };
        let r = e.get(&e.mgmt, &path, &op.cookie).await;
        assert_eq!(r.status, 200, "list groups {path}: {:?}", r.body);
        let items = r.body["items"].as_array().expect("items");
        assert!(items.len() <= 1, "limit=1 page: {:?}", r.body);
        if let Some(item) = items.first() {
            let id = item["id"].as_str().expect("group id").to_owned();
            if let Some(prev) = seen.last() {
                assert!(prev < &id, "expected strict ascending order: {seen:?} -> {id}");
            }
            seen.push(id.clone());
            match r.body["next_cursor"].as_str() {
                Some(next) => {
                    assert_eq!(next, id);
                    cursor = Some(next.to_owned());
                }
                None => break,
            }
        } else {
            assert!(r.body["next_cursor"].is_null());
            break;
        }
    }
    assert!(seen.contains(&g1) && seen.contains(&g2), "seen={seen:?}");

    for uid in [u1, u2] {
        let add = e
            .mutate(
                Method::POST,
                &e.mgmt,
                &format!("/api/v1/admin/groups/{g1}/members"),
                &op,
                json!({ "principal_id": uid }),
            )
            .await;
        assert_eq!(add.status, 201, "add member: {:?}", add.body);
        assert_eq!(add.body["created"], true);
        assert_eq!(add.body["changed"], true);
        assert_eq!(add.body["promoted_from_oidc"], false);
    }

    let repeat = e
        .mutate(
            Method::POST,
            &e.mgmt,
            &format!("/api/v1/admin/groups/{g1}/members"),
            &op,
            json!({ "principal_id": u1 }),
        )
        .await;
    assert_eq!(repeat.status, 200, "repeat add: {:?}", repeat.body);
    assert_eq!(repeat.body["created"], false);
    assert_eq!(repeat.body["changed"], false);
    assert_eq!(repeat.body["promoted_from_oidc"], false);

    let add_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE action = 'group_member.add'
            AND target_kind = 'group'
            AND target_id = $1
            AND detail->>'principal_id' = $2",
    )
    .bind(&g1)
    .bind(u1.to_string())
    .fetch_one(&e.kernel.db)
    .await
    .expect("member add audit count");
    assert_eq!(add_audits, 1);

    let bad_m = e
        .get(
            &e.mgmt,
            &format!("/api/v1/admin/groups/{g1}/members?cursor=not-a-uuid"),
            &op.cookie,
        )
        .await;
    assert_eq!((bad_m.status, bad_m.code()), (422, "validation_failed"));

    let p1 = e
        .get(
            &e.mgmt,
            &format!("/api/v1/admin/groups/{g1}/members?limit=1"),
            &op.cookie,
        )
        .await;
    assert_eq!(p1.status, 200, "members page 1: {:?}", p1.body);
    let items1 = p1.body["items"].as_array().expect("items1");
    assert_eq!(items1.len(), 1);
    assert_eq!(items1[0]["principal_id"], min_uid.to_string());
    assert_eq!(p1.body["next_cursor"], min_uid.to_string());

    let p2 = e
        .get(
            &e.mgmt,
            &format!("/api/v1/admin/groups/{g1}/members?limit=1&cursor={min_uid}"),
            &op.cookie,
        )
        .await;
    assert_eq!(p2.status, 200, "members page 2: {:?}", p2.body);
    let items2 = p2.body["items"].as_array().expect("items2");
    assert_eq!(items2.len(), 1);
    assert_eq!(items2[0]["principal_id"], max_uid.to_string());
    assert!(
        p2.body["next_cursor"].is_null(),
        "exact end has no cursor: {:?}",
        p2.body
    );

    let app_res = e
        .mutate(
            Method::POST,
            &e.mgmt,
            "/api/v1/admin/apps",
            &op,
            json!({ "id": e.app_id, "display_name": "Group App" }),
        )
        .await;
    assert_eq!(app_res.status, 201);
    let grant_res = e
        .mutate(
            Method::POST,
            &e.mgmt,
            "/api/v1/admin/grants",
            &op,
            json!({ "type": "group_app", "group_id": g1, "app_id": e.app_id }),
        )
        .await;
    assert_eq!(grant_res.status, 201);

    let del = e
        .mutate(
            Method::DELETE,
            &e.mgmt,
            &format!("/api/v1/admin/groups/{g1}"),
            &op,
            Value::Null,
        )
        .await;
    assert_eq!(del.status, 204);
}

#[tokio::test]
async fn apps_rejects_bad_cursors_and_ids_and_ensure_app_handles_concurrency() {
    let e = env().await;
    let op = e.login(&e.mgmt, "operator-1").await;
    let op_id = principal_id(&e, &op.cookie).await;

    let long_cursor = "a".repeat(65);
    for bad in ["%00", "bad%20cursor", long_cursor.as_str()] {
        let r = e
            .get(&e.mgmt, &format!("/api/v1/admin/apps?cursor={bad}"), &op.cookie)
            .await;
        assert_eq!((r.status, r.code()), (422, "validation_failed"), "cursor={bad}");
    }

    let bad_create = e
        .mutate(
            Method::POST,
            &e.mgmt,
            "/api/v1/admin/apps",
            &op,
            json!({ "id": "bad\0id", "display_name": "Nope" }),
        )
        .await;
    assert_eq!((bad_create.status, bad_create.code()), (422, "validation_failed"));

    for bad_path in ["BAD_ID", "%00"] {
        let r = e
            .mutate(
                Method::PATCH,
                &e.mgmt,
                &format!("/api/v1/admin/apps/{bad_path}"),
                &op,
                json!({ "display_name": "Updated" }),
            )
            .await;
        assert_eq!(
            (r.status, r.code()),
            (422, "validation_failed"),
            "path={bad_path}"
        );
    }

    let update_refusals: Vec<(String, Value)> = sqlx::query_as(
        "SELECT target_id, detail FROM audit_events
          WHERE actor_principal = $1
            AND action = 'app.update'
            AND outcome = 'refused'
          ORDER BY id",
    )
    .bind(op_id)
    .fetch_all(&e.kernel.db)
    .await
    .expect("app update refusals");
    assert_eq!(update_refusals.len(), 2);
    for (target_id, detail) in update_refusals {
        assert_eq!(target_id, "invalid");
        assert_eq!(detail["reason"], "validation_failed");
    }

    let ensured_id = format!("ens-{}", e.suffix);
    let barrier = Arc::new(Barrier::new(3));
    let call = |idx: usize| {
        let k = e.kernel.clone();
        let b = Arc::clone(&barrier);
        let id = ensured_id.clone();
        async move {
            b.wait().await;
            access::ensure_app(&k, &id, &format!("App {idx}"), "protected", None).await
        }
    };
    let (r0, r1, r2) = tokio::join!(call(0), call(1), call(2));
    let outcomes = [
        r0.expect("ensure 0"),
        r1.expect("ensure 1"),
        r2.expect("ensure 2"),
    ];
    let created_count = outcomes.iter().filter(|&&o| o == "created").count();
    let updated_count = outcomes.iter().filter(|&&o| o == "updated").count();
    assert_eq!(created_count, 1, "outcomes={outcomes:?}");
    assert_eq!(updated_count, 2, "outcomes={outcomes:?}");

    let mut policy = Map::new();
    policy.insert("x-frame-options".into(), Value::String("DENY".into()));
    let after = access::ensure_app(&e.kernel, &ensured_id, "App Final", "public", Some(policy))
        .await
        .expect("ensure with policy");
    assert_eq!(after, "updated");

    let stored: (String, String, Value) =
        sqlx::query_as("SELECT display_name, asset_visibility, header_policy FROM apps WHERE id = $1")
            .bind(&ensured_id)
            .fetch_one(&e.kernel.db)
            .await
            .expect("stored app");
    assert_eq!(stored.0, "App Final");
    assert_eq!(stored.1, "public");
    assert_eq!(stored.2, json!({ "x-frame-options": "DENY" }));

    let bad_ensure = access::ensure_app(&e.kernel, "bad\0id", "Bad App", "protected", None)
        .await
        .expect_err("invalid ensure id");
    assert_eq!(bad_ensure.code, kernel::Code::ValidationFailed);
}

#[tokio::test]
async fn disabling_a_principal_ends_sessions_and_refuses_sign_in_until_enabled() {
    let e = env().await;
    let op = e.login(&e.mgmt, "operator-1").await;
    let user = e.login(&e.mgmt, "user-1").await;
    let (op_id, user_id) = (
        principal_id(&e, &op.cookie).await,
        principal_id(&e, &user.cookie).await,
    );
    let path = |id: Uuid, step: &str| format!("/api/v1/admin/principals/{id}/{step}");

    let own = e
        .mutate(Method::POST, &e.mgmt, &path(op_id, "disable"), &op, json!({}))
        .await;
    assert_eq!(
        (own.status, own.code()),
        (409, "conflict"),
        "an operator cannot disable itself"
    );

    let r = e
        .mutate(Method::POST, &e.mgmt, &path(user_id, "disable"), &op, json!({}))
        .await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert!(
        r.body["disabled_at"].is_string() && r.body["sessions_ended"] == 1,
        "{:?}",
        r.body
    );
    assert_eq!(
        e.get(&e.mgmt, "/api/v1/me", &user.cookie).await.status,
        401,
        "session ended"
    );

    let (url, binding) = e.start(&e.mgmt).await;
    let callback = e.authorize(&url, "user-1").await;
    let refused = e.finish(&e.mgmt, &callback, Some(&binding)).await;
    assert_eq!((refused.status, refused.code()), (403, "forbidden"));
    assert!(
        refused.cookie("mw_session").is_none(),
        "no session for a disabled principal"
    );

    let audited: Vec<(Option<Uuid>, String, String, Value)> = sqlx::query_as(
        "SELECT actor_principal, action, outcome, detail FROM audit_events
          WHERE (action = 'principal.disable' AND target_id = $1) OR (action = 'auth.login' AND actor_principal = $2
            AND outcome = 'refused') ORDER BY id",
    )
    .bind(user_id.to_string())
    .bind(user_id)
    .fetch_all(&e.kernel.db)
    .await
    .expect("audit rows");
    assert_eq!(
        audited,
        vec![
            (
                Some(op_id),
                "principal.disable".into(),
                "success".into(),
                json!({ "sessions_ended": 1 })
            ),
            (
                Some(user_id),
                "auth.login".into(),
                "refused".into(),
                json!({ "reason": "principal_disabled" })
            ),
        ]
    );

    let r = e
        .mutate(Method::POST, &e.mgmt, &path(user_id, "enable"), &op, json!({}))
        .await;
    assert_eq!(
        (r.status, &r.body["disabled_at"]),
        (200, &Value::Null),
        "{:?}",
        r.body
    );
    let back = e.login(&e.mgmt, "user-1").await;
    assert_eq!(e.get(&e.mgmt, "/api/v1/me", &back.cookie).await.status, 200);
}
