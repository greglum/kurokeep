//! Full-stack integration tests for virtual API keys (`/api/v1/admin/api-keys*`)
//! and OpenAI-compatible gateway routes (`/v1/models`, `/v1/chat/completions`, `/v1/embeddings`).

#[path = "openai_gateway/harness.rs"]
mod harness;
#[allow(dead_code)]
#[path = "../../fixtures/src/model.rs"]
mod model_fixture;
#[path = "../../fixtures/src/serve.rs"]
mod serve;

use axum::http::{HeaderMap, Method, StatusCode, header};
use harness::setup;
use serde_json::{Value, json};
use sqlx::types::Uuid;

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes)
        .unwrap_or_else(|_| panic!("expected JSON, got {}", String::from_utf8_lossy(bytes)))
}

fn assert_err(actual: (StatusCode, HeaderMap, Vec<u8>), status: StatusCode, code: &str) -> Value {
    assert_eq!(
        actual.0,
        status,
        "status mismatch: {}",
        String::from_utf8_lossy(&actual.2)
    );
    let body = parse_json(&actual.2);
    assert_eq!(body["error"]["code"], code, "body: {body}");
    body
}

#[tokio::test]
async fn api_keys_and_openai_gateway_end_to_end() {
    let h = setup().await;

    // 1. Admin creates key and lists it without secret_hash or token.
    let (key_id, token) = h.create_key("ci-gateway", json!({})).await;
    let (ls, lv) = h.admin(Method::GET, "/api/v1/admin/api-keys", Value::Null).await;
    assert_eq!(ls, StatusCode::OK);
    let entry = lv["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|k| k["id"].as_str() == Some(&key_id))
        .expect("listed");
    assert!(entry.get("secret_hash").is_none() && entry.get("token").is_none());

    // 2. GET /v1/models lists only authorized models across management and app_a origins.
    for host in [&h.app_a_host, &h.mgmt_host] {
        let (s, _, b) = h.v1(Method::GET, host, "/v1/models", Some(&token), None).await;
        assert_eq!(s, StatusCode::OK, "models on {host}");
        let mv = parse_json(&b);
        let ids: Vec<_> = mv["data"]
            .as_array()
            .expect("data")
            .iter()
            .filter_map(|m| m["id"].as_str())
            .collect();
        assert_eq!(ids, [h.model_id.as_str()]);
        assert_ne!(h.model_id, h.hidden_model_id);
    }

    // 3. Non-streaming chat completions settles paid_operations with resource_requests.api_key_id.
    let chat_body = json!({ "model": h.model_id, "messages": [{ "role": "user", "content": "Say hello gateway" }], "max_tokens": 32 });
    let (cs, _, cb) = h
        .v1(
            Method::POST,
            &h.app_a_host,
            "/v1/chat/completions",
            Some(&token),
            Some(chat_body.clone()),
        )
        .await;
    assert_eq!(cs, StatusCode::OK, "chat: {}", String::from_utf8_lossy(&cb));
    let cv = parse_json(&cb);
    assert_eq!(cv["object"], "chat.completion");
    assert!(
        cv["choices"][0]["message"]["content"]
            .as_str()
            .expect("content")
            .contains("Fixture answer:")
    );
    assert!(cv["usage"]["total_tokens"].as_i64().expect("usage") > 0);

    let key_uuid: Uuid = key_id.parse().expect("uuid");
    let attr_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM resource_requests q JOIN paid_operations o ON o.request_id = q.id WHERE q.api_key_id = $1 AND o.state = 'settled'",
    )
    .bind(key_uuid).fetch_one(&h.db).await.expect("attribution");
    assert_eq!(attr_count, 1);

    // 4. Streaming SSE chat completions returns chunks, finish_reason, usage, and [DONE].
    let mut stream_body = chat_body;
    stream_body["stream"] = json!(true);
    stream_body["stream_options"] = json!({ "include_usage": true });
    let (ss, sh, sb) = h
        .v1(
            Method::POST,
            &h.app_a_host,
            "/v1/chat/completions",
            Some(&token),
            Some(stream_body),
        )
        .await;
    assert_eq!(ss, StatusCode::OK);
    assert!(
        sh.get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("text/event-stream")
    );
    let sse = String::from_utf8(sb).expect("utf8 sse");
    let payloads: Vec<&str> = sse.lines().filter_map(|l| l.strip_prefix("data: ")).collect();
    assert_eq!(payloads.last().copied(), Some("[DONE]"));
    let (mut streamed, mut saw_stop, mut saw_usage) = (String::new(), false, false);
    for raw in &payloads[..payloads.len() - 1] {
        let chunk: Value = serde_json::from_str(raw).expect("chunk json");
        assert_eq!(chunk["object"], "chat.completion.chunk");
        if let Some(first) = chunk["choices"].as_array().and_then(|c| c.first()) {
            if let Some(txt) = first["delta"]["content"].as_str() {
                streamed.push_str(txt);
            }
            saw_stop |= first["finish_reason"].as_str() == Some("stop");
        } else if chunk["usage"]["total_tokens"].as_i64().is_some_and(|t| t > 0) {
            saw_usage = true;
        }
    }
    assert!(streamed.contains("Fixture answer:") && saw_stop && saw_usage);

    // 5. Embeddings support single and array inputs.
    for input in [json!("one"), json!(["alpha", "beta"])] {
        let n = input.as_array().map_or(1, |a| a.len());
        let (es, _, eb) = h
            .v1(
                Method::POST,
                &h.app_a_host,
                "/v1/embeddings",
                Some(&token),
                Some(json!({ "model": h.model_id, "input": input })),
            )
            .await;
        assert_eq!(es, StatusCode::OK, "embed: {}", String::from_utf8_lossy(&eb));
        let ev = parse_json(&eb);
        assert_eq!(ev["data"].as_array().expect("data").len(), n);
        assert!(ev["usage"]["prompt_tokens"].as_i64().is_some_and(|t| t > 0));
    }

    // 6a. Missing, malformed, wrong-secret Bearer -> 401; cookie-only /v1/* -> 401.
    for bearer in [
        None,
        Some("kkp_badprefix.secret"),
        Some(&format!("{}.wrongsecret1234567", &token[..12])),
    ] {
        assert_err(
            h.v1(Method::GET, &h.app_a_host, "/v1/models", bearer, None).await,
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
        );
    }
    assert_err(
        h.send(h.build_req(
            Method::GET,
            &h.mgmt_host,
            "/v1/models",
            &[("cookie", &h.op_cookie)],
            None,
        ))
        .await,
        StatusCode::UNAUTHORIZED,
        "invalid_api_key",
    );

    // 6b. Wrong app origin -> 403 origin_mismatch; preview origin -> 404 not_found.
    assert_err(
        h.v1(Method::GET, &h.app_b_host, "/v1/models", Some(&token), None)
            .await,
        StatusCode::FORBIDDEN,
        "origin_mismatch",
    );
    assert_err(
        h.v1(Method::GET, &h.preview_host, "/v1/models", Some(&token), None)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    // 6c. Scope enforcement: embed-only key fails chat (403) and succeeds embeddings (200).
    let (_, embed_tok) = h
        .create_key("embed-only", json!({ "scopes": ["model.embed"] }))
        .await;
    assert_err(
        h.v1(
            Method::POST,
            &h.app_a_host,
            "/v1/chat/completions",
            Some(&embed_tok),
            Some(json!({ "model": h.model_id, "messages": [{ "role": "user", "content": "hi" }] })),
        )
        .await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_eq!(
        h.v1(
            Method::POST,
            &h.app_a_host,
            "/v1/embeddings",
            Some(&embed_tok),
            Some(json!({ "model": h.model_id, "input": "ok" }))
        )
        .await
        .0,
        StatusCode::OK
    );

    // 6d. Per-key RPM cap rejects the 3rd rapid call with 429 + Retry-After.
    let (_, rpm_tok) = h.create_key("rpm-two", json!({ "rpm_limit": 2 })).await;
    for _ in 0..2 {
        assert_eq!(
            h.v1(Method::GET, &h.app_a_host, "/v1/models", Some(&rpm_tok), None)
                .await
                .0,
            StatusCode::OK
        );
    }
    let r429 = h
        .v1(Method::GET, &h.app_a_host, "/v1/models", Some(&rpm_tok), None)
        .await;
    assert!(r429.1.get(header::RETRY_AFTER).is_some());
    assert_err(r429, StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded");

    // 6e. Per-key monthly budget cap enforces insufficient_quota even while app_budgets has room.
    let (_, bud_tok) = h
        .create_key("low-budget", json!({ "monthly_budget_micros": 1 }))
        .await;
    let bv2 = assert_err(h.v1(Method::POST, &h.app_a_host, "/v1/chat/completions", Some(&bud_tok), Some(json!({ "model": h.model_id, "messages": [{ "role": "user", "content": "budget check" }], "max_tokens": 16 }))).await, StatusCode::TOO_MANY_REQUESTS, "allowance_exhausted");
    assert_eq!(bv2["error"]["type"], "insufficient_quota");

    // 6f. Expired key returns 401 api_key_expired.
    let (exp_id, exp_tok) = h.create_key("expired-key", json!({ "expires_in_days": 1 })).await;
    sqlx::query("UPDATE api_keys SET expires_at = now() - interval '1 hour' WHERE id = $1")
        .bind(exp_id.parse::<Uuid>().expect("exp uuid"))
        .execute(&h.db)
        .await
        .expect("expire");
    assert_err(
        h.v1(Method::GET, &h.app_a_host, "/v1/models", Some(&exp_tok), None)
            .await,
        StatusCode::UNAUTHORIZED,
        "api_key_expired",
    );

    // 6g. Disabling the key's owner refuses the key; enabling the owner restores it.
    for (step, status) in [("disable", StatusCode::FORBIDDEN), ("enable", StatusCode::OK)] {
        let path = format!("/api/v1/admin/principals/{}/{step}", h.user_id);
        let (s, v) = h.admin(Method::POST, &path, json!({})).await;
        assert_eq!(s, StatusCode::OK, "{step}: {v}");
        let r = h
            .v1(Method::GET, &h.app_a_host, "/v1/models", Some(&token), None)
            .await;
        if status == StatusCode::OK {
            assert_eq!(r.0, status, "after enable: {}", String::from_utf8_lossy(&r.2));
        } else {
            assert_err(r, status, "principal_disabled");
        }
    }

    // 6h. Revocation invalidates the key immediately.
    let (rvs, rvv) = h
        .admin(
            Method::POST,
            &format!("/api/v1/admin/api-keys/{key_id}/revoke"),
            json!({}),
        )
        .await;
    assert_eq!(rvs, StatusCode::OK, "revoke: {rvv}");
    assert!(rvv["revoked_at"].as_str().is_some());
    assert_err(
        h.v1(Method::GET, &h.app_a_host, "/v1/models", Some(&token), None)
            .await,
        StatusCode::UNAUTHORIZED,
        "api_key_revoked",
    );
}
