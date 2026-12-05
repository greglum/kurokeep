# Kurokeep HTTP routes

Routes, request bodies and response shapes. Contracts they rely on are in
[ARCHITECTURE.md](ARCHITECTURE.md).

Each crate's `init` returns its router and `prune` runs its retention; `releases` alone installs
the fallback that serves console files, app releases and previews.
JSON bodies only, except release upload. Every route but release upload, the fallback included,
runs under `request_timeout_secs` (`408` past it) until its response head; upload is refused
when its body stalls for `request_timeout_secs` or outlives its whole-body deadline. A response
whose writes make no progress for 60 s (a client that stopped reading) loses its connection,
which ends a streamed file or event body. The body limit (`request_body_bytes`, 1 MiB by
default) also covers the fallback, so a request to an unmatched app-origin path whose
`Content-Length` is over it gets `413`. Responses from any resolved origin carry
`x-mw-request-id` and echo a W3C `traceparent` header (`421 unknown_origin` responses carry
`x-mw-request-id` only).

Cursor-paged lists (`apps`, `apps/{app}/releases`, `resources`, `connections`, `mcp-upstreams`,
`documents`, `corpus-grants`, `principals`, `grants`, `requests`, `operations`, `audit`) take `limit`
(default 50, clamped to 1-200) and an opaque `cursor`, and answer `{items, next_cursor}` where
`next_cursor` is null once a page comes back short (a full last page still carries a cursor, and
the page after it is empty). Group lists also return `{items, next_cursor}`, with a limit of 50
by default and up to 200. Group member lists use the same shape and allow up to 500 rows per page
(default 500). Both group lists return a cursor only if another page exists. Bounded unpaged lists
such as `api-keys`, `routes`, `prompts`, `guardrails`, `guardrails/hits`, and `guardrails/locks`
return `{items}` and take `limit` (default 50, clamped to 1-200);
`budgets/{app}/principals` returns up to 200 rows; and `usage` returns one row per app (up to 200
apps). Also unpaged: `GET /admin/resources/{id}/schema` (bounded, see [SQL.md](SQL.md)) and
`GET /admin/resources/{id}/corpora` (every corpus). `GET /admin/grants` requires `type`; there is
no list of every grant type at once. Resource IDs and model route IDs share a namespace.
Creating either kind with an ID already in use returns `409` with `field: "/id"`.

Errors share one body: `{"error": {code, message, request_id, field?, fix?}}`, except the HTTP
layer's bare `408` (past `request_timeout_secs`) and `413` (a `Content-Length` over the body
limit). A body that passes the limit while streaming is a JSON `422` on routes that parse JSON
bodies, and a plain-text `413` on the call routes that read raw bytes (sql, generate, embed,
decide, search). `field` is a JSON pointer (RFC 6901) to the request body field at fault (`/max_tokens`, `/provider_options/anthropic/thinking/budget_tokens`, `/params/day`, `/filter`); it is absent for headers, path parts, and query parameters, which `message` or `fix` names instead. `fix` is one fixed sentence of what to do: which grant is
missing (app or user, and the operation; a caller with no access to the app, or naming a resource
the app holds no grant on, gets plain `forbidden`), which allowance limit was reached
(`token_limit`, `cost_limit_micros`, `max_concurrent`, or no allowance), how to form or renew an
`Idempotency-Key`, an egress budget or endpoint refusal, or a `decision_invalid` retry. Neither
ever carries secrets, SQL values, provider bodies or model text. Codes are stable.
`422 unsupported_option` refuses an option outside the resource's capability matrix
([CAPABILITIES.md](CAPABILITIES.md)). The paid app routes (`/models/{resource}/generate`, `embed`
and `decide`, and both vector searches, which embed the query) answer `409 conflict` when an
operator changes the model resource's revision, or disables or edits its connection, while the
call is being admitted; nothing is reserved, and a retry runs on the new configuration. Generated OpenAPI documents: `GET /api/v1/admin/openapi.json`
(operator surface, operators) and `GET /_mw/api/v1/openapi.json` (app surface, app sessions).

Management origin, prefix `/api/v1` (all need a management session; mutations need CSRF):

| Route | Who | Purpose |
| --- | --- | --- |
| `GET /me` | any | Principal, `is_operator`, publisher apps, `csrf_token` |
| `GET, POST /admin/apps`; `PATCH /admin/apps/{app}` | operator | App registry, enablement, `store_threads` opt-in, header policy |
| `GET /admin/apps/{app}/releases` | operator or app publisher | `{active_release, release_version, items, next_cursor}`, newest upload first. Items: `{upload_id, release, state, active, reason, file_count, unpacked_bytes, uploaded_by, created_at, validated_at, retired_at, active_since}` (times in Unix seconds; `active_since` is when the active release was last made active, rollbacks included, and null on every other item; `release` is null only for a rejected archive whose manifest named no valid id) |
| `POST /admin/apps/{app}/releases` (tar or gzip body) | operator or app publisher | Stage and validate. `201 {app, release, state: "validated", file_count, unpacked_bytes, archive_sha256}`; a rejected archive is `422 validation_failed` (or `409 conflict` for a used release id) and a `rejected` row. Disk, concurrency and time limits (`503 overloaded`, `503 storage_pressure`): [RELEASES.md](RELEASES.md) |
| `POST /admin/apps/{app}/activate` `{release, expected_version}` | operator or publisher | Activate or roll back: `{app, active_release, release_version}`; a stale version is `409 conflict` |
| `POST /admin/apps/{app}/releases/{release}/retire` | operator or publisher | Retire a validated, non-active release: `{app, release, state: "retired"}` |
| `GET, POST /admin/resources`; `PATCH /admin/resources/{id}` `{enabled?, display_name?}` | operator | Resource registry. List answers `{items, next_cursor}`; create `{id, kind, display_name, config, enabled?}` answers `201 {id, kind, current_revision: 1, config}` (config redacted); an existing id is `409` |
| `POST /admin/resources/{id}/revisions` `{config, expected_revision?}` | operator | New config revision: `201 {id, current_revision, capabilities, config}`; a stale `expected_revision` is `409` |
| `GET, POST /admin/connections`; `PATCH /admin/connections/{id}` | operator | Model and search provider connections. List answers `{items, next_cursor}`; create answers `201` with the connection and its secret shown only as `{ref, set}`; an existing id is `409`, an unknown one `404`. Fields, presets and rules: [CONNECTIONS.md](CONNECTIONS.md) |
| `GET, POST /admin/mcp-upstreams`; `PATCH, DELETE /admin/mcp-upstreams/{id}` | operator | Upstream MCP registrations. List answers `{items, next_cursor}`; create `{id, display_name, endpoint_url, auth?, allow_private_network?, enabled?}` answers `201` with the secret shown only as `{ref, set}`; `PATCH` takes the same fields except `id`; `DELETE` answers `200 {deleted: true, id}`. An existing id is `409`, an unknown one `404`. Rules: [MCP-UPSTREAMS.md](MCP-UPSTREAMS.md) |
| `POST /admin/mcp-upstreams/{id}/sync`; `GET .../tools`; `PATCH .../tools/{tool}`; `GET, POST, DELETE .../grants` | operator | Pin the upstream's tools by SHA-256 (`{sync: {added, changed, removed, unapproved}}`, limits and errors as `discover`), list them paged with `drifted`, approve one with `{approved, expected_sha256, expected_upstream_updated_at}` (`409` on a changed hash or registration, `422` once removed upstream or for a schema that cannot be checked), and grant tools to apps, people and groups (`201`, or `200` when it existed). Rules: [MCP-UPSTREAMS.md](MCP-UPSTREAMS.md) |
| `POST /admin/mcp-upstreams/{id}/discover` | operator | Ask one registered upstream for its tools now; no body, nothing stored or exposed. `200 {id, protocol_version, pages, tools: [{name, description?, input_schema}]}`. An unknown id is `404`; a row that no longer passes its rules is `422`; a registration changed meanwhile is `409`; two already running is `503 overloaded`; an upstream failure, limit or timeout is `502 upstream_failed`; an unreadable credential or shutdown is `503 unavailable`. Every outbound exchange has an attempt record; the outcome record can be lost if the database stalls. Rules: [MCP-UPSTREAMS.md](MCP-UPSTREAMS.md) |
| `GET /admin/resources/{id}/schema` | operator | SQL resources: `{engine, schema, tables: [{name, kind, columns: [{name, type, nullable}]}], truncated, warnings}` for the current revision; bounded and read through the resource login ([SQL.md](SQL.md)) |
| `POST /admin/resources/{id}/dry-run` `{operation, params?, config?}` | operator | Run one named operation from the current revision, or from a proposed SQL `config` (validated, never saved or cached), at most 20 rows: `{operation, engine, revision, columns, rows, truncated, elapsed_ms}` (`revision` null for a proposed config). Audited as `resource.dry_run` with parameter names only ([SQL.md](SQL.md)) |
| `GET /admin/resources/{id}/capabilities` | operator | Model resources: `{id, revision, capabilities, available_provider_options}`, the current revision's capability matrix per operation and the provider options its connection's preset could enable ([CAPABILITIES.md](CAPABILITIES.md)). Vector resources answer the same shape with the search matrix and an empty `available_provider_options`. Not the `capabilities` operation list on resource rows |
| `GET /admin/openapi.json` | operator | The operator surface's OpenAPI document |
| `GET /admin/resources/{id}/corpora` | operator | pgvector: `{items: [{id, title, embedding_resource, embedding_model, model_version, dimension, documents, chunks}]}`. Store and managed resources: `{items: [{id, title, embedding_resource, embedding_model, model_version, dimension, collection, filters}]}`, with no counts (the store owns its documents) |
| `GET /admin/resources/{id}/documents?corpus=`; `POST /admin/resources/{id}/documents`; `DELETE /admin/resources/{id}/documents/{corpus}/{document_id}` | operator | Runtime document ingestion and management on writable `pgvector` resources: chunking, embedding billing, idempotent outbox persistence, and destination-bound deletion tombstones ([SEARCH.md](SEARCH.md)) |
| `GET /admin/corpus-grants?resource=`; `POST, DELETE` `{type, resource, corpus, app?, principal?, group?, document?}` | operator | `type` `app` needs `app`; `user` needs `principal`; `group` needs `group`; `document` needs `principal` and `document`. Paged in (resource, corpus, type, grantee, document) order (`{items, next_cursor}`); list items carry the same fields plus `granted_at`. `POST` answers `201` when created or `200` when already present (`changed: 0`); `DELETE` answers `200`; both return `{type, app, principal, group, document, changed}` |
| `GET /admin/principals`; `PATCH /admin/principals/{id}` `{is_operator}` | operator | Items `{id, issuer, subject, display_name, is_operator, last_login_at, disabled_at}`; the last enabled operator cannot be removed |
| `POST /admin/principals/{id}/disable`; `POST /admin/principals/{id}/enable` | operator | No body. Answers `{id, disabled_at, sessions_ended}`. Disable sets `disabled_at` (kept if already set) and ends every session of that principal in one transaction; enable clears it. While disabled, sign-in is `403 forbidden`, its sessions and preview access count as signed out, and its API keys answer `403 principal_disabled`. Keys are not revoked, so enabling restores them; ended sessions stay ended. Disabling yourself is `409 conflict`, an unknown id `404`. Audited as `principal.disable` and `principal.enable`, refusals included |
| `GET, POST /admin/groups`; `PATCH, DELETE /admin/groups/{id}`; `GET, POST /admin/groups/{id}/members`; `DELETE /admin/groups/{id}/members/{principal_id}` | operator | Named groups and memberships (both cursor-paged; `source = 'manual'`; optional OIDC claim sync adds/removes `source = 'oidc'` rows matching pre-created groups only) |
| `GET, POST /admin/api-keys`; `POST /admin/api-keys/{id}/revoke` | operator | Virtual API keys (`kkp_...`, legacy `kgk_...` accepted) bound to a principal and app (`model.generate`, `model.embed`, `sql.query`, `search.query`, `vector.search`, `mcp.call`, optional `rpm_limit`, `tpm_limit`, `monthly_budget_micros`, `expires_in_days`); list returns `{items}` (up to `limit`, default 50, max 200); create returns plaintext `token` once |
| `GET, POST /admin/guardrails`; `PATCH, DELETE /admin/guardrails/{id}` | operator | Input/output guardrail policies (`{items}`, up to `limit`, default 50, max 200; `pii`, `prompt_injection`, `regex` rules with `block`/`redact`/`audit` and optional `hit_limit` lockouts) |
| `POST /admin/guardrails/evaluate` `{app_id?, stage, text}` | operator | Dry-run evaluation against enabled policies without writing hits or locks |
| `GET /admin/guardrails/hits`; `GET /admin/guardrails/locks`; `DELETE /admin/guardrails/locks/{id}` | operator | Metadata-only guardrail hit log (`{items}`, up to `limit`, `app_id?`, `policy_id?`) and active lockout listing (`{items}`, up to `limit`) / manual clearing |
| `GET, POST /admin/prompts`; `GET, PUT, PATCH, DELETE /admin/prompts/{id}` | operator | Versioned prompt registry (`{items}`, up to `limit`, default 50, max 200; `PUT` appends immutable `v+1`; `PATCH` updates metadata/enablement) |
| `POST /admin/prompts/{id}/render` `{version?, variables?}` | operator | Preview-render a stored prompt version with scalar variables and defaults |
| `GET, POST /admin/routes`; `PATCH, DELETE /admin/routes/{id}` | operator | Model routing aliases (`{items}`, up to `limit`, default 50, max 200; `failover` priority list or `weighted` distribution across granted model resources) |
| `GET /admin/grants?type=&principal_id=&group_id=&app_id=&resource_id=`; `POST, DELETE` `{type, principal_id?, group_id?, app_id?, resource_id?, operation?}` | operator | `type`: `user_app` and `publisher` take `principal_id, app_id`; `group_app` takes `group_id, app_id`; `app_resource` takes `app_id, resource_id, operation`; `user_resource` takes `principal_id, resource_id, operation`; `group_resource` takes `group_id, resource_id, operation`. Create answers `201 {created: true}` or `200 {created: false}`; delete answers `204` or `404` |
| `GET /admin/requests?app=&resource=&outcome=` | operator | Items `{id, app_id, release, principal_id, api_key_id, api_key_prefix, resource_id, resource_revision, operation, outcome, started_at, duration_ms, billing_state, native_finish_reason}`, newest first |
| `POST /admin/requests/export` `{app?, resource?, outcome?, days?, limit?}` | operator | Audited RFC 4180 CSV download (`text/csv`, `Cache-Control: no-store`, formula-injection neutralized, `X-Kurokeep-Truncated`) of filtered request and billing metadata over `days` (1 to 90, default 30) and `limit` (1 to 5000, default 1000) |
| `GET /admin/usage?app=` | operator | `{items}`, one usage summary per app: `{app_id, period, token_limit, cost_limit_micros, max_concurrent, settled_tokens, settled_cost_micros, open_tokens, unresolved_tokens, unresolved_count, held_cost_micros}`. `held_cost_micros` sums the cost estimates of reserved, dispatched and unresolved rows of any period. Admission counts it with `settled_cost_micros` against `cost_limit_micros` |
| `GET /admin/usage/breakdown?days=&app_id=` | operator | `{window_days, summary, by_model, by_key, by_day, guardrail_hits}` aggregated over `days` (1 to 90), including `p50_ms` and `p95_ms` latency percentiles and UTC daily rollups |
| `GET /admin/metrics` | operator | Prometheus text exposition (`text/plain; version=0.0.4`) separating monotonic process counters (`kurokeep_requests_total`, `kurokeep_tokens_total`, `kurokeep_cost_micros_total`, `kurokeep_guardrail_events_total`) from retained-window PostgreSQL gauges (`kurokeep_retained_*`, `kurokeep_request_duration_ms_*`), `kurokeep_budget_utilization_ratio`, and active key, route, prompt, and thread counts ([MCP-AND-GATEWAY.md](MCP-AND-GATEWAY.md)) |
| `GET /admin/budgets/{app}`; `PUT` `{token_limit, cost_limit_micros?, max_concurrent}` | operator | Allowances (`max_concurrent` at least 1). PUT answers `{app_id, budget: {token_limit, cost_limit_micros, max_concurrent}}` |
| `GET /admin/budgets/{app}/principals`; `PUT, DELETE /admin/budgets/{app}/principals/{principal_id}` | operator | Optional per-user monthly allowances (`{items}`, up to 200 rows; `{token_limit, cost_limit_micros?}`) enforced inside the app allowance |
| `GET /admin/operations?state=` (default `unresolved`) | operator | Paid operations in that state, newest first |
| `POST /admin/operations/{id}/reconcile` `{to, reason, input_tokens?, output_tokens?, cost_micros?}` | operator | `settled` needs both token counts. `released_no_charge` accepts neither token counts nor cost. The trimmed `reason` is 1–500 characters. Success returns `{request_id, state}`. The state check returns `409` when there is no unresolved row. Omitting cost for a model with specialized cache or reasoning rates returns `422` on `/cost_micros`. |
| `GET /admin/audit?action=&target_kind=&target_id=&actor=&outcome=` | operator | Items `{id, at, actor, action, target_kind, target_id, outcome, request_id, detail}`, newest first; `outcome` is `success` or `refused`. `target_id` needs `target_kind` (`422 validation_failed` without it) |
| `POST /admin/audit/export` `{days?, limit?, action?, target_kind?, target_id?, actor?, outcome?}` | operator | Audited RFC 4180 CSV download (`text/csv`, formula-injection neutralized, `X-Kurokeep-Truncated`) of audit events over `days` (1 to 90, default 30) and `limit` (1 to 5000, default 1000) |
| `POST /admin/previews` `{app, release}` | operator | `{url, expires_in}`: a one-time URL on the preview origin, valid for `expires_in` seconds |
| `GET /auth/login`, `GET /auth/callback`, `POST /auth/logout` (no `/api/v1` prefix) | any | OIDC. Logout (CSRF) revokes the session, clears the cookie and answers `{redirect}`: the issuer's sign-out URL, or `/` when it has none. The client navigates the browser there, because only a top-level visit carries the issuer's cookies and ends its session |

App origin (`/_mw/api/v1`), health probes (`GET /healthz`, `GET /readyz`), model and MCP gateways (`/v1/*`, `/mcp`), and preview origin (`/_preview/{token}`) routes are documented in [HTTP-ROUTES-APP.md](HTTP-ROUTES-APP.md):

| Surface | Routes | Auth & Error Format |
| --- | --- | --- |
| OpenAI-compatible gateway | `GET /v1/models`, `GET /v1/models/{model}`, `POST /v1/chat/completions`, `POST /v1/embeddings` | `Authorization: Bearer kkp_...` (or legacy `kgk_...`); OpenAI JSON errors |
| OpenAI Responses gateway | `POST /v1/responses`, `GET /v1/responses/{id}`, `DELETE /v1/responses/{id}` | `Authorization: Bearer kkp_...` (or legacy `kgk_...`); OpenAI JSON errors; opt-in storage (`apps.store_threads`) |
| Anthropic Messages gateway | `POST /v1/messages` | `x-api-key` or `Authorization: Bearer` (conflicting headers refused); Anthropic `{"type":"error","error":{"type","message"}}` |
| Streamable HTTP MCP | `POST /mcp` | `Authorization: Bearer kkp_...` (or legacy `kgk_...`); JSON-RPC 2.0 errors |
