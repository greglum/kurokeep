# Kurokeep architecture and contracts

This repository is standalone: it builds, tests, and runs with no external monorepo dependencies.
Nothing here imports downstream application source or hardcodes a production domain. Deployment
bindings (hosts, issuer, providers, prices, limits) come from configuration.

This file is the implementation contract every module follows. Change it in the same commit as any behavior it describes.

## Layout and ownership

| Path | Owns |
| --- | --- |
| `crates/kernel` | Config, errors, DB pool, request context, origin resolution, `api_key`, audit writer, the three-grant `authorize` check |
| `crates/access` | OIDC login, sessions, CSRF, virtual API keys (`/api/v1/admin/api-keys*` and bearer / `x-api-key` layer for `/v1/*` and `/mcp`), operator/publisher roles, grant and app administration API, audit reads |
| `crates/releases` | Artifact staging, validation, activation, rollback, release-pinned serving, public egress guard |
| `crates/egress` | Outbound URL and address policy, and pinned DNS resolution |
| `crates/resources` | SQL, vector/managed search, runtime ingestion (`ingest`), model adapters, decision models (`decide`), routing (`model_routes`), threads, admission/accounting, SSE, OpenAI `/v1/*` (chat, embeddings, responses), Anthropic `/v1/messages`, `POST /mcp`, guardrails, prompts, reconciliation, app resource API |
| `crates/server` | Binary: router assembly, startup checks, bounded shutdown, health/readiness, CLI |
| `crates/fixtures` | Binary: protocol-faithful local OIDC issuer, deterministic model provider, OpenAI-compatible provider, other model vendor doubles (`vendors`) and vector store doubles (`stores`) (dev/test only) |
| `console/` | Portable operator console (Vite + Preact), also the Workbench app release |
| `migrations/` | SQLx migrations. `0xxx` kernel, `1xxx` access/releases, `2xxx` resources |
| `deploy/` | Dockerfiles, Compose, Caddy, Kubernetes manifests, and Helm chart (`deploy/helm/kurokeep/`) |
| `docs/` | This contract, operations and recovery runbooks |

## Origins and app context

Every request resolves an origin from the `Host` header against `[[origins]]` in config. The
TLS proxy routes only configured hosts, so `Host` is trusted; `X-Forwarded-For` is honored
only from `trusted_proxies` CIDRs. The scheme comes from each origin's `public_url`. Unknown hosts get
`421 unknown_origin`. Request bodies, query strings and path IDs never create app context; a
path app ID must equal the resolved app or the request is `403 app_context_mismatch`.

| Origin kind | Serves | Session kind |
| --- | --- | --- |
| `management` | Console static files at `console_base_path`; `/api/v1/admin/*`; `/auth/*`; `/v1/*` (`/v1/chat/completions`, `/v1/responses*`, `/v1/messages`, `/v1/embeddings`, `/v1/models*`) and `POST /mcp` (virtual API keys only) | `management` |
| `app` | The app's active release; `/_mw/api/v1/*`; `/_mw/auth/*`; `/_r/<release>/*`; `/v1/*` and `POST /mcp` (virtual API keys pinned to that app) | `app` (bound to that app) |
| `preview` | Read-only rendering of a selected release for operators | `preview` (bound to operator) |

Platform paths on app origins live under `/_mw/` and `/_r/`. They never fall through to the
app's SPA fallback: an unknown path there is a JSON `404 not_found`.

In-place upgrade compatibility: after the rename to Kurokeep, host paths and config filenames
(`/srv/middleware`, `/etc/middleware`, `/var/lib/middleware`, `middleware.toml`), PostgreSQL roles
and databases (`mw_control`, `mw_resources`, `mw_sql_reader`, `mw_vector_reader`), and the
`/_mw/*` and `x-mw-*` platform namespace are intentionally preserved so existing deployments can
upgrade in place without breaking volumes, databases, or app bindings.

Run one `serve` process per control database. It takes a PostgreSQL session lock before migrations
and startup recovery, keeps it through shutdown, and exits if it cannot confirm ownership. Use a
direct database connection or a session-mode pooler for the control database. Lock loss is detected
by polling, so operators should wait for shutdown before starting a replacement.

## Identity and sessions

- One OIDC issuer. Authorization code flow with PKCE (S256), `state` and `nonce`, run by the
  server. The ID token is validated (issuer, audience, expiry, nonce, signature from JWKS).
  Principals are `(issuer, subject)`; email is display data only.
- Sessions are server-side rows. The cookie holds a random 256-bit token; the row stores its
  SHA-256. Cookie: `__Host-mw_session` (`Secure; HttpOnly; Path=/; SameSite=Lax`). With
  `dev_insecure_cookies = true` (refused unless every origin is `localhost`/`127.0.0.1`/`*.localhost`)
  the name is `mw_session` without `Secure`.
- A session is bound to the origin host and kind it was created on. A cookie presented on
  another host is ignored.
- Mutations (`POST/PUT/PATCH/DELETE`) require header `x-csrf-token` equal to the session's CSRF
  token and an `Origin` header equal to the session origin.
- `return_to` must be a relative path on the same origin.
- Operator status comes only from `principals.is_operator`, set by the `bootstrap-operator`
  CLI, by an existing operator, or by the config's `bootstrap_operators`: a listed principal is
  created as an operator on first login, and every start promotes each listed principal that
  already exists. A demotion in the console therefore lasts only until the next start unless the
  principal is also removed from that list. Publishers are per app (`app_publishers`).
- An operator can disable a principal (`principals.disabled_at`). Disabling ends its sessions in
  the same transaction. While it is disabled, sign-in is refused (audited as a refused
  `auth.login`), session and preview lookups treat it as signed out, and API key auth refuses
  its keys. Its paid operations stay reconcilable. A disabled operator does not count toward
  the last operator, and an operator cannot disable itself.

## Authorization

`kernel::authz::authorize(tx, principal, app, resource, operation)` decides in one read with no
cache (a refusal reads again for its reason): the app and the resource are enabled, the resource kind matches the operation, the app has
an app-resource grant for the operation, and the principal has app access and an operation grant
on the resource. Each principal check passes through a direct row or a group row:

- App access: a `user_app_access` row, or a `group_app_access` row for a group the principal
  belongs to.
- Operation grant: a `user_resource_grants` row, or a `group_resource_grants` row for a group the
  principal belongs to.

Deleting a direct row or a group grant removes only that path. Access ends on the next call only
when no other path still grants it. Removing a member from a group through the groups admin route
ends the access that group gave, on the next call, under the same rule.

OIDC group sync runs at sign-in, and only when a groups claim is configured. It adds memberships
only in groups that already exist here. It removes only `source = 'oidc'` memberships, and removes
all of those when the claim is absent or not a list. An IdP group change therefore reaches these
memberships at the user's next sign-in. Sync never removes manual memberships.

It returns a `GrantSnapshot` (ids and current config revision) recorded on the request. Declared
dependencies grant nothing. Rollback of a release never touches grants.

Operations: `sql.query`, `search.query`, `vector.search`, `model.generate`, `model.embed`, `model.decide`
(a typed decision on a model resource's generation endpoint; [DECISIONS.md](DECISIONS.md)).
Migrations live in `migrations/` and are embedded at compile time; `crates/kernel/build.rs`
rebuilds the kernel when a migration file changes.
CI applies the base migrations, upgrades to the candidate schema, and lints new files with
Squawk in transaction mode. Set local lock and statement timeouts before DDL. If an individual
statement needs a lint exception, explain why next to the statement and suppress only that rule.

## Errors

JSON body `{"error": {"code": "...", "message": "...", "request_id": "...", "field": "...",
"fix": "..."}}`, `field` and `fix` optional ([HTTP-ROUTES.md](HTTP-ROUTES.md)). Stable codes:
`unauthenticated` 401, `forbidden` 403, `app_context_mismatch` 403, `csrf_failed` 403,
`not_found` 404, `unknown_origin` 421, `validation_failed` 422, `unsupported_capability` 422,
`unsupported_option` 422 (an option outside the resource's capability matrix),
`decision_invalid` 422 (a decision's answer failed its contract), `conflict` 409,
`idempotency_conflict` 409, `key_expired` 422, `allowance_exhausted` 429,
`overloaded` 503, `storage_pressure` 503, `egress_budget_exhausted` 503, `upstream_failed` 502,
`unavailable` 503, `internal` 500. Messages never include SQL, provider bodies, secrets or traces.
A malformed JSON body, query string or path parameter is `validation_failed`.

## Releases

In [RELEASES.md](RELEASES.md).

## Resources and accounting

In [RESOURCES-AND-ACCOUNTING.md](RESOURCES-AND-ACCOUNTING.md).

## Operations

- `GET /healthz` and `GET /readyz`: [HTTP-ROUTES.md](HTTP-ROUTES.md).
- Shutdown: stop accepting, wait `shutdown_grace_secs` for in-flight requests, flush the egress
  counters (also bounded by `shutdown_grace_secs`), wait up to `shutdown_grace_secs` plus 5 seconds
  for paid owners to drain, then mark still-open paid operations `unresolved` and flush telemetry
  for up to five seconds. The configured waits total up to 70 seconds at the default grace of 20,
  plus the ledger write. Compose and Kubernetes allow 80 seconds. Increase that limit when
  increasing `shutdown_grace_secs`. If the process is killed first, startup marks operations left
  `reserved` or `dispatched` `unresolved` with reason
  `process_restart`, and closes request rows left `started` as `process_restart`.
- Control database: a pool of 16 connections, a 5-second acquire wait, and a 120-second session
  `statement_timeout` on every connection (`kernel::Kernel::connect`).
- Migrations run before every command except `pack`, `verify-backup` and `check-config`, on one
  connection with a 30-second `lock_timeout`. Under `serve` a 75-second bound per statement and
  per run keeps them inside the deploy's health wait (`server/src/main.rs`); a run that hits it
  exits and the deploy rolls back. `kurokeep migrate` has no bound: a long migration runs in a
  maintenance window (recovery set, stop the server, `kurokeep migrate` from the new image,
  promote). Going back after that is a restore, not a rollback.
- Logs: errors, refusals and a few lifecycle lines (listening, retention pruning, retired releases removed, shutdown drain), never bodies, prompts, model text, SQL rows, documents,
  cookies, tokens or credentials. There is no per-request log line.
- Retention: hourly, in batches of `retention_batch` (row deletes repeat until the backlog is gone
  or 2 minutes pass). Request metadata, audit events (`access::prune`) and rejected upload rows
  older than `retention_days` are deleted, except unresolved operations and idempotency records
  still inside their window; expired sessions and login flows go too. The text of an interrupted
  document ingest is cleared once its retry window passes
  ([RESOURCES-AND-ACCOUNTING.md](RESOURCES-AND-ACCOUNTING.md)). A release retired more than
  `retention_days` ago loses its files and stored manifest, but its row stays and keeps the
  release id claimed. Active, validated and staged releases keep their files.
- Manifest cache: parsed manifests of servable releases stay in memory up to an estimated
  32 MiB, least recently used evicted first (a manifest near the upload limits is about 10 MiB).
  Concurrent misses for one release share one load, and at most two loads run at once.
- Sign-in cost: an origin serves `/auth/*` or `/_mw/auth/*` only when login is enabled
  (`login`, default on for the management origin, off for app origins; preview never), else
  404. At most 10,000 unexpired login flows per host, so a flood on one host cannot refuse sign-in
  on the console.
- Admission refuses new paid work when free disk is below `min_free_disk_bytes`; uploads reserve
  more ([RELEASES.md](RELEASES.md)).
- Operator CLI: `kurokeep <command>` inside the host's gateway container. `app-ensure <app>
  <display_name> <public|protected> [--header-policy file.json]` creates or updates an app,
  `release-stage <app> <archive>` stages a local archive, `release-status <app>` reads the active
  release and `release_version`, and `release-activate <app> <release> --expected-version N`
  activates. Each calls the same function as the matching admin route, with no session and no
  authorization check. Trust boundary: only a privileged host administrator who can exec into the
  container can invoke the CLI directly (for example via restricted remote shell or deployment
  automation configured outside Kurokeep). Every action is audited with `actor_principal` NULL and
  `"source": "cli"` in the detail, and staged releases record `uploaded_by` NULL.
  `deploy/publish-frontend.sh` is the non-interactive release path that uses it
  ([OPERATIONS.md](OPERATIONS.md)).
- Backup and restore: [OPERATIONS.md](OPERATIONS.md) and [RECOVERY.md](RECOVERY.md).

## HTTP routes

The route table and request and response shapes are in [HTTP-ROUTES.md](HTTP-ROUTES.md).

- Model routing aliases (`model_routes`, `/api/v1/admin/routes*`) resolve ordered `failover` or `weighted` candidates across `/v1/chat/completions`, `/v1/messages`, and `/v1/responses` via shared gateway dispatch (`crates/resources/src/gateway_dispatch.rs`). When an admission gate returns `503`/`429` or an upstream stream fails before sending output, the gateway automatically releases any reservation and tries the next granted target model, reporting `x-kurokeep-route` and `x-kurokeep-model` headers.
- OpenAI Responses (`POST /v1/responses`, `GET /v1/responses/{id}`, `DELETE /v1/responses/{id}`) authenticates with `Authorization: Bearer kkp_...` (or legacy `kgk_...`), gates stateful persistence and `previous_response_id` chains (depth `<= 64`) behind `apps.store_threads` opt-in (keeping `store: false` stateless), applies mandatory PII/secret storage redaction, fences stale chains with `apps.threads_generation`, and preserves `DELETE` self-erasure after opt-out.
- Anthropic Messages (`POST /v1/messages`) accepts `x-api-key` or `Authorization: Bearer` (failing closed on conflicting auth headers), returns Anthropic `{"type":"error","error":{"type","message"}}` envelopes, and enforces the same capability matrix, guardrails, and microdollar reservations.
- Streamable HTTP MCP (`POST /mcp`) authenticates virtual API keys (`Bearer kkp_...` or legacy `kgk_...`) on management and app origins and reuses Kurokeep's SQL (`app_api`), search (`search`), model/guardrails (`generate`, `guardrails`), and prompt (`prompts`) pipelines so three-way grants, corpus/document filters, and budgets apply identically. Approved upstream MCP tools (`upstream__*`, `mcp.call` scope) pass pinned-hash, per-tool grant, schema and guardrail checks ([MCP-UPSTREAMS.md](MCP-UPSTREAMS.md)).
- Operator observability endpoints (`/api/v1/admin/usage/breakdown` and `/api/v1/admin/metrics`) export aggregate counts, token totals, microdollar costs, and guardrail hit metrics without exposing prompt, response, or SQL row content. Optional `[telemetry]` config exports metadata-only OpenTelemetry GenAI (`gen_ai.*`) traces and histograms over OTLP/HTTP JSON with W3C `traceparent` propagation.
