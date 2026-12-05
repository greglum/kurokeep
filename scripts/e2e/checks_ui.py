"""Local E2E checks for preview, accessibility, subpath routing, and forms."""

from __future__ import annotations

import os
import re
import time
from contextlib import ExitStack
from typing import Any

from checks_access import generate
from checks_preview import DEMO_APP, ac14 as ac14, ac14_render as ac14_render, browser, cookies_for
from checks_releases import _grant, op
from stack import CONSOLE, SUBPATH_PORT, WORKBENCH, State, compose, expect, psql, request, sign_in, wait_http

SUB_CONSOLE = f"http://console-sub.localhost:{SUBPATH_PORT}"
SUB_WORKBENCH = f"http://workbench-sub.localhost:{SUBPATH_PORT}"


def ac12(st: State) -> dict[str, Any]:
    o, user = op(st), st["user"]
    nonop = sign_in(CONSOLE, "user-1")
    fresh = os.environ.get("E2E_FRESH") == "1" and bool(os.environ.get("E2E_PROJECT"))
    refusal_proof = {"result": "SKIPPED", "reason": "requires a fresh fixture project"}
    opc = cookies_for(o)
    workbench = {"url": f"{WORKBENCH}/", "cookies": cookies_for(user)}
    panel = "[role=tabpanel]:not([hidden])"
    max_tokens = {"fill": {"selector": f'{panel} input[name="max_tokens"]', "value": "48"}}
    console = [
        ("apps", "#/apps"),
        ("app-detail", f"#/apps/{DEMO_APP}"),
        ("resources", "#/resources"),
        ("connections", "#/resources/connections"),
        ("routing", "#/resources/routing"),
        ("prompts", "#/resources/prompts"),
        ("access", "#/access"),
        ("groups", "#/access/groups"),
        ("overview", "#/overview"),
        ("audit", "#/operations/audit"),
        ("guardrails", "#/operations/guardrails"),
        ("unresolved-empty", "#/operations/unresolved"),
    ]
    targets = [
        {
            "name": f"console-{n}",
            "url": f"{CONSOLE}/{h}",
            "cookies": opc,
            **({"keyboard": 25} if n in ("apps", "access") else {}),
        }
        for n, h in console
    ]
    targets += [
        {"name": "console-signed-out", "url": f"{CONSOLE}/#/apps", "cookies": []},
        {"name": "console-denied", "url": f"{CONSOLE}/#/apps", "cookies": cookies_for(nonop)},
        {
            "name": "workbench-main", **workbench,
            "keyboard": 20, "interaction": "tabs", "media": True,
        },
        {
            "name": "workbench-sql",
            **workbench,
            "steps": [{"clickRole": {"role": "tab", "name": "SQL"}}],
        },
        {
            "name": "workbench-search",
            **workbench,
            "steps": [{"clickRole": {"role": "tab", "name": "Search"}}],
        },
        {
            "name": "workbench-streaming",
            **workbench,
            "interaction": "stream",
            "natural": True,
            "media": True,
            "steps": [
                {"clickRole": {"role": "tab", "name": "Generate"}},
                {"fill": {"selector": "textarea[name=prompt]", "value": "[[slow]] [[long]] streaming state"}},
                max_tokens,
                {"submit": f"{panel} button[type=submit]"},
            ],
        },
        {
            "name": "console-threads-toggle", "url": f"{CONSOLE}/#/apps/{DEMO_APP}",
            "cookies": opc, "interaction": "app-toggle", "appId": DEMO_APP, "desktopOnly": True,
        },
        {
            "name": "workbench-threads-retry", **workbench, "interaction": "retry", "desktopOnly": True,
        },
        {
            "name": "workbench-answer-stop", **workbench, "interaction": "stream", "submitLabel": "Answer", "desktopOnly": True,
            "steps": [
                {"clickRole": {"role": "tab", "name": "Answer with sources"}},
                {"fill": {"selector": "textarea[name=question]", "value": "[[slow]] [[long]] visitor hours"}},
                max_tokens,
                {"submit": f"{panel} button[type=submit]"},
            ],
        },
    ]
    apps = o.get("/admin/apps?limit=200")
    expect(apps.status == 200, f"app list for accessibility fixtures: {apps.brief()}")
    wb = next(a for a in apps.json["items"] if a["id"] == "workbench")
    with ExitStack() as restore:
        stranger = None
        if fresh:
            nobody = sign_in(WORKBENCH, "user-2", app=True)
            refusal = request(f"{WORKBENCH}/", cookies=nobody.cookies)
            expect(refusal.status == 403, f"expected ungranted fixture actor: {refusal.brief()}")
            refusal_proof = {**refusal.brief(), "content-type": refusal.headers.get("content-type")}
            uid = next(p["id"] for p in o.get("/admin/principals?limit=200").json["items"] if p["subject"] == "user-2")
            grant = {"type": "user_app", "principal_id": uid, "app_id": "workbench"}
            r = o.post("/admin/grants", grant)
            expect(r.status == 201, f"create temporary Workbench grant: {r.brief()}")
            restore.callback(_grant, st, grant, "DELETE")
            stranger = sign_in(WORKBENCH, "user-2", app=True)
            r = stranger.get("/app")
            expect(r.status == 200 and r.json["resources"] == [] and r.json["stored_thread_count"] == 0,
                   "unexpected data on the erase fixture actor")

        demo = next(a for a in apps.json["items"] if a["id"] == DEMO_APP)
        if demo["store_threads"]:
            r = o.call("PATCH", f"/admin/apps/{DEMO_APP}", {"store_threads": False})
            expect(r.status == 200, f"prepare demo thread toggle: {r.brief()}")

        def restore_demo() -> None:
            r = o.call("PATCH", f"/admin/apps/{DEMO_APP}", {"store_threads": demo["store_threads"]})
            expect(r.status == 200, f"restore demo thread setting: {r.brief()}")

        restore.callback(restore_demo)
        if not wb["store_threads"]:
            r = o.call("PATCH", "/admin/apps/workbench", {"store_threads": True})
            expect(r.status == 200, f"enable threads for accessibility fixture: {r.brief()}")

            def restore_threads() -> None:
                r = o.call("PATCH", "/admin/apps/workbench", {"store_threads": False})
                expect(r.status == 200, f"restore Workbench thread setting: {r.brief()}")

            restore.callback(restore_threads)

        fixture_group = "accessibility-fixture-group"
        r = o.post("/admin/groups", {"id": fixture_group, "display_name": "Accessibility fixture group"})
        expect(r.status == 201, f"create accessibility group: {r.brief()}")

        def remove_group() -> None:
            r = o.call("DELETE", f"/admin/groups/{fixture_group}")
            expect(r.status == 204, f"remove accessibility group: {r.brief()}")

        restore.callback(remove_group)

        for owner in (user, stranger) if stranger else (user,):
            r = owner.post("/threads", {"title": "Accessibility fixture conversation", "default_model": "fixture-model"})
            expect(r.status == 201, f"create accessibility conversation: {r.brief()}")
            thread_id = r.json["id"]

            def remove_thread(session=owner, tid=thread_id) -> None:
                r = session.call("DELETE", f"/threads/{tid}")
                expect(r.status in (200, 404), f"remove accessibility conversation: {r.brief()}")

            restore.callback(remove_thread)
            if owner is user:
                targets.append({
                    "name": "workbench-thread-stop", **workbench,
                    "interaction": "stream", "stopLabel": "Stop viewing", "submitLabel": "Send turn", "desktopOnly": True,
                    "steps": [
                        {"clickRole": {"role": "tab", "name": "Threads"}},
                        {"click": f'[data-thread-id="{thread_id}"] button.row-main'},
                        {"fill": {
                            "selector": 'textarea[aria-describedby="thread-msg-keys"]',
                            "value": "[[slow]] [[long]] fixture conversation",
                        }},
                        max_tokens,
                        {"submit": f"{panel} .card-form button[type=submit]"},
                    ],
                })

        targets.append({
            "name": "console-group-error", "url": f"{CONSOLE}/#/access/groups", "cookies": opc,
            "interaction": "group-error", "groupId": fixture_group, "desktopOnly": True,
        })
        if stranger:
            targets.extend([
                {"name": "workbench-erase", "url": f"{WORKBENCH}/", "cookies": cookies_for(stranger),
                 "interaction": "erase", "desktopOnly": True},
                {"name": "workbench-empty", "url": f"{WORKBENCH}/", "cookies": cookies_for(stranger)},
            ])
        res = browser({"task": "a11y", "targets": targets, "widths": [320, 640, 1024, 1280], "schemes": ["light", "dark"]})
    rows, problems = [], []
    for r in res:
        v = r.get("violations") or []
        rows.append({
            k: r[k] for k in (
                "target", "width", "scheme", "mode", "state", "overflowPx", "error", "pageErrors", "keyboard", "interaction",
                "axeScans",
            ) if k in r
        } | {"violations": v})
        tag = f"{r['target']}@{r['width']}/{r['scheme']}/{r['mode']}"
        if r.get("error"):
            problems.append(f"{tag}: {r['error']}")
        if v:
            problems.append(f"{tag}: axe {[(x['id'], x['impact'], x['nodes']) for x in v]}")
        if (r.get("overflowPx") or 0) > 0:
            problems.append(f"{tag}: horizontal overflow {r['overflowPx']}px")
        state = r.get("state") or {}
        if state:
            if not state.get("h1") or not state.get("title"):
                problems.append(f"{tag}: missing page heading or title")
            if r["target"].startswith("workbench-") and r["target"] != "workbench-empty":
                if not state["title"].endswith(" · Kurokeep"):
                    problems.append(f"{tag}: Workbench page title did not name Kurokeep")
            if r["target"] == "workbench-empty" and state["h1"] != "Nothing granted yet":
                problems.append(f"{tag}: expected Workbench access recovery state")
            if r["mode"] != "forced-colors" and (state.get("borderContrast") or 0) < 3:
                problems.append(f"{tag}: input border contrast below 3:1 ({state.get('borderContrast')})")
            if state.get("forcedColors") != (r["mode"] == "forced-colors"):
                problems.append(f"{tag}: unexpected forced-colors media state")
            if state.get("reducedMotion") != (r["mode"] == "reduced-motion"):
                problems.append(f"{tag}: unexpected reduced-motion media state")
        flags = state.get("flags") or []
        if flags and r["target"] != "workbench-empty":
            problems.append(f"{tag}: {flags}")
        if r.get("pageErrors"):
            problems.append(f"{tag}: page errors {r['pageErrors'][:2]}")
        for k in r.get("keyboard") or []:
            if not k["focusVisible"]:
                problems.append(f"{tag}: focus not visible on {k['tag']} {k['name']!r}")
                break
    # Fixed management headers (console files and API) and the workbench app's header policy.
    want = [
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "cross-origin-opener-policy",
        "permissions-policy",
    ]
    surfaces = {
        "console /": request(f"{CONSOLE}/"),
        "console /api/v1/me": request(f"{CONSOLE}/api/v1/me", cookies=o.cookies),
        "console /auth/login": request(f"{CONSOLE}/auth/login?return_to=/"),
        "workbench / (app header_policy)": request(f"{WORKBENCH}/", cookies=user.cookies),
    }
    headers = {k: {h: r.headers.get(h) for h in want} for k, r in surfaces.items()}
    for k, hv in headers.items():
        missing = [h for h, v in hv.items() if not v]
        if missing:
            problems.append(f"{k}@http: missing security headers {missing}")
    ev = st["_ev"]
    ev["security_headers"] = headers
    ev.update({"no_access_user_gets": refusal_proof, "views": rows})
    # One line per distinct problem, with the views it appeared in.
    grouped: dict[str, list[str]] = {}
    for p in problems:
        tag, _, what = p.partition(": ")
        grouped.setdefault(what, []).append(tag)
    ev["problems"] = [{"problem": k, "views": v} for k, v in grouped.items()]
    expect(
        not problems,
        f"{len(grouped)} distinct problems: " + " | ".join(f"{k} [{len(v)} views]" for k, v in grouped.items()),
    )
    return ev


def ac15(st: State) -> dict[str, Any]:
    ev = st["_ev"]
    # Clone the fixture state. Each serving process needs its own database and storage.
    copy_dir = "/var/lib/middleware/subpath"
    container = ("exec", "-T", "middleware")
    with ExitStack() as cleanup:
        psql("postgres", "CREATE DATABASE mw_e2e_subpath OWNER mw_control")
        cleanup.callback(psql, "postgres", "DROP DATABASE mw_e2e_subpath")
        compose(
            "exec", "-T", "postgres", "bash", "-o", "pipefail", "-c",
            "pg_dump -U mw_control -Fc mw_control | pg_restore -U postgres --exit-on-error -d mw_e2e_subpath",
        )
        compose(*container, "mkdir", copy_dir)
        cleanup.callback(compose, *container, "rm", "-rf", copy_dir)
        compose(*container, "cp", "-a", "/var/lib/middleware/artifacts", f"{copy_dir}/artifacts")
        cleanup.callback(compose, "rm", "-sf", "middleware-subpath", profile=True)
        compose("up", "-d", "--no-deps", "middleware-subpath", profile=True)
        wait_http(f"{SUB_CONSOLE}/readyz", seconds=90)
        index = request(f"{SUB_CONSOLE}/platform/")
        cfg = request(f"{SUB_CONSOLE}/platform/config.json")
        assets = re.findall(r'(?:src|href)="\./(assets/[^"]+)"', index.body.decode(errors="replace"))
        asset_status = {a: request(f"{SUB_CONSOLE}/platform/{a}").status for a in assets}
        ev["http"] = {
            "/platform/": index.status,
            "config.json": cfg.json,
            "assets": asset_status,
            "/ (outside base)": request(f"{SUB_CONSOLE}/").status,
            "/platform/deep/link (SPA path)": request(f"{SUB_CONSOLE}/platform/operations").status,
        }
        expect(
            index.status == 200 and assets and all(s == 200 for s in asset_status.values()),
            f"subpath index/assets {ev['http']}",
        )
        expect((cfg.json or {}).get("basePath") == "/platform/", f"config.json {cfg.json}")
        b = browser({"task": "subpath", "console": SUB_CONSOLE, "subject": "operator-1"})
        ev["browser"] = b
        expect(
            b["landedPath"] == "/platform/" and b["landedHash"] == "#/operations/audit",
            f"sign-in round trip landed on {b['landedPath']}{b['landedHash']}",
        )
        expect(
            any(r.startswith("200 ") and r.endswith("/api/v1/admin/audit") for r in b["responses"]),
            "audit API not loaded after sign-in",
        )
        s = sign_in(SUB_CONSOLE, "operator-1")
        ev["api_me"] = s.get("/me").status
        w = sign_in(SUB_WORKBENCH, "user-1", app=True)
        status, events = generate(w, "subpath stream check", 8)
        names = [n for n, _ in events]
        ev["sse"] = {"status": status, "events": names}
        expect(
            ev["api_me"] == 200 and status == 200 and names[0] == "start" and names[-1] == "done",
            f"API/SSE {ev['api_me']} {status} {names}",
        )
    return ev


def _form_problems(b: dict, server: dict) -> list[str]:
    dup, table = b.get("duplicate") or {}, b.get("grantsTable") or {}
    problems = []
    if dup.get("ariaInvalid") != "true" or not dup.get("focused"):
        problems.append(f"duplicate ID not marked or focused: {dup}")
    if "conn-new-id-error" not in (dup.get("describedBy") or []):
        problems.append(f"ID field not described by its error: {dup.get('describedBy')}")
    if "already exists" not in (dup.get("errorText") or ""):
        problems.append(f"duplicate error text {dup.get('errorText')!r}")
    if dup.get("errorColor") != dup.get("borderColor"):
        problems.append(f"error {dup.get('errorColor')} and invalid border {dup.get('borderColor')} differ")
    if (table.get("overflowPx") or 0) > 0 or table.get("removeOutside"):
        problems.append(f"Grants table does not fit at 1280: {table}")
    if not (server["connection"] and server["resource"]):
        problems.append(f"server state {server}")
    if server["grants_left"] or not b.get("removeGone"):
        problems.append(f"grant not removed: {server['grants_left']} left")
    if b.get("pageErrors"):
        problems.append(f"page errors {b['pageErrors'][:2]}")
    return problems


def forms(st: State) -> dict[str, Any]:
    """The console's forms in the browser: connection, duplicate ID inline, model resource, grant."""
    o, ev = op(st), st["_ev"]
    run = format(int(time.time()), "x")
    conn, res = f"e2e-conn-{run}", f"e2e-model-{run}"
    # One unbroken 200-character name, the longest the server takes: the Grants table must wrap it.
    name = (f"journey-{res}-" + "long" * 50)[:200]
    grant = {"type": "app_resource", "app_id": DEMO_APP, "resource_id": res, "operation": "model.generate"}
    try:
        b = browser(
            {
                "task": "forms",
                "console": CONSOLE,
                "cookies": cookies_for(o),
                "connection": conn,
                "resource": res,
                "resourceName": name,
                "app": DEMO_APP,
                "baseUrl": "http://127.0.0.1:9091/v1",
            }
        )
        ev["browser"] = b
        conns = {c["id"] for c in o.get("/admin/connections?limit=200").json["items"]}
        model = next((r for r in o.get("/admin/resources?limit=200").json["items"] if r["id"] == res), None)
        left = o.get(f"/admin/grants?type=app_resource&resource_id={res}").json["items"]
        ev["server"] = {"connection": conn in conns, "resource": model is not None, "grants_left": len(left)}
        problems = _form_problems(b, ev["server"])
        expect(not problems, "; ".join(problems))
    finally:
        # Reruns use fresh IDs, and disabled leftovers take no new work. 404 where a step never ran.
        ev["cleanup"] = {
            "grant": o.call("DELETE", "/admin/grants", grant).status,
            "resource": o.call("PATCH", f"/admin/resources/{res}", {"enabled": False}).status,
            "connection": o.call("PATCH", f"/admin/connections/{conn}", {"enabled": False}).status,
        }
    return ev
