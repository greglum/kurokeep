# Recovery

Three recovery operations exist, and they are separate. Pick the smallest one that fixes the
problem.

| Problem | Operation | Touches |
| --- | --- | --- |
| A new server build misbehaves | Image rollback | The container image only |
| A new frontend release misbehaves | Frontend rollback | `apps.active_release` only |
| The control database or artifact disk is lost or corrupt | Database and artifact restore | Everything, from a backup |

## Image rollback

Deploy the previous image by its recorded digest. Migrations only move forward, so the older
image cannot run on a newer schema: `promote.sh rollback` refuses a rollback across a schema
change, and the way back is a restore (below). Grants, releases, sessions and accounting stay as they are. A promotion that changes
the schema and then fails leaves the server and Caddy stopped instead of starting the previous
image; its output names the recovery set it took first. It also renames `.env` to `.env.failed`,
so neither a reboot nor another promotion starts the failed image. To recover, run
`bash /srv/middleware/current/host/recovery.sh recover <stamp>` with the set the promotion named.
Seeing `.env.failed`, it first puts the previous release back: `config/middleware.toml.prev`,
`site.env.prev` and `.env.prev` over the live files, `current` pointed at the release of the image
in `state/current`, and PostgreSQL started. It then restores and promotes as below, running its own
copy of the script throughout; `.env.failed` is kept as `.env.failed.<stamp>`. If a `*.prev` file
is missing it refuses and names it.

## Frontend rollback

Activate the earlier release through the console or
`POST /api/v1/admin/apps/{app}/activate` with `{release, expected_version}`. A stale
`expected_version` returns `409 conflict`; reload and retry. Pages already open keep loading their
own release's files from `/_r/<release>/`, so nothing breaks mid-session. Rollback never changes
grants: access revoked after the release was built stays revoked.

## Backups

A recovery set is three files in one directory:

- `control.dump`: `pg_dump --format=custom` of the control database, taken on an exported
  repeatable-read snapshot.
- `artifacts.tar`: every release directory that snapshot lists as `validated` (the active release
  included), as `<app>/<release>/...`.
- `recovery-manifest.json`: SHA-256 and size of each part, the latest applied migration version,
  the release list, the active release per app, the snapshot id, and `snapshot_at`: the UTC start
  of the snapshot transaction. `snapshot_at` is the moment the restored state describes; the
  steps below measure from it.

`deploy/host/backup.sh` writes one with `recovery.sh set`, which works in two steps. `kurokeep
backup <dir>` exports the snapshot, prints `snapshot <id> <database>` and waits. The host then runs `pg_dump`
in the postgres container on that snapshot, as the control role over the container's socket, and
writes its output into the set through the middleware container. Only then does it send `done`,
and the backup writes the tar and the manifest. Without `done` the backup fails. The middleware
image has no PostgreSQL client, so the dump always comes from the server's own version.

`kurokeep verify-backup <dir>` recomputes every digest and fails on any mismatch; `backup.sh`
runs it before uploading. Copy the whole directory off the host; a set is only useful complete.

## Interrupted uploads

A restart during an upload clears the staging directory. An upload still arriving or extracting
has no row yet, so nothing is listed. One that had finished extracting has a row, which the
restart closes as `rejected` ("upload interrupted by a restart"). If its files had already been
moved into `artifacts/<app>/<release>/`, startup removes them before closing the row. Either way,
upload the same release id again; nothing needs removing by hand.

## Database and artifact restore

Restore is an explicit operator procedure. Always restore into an isolated copy first, never over
the live database and artifacts: the database `mw_restore`, and `data/restore/artifacts` and
`data/restore/staging` (`/var/lib/middleware/restore/` in the container). On the host, as root:

| Task | Command |
| --- | --- |
| Prove a set restores (a drill: the copy is removed afterwards) | `bash /srv/middleware/current/host/recovery.sh drill <stamp>` |
| Restore a set and make it live, in one command (`restore`, then `promote`) | `bash /srv/middleware/current/host/recovery.sh recover <stamp>` |
| Restore a set into the copy only | `bash /srv/middleware/current/host/recovery.sh restore <stamp>` |
| Make that copy live | `bash /srv/middleware/current/host/recovery.sh promote <stamp>` |
| Turn the held resources back on after the wait (`promote` schedules this) | `bash /srv/middleware/current/host/recovery.sh reenable <stamp>` |

`<stamp>` is the set's UTC directory name, from `aws s3 ls s3://<bucket>/backups/` or
`ls /srv/middleware/data/backups`. A set the host no longer keeps is copied in from S3 with the
instance role: into a temporary directory beside `data/backups/<stamp>`, verified there, then renamed
into place, so an interrupted download is retried on the next run. A set on the host that fails
verification (such as the manifest-only directory an interrupted download left before this) is
moved aside to `data/backups/.<stamp>.unverified.*` and copied in again. PostgreSQL must be running; the middleware server need not be. Every command holds
`state/promote.lock`; a scheduled `reenable` waits up to 15 minutes for it, the others refuse. `recover`
releases it between restore and promote: if a backup takes it in between, promote refuses; run
`recovery.sh promote <stamp>` once the backup ends. `drill` and `restore` refuse to start when `mw_restore` or `data/restore` exists or when the
live `secrets/control_db_url` names `mw_restore`. To remove a copy you no longer need:
`docker compose --project-directory /srv/middleware -f /srv/middleware/current/compose.yaml exec -T postgres psql -U postgres -c 'DROP DATABASE mw_restore'`,
then the same prefix with `run --rm --no-deps -T --entrypoint rm middleware -rf /var/lib/middleware/restore`.

`restore` does steps 1 to 5 and then checks the copy against `recovery-manifest.json`: the
migration version, every app's active release, and a directory for every listed release. Any
failure removes the copy; `drill` removes it after the checks pass too.

1. Verify the set's digests with `kurokeep verify-backup`.
2. Create `mw_restore` closed to other roles, add pgvector as the superuser while it still owns
   the database (it is not a trusted extension), hand the database to the control role, and run
   `pg_restore --no-owner --no-comments --exit-on-error` in the postgres container as the control
   role. `--no-comments` skips `COMMENT ON EXTENSION`, which only the extension's owner may run.
3. Carry revocations over from the live database (next section): remove each grant it no longer
   has (user-app, group-app, app-resource, user-resource, group-resource, corpus grants, group
   memberships, and removed groups), turn off each operator flag, app, resource and connection it
   has off, make protected each app it protects, deny private networks to each connection it
   denies them, revoke each API key that is revoked or missing there, turn off or keep public each
   upstream MCP server it has off or public, and turn off a restored upstream whose endpoint
   differs from live. Revoke MCP tool approvals unless the endpoint and hash still match and
   remove grants live no longer holds. Keep each guardrail lock active there
   ([below](#guardrail-locks)). An app stores conversations after the restore only if both the
   backup and the live database have storage on. It keeps the greater conversation generation
   of the two, so responses stored before an
   opt-out stay fenced. A restore with `--grants-as-of-snapshot`, from a backup older than
   migration 2020_threads, or from a backup older than the app does not carry the generation (the
   last matters when the app ID is created again): after one, a later restore of a set taken
   before it can make responses from before an opt-out readable while storage is on. Native threads have no generation: as on a live server, they are readable
   whenever storage is on.
4. Remove every session and preview, and hold every resource that does paid work: model resources,
   and vector resources on a managed search connection (Azure AI Search, Bedrock Knowledge Bases,
   Vertex AI Search), whose queries are priced and reserved on the vector resource itself. Only
   resources still enabled after step 3 are held, so `reenable` never turns on one an operator had
   turned off by promotion time (with `--grants-as-of-snapshot` there is no step 3: check the held
   list by hand). To keep one held after promotion, remove its line from the list before step 8. They are listed in `state/restore-<stamp>.held`. Everyone signs in again. The held
   resources stay off until `idempotency_window_secs` plus `idempotency_future_skew_secs` (24 hours
   and 60 seconds by default) have passed since `promote` stopped the old server: idempotency keys
   the old server accepted after the snapshot are missing from the copy, and a client may retry
   one for that long, so turning the resources on sooner could dispatch paid work a second time. Other vector resources need no
   hold: a pgvector or store search pays only for its query embedding, which is reserved on the
   embedding model resource.
5. Extract the artifacts into `data/restore/artifacts`, on the same filesystem as
   `data/restore/staging` (releases are moved in by rename).

Then:

6. `recovery.sh promote <stamp>`. It refuses unless `mw_restore` holds that set (`restore` names
   it in the database's comment once every check passes). It stops the middleware server, carries
   over revocations made since `restore`, drops from the held list any resource the live database
   has turned off since, changes the database name in `secrets/control_db_url` to `mw_restore`,
   points `artifacts_dir` and `staging_dir` in `config/middleware.toml` at the copy, keeps the old
   files as `*.pre-restore`, runs `systemctl restart middleware`, and records when it stopped the
   old server in `state/restore-<stamp>.promoted`. If any step fails before the restart, it puts
   both files back and starts the old server again. It then schedules step 8 with `systemd-run`
   for when the wait in step 4 ends (`systemctl list-timers 'mw-reenable-*'`). Startup applies any newer
   migrations, closes uploads that were mid-flight, and marks every paid operation that was
   `reserved` or `dispatched` as `unresolved`. The restart also clears the in-memory guardrail
   policy cache. The copy keeps the policy generation from its backup, or the startup
   migration initializes it for older backups. A later `promote.sh` run with `--config` replaces
   `config/middleware.toml`, so that config must carry the restore directories too, or the server
   would read the old artifacts against the restored database.
7. Reconcile each `unresolved` operation in the console against the provider's own usage records,
   with a reason. Never rerun it: the provider may already have charged for it. The resources that
   could dispatch paid work are held, and an unresolved operation keeps its reservation, so this
   can follow promotion.
8. `recovery.sh reenable <stamp>` runs on its own from that timer. A timer does not survive a
   reboot: after one, or if `promote` could not schedule it, run it by hand. It refuses before the
   wait in step 4 has passed, when `mw_restore` does not hold that set, and
   unless `promote` finished (the live database is `mw_restore`); it turns the held resources back
   on and renames the list to `*.held.done`. Both the timer and `reenable` read the wait from
   `[limits]` in `config/middleware.toml` with a TOML parser (`python3` 3.11 or later on the host).
   The defaults apply only to a setting that is absent; if the file cannot be parsed, `promote`
   schedules no timer and `reenable` refuses.

### Restored grants are the backup's grants

A restore brings back the grants, publishers, operator flags and app settings as they were when
the backup was taken, minus every revocation the live database shows (step 3, repeated in step 6).
Grants added after the snapshot are not copied: restore is never an access rollback, and never a
way to undo a grant change. Disabled principals are the exception for now: the revocation step
does not yet carry `principals.disabled_at`, so a principal disabled after the snapshot is enabled
in the copy. Disable them again (audit action `principal.disable`) before promoting. Lowered app budgets and changed header policies are not carried over
either: set them again in the console after promoting.

The comparison needs the live database. When it is lost or cannot be read, `drill`, `restore`,
`promote` and `recover` refuse; rerun them with `--grants-as-of-snapshot` to keep the backup's grants unchanged, then
re-apply each revocation made at or after `snapshot_at` by hand from exported audit logs: removed
user-app access, group-app access, app-resource, user-resource, group-resource, corpus and document grants,
group memberships, publisher grants, revoked API keys, operator demotions, disabled principals, disabled apps, resources or connections, apps made protected, connections
denied private networks, conversation storage turned off, and guardrail locks ([below](#guardrail-locks)). For an app whose storage the
backup has on and that was turned off afterwards, turn it off even if it was later turned back on:
that step fences the restored responses. Leave it off unless the audit log
shows it was later turned back on. Leave an app the backup
has off as it is. A demoted operator who is still
listed in the config's `bootstrap_operators` is made an operator again at the next start, so remove
them from that list first.

### Guardrail locks

A caller locked by a guardrail on the live database stays locked after a restore, until the live
lock's own expiry. If the copy has an active lock for the same policy, app and principal, the later
expiry applies. A lock is skipped when its app or principal is not in the copy. Guardrail hits
recorded after the backup are not carried, so a caller's count toward a future lock restarts from
the backup's hits.

Unlocks are not carried over. A lock the copy had, from the backup or from an earlier `restore`
step, stays until its own expiry even if it was cleared on live since. Clear it again in the console
after promoting.

If the copy has the app and the principal but the backup is older than the lock's policy (or than
migration 2014_guardrails), the copy cannot hold the lock. `drill`, `restore`, `promote` and
`recover` then fail and name such locks, one per policy, app and principal: if live has more for the
same three, a retry names the next. Restore a newer set, or accept that the caller gets
back in: clear the lock on the live database first, in the console or, when the server is stopped,
with `UPDATE guardrail_locks SET cleared_at = now() WHERE id = '<lock id>'` there. That update writes
no `guardrail.lock_clear` audit event, so record the lock ID and the time for a later recovery. To keep the
caller out, first remove their access to the app, direct and through groups; the restore carries
that over.

With `--grants-as-of-snapshot`, no locks are carried over and there is no command to create one.
For each `guardrail.lock` audit event at or after `snapshot_at` with no later `guardrail.lock_clear`
or recorded manual unlock for the same lock, add the event's `lock_minutes`
to its time. Until that expiry, remove the caller's access to the app, direct and through groups.

### What a restore cannot recover

- Uploads and activations after the backup. Upload the releases again; the release ids are free.
- Public egress counts after the backup. The month's count restarts from the backed-up value.
- Paid operations started after the backup. Their provider charges exist but no record does;
  check the provider's usage for the gap.
