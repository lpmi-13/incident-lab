# Incident Lab implementation ledger

This file is the local handoff record. Update it immediately after each discrete task is finished. A task is complete only when its listed check has passed. Keep unfinished work in the queue below.

## Current state (2026-12-15)

- The implementation is in this repository. The owner-only iximiuz playground is `incident-lab-2a99a5d5` at `https://labs.iximiuz.com/playgrounds/incident-lab-2a99a5d5`. Its manifest uses five neutral-name digest-pinned GHCR rootfs packages and the default Support export scenario. The superseded playground and all five superseded packages have been removed.
- Authored live runs completed Support export one-key, Worker bundle one-key and two-key, and Release trace two-key. Live rotation, interruption, deleted-key repair, two-key failure after one containment, recovery from paused ingestion, and baseline maintenance were observed. The latest full PostgreSQL-backed suite passed on 2026-12-15 (`108 passed`, after redesign phase 6).
- The user clarified on 2026-12-05 that the remaining acceptance check is an automated start-to-remediation run, not an independent blind learner study. A fresh run of the current published playground passed that check with indexed-log discovery and exact-key remediation. The separate 35–45-minute open-browser-terminal behavior has not been measured. Room containment, tab changes and the in-place new-scenario control were published by the user as v4 on 2026-12-14; the new-scenario probe passed live on that version (see the live validation history). The user then published v5 on 2026-12-14 with the SIGTERM handlers, and `playground/manifest.yaml` pins v5. A live run of v5 passed the new-scenario probe, prompt pod shutdown and a headless-browser check of the new-scenario button (see the live validation history). On 2026-12-14 the user published redesign phase 1 as v6, which could not start a run: the controller waited for scope-grant events that the key service never ships to the index. The user published the fix as v7 on 2026-12-15. Only the ops image changed, and the local manifest and remote playground pin the same `rootfs:v7` digests. **v7 passed its live check on 2026-12-15** (see the live validation history): boot, gateway, index, bindings, the hash path, all three templates (including the first service-key rotation against a real Secret), three in-place resets, and memory. Generated secrets and evidence submissions are under ignored `.build/`.
- The next major work is the redesign agreed with the user on 2026-12-14 (see **Redesign plan** below). Phase 1 (key service, gateway, actor attribution) is built and passes local and live checks as v7. Phases 2 (test environment, `c03be46`), 3 (key console, `18b5e61`), 4 (evaluator, `ca96522`), 5 (Room, `0211a56`, with the report avenues in `d7f8112`) and 6 (three remediation paths, `2466390`) are built and pass local checks, one commit per phase on branch `auth-redesign`. **The user published all six as v8 on 2026-12-15**; the local manifest and the remote playground pin the same `rootfs:v8` digests (see the live validation history). v8 could not start a run: Forgejo failed under systemd before its setup ran (`200/CHDIR`), so the Room answered 502. **The user published the fix as v9 on 2026-12-15** (only the ops image changed), and **v9 passed its live check the same day** (see the live validation history): boot, all three remediation paths, both environments, wrong-key, outages in production, test and on the pipeline, resets, the Room, the console and the CI in a browser through a port-forward. Not yet checked: the CI through the iximiuz Room tab itself, which needs the owner's signed-in browser. The Forgejo fix (`04b71e0`), the probe fixes (`5e02a29`), `publish.sh` (`1ecab5a`) and the v9 pins are committed on `auth-redesign`. **v10** (`e57de29`, published 2026-12-15) stops the clients from sending placeholder keys at boot, restarts them when the first scenario is installed, and fixes an empty-debrief race; it passed its live check the same day, and the manifest pins it. **The user approved merging `auth-redesign` into `main` on 2026-12-15** (a fast-forward; `main` had no commits of its own). The redesign is complete except the owner's check of the CI through the iximiuz Room tab (queue item 1).

## Completed

### 2026-12-04 — Task 0: inspect plan and substrate

- Read the external lab design plan, the Break Team five-VM manifest, rootfs build, k3s deployment, and measured free-tier spike.
- Confirmed this repository starts empty, with no commits or existing implementation to preserve.
- Chosen implementation order: identity and business API; controller and evaluator; learner interface and CLI; deployment and log collection; integration tests and substrate validation.
- Check: inspected local references and repository status. No playground has been started or published.

### 2026-12-04 — Task 1: identity, audit, and business API

- Added PostgreSQL schema for tenants, principals, keyed credential hashes, per-key scopes, append-only audit events, orders, exports, and credits.
- Added HTTP endpoints for authentication, catalog/orders/exports/credits, key roster/history, replacement, revocation/deletion, initial bootstrap, and grant changes.
- Key secrets are HMAC-SHA256 hashed with a private pepper; ordinary API responses and JSON logs contain IDs only. Replacement returns a new raw value once to the caller.
- Check: `TEST_DATABASE_URL=postgresql://postgres:labtest@127.0.0.1:55432/labtest .venv/bin/pytest -q tests/test_identity.py` passed against local PostgreSQL 18 (`1 passed`).
- The disposable PostgreSQL test container was stopped and removed after the final checks. To rerun the tests, start a new `postgres:18` container named `incident-lab-test-pg` with `POSTGRES_PASSWORD=labtest`, `POSTGRES_DB=labtest`, and `127.0.0.1:55432:5432` published.

### 2026-12-04 — Task 2: private Support export controller and evaluator

- Added a private, seed-derived roster with 7 human and 4 service principals, 21 active keys, and expired/revoked distractors. The chosen support user has three separate keys.
- Added baseline grant change, normal and rejected traffic, diagnostic capture and access event, real attacker export/retries, evidence submission, tiered hints, explicit exercise end, and private debrief.
- Evaluator uses the live identity roster and requests through the edge endpoint. It rejects a still-active old secret, lost unaffected scopes, broken legitimate traffic, missing evidence, and unavailable dependencies. A sustained healthy interval is required.
- Raw values and answer mapping are persisted in one mode-0600 state file intended for `ops-01`; the selected diagnostic artifact is the deliberate exception.
- Check: `TEST_DATABASE_URL=postgresql://postgres:labtest@127.0.0.1:55432/labtest .venv/bin/pytest -q tests/test_identity.py tests/test_controller.py` passed (`2 passed`). The controller test used real HTTP servers and PostgreSQL.

### 2026-12-04 — Task 3: learner room and key CLI

- Added a responsive Room with system map, generic alert, health checks, log link, evidence form, tiered hints, operational verification, and debrief after completion or explicit end.
- Added `keys list/show/history/rotate/revoke/delete`. Service rotation creates a replacement, patches its Kubernetes Secret, waits for rollout, verifies the new key through the edge, then revokes the old key. An interrupted binding update leaves the old key active.
- Check: the PostgreSQL/HTTP integration test exercised `keys list/show/history/revoke`, fetched the room HTML and preflight, and confirmed no target ID in the initial page. Python compile and JavaScript syntax checks passed; the full local suite still reports `2 passed`.

### 2026-12-04 — Task 4A: five-VM build and local log-store probe

- Added the private `flexbox` manifest renderer for the five measured VM sizes, `noSSH` on ops, owner-only access, Room and terminal tabs, and a preflight init task. It requires five digest-pinned OCI references.
- Added build-time credential generation under ignored `.build/`, PostgreSQL 18 image with schema, baked k3s app image and one-shot manifest deployment, Nginx gateway and Room proxy, diagnostic artifact service, four bound service-client deployments, and file-tail forwarding to VictoriaLogs.
- Built all five rootfs images locally with `make images`. The first attempt exposed a PostgreSQL input-file permission error; it was fixed and the subsequent build passed. Rebuilt edge after excluding controller source from learner-visible images.
- Check: both Nginx configurations passed `nginx -t` (edge with a local `app-01` host mapping). A VictoriaLogs process from the ops image accepted JSON-line ingestion, returned the event from a LogSQL request-ID query, and served `/select/vmui/` with HTTP 200. Edge and API image listings contain no controller source. Python and JS syntax checks and the two PostgreSQL/HTTP tests pass.
- The disposable VictoriaLogs test container was stopped and removed after the probe. Images are local `:dev` only and have not been pushed or used in a playground.

### 2026-12-04 — Task 5A: authored variation and two-key logic

- Added Support export, Worker bundle, and Release trace scenario definitions. The latter two support an unused second exposed key; all key IDs and raw values derive from a private cryptographic seed, with seed replay. Support targets and in-use service-key bindings also vary by seed, so the authored template does not fix a credential ID or key slot.
- Worker bundle produces a bulk export; Release trace produces a large credit with a distinct client label and a short-lived k3s Job whose log contains the selected synthetic leak. The Job reads raw values from its selected Secret rather than embedding them in the Job command.
- Evidence accepts multiple credential and privilege event IDs. The evaluator checks every old secret, requires a live replacement for each exposed service key, rejects one-key containment in two-key cases, and checks healthy service-client traffic when deployed on k3s.
- Check: `TEST_DATABASE_URL=postgresql://postgres:labtest@127.0.0.1:55432/labtest .venv/bin/pytest -q --tb=short` passed (`10 passed`) after the final variation change, covering all five template/mode combinations, deterministic replay, wrong-key revocation, interrupted rotation, tombstone repair, manifest limits, and release Job construction. `make check` passed. These are local checks; the actual Job and service rollouts still need a VM run.

### 2026-12-04 — Task 6A: local full-stack smoke

- Added `e2e/local_stack.py`, a disposable Docker-network run using the built API, edge and ops images, PostgreSQL, VictoriaLogs, both Nginx proxies, and the real `keys` CLI.
- Check: `.venv/bin/python e2e/local_stack.py` passed: Room and log UI loaded, Support export leak/artifact and attacker action occurred, evidence was accepted, `keys revoke` disabled the affected key, and the evaluator reached complete after its stable window. The script stopped all containers and removed its temporary network.
- Added a recovery path for a mistakenly deleted service key: the revoked tombstone can issue a replacement, the CLI updates the binding, and the old key remains revoked. A PostgreSQL integration test verifies the tombstone repair. Dependency connection resets now leave evaluation failing instead of killing the controller loop.
- Final local test command: `TEST_DATABASE_URL=postgresql://postgres:labtest@127.0.0.1:55432/labtest .venv/bin/pytest -q --tb=short` passed (`10 passed`), including the manifest envelope test. `make check` passed.
- This check does not emulate k3s scheduling, the five VM limits, service-key rollout, or a blind learner run.
- The final `make images` run passed after pinning the Python base image digest and VictoriaLogs archive checksum and after the service-key tombstone repair.
- VictoriaLogs now has a 900 MiB systemd memory cap, a 256 MiB retention disk target, and one-day retention. The v1.55.0 binary exposes the configured disk flag; the updated ops image built and its systemd units passed `systemd-analyze verify`. The release Job now has non-root execution and memory/CPU limits.

### 2026-12-04 — Task 6A follow-up: final local image and token check

- Added an explicit `tools/prepare.py --rotate-admin-token` option and rotated the synthetic build admin token after a test exception included the earlier value in its subprocess arguments. The local stack helper now sanitizes Docker failures so command arguments do not appear in exception text.
- Rebuilt all five rootfs images with `make images`. Checked that the generated edge, ops, admin-token, and API Secret inputs agree on the replacement token without printing it.
- Reran `.venv/bin/python e2e/local_stack.py` against the rebuilt images. It passed the Room, both Nginx routes, leak artifact, real attack, CLI revocation, and evaluator. `make check` passed. Its containers and network were removed; the disposable PostgreSQL test container was stopped and removed too.
- These images remain local `:dev` tags. No image has been pushed, and no playground has been created.

### 2026-12-14 — Redesign phase 1: key service, gateway and actor attribution

- **Key service** (`lab/auth.py`, Deployment `auth-api`, 2 replicas, NodePort 30081), modelled on Unkey:
  - Keys are `nw_live_` (or `nw_test_`) plus 32 base62 characters. They are stored only as hex SHA-256 (`credentials.key_hash`), and the HMAC pepper is gone. `GET /v1/keys?hash=` finds a record by hash.
  - `GET /v1/verify` is the gateway's `auth_request` target. It returns `X-Auth-Result` (`VALID`, `MISSING`, `NOT_FOUND`, `REVOKED`, `EXPIRED`, `WRONG_ENVIRONMENT`), plus principal, tenant, scopes and env on success. It updates `last_used_at` and logs nothing.
  - `POST /v1/keys/ID/roll {grace_seconds}` issues a replacement with the same owner, env and scopes. A grace period sets the old key's expiry; with no grace the old key stays active until revoked. Rolling a revoked key still repairs it. `POST /v1/keys/ID/revoke` revokes. There is no separate delete any more.
  - Every change records its actor from `X-Actor-Kind` (`system`, `engineer` plus `X-Actor-Name`, or `learner`) in the new append-only `key_events` table.
- **Business API** (`lab/business.py`, replacing `lab/identity.py`; still Deployment `platform-api`, NodePort 30080):
  - It trusts only the gateway's `X-Principal-ID`, `X-Tenant-ID`, `X-Scopes` and `X-Env`, and returns 401 without them. `GET /v1/whoami` replaces `/v1/auth/check`.
  - Its audit stream is now `platform-audit` and names the principal and tenant only. `exports` and `audit_events` lost `credential_id`, and no foreign key crosses between the two services' tables.
- **Gateway** (edge-01 nginx):
  - `/v1/` runs `auth_request /_verify` with `X-Gateway-Env: prod`, removes `Authorization`, and forwards only the identity headers. 401, key-service failure and upstream failure each return JSON (`invalid_key`, `key_service_unavailable`, `upstream_unavailable`); anything outside `/v1/`, `/diagnostics/` and `/healthz` returns 404.
  - The access log adds `env`, `key_hint` (`nw_live_...` plus the last 4 characters; `unrecognized` for other formats) and `auth_result`.
  - The four clients now call `http://api-gateway`, a Service whose EndpointSlice points at edge-01 (172.16.0.10:80).
- **No key IDs next to keys:**
  - Client Secrets hold only `api_key` and `tenant_id`.
  - Diagnostics access events name the artifact, not credential IDs.
  - Worker bundle and Release trace artifacts label keys as `EXPORT_API_KEY=` / `DEPLOY_API_KEY=`.
  - Finding a key's record now takes its hash.
- **Controller:**
  - It takes `auth_url` (`AUTH_URL`) beside `app_url`, bootstraps both services, and checks a service binding by the hash of its `api_key`. It reads key usage from `last_used_at`; `/admin/service-health` is gone.
  - Bootstrap is attributed to the system. A seeded engineer (`state["engineer"]`, one of the humans with a single key) makes the incident's scope grant and the baseline maintenance; the maintenance now rolls with a 60-second grace instead of revoking.
  - Room rotation acts as the learner.
  - `RESTART_ON_RESET` includes `auth-api`.
- **Interim learner path** (replaced in phases 3–5): the Room's trace step, lead query and hint now describe gateway → redacted key → leaked full key → `sha256sum` → `sudo keys list`. The `keys` CLI uses the key service as the learner, prints full hashes, and patches only `api_key`; `keys delete` is gone.
- **Check:**
  - `make check` passed. The disposable PostgreSQL-backed suite passed (`53 passed`), including new `tests/test_auth.py` (storage, verify codes, grace, repair, actors, HTTP contract), `tests/test_business.py`, `tests/test_gateway_config.py` (key-hint regex and forwarded headers), and a check that the leak holds keys but no key IDs.
  - `make images` rebuilt all six images; `nginx -t` passed in the edge image, whose nginx has `http_auth_request_module`.
  - `e2e/local_stack.py` passed through the real nginx gateway. The attacker's gateway lines all carry the target's hint, `REVOKED` appears after rotation, no full key or key ID appears in the gateway log or the app container's output, and a new Worker bundle scenario started in place.
  - The test database container was stopped and removed.
- **Not checked:** k3s (auth-api scheduling, the api-gateway EndpointSlice route from pods to edge-01, binding checks against a real Secret) and the free-tier memory cost of two more pods. No image had been pushed when this check ran; the user then began publishing phase 1 as v6 (see Current state). `tools/live_*.py` still match v5.

### 2026-12-15 — Index-readiness fix for v6 and probe update

- **Bug (found live, see the v6 entry in the live validation history):** `Controller.evidence_indexed()` waited for every evidence event ID in VictoriaLogs, including the scope-grant (`privilege`) events. In v6 those come from the key service's `/internal/grants`, which records them only in `key_events` and never emits them. So `logs_ready` could never become true on k3s. Local checks missed it because `log_seen()` returns True when there is no `log_url`, and neither the local stack nor the tests have a VictoriaLogs instance.
- **Fix** (`lab/controller.py`): the check still requires the grant events to exist, but it waits only on the context, action and leak events (plus trace for Release trace), which the business API, diagnostics service and Job pod logs do ship to the index. Grant events stay out of the index, matching the redesign's rule that key lifecycle events belong to the key service's audit. The interim evidence form still accepts the grant event IDs, which learners get from `sudo keys history ID`.
- `tests/test_controller.py`: the readiness test now asserts the grant ID is never queried and that readiness is false without grant events.
- `tools/live_new_scenario_probe.py`: it compares bindings by the SHA-256 of each Secret's `api_key` (never printed) instead of the removed `credential_id`, and checks that every new binding's hash is in `keys list`.
- **Check:** `make check` passed; the disposable PostgreSQL-backed suite passed (`53 passed`); the test database container was stopped and removed. Published by the user as v7 and checked live on 2026-12-15 (see the live validation history).

### 2026-12-15 — Redesign phase 2: test environment (local)

- **Layout.** Namespaces `prod` and `test` replace `incident-lab`, plus `platform` for the one key service both share (`auth-api`, NodePort 30081).
  - Each environment has its own `platform-api` (prod: 2 replicas, NodePort 30080; test: 1 replica, NodePort 30082), the same four clients, an `api-config` Secret, a `postgres` Service and an `api-gateway` Service.
  - The test business API uses its own database, `incident_lab_test`; `roles.sql`, the data image and `pg_hba` create and admit it. The key service and production stay on `incident_lab`.
  - `k8s/20-platform.yaml` holds all three namespaces' objects. API probes now have `timeoutSeconds: 3`, the v7 `BrokenPipeError` follow-up.
  - The kubeconfig's default namespace is `prod`. `tools/prepare.py` writes per-namespace Secrets, eight bindings (`bindings/ENV-SERVICE.json`) and both environments' client Deployments.
- **Gateway.** One nginx server listens on 80 (prod) and 8080 (test). `map $server_port` sets `$lab_env` and `$lab_business` (upstreams `business_prod` → app-01:30080 and `business_test` → app-01:30082).
  - `X-Gateway-Env`, `X-Env` and the access log's `env` come from the listener, so the key service rejects a key from the other environment with `WRONG_ENVIRONMENT`.
  - `/diagnostics/` returns 404 on the test listener.
- **Logs.** Every forwarded event carries `env`, and `env` is now a VictoriaLogs stream field (`_stream_fields=stream,host,env`).
  - Pod events take their namespace's environment, whatever the line says; the key service's pods log `shared`.
  - Gateway lines carry the listener's environment. Diagnostics `artifact_accessed` events carry the artifact's environment, which the controller now sends with the artifact (the service rejects unknown values).
  - Cluster nodes forward `prod_*`, `test_*` and `platform_*` pod logs.
- **Scenario world** (`make_scenario(..., env)`):
  - Every owner holds the same named keys in both environments (21 usable keys each), so the target's same-owner, same-name twin in the other environment is a decoy that only the environment separates.
  - Production key labels are unchanged; test keys use `test:` labels and the `nw_test_` prefix.
  - The incident's targets, comparison events, attack, expired and revoked samples, the engineer's maintenance roll and the release-trace Job all sit in the target environment. Bindings are `state["bindings"][env][service]`.
  - `choose_env(seed)` picks test with probability 1/3, independently of `choose_variant`, so the template draw for existing seeds is unchanged. The first scenario is prod unless `TARGET_ENV=test`. The debrief and the Room credential panel name the environment; the ticket and lead do not.
- **Controller traffic** uses the key's own gateway listener (`edge_for`).
  - Preflight checks both business APIs, a customer journey in each environment, and log ingestion for both.
  - Background traffic runs in both environments, with occasional test keys sent to production (`WRONG_ENVIRONMENT` noise).
  - Resets clear labelled Jobs and Secrets in both namespaces, bootstrap both business APIs, bind eight Secrets, and restart `auth-api` plus each environment's API and clients.
  - The evaluator checks a service binding in its own namespace.
- **Interim `keys` CLI:** `list` gains an `env` column (fourth field). `rotate` patches and restarts in the key's namespace and verifies through that environment's gateway (`KEYS_TEST_EDGE_URL`, default `http://edge-01:8080`).
- **Probes:** `tools/live_new_scenario_probe.py` and `tools/live_interim_probe.py` read bindings and Jobs in both namespaces. `tools/live_rotate_probe.py`, `live_release_probe.py`, `live_interruption_probe.py` and `live_e2e.py` remain v5-only.
- **Check:**
  - `make check` passed.
  - The disposable PostgreSQL-backed suite passed (`84 passed`; it was 53). The test stack now runs a second business API on a `testenv` schema behind a second stand-in gateway.
    - The incident integration test runs every template in both environments. It checks that the other environment's gateway rejects the target and that the action lands in that environment's data.
    - The new-scenario test lands in each environment and checks both environments' old keys and the test business data are replaced.
    - New `tests/test_environments.py` covers the mirrored world and its decoy twins, the 1/3 draw, release Jobs per namespace, forwarder `env`, and diagnostics `env`. `tests/test_gateway_config.py` pins the per-listener routing.
  - The test database container was stopped and removed.
  - `make images` rebuilt all six images. In the edge image, `nginx -t` passed (with `app-01` mapped, as in the VMs). The data image has both databases and both `pg_hba` lines.
  - `e2e/local_stack.py` passed with `--env test` and `--env prod` through the real nginx image:
    - The attacker's lines carried the incident's `env`, and both environments logged traffic.
    - Every valid key hint's prefix matched its listener, and test diagnostics returned 404.
    - The Room replacement worked only at its own listener.
    - Each run's new scenario landed in the other environment (Worker bundle in prod, Release trace in test).
- **Not checked:** k3s. That covers the three namespaces, the test NodePort, the 8080 route from test pods to edge-01, the second database on data-01, `env` as a stream field, reset time with eleven Deployments, and free-tier memory. These need a publish (v8, published 2026-12-15; live check pending).

### 2026-12-15 — Redesign phase 3: key console (local)

- **Console API** (controller on ops-01, behind the Room's nginx; the browser never talks to the key service):
  - `GET /api/console/keys` lists every key in both environments: ID, owner, kind, name, env, full SHA-256, scopes, created, last used, expiry, revocation, the key it replaces, and a **status** (`active`, `expiring` while in a grace period, `expired`, `revoked`). Expired keys no longer pass for active. It also returns the phase, whether actions are open, and the grace choices.
  - `GET /api/console/keys/ID` adds the key's audit trail (event, actor, time, details).
  - `POST .../roll {grace_seconds}` with `0`, `300`, `900`, `3600` or `null` (old key stays active until revoked). It returns the new key once. `POST .../revoke`. Both are JSON-only, act as the learner in the key service's audit, and are open only while the phase is `incident`.
  - Rolling a **human** key hands the replacement to its owner: the controller adds it to its private world and the owner's background traffic moves to it. A **service** key waits for its Secret to be patched.
  - Timestamps are ISO 8601 UTC with milliseconds (`iso()`), since the key service's `str(datetime)` form does not parse in every browser.
- **Console UI** (`ui/`, React 19 + Vite 8 + TypeScript; MIT notice in `ui/LICENSE.floci-ui`). Components and styles adapted from floci-ui: app shell, table, inspector, tabs, modal overlay, empty state. Sora and Space Mono are bundled (`@fontsource`), with no Google Fonts.
  - The topbar's environment switcher filters everything (`?env=test`). Test mode adds a teal band ("You are viewing test keys…") and a teal edge on the shell.
  - Search matches a full or partial hash, key ID, owner or key name. A hash that belongs to the other environment offers to switch.
  - Status filter chips, key table, and an inspector with Details (status with expiry, environment, scopes, last used, full hash, replaces / replaced by) and Audit tabs. The audit labels actors as System, the engineer's name, or You.
  - The roll dialog asks "When should the old key stop working?" (Now, In 5 / 15 minutes, In 1 hour, When I revoke it; default 15 minutes). The revoke dialog shows when this key and its replacement were last used. Both dialogs name the environment, owner, key name and hash prefix, and state the wrong-key rule.
  - The new key panel shows the key once with a copy button. It cannot be closed by Escape or a backdrop click. For a service it gives the `kubectl patch secret` and `rollout restart` steps for that namespace.
  - Built in the ops image's new `ui` stage (`node:22-slim`, digest-pinned, `npm ci`) and served by the controller at `/console` and `/assets/` from `UI_DIR` (default `/opt/incident-lab/ui`).
- **Removed:** the `keys` CLI (`lab/keys.py`, `/usr/local/bin/keys`, `tests/test_keys.py`), the edge image's admin-token file, the Room's credential panel and rotation endpoints (`/api/credentials/...`), and the v5-only probes (`live_e2e.py`, `live_rotate_probe.py`, `live_interruption_probe.py`, `live_release_probe.py`) plus `live_interim_probe.py`, which drove the CLI. `tools/live_new_scenario_probe.py` now reads the roster from the console API. The old Room links the console and describes the kubectl steps; it still has the evidence form until phase 4.
- **Check:**
  - `make check` (now also `tsc` and the UI's vitest suite, 6 tests: environment filter and band, expired status, cross-environment hash search, the revoke dialog's identity, roll with a chosen grace and the one-time key, and the audit trail) passed.
  - The disposable PostgreSQL-backed suite passed (`80 passed`). New tests cover key statuses, the console API (no key or key fragment in any response, phase gate, JSON-only, grace validation, learner actor, already-revoked, UI file serving and path traversal), and a rolled human key moving its owner's traffic. The incident test for every template and environment now finds the target by hash in the console and rolls and revokes through it.
  - `make images` rebuilt all six images. The ops image holds the built UI; the edge image has no `keys` command or admin-token file.
  - `e2e/local_stack.py` passed with `--env test` and `--env prod` through the real images: the console page loads, the hash finds exactly the target, roll and revoke are audited as the learner, the replacement works only at its own listener, and the evaluator completes.
  - Screenshots of the console in headless Chromium against a preview server with a real scenario's world. No page or console errors appeared.
- **Not checked:** the console on a live run.

### 2026-12-15 — Redesign phase 4: evaluator (local)

- **No evidence form.** `/api/submit`, the evidence check and its completion gate are gone. The outcome comes from system state and the learner's audited key changes only.
- **Key service:** `GET /v1/events?actor_kind=learner` (admin only) lists one kind of actor's events across all keys. The evaluator counts only `key_rolled` and `key_revoked` by the learner.
- **Outcomes** (`state["outcome"]`: `result` resolved / failed / ended, `reason`, `detail`; phases `complete`, `failed`, `ended`):
  - **Resolved:** for every compromised key, the key service shows it rejected (revoked, or past its grace expiry), and a replacement in its lineage with the same owner and at least its scopes is in use: used by a person after the rejection, or, for a service, held in its Secret (hash compared) and used within the last 20 s. This must hold for the stable window (15 s), checked every 5 s.
  - **Failed, wrong key:** the learner rolled or revoked any key outside the compromised keys and their replacements, in either environment. The detail names the key's owner, name, environment, action and time.
  - **Failed, outage:** a client was rejected for its key after the learner's first change and before it moved to a working key. Production allows none; test allows under 60 s. Services are watched through their own `stream:client` lines in VictoriaLogs (401 or 403 is a rejection, success ends the span; network errors do not count), read from the learner's first action with a 15 s overlap and folded once. People are watched through the controller's own background requests for each owner, which follow a rolled key to its replacement.
  - **Ended:** the learner gave up; the debrief is shown without a verdict. `/api/end` refuses once a run is over.
- **The evaluator never sends a key.** It used to call the gateway with the old key and verify a service's bound key through `/v1/whoami`, which counted as the replacement's use and added its own lines to the access log. It now reads the key service's record and compares the Secret's hash.
- **Debrief** (`/api/status` once over): the outcome, the compromised keys (owner, name, environment, kind), every learner action with its grace and whether it was on a compromised key, disruption per client (seconds, including test outages under the allowance), incident and finish times, attack request count, the artifact, the seed and the evidence IDs. It is captured when the run ends, before a new scenario replaces the key service's world.
- **Room** (old page, until phase 5): the evidence form is gone, the rules are listed with the steps, the outcome line says resolved or why it failed, and the hints point at the hash and the console.
- **Check:**
  - `make check` passed.
  - The disposable PostgreSQL-backed suite passed (`91 passed`). New `tests/test_evaluator.py`: rejection by revocation or expiry, outage spans and the per-environment allowance, service outages from log lines (before the first action ignored, network errors ignored, overlapping reads), a person's outage ending on the replacement, resolution only once the replacement is in use, an expired grace counting as rejected, the wrong-key rule for the twin and for another of the owner's keys, `/api/end` and the missing `/api/submit`, and the twin roll failing a run on the real stack in both environments. The incident test now resolves through the console with no evidence and checks the debrief.
  - `make images` and `e2e/local_stack.py` passed with `--env prod` and `--env test`: the run resolves with a debrief, and in the new scenario, revoking the target's twin fails the run as `wrong_key` and names it.
  - The client-line query ran against the VictoriaLogs binary from the ops image (v1.156.0) with inserted lines: the outage spans came out as expected. (The local stack's controller runs without `LOG_URL`, so the e2e does not cover this.)
- **Not checked:** outage detection against real k3s clients, and any of this on a live run.

### 2026-12-15 — Redesign phase 5: Room (local)

- **One browser app.** The controller serves `ui/dist/index.html` at `/`, `/room` and `/console/…`; the app picks the Room or the console from the path. The old static Room (`lab/static/`) is gone.
- **Ticket.** `/api/status` has a `ticket` once the incident starts (reference, reporter, organization, subject, body, received time). The text is per template and in the customer's voice; it never names the environment, a key or an owner. Reporters come from their own name list, never a principal's, so a name is not a lead. The organization is the tenant of the first exposed key's owner. The colleague's lead message is gone; `lead` keeps the instruction and the log query.
- **Layout** (frontend-design brief; the floci kit's indigo, Sora, Space Mono only for IDs and commands):
  - The ticket is the hero and the only light surface on the page (a cool paper, `#eef0fb`), because it is the one thing that comes from outside the platform. Before an incident it is a dashed placeholder ("No ticket yet", or "Preparing a new scenario").
  - Under it, the rules ("Before you change a key"), then the fixed guide: Investigate, Isolate, Remediate, with copyable `sha256sum`, `kubectl patch secret` and `rollout restart` commands. It is a numbered sequence, not a tracker.
  - The side rail: tools (flagged log search, enabled once indexed; key console; the edge-01 terminal), a status panel (waiting, ticket open with what is still missing, fix holding, resolved, failed with the reason, ended), service health from `/api/preflight`, three hints, and the session controls. End and new scenario confirm in a dialog, not `window.confirm`.
  - When the run is over, the debrief replaces the rules and guide: the outcome (resolved in N minutes, or failed with the key named, or ended), what happened and where, the exposed keys, the learner's changes with a verdict per change, disruption, the evidence IDs and the seed.
  - Below 960 px the rail stacks under the main column.
- **Check:**
  - `make check` passed: `tsc` and vitest with 13 tests. The 7 new Room tests cover the ticket naming no environment, rules before the guide and its three steps, the log link only once indexed, the waiting state, health and three hints in order, ending through the dialog, the wrong-key debrief naming the key, and a new scenario clearing hints.
  - The PostgreSQL-backed suite passed (`91 passed`). The incident test now checks that `/`, `/room` and `/console/` serve the app, and that the ticket names no environment, key or principal for every template and environment.
  - `make images` and `e2e/local_stack.py` passed with `--env test` and `--env prod`. They now also load `/` and check the ticket. The ops image has no `lab/static`.
  - Screenshots in headless Chromium of the incident, waiting, failed and resolved states at 1440 px, and the incident at 390 px, from a preview server with a real scenario's world. There were no page or console errors.
- **Not checked:** the Room on a live run through the iximiuz tab proxy.

### 2026-12-15 — Three ways an incident is reported (local)

- **User decision:** the original issue reaches the learner through different avenues: a ticket from a user, an engineer's message in an internal channel, and an email from a manager.
- **Mapping** (`NOTICES` in `lab/controller.py`), one avenue per current scenario:
  - Support export: a **customer's support ticket** ("An export we didn't start"), with a reference and the customer's organization.
  - Worker bundle: a **data platform engineer's message in #data-platform** about a 50,000-row export for the customer.
  - Release trace: an **email from the finance operations manager to Platform on-call** about an unapproved $2,000.00 credit on the customer's account.
- `/api/status` now has `notice` (channel, author, role, place, reference, subject, body, customer, received time) in place of `ticket`. No report names the environment, a key or a principal; authors come from their own name list. The Room renders each in its own shape on the same paper surface: a ticket, a channel message with an avatar, or an email with From and To. The Room's wording says "report" and "incident" instead of "ticket".
- When phase 6 settles the scenarios, each one keeps a distinct avenue.
- **Check:** `make check` (vitest 16, including one test per avenue), the PostgreSQL-backed suite (`92 passed`, with a test that the three scenarios use three different avenues and the incident test checking each report for every template and environment), `make images` and `e2e/local_stack.py --env prod` passed. Screenshots of all three reports in headless Chromium showed no errors.

### 2026-12-15 — Redesign phase 6: three remediation paths (local)

- **Scenarios** (see the settled table in the redesign plan). Each now exposes a different kind of workload's key, and only service keys are exposed:
  - **Support export** exposes the `partner-sync` daemon's key on `edge-01`. The leak is a diagnostic capture of one of its requests (`GET /v1/catalog`, `User-Agent: partner-sync/2.4`).
  - **Worker bundle** exposes the export service's Kubernetes key, plus the invoice service's in two-key runs. This is the only two-key scenario now.
  - **Release trace** exposes the `billing-reconcile` pipeline's repository secret. A colleague dispatches the workflow with `debug: true`; its "Check credentials" step prints the key base64-encoded, which `***` masking misses. The simulated attacker downloads the run's log anonymously, and the controller posts a `ci-access` `run_log_downloaded` event to the index with the attacker's source label. The old k3s release-trace Job, and the reset's Job cleanup, are gone.
  - Each environment's world now has 25 usable keys: the daemon and the pipeline are service principals with a primary and a standby key per environment.
- **Daemon on `edge-01`** (`lab/sync_daemon.py` → `/usr/local/bin/partner-sync`):
  - Units `partner-sync@prod` and `partner-sync@test` run as user `partner-sync` with `EnvironmentFile=/etc/partner-sync/%i.env` (root-only).
  - JSON client lines go to `/var/log/incident-lab/partner-sync-%i.jsonl`, which the forwarder ships; status lines go to the journal. The daemon never prints its key.
  - The diagnostics service is also the edge agent. `PUT /internal/bindings/partner-sync` (admin token) writes both files atomically at 0600 and restarts the units. `GET …/ENV` returns only the bound key's SHA-256.
- **CI** (`lab/ci.py`):
  - **Server:** Forgejo 15.0.13 on `ops-01`, with SQLite, port 3000. `forgejo-setup` runs as `ExecStartPre=+`: it generates the secret key, internal token and OAuth2 JWT secret, migrates, creates `lab-admin` and registers the runner.
  - **Runner:** forgejo-runner 13.3.0 on `edge-01`, user `ci-runner`, label `edge:host`, offline registration with a 40-hex secret that `tools/prepare.py` generates into `.build/ci-runner.env`. Both binaries are checksum-pinned in the Dockerfile and decompressed with Python's `lzma`, because the base image has no `xz`.
  - **nginx:** the Room's nginx serves `/ci/` and always sets `X-WEBAUTH-USER: oncall`, whatever the browser sends. The controller calls the API on loopback as `lab-admin`.
  - **Provisioning:** each scenario recreates `platform/billing-jobs` with two every-minute workflows and both secrets, adds the engineer as a collaborator, then dispatches one setup run per environment as them.
- **Evaluator:**
  - Each workload's "in use" check matches how it reads its key: the Kubernetes Secret, the daemon's file hash with recent use, or a successful pipeline run that started after the old key's rejection, with the replacement used during it.
  - CI outage counts only runs whose log says `The API rejected the key (HTTP 401|403)`, deduplicated per attempt: 0 allowed in production, 1 in test.
  - The debrief gains `leak`. For the pipeline it also reports `rerun_printed_key` when the debug run was re-run after the learner's first change.
- **Room:**
  - The Isolate step has the leak sentence that every run gets ("note whether that copy is still there for others to read: a leak can outlast the fix").
  - Remediate lists the three workloads with copyable commands (`systemctl cat`, `sudoedit`, `systemctl restart`, `journalctl` for the daemon) and the CI steps.
  - The rail links to the CI (`status.ci_url`, new tab) and service health has a `CI server` check.
  - The debrief has "Where the key leaked", with a link to the run for the pipeline, and pipeline disruption counted in rejected runs.
  - The base64 step is not in the guide; it is in the pipeline scenario's second hint.
- **Check:**
  - The PostgreSQL-backed suite passed (`108 passed`). That includes the new `tests/test_workloads.py` (18: edge agent, daemon, workflow text, the Forgejo client against a fake HTTP server, nginx, `app.ini`, runner and unit files). The incident test runs all three paths in both environments, plus pipeline outage allowance, the re-run warning and daemon resolution.
  - `make check` passed (vitest 19, including the leak section, pipeline disruption, and the guide and CI link).
  - `make images` passed. In the built ops image, `forgejo-setup` ran twice cleanly, Forgejo answered as `lab-admin` on loopback, and through nginx the browser is `oncall` even when it sends another user. Redirects stay relative, the secrets page lists both secrets, runner `edge-01` is registered, and Forgejo used 186 MiB RSS.
  - `e2e/local_stack.py` passed four times: the daemon path in production and in test (edit the file, restart, journal), and the pipeline path in test and in production (decode the key from the public log, edit the secret through the CI's web pages, re-run). Each ended resolved with no disruption, then reset in place.
  - Screenshots in headless Chromium of the guide (1440 and 390 px) and a pipeline debrief showed no errors.
- **Fixed on the way:**
  - Forgejo stopped at start trying to write `JWT_SECRET` into the read-only `app.ini`, so setup now generates it.
  - `render_manifest.py --two-key` now accepts only the worker bundle.
- **Not checked:** anything live. That covers Forgejo and the runner under systemd on the real VMs, the daemon under real systemd and the forwarder, the CI through the iximiuz tab proxy (`/ci/` links, the cookie, the CSRF check on the secret form, the new-tab link), ops-01's memory with Forgejo next to VictoriaLogs, and `tools/live_console_probe.py`'s daemon and pipeline paths.

### 2026-12-15 — Forgejo working-directory fix (local)

- **Bug (found live on v8, see the live validation history):** `forgejo.service` sets `WorkingDirectory=/var/lib/forgejo`, but the image has no such directory (`useradd --no-create-home`); only `forgejo-setup` creates it. systemd enters the working directory before every Exec line, `ExecStartPre=+` included, so the setup never ran: `status=200/CHDIR`, restarted every 3 s. Local checks missed it because `e2e/local_stack.py` runs `forgejo-setup` and `forgejo web` from a shell, not under systemd.
- **Effect:** the controller provisions the first scenario before it serves the Room and exits on failure (`lab/controller.py:341`). Its CI step (`bind_pipeline`) could not reach Forgejo, so the controller restarted forever and the Room's nginx answered 502 at `/` and `/ci/`.
- **Fix:** `StateDirectory=forgejo` and `StateDirectoryMode=0750` in `rootfs/ops/etc/systemd/system/forgejo.service`, so systemd creates the directory, owned by `forgejo`, before any Exec line.
- **Test:** `tests/test_workloads.py::test_every_working_directory_exists_before_its_unit_starts` checks every unit in `rootfs/*/etc/systemd/system`: a `WorkingDirectory=` must come from the unit's `StateDirectory=` or the Dockerfile's `useradd --home-dir … --create-home`. It fails without the fix. `forgejo-runner` (home created by `useradd`) is the only other unit with a working directory.
- **Check:**
  - `make check` passed (tsc, vitest 19); `tests/test_workloads.py` passed (19). The full PostgreSQL-backed suite was not rerun: only a unit file and a static test changed.
  - The v8 ops image booted under systemd in a local privileged container reproduced the live failure (`ExecStartPre … status=200/CHDIR`, no `/var/lib/forgejo`).
  - With a `StateDirectory` drop-in in that container, `forgejo-setup` exited 0, Forgejo ran as `forgejo` at 185 MiB RSS and answered on :3000 and through nginx at `/ci/` (15.0.13). The controller's own `lab.ci.Forgejo` calls worked against it: `healthy()`, `reset` (repository, both secrets, collaborator), both dispatches queued runs, and a second `reset` cleared them. Through nginx the browser was `oncall`.
  - The rebuilt ops image (`:dev`, no drop-in) booted under systemd with `forgejo`, `nginx` and `victoria-logs` active, setup exit 0, `/var/lib/forgejo` `forgejo:forgejo 0750`, and `/ci/` 200. Its controller stops at `app-01` name resolution, as expected without the cluster.
  - Both local containers were stopped.
- Published by the user as v9 and checked live on 2026-12-15 (see the live validation history). Committed as `04b71e0`.

### 2026-12-15 — Console probe fixes (found on the v9 live run)

- **Run logs:** Forgejo 15 has no `…/actions/runs/N/jobs/0/logs` route (404); logs are per attempt, `…/jobs/0/attempt/A/logs`, and the job page redirects to the latest attempt. `static_checks` now fetches each log through new `run_log()`, which follows that redirect, as `lab/ci.py` `latest_attempt()` already did.
- **Leak run number:** VictoriaLogs returns every field as a string, so the leak event's `run` was `"3"`, and `rerun_pipeline()` compared it with the API's integer `index_in_repo`. The probe treated the colleague's debug run as an ordinary run and re-ran it. The controller noticed (`rerun_printed_key: true` in the debrief) and the run still resolved, as designed. `investigate()` now converts `run` to an integer.
- **Check:** `python3 -m py_compile`, `make check`, and the fixed probe's live runs (scenario 12 re-ran setup run 1, `rerun_printed_key: false`; see the v9 entry).

### 2026-12-15 — No placeholder keys at boot, and a faster first scenario (local)

- **User request:** improve the start of a run and make sure the clients' placeholder keys never show up in the logs (queue item 3 of the v9 check).
- **Before:** the build's client Secrets held `api_key: "unbound"`. From boot, each of the eight Kubernetes clients sent it every 3 s, about 180 requests per run that the gateway rejected (`NOT_FOUND`, hint `unrecognized`) and logged in `stream:client` and `stream:gateway-access`. The first scenario's index is not wiped, so they were in the learner's search window. The first provisioning did not restart the clients, so they kept sending until the kubelet refreshed their mounted Secrets, about 60–90 s later. The phase waited on `service_bindings` meanwhile.
- **Changes:**
  - `tools/prepare.py`: the build's client Secrets have no data at all, so no placeholder exists anywhere in the images. `kubectl apply` adds the key later.
  - `lab/client.py`: while its Secret has no `api_key` file, the client sends nothing and prints nothing, and looks again each second. A key that is present but empty or wrong is still sent, and its rejection is logged, so the outage watch still sees a learner who breaks a binding. The request code moved into `work_once()`, and `BINDING_DIR` (default `/run/binding`) makes it testable.
  - `lab/controller.py`: the first provisioning restarts the eight client Deployments right after binding their keys and waits for them (`RESTART_ON_FIRST`), so the clients use real keys at once. The APIs have just started, so they are left alone, and nothing is wiped. Resets still restart everything in `RESTART_ON_RESET`. The partner-sync daemon was already clean (`ConditionPathExists` on its key file), and the pipeline has no repository until provisioning.
- **Found on the way, also fixed:** `finish()` and `end()` set the finished phase before `summarize()`, which calls the key service and, for the pipeline, the CI. `/api/status` reads the state without the lock, so one local-stack run saw a resolved run whose debrief had no compromised keys. In the Room that shows as an empty debrief until the next 5-second poll. Both now summarize first and set the phase last. `e2e/local_stack.py` now prints both sides when the compromised keys differ.
- **Check:**
  - New `tests/test_client.py` (4 tests): no key means no request; a bound key is sent; an empty key is still sent and its 401 logged; and the real `python -m lab.client` prints nothing and sends nothing until its key appears, then works.
  - `tests/test_controller.py`: the first provisioning applies the keys, then restarts exactly the four clients per environment, never the APIs or `auth-api`, with no log wipe or artifact cleanup. A finished run is never shown without its summary (fails on the old order).
  - The PostgreSQL-backed suite passed (`115 passed`) and `make check` passed.
  - `make images` passed. In the built images: the API image's client stayed silent with an empty binding and worked once a key was bound; the app-server image's 8 bindings contain no key or placeholder; the ops image has `RESTART_ON_FIRST`.
  - `e2e/local_stack.py` passed four times in a row (twice in each environment) after the debrief fix. Before it, one failure in eight runs.
- Committed by the user as `e57de29`, published as v10 and checked live on 2026-12-15 (see the live validation history).

### 2026-12-23 — Easier investigation entry point (local only)

- Log events carry a readable `message` (who did what, to which tenant; method, path, status and source at the gateway), which the forwarder stores as `_msg`. A `| fields` or `| stats` query was rejected: the log browser's table then shows only an empty `_msg` column.
- The export and invoice clients export or credit on every fifth call (about every 15 seconds) and read the catalog in between, so key-use and outage checks still see a call every few seconds.
- The Room's log link picks the shortest preset range that reaches five minutes before the report, so the one-time leak download stays in view (up to 24 hours).
- Five hints replace three: scope, compare, pivot, trace, confirm and fix. `lead.instruction` is gone from `/api/status`.
- Check: 120 Python tests and 24 UI tests passed, with type checks and a UI build. The gateway log format was checked in the edge v12 image, and the table view in the ops v12 image's VictoriaLogs with synthetic data. The local end-to-end check is in the next entry; a live run is still to do.

### 2026-12-23 — One seed-picked clue per report (local only)

- `CLUES` holds three details per report type, each with its own first hint: account ID, export ID or time (ticket); row count, export ID or time (chat); amount, credit ID, or account ID with time (email). The seed picks one with equal chances. An export or credit ID is offered only when the attacker's first request succeeded. The debrief names the clue.
- `trigger()` now sends the attacker's first request before it opens the incident, so the report can quote that request.
- Background staff exports go to all three customers in both environments. Staff also approve small credits for their own customers (North Quay and Blue Finch), beside the invoice service's for Elm Works; no key gained a scope.
- Check: 124 Python and 24 UI tests, type checks, and all five `:dev` images rebuilt. `e2e/local_stack.py` passed for Support export (production and test) and Release trace (test); it now also checks gateway messages and the clue. It has no log forwarder or k3s, so the forwarded `_msg` lines, the 15-second client cadence and the Worker bundle's remediation still need a live run. Its host ports (such as 53080) fall in the ephemeral range, so a run can fail at start with `address already in use`; rerun it.

### 2026-12-23 — Key IDs replace hashing, and the staged leaks are gone

Agreed with the user on 2026-12-23. This supersedes the 2026-12-14 decisions that gateway logs only hint at a key and that learners hash the raw key to find its record.

- **Why:** the `/diagnostics/` artifacts were a prop. Nothing explained who made them or how the attacker found them. Internal users of a real system would not handle raw keys either.
- **Gateway and key service:** `/v1/verify` returns `X-Key-ID` for any key on record, rejected ones included. The access log has `key_id` in place of `key_hint`, and no part of a key. The business API still receives neither.
- **Leaks:** Support export and Worker bundle publish nothing. The debrief says the logs don't show how the key got out. Release trace keeps its public run log as the root cause, but learners no longer need to decode it.
- **Two keys:** the attacker now uses both, from one source. The second (the invoice service's) approves a credit, and only a search for the source finds it. Its first event is `evidence.second_action`.
- **Console:** no SHA-256 column, field or search; the key ID identifies a key everywhere. Hashes stay in the database and the evaluator.
- **Room:** a map of how requests flow (`ui/src/room/SystemMap.tsx`), and new pivot, trace and fix hints.
- **Renamed:** `lab/diagnostics.py` is `lab/edge_agent.py` (unit `incident-edge-agent`, `EDGE_AGENT_URL`); it only manages the daemon's files now. The template IDs, `worker_bundle` included, are unchanged.
- Check: 122 Python tests with PostgreSQL, 26 UI tests, and the local stack for Support export (prod) and Release trace (test) all passed. The Room and console were checked in headless Chrome with stub data.
- The user committed this as `64b1c3c` and published it as v14. It passed its live check the same day (see the live validation history).

## Live validation history

Task 4B substrate and Task 5B live scenario checks are complete; dated results follow.

### 2026-12-04 — Service-binding preflight rotation fix

- The completed Support run exposed a preflight defect after a healthy service rotation: `/api/preflight` still watched the original credential ID and reported `service_bindings: false`. The controller now follows replacement lineage to an active credential with recent service traffic, both in preflight and incident evaluation. A focused regression test covers a second-generation replacement, missing traffic, and a revoked replacement (`1 passed`); `make check` passed.
- The second free-tier run `6b1303395e85e29f69e97762` was destroyed automatically at 18:36:28 UTC. The fix is in source but has not yet been published or verified in a fresh run.
- Built the updated ops rootfs with `make images`, pushed `spike-20261204-04@sha256:00294e9b7ddec1f3c96f42d037d065da33ee202512500c04f00d526e8d333dc3`, and pinned it in the Worker bundle two-key manifest. Anonymous digest checks passed for all five images; six focused tests and `make check` passed. Updated the owner-only playground. Fresh-run verification remains pending.

### 2026-12-04 — Worker bundle two-key live run, boot gate

- Started free-tier run `6b1309215e85e29f69eaae69` at 18:40:34 UTC from the pinned Worker bundle two-key manifest. The init task passed in 106.9 seconds, `/api/preflight` returned all five checks true, all six Kubernetes pods were ready, VictoriaLogs UI returned HTTP 200, and ops SSH was rejected by the platform as configured.
- Started the baseline at 18:43:37 UTC. A one-minute VictoriaLogs window contained 703 events (11.7/s) while the new one-second background interval was active, within the 5–15/s target. The incident and two-key containment checks are still in progress.

### 2026-12-04 — Worker bundle two-key live run, incident and containment

- Incident triggered at 18:45:51 UTC. The indexed diagnostic access contained two rows for artifact `bundle_d091475411`, identifying `cred_d8479e8d87f2f9ac` (export) and `cred_0e4d509e1ac60add` (invoice), both with leak event `b0b9a61a-9ada-48a0-91cd-5cb21da98e91`. The earliest unusual 50,000-row export was event `c99d31a3-eb38-474d-90a4-5f2237e95584`. Separate effective-scope events `5f7ddd5d-76ec-4161-9e91-54f1414be280` and `efae67fb-dd0f-439f-a11d-0e201e85f61e` established the export and credit privileges. The Room accepted this evidence chain. No raw key values were printed by the probes.
- Rotating only the export key produced active replacement `cred_b472fc61f1044a26`; the old key returned 401 for auth and privileged requests, and the new service workflow was healthy. The Room remained in `incident` with facts that an exposed old key was accepted and its replacement missing, proving one-key containment cannot pass. Preflight was all true after this rotation, validating the lineage fix in the fresh ops image.
- Rotating the invoice key produced active replacement `cred_f7a27b04ddde4d38`, old auth and privilege returned 401, and replacement traffic was healthy. After the stable window the Room reached `complete`, reporting template `worker_bundle` and the same two affected IDs/evidence. Preflight remained all true, and the leaked artifact still returned HTTP 200 after containment.
- Post-run available RAM on SSH-enabled VMs was 715 MiB edge, 1,235 MiB app-01, 1,018 MiB app-02, and 749 MiB data. Root disks were 23–26% used. Ops is noSSH, so its memory and disk were not directly sampled in this run. The grouped one-minute log query showed gateway-access, identity-audit, client, and service streams; the edge-diagnostics rows were indexed earlier in the run.
- This was an authored operator validation, not a blind learner run. The Release trace Job and fresh-session 45-minute gate remain.

### 2026-12-04 — Release trace two-key live run, boot gate

- Updated the owner-only playground manifest to `release_trace` with `TWO_KEY=true` and started free-tier run `6b130ae90ef3d1087f61f97e` at 18:48:09 UTC. Preflight became all true by 18:49:57 UTC; the baseline started at 18:50:04 UTC. This run uses the corrected ops image and will test the short-lived Kubernetes Job plus human-key revocation and service-key rotation.
- Added `tools/live_release_probe.py`, a VM-side validator that compares the indexed trace to its Kubernetes Job log and prints only event IDs, credential IDs, and counts. It was copied to edge-01 and compiled locally. Incident validation remains in progress.

### 2026-12-04 — Documentation state correction

- Updated `README.md` to state the actual distribution model: the five GHCR rootfs packages are publicly readable for VM boot, the playground remains owner-only, and build scripts do not publish by themselves. This corrects the earlier stale claim that no image or playground was published.

### 2026-12-04 — Release trace two-key live run, incident and containment

- Incident triggered at 18:52:30 UTC. Diagnostic artifact `trace_dc0fdac042` showed exposed human `cred_ddbdbc14adce1efc` and export service `cred_d0268117cc5f2491`, with leak event `da5830cf-4f20-4587-b84a-f01f4310dd38`. The successful Kubernetes Job's log and indexed `release-trace` row shared event `704bfd75-5ca3-478e-91ba-7148af1966e3`; the safe probe confirmed both selected values were present without printing them. The first anomalous 200,000-cent credit was event `14b3029a-7422-471c-9c38-8d1cf9dfbd1a`. Effective-scope events `2483cda7-7976-4a93-b976-cb923c9ef3d8` and `23d5925a-fd06-4117-9118-00aadb885d13` established credit and export privileges. The Room accepted the full evidence chain including trace.
- `keys show` identified the first key as human Rowan Okafor's `credits:write` key and the second as the export worker's `exports:write` key. Revoking only the human key left the Room in `incident` with the remaining old key accepted and replacement missing. Rotating the export key yielded `cred_d74ea0c913744c6f`; old auth and privileged requests returned 401, replacement service traffic was healthy, and the Room reached `complete` after the stable window. The debrief matched the observed two IDs and event chain.
- Preflight stayed all true after rotation, and the trace artifact returned HTTP 200 after containment. At the post-run sample, available RAM on SSH-enabled VMs was 715 MiB edge, 1,192 MiB app-01, 1,073 MiB app-02, and 749 MiB data; disks were 24–25% used. Ops is noSSH, so its memory/disk were not directly sampled. The run was created at 18:48:09 UTC and complete by 18:54:11, about six minutes including boot. This is an authored operator run; a blind learner run and open-terminal 45-minute free-tier gate remain.
- `make check` passed and `pytest -q` reported `6 passed, 7 skipped` without a disposable PostgreSQL instance. Earlier database-backed integration tests had passed (`10 passed`) before this latest preflight regression test and live fix.

### 2026-12-04 — Baseline distractor completion

- The plan calls for a role grant change, scheduled key rotation, and unrelated service errors during baseline. Support already changed its target grant, but Worker and Release only emitted `effective_scope`; no scheduled normal rotation occurred. Added a private maintenance choice on a non-target human key: at 30 seconds its `credits:write` grant changes, at 60 seconds it receives a real replacement and the old key is revoked. The controller records the replacement in its private expected cohort and retries a revocation after a recoverable interruption. Added occasional cross-tenant denied orders as unrelated service errors.
- Added a focused test for the staged grant and rotation; the maintenance key is distinct from the Worker two-key targets. `make check` passed, and the full PostgreSQL-backed suite passed (`14 passed`). The disposable PostgreSQL container was stopped and removed. The background change is in source only; a new ops image and fresh-run log check remain.
- Fixed the leak artifact's expired-sample lookup to select by `expires_at`; appending a maintenance replacement made the old positional `[-2]` assumption invalid. Rebuilt and pushed ops `spike-20261204-05@sha256:8563f5b4789fe267a36748406c30f343834c33a6933cf6b4e7fd9a510c0c6352`. Updated the owner-only manifest to Worker bundle one-key, verified all five anonymous pinned pulls, and updated the remote playground. The full PostgreSQL-backed suite passed again (`14 passed`) after the artifact fix; `make check` passed. Both disposable PostgreSQL test containers were stopped and removed.

### 2026-12-04 — Mass-revocation regression check

- Extended the Support integration test to revoke three unaffected keys before containment. The evaluator reports `an unaffected key or scope changed` after one wrong revocation and after the larger set. The focused PostgreSQL-backed test passed (`1 passed`); its disposable database container was removed. This checks fail-closed evaluation without damaging a live exercise.

### 2026-12-04 — Worker one-key live run, baseline maintenance gate

- Started fresh free-tier run `6b130daa5e85e29f69eb57de` at 18:59:55 UTC from ops image `spike-20261204-05`; preflight passed and the baseline started at 19:02:11. The one-minute log sample was 672 events (11.2/s), within target.
- Indexed audit logs show the unrelated maintenance key `cred_c0925fbaba818a2b` receiving a real `credits:write` grant at 19:02:41 (`grant_changed`), then a replacement `cred_04e78c70684e492a` at 19:03:11 (`key_issued`) and old-key revocation in the same second. Separate denied cross-tenant order events appeared before the incident. Preflight stayed all true after the rotation. The incident and containment check remain in progress.

### 2026-12-04 — Worker one-key live run, containment gate

- Incident triggered at 19:04:13 UTC. Diagnostic access identified `cred_7d55332891c1eae7` and artifact `bundle_0e01a2fa7f` (leak event `bb6348cb-bf88-456d-a387-4b225cbaa116`). The first 50,000-row export was event `1bc0ff94-cbef-488f-bb8b-dc113dade685`; effective `exports:write` scope was event `e8dcb0a9-9783-410e-9b72-391a4495ea46`. The Room accepted the evidence.
- Rotated the bound export key to `cred_24e18d74d00b456d`; old auth and privileged requests returned 401, and replacement service traffic was healthy. The Room reached `complete` after its stable window with matching debrief, and preflight remained all true. This confirms the new unrelated grant/rotation and denied-order background events did not break Worker containment. This was an authored operator run, not a blind learner run.

### 2026-12-04 — Delayed log-ingestion recovery check

- On the completed Worker one-key run, stopped `incident-log-forwarder` on edge-01 and both app nodes. Stopping only the edge forwarder was insufficient because app audit logs also carried the preflight request ID. With all three paused, `/api/preflight` returned `ready: false` and specifically `log_ingestion: false`, while credential API, diagnostics, customer journey, and service bindings stayed true. Restarted all three forwarders; preflight returned all true. This tests the live ingestion failure and recovery path. The completed incident phase was not re-evaluated during the outage.

### 2026-12-04 — Default playground reset and handoff

- Removed the private Worker override from `playground/manifest.yaml`, restoring the default Support export template while retaining ops image `spike-20261204-05`. Manifest tests passed (`2 passed`), direct JSON parsing confirmed no `startupFiles`, and the owner-only remote playground was updated. A readback of the remote manifest confirmed no startup override, the pinned ops digest, and all three access lists containing only `owner`. Reorganized this ledger with a current-state summary and only the blind learner gate in the queue.

### 2026-12-04 — Neutral local branding

- The user clarified that the lab branding and published resource names should be generic; scenario-specific key instructions in the Room should remain. Renamed the Room title, manifest renderer default/title/description, Python project and lockfile name, systemd descriptions, Makefile GHCR prefix, and local-stack image references to `Incident Lab` / `incident-lab`. `uv lock --offline`, `make check`, and manifest tests passed. Built all five neutral-name rootfs images under tag `branding-20261204-01`; publishing and remote playground replacement remain.

### 2026-12-04 — Neutral image and playground publication

- Pushed neutral rootfs packages under `ghcr.io/lpmi-13/incident-lab-<role>-rootfs:branding-20261204-01`: edge `sha256:ad5fcf2509b8c894f7cf9937b1da9e53480d358d9676059ba18b4bc349633017`, app-server `sha256:6e3547b4c90b37ee39754a4a6969a64f79cb72010f318612b64906b712928883`, app-agent `sha256:536a7ab87a5ab9d693a1daa9612b1cf107fa74e88a936f59b6048a598e538e92`, data `sha256:892ac58875538e1c0b327f046b93d4b9d9b0f811388195b7d7f6447b2c1d2b04`, ops `sha256:78ac150a8fd97235d34d11503d0df6a0dd49a43455f0ab2ed41e9488eca0cb01`. All five new packages are now public; `tools/check_public_rootfs.py` passed anonymous digest pulls for every one.
- Regenerated `playground/manifest.yaml` from those digests and created owner-only `incident-lab-2a99a5d5`; remote manifest readback confirmed neutral name/title, no previous package prefix, and all three access lists owner-only. Local renamed stack passed Room, both Nginx routes, leak artifact, CLI containment, and evaluator. `make check` and seven focused tests passed. Started a fresh renamed run `6b13133e0ef3d1087f62fa31` at 19:23:42 UTC; boot validation remains in progress.
- The first renamed run's platform init task later reported `initialized: true`, `failed: false`, with `wait_for_room` status 40. It auto-expired at 19:45:59 UTC after idle time. The full PostgreSQL-backed suite passed (`14 passed`) on the renamed code; its disposable database was stopped and removed. Started another fresh renamed run `6b13ddd00ef3d1087f80e6c1` on 2026-12-05 to inspect the live Room title and preflight directly.

### 2026-12-05 — Renamed playground boot validation

- Fresh run `6b13ddd00ef3d1087f80e6c1` started at 09:48:00 UTC. The live Room HTML served `<title>Incident Lab</title>` and `<h1>Incident Lab</h1>` without the previous title. The platform init task passed after 118.8 seconds; `/api/preflight` returned all five checks true and all six Kubernetes pods were Ready. Five neutral GHCR rootfs references passed anonymous digest verification. The new owner-only playground is ready; the superseded named playground still exists and should be retired after review.
- Removed the superseded owner-only playground after the replacement passed boot; a manifest lookup for the old entry now returns `not found`, while the new entry remains owner-only. The five old-name GHCR packages remain public. Deleting one through the current `gh` token returned HTTP 403 because it lacks `delete:packages` and `read:packages`; the user offered to remove these packages through GitHub.

### 2026-12-05 — Superseded package cleanup verification

- The user deleted the five superseded GHCR packages. Individual package lookups now return HTTP 404. `tools/check_public_rootfs.py` passed anonymous digest verification for all five neutral-name packages, and the remote `incident-lab-2a99a5d5` manifest still contains the neutral name and no superseded package prefix. The package-cleanup task is complete.

### 2026-12-05 — Blind-run readiness check

- `make check` passed, and `tools/check_public_rootfs.py` passed anonymous digest checks for all five pinned neutral-name images.
- `labctl playground list` showed no active run. A remote manifest readback confirmed `incident-lab-2a99a5d5` still has the default Support scenario, the Room and edge terminal tabs, `noSSH` on ops, and owner-only list/read/start access.
- No blind participant or open browser terminal was available for this check. Task 6B remains in the queue; no new run was started or release gate claimed.

### 2026-12-05 — Automated published end-to-end check

- Added `tools/live_e2e.py`, a repeatable edge-VM runner for the default Support scenario. It starts from the Room, waits for the incident, correlates attacker authentication, export, diagnostic access and privilege events from VictoriaLogs, uses `keys list/show/history` to distinguish the exact human key, submits the evidence, revokes only that key, and waits for `complete` with all preflight checks still true. It does not read the private controller state or print raw key values.
- `make check` and the existing disposable `e2e/local_stack.py` passed. The local stack again reached completion through Room, Nginx routes, artifact access, CLI revocation and evaluator.
- The first live run `6b143eb55e85e29f692c8382` exposed an ordering error in the runner: VictoriaLogs exposes `_time` and returns recent rows first. The first attempt chose a later export retry, and a resume attempt chose a later diagnostic access after reopening the artifact. Sorting those events by `_time` fixed both selections; the same run then completed successfully. These were runner defects, not a product containment failure.
- A second fresh run `6b1440765e85e29f692cd66c` executed the corrected runner once without resume. It passed from exercise start to `complete` in 153.1 seconds. The indexed chain identified `cred_ace0cd31422e8aed`, export event `5de1831b-c2fd-442c-818f-626b2fcd40f8`, leak event `d0e7ad6e-cccf-4a5f-bd75-41fc3c7cad30`, and privilege event `8e8b1f42-4046-4ada-87ad-64a3422b29a8`. The Room accepted the evidence; the exact key was revoked; other same-owner keys stayed active; the evaluator reached `complete`; `/api/preflight` remained ready. The runner's initial count of three preserved same-owner keys included one expired sample; its report now excludes expired keys.
- This validates the live service path and HTTP log UI route. It does not measure a human's investigation time or prove that a browser terminal prevents the platform idle timeout for 35–45 minutes.

### Earlier substrate spike and Support history

The user authorized the external-test steps on 2026-12-04 and made the earlier five GHCR packages public. Five rootfs images were pushed under tag `spike-20261204-01`; `tools/check_public_rootfs.py` passed anonymous, digest-verified pulls for every one. The previous owner-only playground was created and its remote manifest confirmed the five machine budgets, `noSSH` on ops, and owner-only list/read/start. Its old name is omitted here after the neutral rebrand.

The first free-tier run is `6b12cb335e85e29f69dccbb6`, created 2026-12-04 14:16:19 UTC. `labctl playground status` initially reported about 60 minutes remaining. Its first preflight task failed at 14:18:16 because `incident-diagnostics` could not set up `StandardOutput=append:/var/log/incident-lab/diagnostics.jsonl`: the log directory was absent despite `LogsDirectory=` in the unit. A live `install -d` and service restart on `edge-01` fixed it; at 14:19:18 the init task retried successfully. `GET /api/preflight` then reported all five checks true: credential API, diagnostics, customer journey, log ingestion, and service bindings. `kubectl get pods` showed both API replicas and four service clients Ready across both k3s nodes. Cold start to completed preflight was about 3 minutes.

`rootfs/Dockerfile` now creates edge log/state directories during build, and the manifest renderer retries preflight within its task timeout. `make check`, the manifest test, and `make images` passed; the updated edge image was pushed as `spike-20261204-02@sha256:05a0a23b0dc9098922aa3df132c6bbcf1d2d208a5b30ac302dc94540bffd875f`. `playground/manifest.yaml` was regenerated, all five refs passed anonymous digest reads, and the owner-only playground was updated. The first running VM still had only the manual directory hotfix; a clean-image boot remains pending.

Initial live resource sample after preflight: `free -m` reported available memory edge 752 MiB, app-01 1196 MiB, app-02 1068 MiB, data 750 MiB. Root disks were 24–25% used (1.8/7.8, 2.8/12, 2.6/12, 1.9/7.8 GiB respectively). Two one-second `vmstat` intervals on those VMs showed 90–100% idle CPU. The ops VM blocks SSH as specified (`Machine does not allow SSH access`); VictoriaLogs `/metrics` reported about 28.8 MB resident memory, 108 KB compressed storage for roughly 1,866 rows, and 1.49 cumulative CPU seconds at the sample point. Three 5-minute grouped LogSQL queries took 8.5, 9.3, and 9.7 ms server-side from edge. Before incident traffic, the index held `service`, `identity-audit`, `client`, and `gateway-access` streams; the Room and built-in VictoriaLogs UI both returned HTTP 200. `labctl playground lifetime` reported 1 hour total, with about 54 minutes left at the first measurement.

Run `6b12cb335e85e29f69dccbb6` was destroyed at 14:37:39 UTC, about 21m20s after creation, while no browser terminal was held open. This confirms the approximately 20-minute idle risk with CLI-only access in this session. The baseline had been started at 14:22:12, but no incident outcome was recorded before destruction; do not infer a pass from that run.

Fresh run `6b1303395e85e29f69e97762` was created at 18:15:21 UTC using the updated manifest and edge image. No manual VM fix was needed: edge `incident-diagnostics` was active with its log directory present. The init task's retrying script passed after 120.9 seconds (around 18:18:07 UTC), with `GET /api/preflight` reporting all five checks true. All four service-client pod logs showed successful work; the brief `service_bindings: false` during startup became true as they began traffic. Clean cold start to completed preflight was about 2m46s. The Support export baseline was started at 18:18:38 UTC.

The clean run completed a live Support export case. Incident began at 18:20:38. Learner-visible LogsQL showed a simulated client label, request ID, `cred_61b0e11110b5527f`, successful export event `eddc5742-8ba9-4935-9cd3-e626ade9036d`, diagnostic access event `528be564-db8a-4620-beff-ba75f09e294e`, and grant event `64b09b8f-2b9b-4ec9-8ff7-c815bcd7a7f5`; `keys show/history` confirmed the owner and `exports:write`. The capture stayed accessible after acquisition (HTTP 200). The Room accepted those evidence IDs, `sudo keys revoke` disabled only that human key, and `/api/status` reached `complete` after the stable window while `/api/preflight` stayed all true. This was an authored operator run, not a blind learner run.

Live service checks in the same session: `tools/live_rotate_probe.py` rotated the in-use export binding from `cred_8c6fc1c81be2dd4a` to `cred_ba3a2781a2c84ea9`; old auth and privileged requests returned 401, new auth and service workflow succeeded. A deliberately failed checkout patch using a fake `kubectl` left `cred_3cda1f6e911be217` bound and accepted; its stranded replacement `cred_65201406387241cc` was revoked. Deleting the in-use catalog key and then running `keys rotate` repaired its binding from `cred_cc200233a0fbc9ed` to `cred_eb27c82200374290`, with old auth denied and replacement workflow healthy. The first attempted interruption probe with only an invalid `KUBECONFIG` unexpectedly completed a legitimate invoice rotation; it did not test failure and prompted the deterministic fake-`kubectl` probe.

The current edge VM was hotpatched with the CLI error sanitization before the interruption probe. Source `lab/keys.py` now captures `kubectl` output and omits command arguments from failure messages, so encoded replacement secrets are not printed. `tests/test_keys.py` verifies this (`1 passed`), and `make check` passed. A new edge image and clean-session verification of this fix are still needed.

Log rate at the original 0.5-second controller background interval was 1,050 events in a one-minute baseline sample (17.5/s) and 942 events in a one-minute post-incident sample (15.7/s), slightly above the desired 5–15/s band. Source `lab/controller.py` now uses a 1-second background interval; its rebuilt ops image is published, and a live rate check is pending. A catalog deployment rollout completed, and the indexed `client` stream remained queryable afterward (109 catalog rows within five minutes). Five streams were present after Support export: gateway-access, identity-audit, service, client, and edge-diagnostics.

After about 12 minutes of the clean run, VictoriaLogs reported 7,485 rows, 359,682 bytes of compressed storage, 27.7 MB resident memory, and 2.28 cumulative CPU seconds. The SSH-enabled VMs still had 714–1,218 MiB available memory and root disks at 23–26% use. `labctl playground stop` returned HTTP 402 because stopping a free-tier run is unavailable; let this disposable run expire by the observed idle timeout before starting the next free-tier run.

Built and pushed fresh edge and ops images with the CLI-output and log-rate fixes under `spike-20261204-03`: edge `sha256:ded59d38a13bbb1f0a6d7ba1f28df1a8416d1d36314bc8a6a74643197a1afd11`, ops `sha256:9ce66736c189f498fa61d09fe520ed6489a882744f5a38fca2db60dc9643cd1d`. `make images`, `make check`, and the focused manifest/keys tests passed (`3 passed`). All five rendered refs passed anonymous digest verification. `playground/render_manifest.py` now supports private `--template` and `--two-key` flags through a boot-time startup file on ops. The owner-only playground was updated to Worker bundle two-key mode for the next run; its remote manifest confirms the new digests and ops-only override. The current completed Support run still uses its original images.

The first `labctl playground create` attempt rejected four categories; `playground/render_manifest.py` now emits the allowed three, the manifest was regenerated, and the second create succeeded. `tests/test_manifest.py` now checks that limit and all three owner-only access lists (`1 passed`). This local renderer change does not require rebuilding images.

Earlier pushed digests under the now-superseded package prefix: edge `sha256:ca774c765e6ff14d7f417f09a1081f4327e7af63366b47f4ae3d51773a742dc3`; app-server `sha256:506102e81c37dc86e7c73ce5f7cd99d139e953ab0557475f85dc6d9067061561`; app-agent `sha256:bcfa5d0c451ec793784f608f060f38c457e0954c00b84524205f09407494a9ca`; data `sha256:892ac58875538e1c0b327f046b93d4b9d9b0f811388195b7d7f6447b2c1d2b04`; ops `sha256:c9ccf59f6a97c7b2c8ae68b0e46585d99ba686e65816ad782689c0e38a534c52`.

Added `tools/check_public_rootfs.py` to verify anonymous GHCR reads and exact digest matches for all five references. It passed after the packages became public. It does not use local Docker credentials. `make check` passed after adding the tool.

Read-only preparation: `gh auth status` confirms the active GitHub account is `lpmi-13` with `write:packages`; `labctl auth whoami` succeeds, `labctl` is version 0.1.116, and `labctl playground list` reported no recent runs on 2026-12-04. These checks did not create or publish anything.

### 2026-12-14 — Room containment and terminal simplification

- Added a Room credential panel after accepted evidence. It inspects only an identified affected key and shows owner, kind, scopes, and state without exposing secrets. Human-key revocation requires an explicit click and confirmation. Service keys remain routed to the edge terminal's binding-aware rotation command.
- Removed the app-01 and data-01 terminal tabs from the renderer and checked-in manifest. The VMs and their services remain in the five-machine system; the edge terminal remains for service rotation, optional deeper inspection, and the platform session.
- Updated the learner path, local stack smoke, and published-run probe to exercise Room revocation. Added HTTP coverage for evidence gating, wrong IDs, secret omission, human revocation, and service-key protection.
- Check: `make check` passed; the full disposable PostgreSQL-backed suite passed (`24 passed`). The test database container was stopped and removed. No new ops image or remote playground update has been made.

### 2026-12-14 — Rotation-only remediation check

- Following the user's clarification, the Room now issues a human replacement, verifies that it authenticates, revokes the exposed old key, verifies the old key is rejected and the replacement can access the application, then shows the new value to the learner. A previously revoked human key can be repaired from its tombstone.
- The remediation result now checks only each exposed old key and its replacement. Human replacements must have accessed the application after revocation. Service replacements must be active with preserved scopes, present in the actual Kubernetes Secret with a valid secret, and have recent successful application traffic after revocation. Evidence remains a separate requirement for exercise completion; unrelated key and general traffic checks are outside the remediation result.
- Updated the existing human CLI rotation to verify the replacement before and after revoking the old key. The local and published-run probes now use Room rotation.
- Check: `make check` and the disposable PostgreSQL-backed suite passed (`27 passed`). The test database container was stopped and removed. No image or remote playground update has been made.

### 2026-12-14 — New scenario in place (infinite play)

- The Room has a **Start a new scenario** control, in the session row and in the debrief. It needs a JSON POST to `/api/scenarios`, asks for confirmation, and reloads the page. The controller saves a fresh seed as phase `provisioning`; template and key count come from that seed (each template about 1/3, two exposed keys about 1/3 of runs). The first scenario still honours `TEMPLATE`, `TWO_KEY` and `SCENARIO_SEED`.
- Provisioning runs in the controller loop and is retried whole every 5 seconds until it succeeds. Steps:
  1. Clear edge diagnostic artifacts (new admin-only `DELETE /internal/artifacts`).
  2. Delete release-trace Jobs and Secrets by the new `incident-lab/scenario-artifact` label.
  3. Reapply the platform and client Deployments baked into the ops image.
  4. Replace the identity world in one transaction (`bootstrap` with `replace: true` uses TRUNCATE; the audit trigger still blocks UPDATE and DELETE).
  5. Apply the client bindings, then restart and wait for `platform-api` and the four clients.
  6. Stop VictoriaLogs, empty its storage and start it again.
- The first scenario also provisions through the same path, with its seed saved before bootstrap, so a crash retries the same scenario.
- Known gap: raw nginx and diagnostics log files on `edge-01` keep earlier scenarios' lines on disk. The index, database, credentials and pod logs start clean.
- Check: `make check` passed; the disposable PostgreSQL-backed suite passed (`40 passed`), including the replace-and-replay path for all five template and key-count variants. The rebuilt local API, edge and ops images passed `e2e/local_stack.py` twice; both draws happened to be Support export. Its new-scenario step covers the Room API, replaced keys and artifacts. It does not cover k3s or the systemd log wipe, which have no local equivalent. No image or remote playground update has been made.

### 2026-12-14 — Published new-scenario live check

- The user published v4 (manifest pins `rootfs:v4` digests; data is unchanged). A fresh free-tier run `6b2071dabc65df0502a92848` booted in about 3 minutes into Support export scenario 1, with `scenario_number` present in the Room status.
- `tools/live_new_scenario_probe.py` ran from `edge-01` as root for 9 consecutive passes (scenarios 1→10, including one start from an ended scenario). Every pass passed. Provisioning took 8–14 seconds; the next incident had indexed evidence 15–17 seconds after the request.
- Each pass confirmed that the previous scenario's events were gone from the index, no old credential remained in the roster, all four bindings changed, and preflight was ready.
- Scenario 4 drew Release trace and created labelled `job/release-4811b81a05` and `secret/release-4811b81a05`; resetting to scenario 5 removed both.
- Scenarios 2 and 3 were also Support export (four Support draws in a row including the local runs). Ending scenario 3 revealed its seed, which recomputes locally to the chosen variant, so the streak was chance.
- Memory after the resets: edge-01 used 250 of 973 MiB, app-01 873 of 1979, app-02 482 of 1475, data-01 227 of 973. VictoriaLogs RSS was 21 MiB just after a wipe. All pods had 0 restarts. ops-01 memory was not measurable (no SSH).
- Observed: old `platform-api` and client pods stay `Terminating` for about 30 seconds after each reset. The Python processes run as PID 1 without a SIGTERM handler, so the kubelet waits out the grace period. Terminating pods leave the Service endpoints, so this is harmless.
- Not checked: browser interaction with the button. The probe calls the same `/api/scenarios` endpoint.

### 2026-12-14 — Prompt pod shutdown

- `lab/identity.py` and `lab/client.py` now exit with status 0 on SIGTERM. As PID 1 in their containers they previously ignored it, so every rollout waited out the 30-second grace period.
- Check: new `tests/test_shutdown.py` confirms both modules exit 0 on SIGTERM; a handler-less Python process reports -15 under the same signal. `make check` and the disposable PostgreSQL-backed suite passed (`42 passed`). Published by the user as v5 on 2026-12-14 and checked live (next entry).

### 2026-12-14 — v5 live check: pod shutdown and new-scenario button

- A fresh free-tier run `6b207764a262bea85ee2699b` of the v5 manifest reached scenario 1 (Support export) with indexed evidence within about 3 minutes of the start command.
- **Pod shutdown.** `tools/live_new_scenario_probe.py` passed from `edge-01` as root (scenario 1→2, provisioning 14.0 s, incident 17.3 s, 23 credentials, no release Jobs). A timestamped `kubectl get pods -w` ran during the probe:
  - The four client pods went from `Terminating` to deleted (`Completed`, exit 0) in 0.4–1.4 seconds.
  - The two `platform-api` pods went from `Terminating` to deleted in about 1 second.
  - `kubectl -n incident-lab get pods` immediately after the pass listed only the six new pods, all `Running` with 0 restarts. On v4 the old pods had stayed `Terminating` for about 30 seconds.
- **Button in a browser.** Headless Chromium (Playwright from the global `@playwright/test` install) drove the live Room through `labctl port-forward RUN -m edge-01 -L 127.0.0.1:28480:ops-01:8080`. Port 18080 is taken by another local service. Results:
  - Dismissing the confirm sent no POST and left the page on scenario 2.
  - Mid-incident, the confirm read "Discard this scenario and start a new one with a fresh seed? Its debrief will not be shown." Accepting it POSTed `/api/scenarios` and reloaded the page. "Preparing a new scenario" with "Scenario 3" showed about 0.3 s after the reload, both new-scenario buttons were disabled while it showed, and "Evidence ready" came 15 seconds later with the buttons enabled.
  - From the debrief, "End exercise" asked "End the exercise and reveal the debrief?" and revealed it (scenario 3 was Worker bundle). The debrief's button asked "Start a new scenario with a fresh seed? Its incident, credentials, and logs replace this one's." It then reloaded to "Preparing a new scenario", Scenario 4, with the debrief hidden. "Evidence ready" followed 20 seconds later.
  - No page errors or console errors were reported.
- Cosmetic issues seen (left for the Room rebuild in redesign phase 5):
  - For about 0.1 s after each reload, the page shows its static placeholders "Preparing" and "Scenario 1" before the first status response.
  - The service line keeps saying "Waiting for services…" for up to 30 seconds after the new incident is ready, because preflight polls every 30 seconds and the first poll lands during the restart.
  - After ending, the badge still says "Evidence ready" and the log link stays visible.
  - **Status after the phase 5 rebuild (checked in the code on 2026-12-15):** the first and third are gone. The scenario number appears only once the status arrives, a new scenario no longer reloads the page, and there is no "Evidence ready" badge (the log link stays during the debrief on purpose: the debrief lists evidence IDs to look up). The second remains in a new form: `ui/src/room/RoomApp.tsx` checks service health every 30 s and not when a new scenario starts, so for up to 30 s after a reset the panel can show the previous result or a red light from mid-restart (queue item 3).
- The run cannot be stopped on the free tier (`402`); it expires on its own after 60 minutes.

### 2026-12-15 — v6 live check (partial): boot blocked by index readiness

- Fresh free-tier run `6b207e27bc65df0502ab4e06` of the v6 manifest. `labctl playground start` did not return within 10 minutes and then exited 1. The run stayed `RUNNING` with `wait_for_room` incomplete. iximiuz destroyed it about 21 minutes after creation, before the 60-minute expiry, so this was cut short.
- **Boot failed.** `/api/status` showed scenario 1 in phase `incident` with `logs_ready: false` about 8 minutes after the start. `/api/preflight` was fully ready. The index held context, action and leak events but no scope-grant event, because v6 never indexes them (fixed locally the same day; see Completed).
- **Pods passed.** Two `auth-api` pods ran, one on app-01 and one on app-02. `platform-api` ran ×2 (app-01, app-02); the four clients ran on app-01 and app-02. All were `Running` with 0 restarts. The `api-gateway` EndpointSlice pointed at 172.16.0.10, and the `auth-api` and `platform-api` Services each had two endpoints.
- **Clients through the gateway passed.** `deploy/export` logged `"outcome": "success"`. `/var/log/nginx/access.log` showed client paths with `"env":"prod"`, `key_hint` like `nw_live_...VhVg` and `"auth_result":"VALID"`. The nginx error log was empty.
- **Index and bindings passed** (scratch probe, from edge-01 as root):
  - The last 10 minutes of `stream:gateway-access` had no full key, and every line had `env`, `key_hint` and `auth_result` in the expected form. The raw `access.log` had no full key either.
  - `stream:platform-audit` lines named principal and tenant, with no `credential_id`.
  - No `event:authentication` or `stream:identity-audit` events were indexed. The streams seen were `client`, `gateway-access`, `platform-audit`, `edge-diagnostics` and `service`.
  - All four client Secrets held exactly `api_key` and `tenant_id`.
- **Hash path and Room remediation passed (Support export, one key):**
  - The attacker's gateway lines (`source_label:simulated-client-*`) carried `nw_live_...siKJ`.
  - Their request IDs led to the `platform-audit` action event.
  - The capture from `edge-01/diagnostics/ID` held two keys. Hashing them matched two roster records: the target `cred_3b19cbe82663aaab` (human), whose last 4 characters match the hint, and the "prior expired sample" decoy.
  - `keys history` gave one engineer `scope_*` event. The submission was accepted.
  - Room rotation revoked the target and issued `cred_113d9a37ad004a45`. The phase reached `complete`, and the attacker's next gateway line showed `REVOKED`. Preflight stayed ready.
- **Learner-facing issue:** `sudo keys list` shows the expired decoy as `active`. The state column ignores `expires_at`; only `keys show` reveals the expiry, so a learner who trusts the list can pick the decoy. The key console (phase 3) should show expiry as a state.
- **Observed, not diagnosed:** the `auth-api` log on app-02 contained a `BrokenPipeError` traceback from `socketserver` (a client closed before the response was written). Clients kept succeeding. The caller is unknown; check it in the next live run.
- **Not checked before the run was destroyed:** a service-key scenario with `sudo keys rotate`, the new-scenario probe (`auth-api` restart, binding replacement), and memory. All were checked on v7 (next entry).

### 2026-12-15 — v7 live check: redesign phase 1 on k3s passed

- The manifest and remote playground pinned the same `rootfs:v7` digests; only the ops image differs from v6. Fresh free-tier run `6b210d2abc65df0502ceb9f4`. `labctl playground start` returned in 1 min 37 s, so `wait_for_room` succeeded.
- **Boot:** scenario 1 (Support export) was in phase `incident` with `logs_ready: true` about 1.5 minutes after the start command. Preflight passed all six checks.
- **Pods and routes:** two `auth-api` pods, one on app-01 and one on app-02; `platform-api` ×2 (app-01, app-02); the four clients on app-02. All were `Running` with 0 restarts. The `api-gateway` EndpointSlice pointed at 172.16.0.10; `auth-api` and `platform-api` each had two endpoints. `deploy/export` logged `"outcome": "success"`.
- **Static checks** (`tools/live_interim_probe.py --static`) all passed:
  - 77 gateway lines; auth results `VALID`, `NOT_FOUND` (background unknown keys) and `-` (routes without `auth_request`).
  - No full key in the index or the raw `access.log`.
  - 69 `platform-audit` lines, with no `credential_id`.
  - No `authentication` or `identity-audit` events indexed.
  - Client Secrets hold exactly `api_key` and `tenant_id`.
- **Learner path on every template, through the gateway, hashing and evaluator.** All four scenarios reached `complete` with preflight ready.

  | Scenario | Template | Affected key | Remediation | Replacement |
  |---|---|---|---|---|
  | 1 | Support export | human `cred_c6fd2a43fa1ffb5a` | Room rotation | `cred_32f1592f7d55481c` |
  | 2 | Release trace, two keys | human `cred_d243ad96cf06331b` (Quinn Patel) and service `cred_41183c146b4af44b` (export worker) | Room rotation (human); `keys rotate` (service) | not recorded |
  | 3 | Worker bundle | service `cred_591849e1bba85d0b` | `keys rotate` | `cred_fa279efdf28c4843` |
  | 4 | Support export | human `cred_b6b50d03423365a0` | Room rotation | `cred_dc4211527f9047dd` |

  - In scenario 2, both keys' histories read `key_created` (system), `scope_confirmed` (engineer), `key_rolled` (learner), `key_revoked` (learner).
  - Scenarios 2 and 3 were the first live checks of `service_binding_uses` against a real Secret's `api_key` hash. The evaluator needs the replacement's hash in the actual Secret and fresh traffic after revocation.
  - Each artifact also held the expired sample decoy. Its hash matched a roster record that `keys list` shows as `active`; only `keys show` reveals the expiry.
  - Each attacker hint's last 4 characters matched the target's key. Release trace's `verbose_trace` event was indexed.
  - Scenario 1's attacker hit the gateway once more after revocation and got `REVOKED`. Scenarios 2–4 completed before the next attack, and the attacker retries only during `incident`. The probe now checks each old key's `revoked` state directly and only records `REVOKED` lines.
- **New scenario:** `tools/live_new_scenario_probe.py`, updated to compare bindings by hash, passed three times (scenarios 1→2, 2→3 from `complete`, 3→4).
  - Provisioning took 14.0, 18.0 and 14.0 s; the next incident was indexed and ready 21.3, 21.4 and 18.9 s after the request.
  - 23 credentials each time. Every binding's hash changed and was in the roster.
  - Each reset replaced all eight pods, both `auth-api` pods included: no pod name survived, all were `Running` with 0 restarts, and each Deployment got a new template hash. Scenario 2's completed release Job pod was gone after the next reset.
- **Memory** after four scenarios and three resets, compared with v4:

  | Machine | v7 used / total (MiB) | v4 used (MiB) |
  |---|---|---|
  | edge-01 | 264 / 973 | 250 |
  | app-01 | 822 / 1979 | 873 |
  | app-02 | 488 / 1475 | 482 |
  | data-01 | 231 / 973 | 227 |

  - `kubectl top`: each `auth-api` pod 26 Mi and 16–18m CPU; `platform-api` 25 Mi; clients 11 Mi. Nodes: app-01 955 Mi (48%), app-02 596 Mi (40%); these figures count cache.
  - The two extra pods cost little. ops-01 was not measurable (no SSH).
- **`BrokenPipeError` diagnosed:** one traceback, at 09:50:54 during boot, from `/healthz` on the app-01 `auth-api` pod. The handler opens a new PostgreSQL connection per call; the kubelet's readiness and liveness probes use the default 1-second timeout, so a slow probe at boot hangs up before the reply. There were no restarts. When checked, the other boot pod had already been replaced, and the two pods from the first reset had no tracebacks. Optional fix: set the probes' `timeoutSeconds` to 3, or swallow `BrokenPipeError` in `lab/service.py` `respond`.
- **Not checked:** the Room in a browser (unchanged since v5) and a long open-terminal session. The free-tier run expires on its own.

### 2026-12-15 — v8 published (redesign phases 2–6)

- The user ran `bash playground/publish.sh`, which built and pushed the five images as `v8`.
- **First attempt failed partway.** `edge-rootfs:v8` pushed, then GHCR answered `unknown blob` on `app-server-rootfs:v8`, and the script stopped before pinning anything. A read of GHCR confirmed that only `edge-rootfs:v8` existed, and that the manifest and the remote playground still pinned v7. Reports describe this error as an intermittent registry-side upload failure, and the same-sized app-server image had pushed cleanly as v7.
- **Second attempt succeeded.** The user reran the script, which pushed all five, pinned their digests in `playground/manifest.yaml` and updated the remote playground.

  | Image | v8 digest (prefix) |
  |---|---|
  | edge | `sha256:cdb31e6dfd06` |
  | app-server | `sha256:f7a8b614555e` |
  | app-agent | `sha256:30283af5ebea` |
  | data | `sha256:6acc584d46a2` |
  | ops | `sha256:4bf88083c722` |

- **`publish.sh` change:** it held back docker's output until a push succeeded, so a failed push showed only docker's one-line error. It now shows `docker push` output as it goes (kept in a temporary file to read the digest from). On failure it says that nothing was pinned, the playground is unchanged, and a rerun retries the same tag. Tested with a stand-in for `docker`, failing on app-server and succeeding on all five. Not yet exercised by a real push.
- **Check:**
  - `tools/check_public_rootfs.py playground/manifest.yaml`: anonymous digest pull OK for all five roles.
  - `labctl playground manifest incident-lab-2a99a5d5` pins the same five digests as the local manifest.
  - The local `v8` images have the same image IDs as the `dev` images that passed phase 6's checks (108 tests, `make check`, four local-stack runs), and their registry digests match the manifest.
- **Not checked:** no run of v8 had been started at publication; its live check follows.

### 2026-12-15 — v8 live check (partial): boot blocked by Forgejo

- Fresh free-tier run `6b215c2fa262bea85e2d4402`, started 15:26:38 UTC. `labctl playground start` timed out after 10 minutes: `wait_for_room` saw only `502` from the Room. The run stays up until its 60-minute expiry (free-tier runs cannot be stopped).
- **Boot failed.** The Room's nginx answered 502 at `/`, `/api/status` and `/ci/`. Forgejo never listened on ops-01:3000: the runner on edge-01 was refused 111 times (`dial tcp 172.16.0.13:3000: connection refused`). The cause, reproduced locally, is `200/CHDIR` before `forgejo-setup`; without Forgejo the controller's first provisioning exits and restarts forever. ops-01 has no SSH, so it cannot be patched live. Fixed locally the same day (see Completed).
- **Passed before the controller stopped.** Each controller attempt bootstrapped the key service and business APIs and bound the Secrets and the daemon's files before failing on the CI step, so the rest of the platform ran:
  - **Pods:** `auth-api` ×2 in `platform` (app-01, app-02); `prod` `platform-api` ×2 plus four clients; `test` `platform-api` ×1 plus four clients. All `Running` with 0 restarts.
  - **Gateway:** both listeners carried traffic (about 1,200 `VALID` lines each). Every `VALID` line on prod had an `nw_live_` hint and every one on test an `nw_test_` hint (0 mismatches). The raw `access.log` held no full key. About 190 `NOT_FOUND` lines with unrecognized hints fell between 15:28:08 and 15:29:29, before the clients picked up their bound Secrets (written 15:28:09); none after.
  - **Index:** `env` is a stream field. `client`, `gateway-access`, `platform-audit` and `service` each split into `prod` and `test`; `stream:platform-audit env:test` events exist; the key service's lines carry `env:shared`.
  - **Daemon:** `partner-sync@prod` and `@test` were active, logging `catalog synced`, and their JSON lines were indexed (`stream:client`, host edge-01).
  - **Memory** (`free -m` used / total MiB, v7 in brackets): edge-01 260/973 (264), app-01 782/1979 (822), app-02 580/1475 (488), data-01 250/973 (231). `kubectl top`: `auth-api` 26–27 Mi, `platform-api` 26 Mi, clients 11 Mi; the test namespace's five pods add about 70 Mi. The runner was not running jobs, and ops-01 (Forgejo) is unmeasured.
- **Not checked** (all need the controller): `WRONG_ENVIRONMENT` noise (the controller sends it), the console, the evaluator, the three reports, all three remediation paths, failure outcomes, the CI through the tab proxy, resets, and `tools/live_*` probes. All but the tab proxy were checked on v9 (next entry).

### 2026-12-15 — v9 live check: redesign phases 2–6 passed

- The user published the Forgejo fix as v9. Only the ops digest changed (`sha256:19bf39be01ca`); the published image has `StateDirectory=forgejo`. The local manifest and the remote playground pin the same digests.
- **Two free-tier runs.** Both were destroyed about 20 minutes after creation: SSH sessions do not count as activity, only an open browser terminal does.
  - Run A `6b21615ca262bea85e301151` covered scenarios 1–13. It was destroyed during scenario 13.
  - Run B `6b216665a262bea85e31b863` covered the pipeline outage, the ticket and email reports in a browser, the CI pages and memory.
- **Boot passed.** `labctl playground start` returned in 2 min 45 s (A) and 2 min 9 s (B).
  - Scenario 1 (prod Support export, ticket) had `logs_ready` with all seven preflight checks green, `ci` included.
  - On edge-01, `forgejo-runner`, `partner-sync@prod`, `partner-sync@test`, diagnostics, the forwarder and nginx were active. The runner restarted once while Forgejo was still starting.
  - Both setup runs succeeded, dispatched as the engineer.
  - The phase stayed `ready` for about a minute on `service_bindings`. The first provisioning rewrites the client Secrets without a restart (`bind_services(restart=False)`), and the clients pick the new keys up when the kubelet syncs the mounted volume (Secret written 15:50:02, ready 15:51:33). Until then they send the build-time placeholder keys and log 401s (`NOT_FOUND`, unrecognized hint). This happens only in scenario 1; resets restart the clients.
- **Static checks** (`tools/live_console_probe.py --static`) passed:
  - No full key in the index, the raw `access.log`, the daemon's journal or output, or any pipeline run's log.
  - Client Secrets hold exactly `api_key` and `tenant_id`. Both daemon files are `600 root`.
  - Auth results were `VALID`, `NOT_FOUND` and `WRONG_ENVIRONMENT` across both environments. Client streams came from all four services plus `partner-sync`.
  - The CI signs the browser in as `oncall`, and the Room's `ci_url` is `/ci/platform/billing-jobs`.
- **Scenarios.** Every reset passed `tools/live_new_scenario_probe.py`: 52 credentials, every binding's hash changed and found in the roster, no previous events or pipeline runs left, and preflight ready. Each artifact's decoy showed as `expired` in the console.

  | # | Template, env | Report | Mode | Result | Reset: provisioned / incident ready (s) |
  |---|---|---|---|---|---|
  | A1 | Support export, prod | ticket | resolve (daemon file, restart) | resolved in 32.2 s, no disruption | boot |
  | A2 | Support export, prod | ticket | resolve (daemon) | resolved in 30.2 s | 14.0 / 19.4 |
  | A3 | Release trace, prod | email | resolve (CI secret, re-run) | resolved; the probe re-ran the debug run by mistake (fixed; see Completed), and the debrief warned `rerun_printed_key: true` | — |
  | A4 | Support export, prod | ticket | resolve (daemon) | resolved in 32.2 s | 14.0 / 18.9 |
  | A5 | Worker bundle ×2 keys, **test** | chat | resolve (patch Secret, rollout) | resolved in 31.7 s, no disruption | 14.0 / 19.4 |
  | A6 | Worker bundle ×2, prod | chat | wrong-key (twin in test revoked) | `failed: wrong_key` after 4.0 s, naming the twin | 16.0 / 20.9 |
  | A7 | Worker bundle, test | chat | outage (roll, no grace, client not moved) | `failed: outage` after 64.1 s, export service 62 s | 14.0 / 18.9 |
  | A8 | Worker bundle, prod | chat | outage | `failed: outage` after 8.0 s, invoice service 5 s | 14.0 / 21.9 |
  | A9 | Worker bundle ×2, prod | chat | resolve | resolved in 35.6 s | 16.0 / 21.9 |
  | A10 | Worker bundle, prod | chat | resolve | resolved in 30.9 s | 20.0 / 29.4 |
  | A11 | Support export, prod | — | (skipped) | — | passed |
  | A12 | Release trace, prod | email | resolve (fixed probe) | resolved in 72.2 s; re-ran setup run 1, `rerun_printed_key: false`, no disruption | passed |
  | A13 | Release trace, test | — | outage | run destroyed mid-check | passed |
  | B3 | Release trace, **test** | email | outage | `failed: outage` after 234.3 s: two rejected runs (6, 8), one allowed in test | passed |

  - This was the first live run of the console, the new evaluator, the outage watch on real client lines, the pipeline's rejected-run count, and all three remediation paths.
  - Six Worker bundle draws in a row (A5–A10) prompted a check of the draw. In 30,000 simulated seeds, `choose_variant` and `choose_env` came out uniform (a third per template, test 33.5%), so the streak was chance.
- **Browser** (headless Chromium through `labctl port-forward RUN -m edge-01 -L 127.0.0.1:28480:ops-01:8080`). None of these pages logged errors or failed requests.
  - **Reports:** the ticket (B1), the `#data-platform` message (A6) and the email (B3) each rendered in their own form.
  - **Debriefs:** A6's failed debrief named the twin ("invoice primary" in test) and listed the exposed keys, the change, the evidence and the seed. A9's resolved debrief read "Resolved in 40 seconds".
  - **Rail:** after A6, "Services and pipeline" showed red. That is accurate: the twin was the test invoice client's bound key. The debrief's disruption covers only the time until the run ended.
  - **Links:** the logs link, the key console and the CI open in new tabs. The console listed 27–29 rows.
  - **CI through the Room's origin:** the actions page was signed in as `oncall`. All 80 links stayed under `/ci/` (only two forgejo.org footer links are absolute). The run page's redirect stayed under `/ci/`, and the secrets page had both edit forms. The probe's secret edits (form POST through nginx) worked in A3 and A12. Forgejo's pages keep a connection open, so a browser check must wait for `load`, not `networkidle`.
- **Memory** (B, after three resets; used / total MiB, with v7 and v8 in brackets): edge-01 288/973 (264, 260), app-01 838/1979 (822, 782), app-02 589/1475 (488, 580), data-01 231/973 (231, 250). The runner used 23 MiB RSS. ops-01 cannot be read, but `CI server` and `Log indexing` stayed green across all 14 resets, and VictoriaLogs answered throughout.
- **Not checked:**
  - The iximiuz Room tab itself: the CI link from the tab, redirects and the same-site check on the secret form under the proxied origin. This needs the owner's signed-in browser.
  - A long open-terminal session.

### 2026-12-15 — v10 live check: no placeholder keys, faster first incident

- The user committed the boot change as `e57de29` and published v10. The app-server, app-agent and ops digests changed (`3d4702db8d09`, `62351cf496b9`, `ad62ff9b2735`); edge and data are as in v9. The local manifest and the remote playground pin the same digests.
- Fresh free-tier run `6b21ba57bc65df0502006306`, started 22:08:23 UTC. `labctl playground start` returned in 2 min 39 s, and the first incident (prod Support export) had `logs_ready` with all seven preflight checks green on the first look.
- **Boot passed** (`bootcheck.py`, from edge-01 as root):
  - **No placeholder or keyless requests.** The raw `access.log` since boot has 0 `unrecognized` hints and 0 keyless `/v1` requests. The index has 0 `unrecognized` gateway lines and 0 failed `stream:client` lines.
  - **The clients waited silently.** The Deployments were created at 22:10:19. The gateway's first line came at 22:10:49, one second after the controller restarted the clients with their keys (`restartedAt` 22:10:48). Every client's first indexed line falls between 22:10:49 and 22:10:51.
  - **Only the clients were restarted.** All eight client Deployments have two ReplicaSets; `auth-api` and both `platform-api`s have one and no `restartedAt`.
  - **Faster first incident.** The incident started at 22:10:58, 39 s after the Deployments were created. On v9 the same span was 71–108 s (run A: pods created about 15:49:45, still `ready` at 15:50:56, incident by 15:51:33). From the start command, the incident came 2 min 35 s in (v9 run A: 2 min 49 s); this run's VMs and k3s came up about 35 s slower than v9's.
  - The remaining `NOT_FOUND` lines came from ops-01: the controller's deliberate unknown keys, in valid key format. The one keyless line was the attacker downloading the capture, not an API call.
- **Learner path still works:**
  - Scenario 1 (Support export, daemon) resolved in 34.2 s with no disruption, and its debrief listed the exposed key.
  - Scenario 10 (Worker bundle, prod, Kubernetes) resolved in 30.8 s with no disruption: the restarted client used its new key 0.7 s after the patch and rollout.
  - Nine resets (scenarios 2–10) passed `tools/live_new_scenario_probe.py`: provisioned in 14–22 s, incident ready in 19.9–31.0 s, 52 credentials, and preflight ready with every client using its new key.
- **Reset noise stays out of the index.** During a reset the old clients briefly send the previous scenario's keys (`NOT_FOUND`), and `/_verify` times out while `auth-api` restarts (503, one 499). These lines are in the raw `access.log`, with every earlier scenario's lines (the known gap). The new scenario's index had no rejected lines from the client nodes and no failed client lines; its only rejected gateway lines were the controller's deliberate noise from ops-01.
- **Draws:** in 22 draws across the v9 and v10 runs, the templates came out 8 Support export, 8 Release trace and 6 Worker bundle, consistent with the uniform draw despite streaks.
- **Not checked:** the iximiuz Room tab (queue item 1).

### 2026-12-23 — v14 live check: key IDs in place of hashing

- The local manifest and the remote playground pin the same five v14 digests, and every digest pulls anonymously. Fresh free-tier run `6b2c54ab93e40303ba8ace65`; `labctl playground start` returned in about 2.5 minutes.
- **Boot passed:** all seven preflight checks green, `incident-edge-agent` active and the old unit gone, `/diagnostics/` 404 on both listeners. The raw gateway log and the index hold no part of a key. Every accepted request has a `key_id`; unknown keys show `-`.
- **Scenarios** (`tools/live_console_probe.py`; each target was found from the attacker's source and its `key_id`, with its own client seen using it from elsewhere):

  | # | Scenario | Mode | Result |
  |---|---|---|---|
  | 1 | Support export, prod | resolve | resolved in 30.3 s |
  | 2 | Worker bundle, prod, one key | resolve | resolved in 35.2 s |
  | 3 | Release trace, test | resolve | resolved in 112.4 s (waits for a pipeline run) |
  | 4 | Release trace, test | wrong-key | failed as expected after 4.1 s |
  | 5 | Worker bundle, test, **two keys** | resolve | both keys found from one source, resolved in 36.6 s |
  | 6 | Release trace, prod | outage | failed as expected after 90.2 s, one rejected run |

  No resolved run had any disruption. All five resets passed `tools/live_new_scenario_probe.py` (provisioned in 20–26 s, incident ready in 28–32 s).
- **Browser:** the live Room and key console rendered through a port-forward, diagram included.
- **Not checked:** the iximiuz Room tab itself (queue item 1).

## Redesign plan (agreed with the user on 2026-12-14; phases 1–6 built, passed live as v9)

Goal: keep the loop of investigating a user report, isolating an anomaly and remediating it, in a more realistic system. The first incident type stays exposed credentials used by an attacker, but the structure should suit other incident types later.

### Agreed decisions

- **Auth service.**
  - Build a small one modelled on Unkey's key lifecycle: create, verify, roll with an expiry on the old key (the grace period), and revoke.
  - Rejected alternatives:
    - Self-hosted Unkey: MySQL, Redis, MinIO, ClickHouse, Vault, two APIs and a dashboard are too heavy for 1-vCPU VMs in 8 GiB, and it is AGPL.
    - Kong OSS: its key-auth stores keys in plaintext.
    - Tyk OSS: it hashes keys, but its dashboard is commercial.
  - Store keys as plain SHA-256 and drop the HMAC pepper, so learners can hash a leaked key themselves. *(Learners no longer hash keys since 2026-12-23.)*
  - The console shows key ID, owner, name, environment and full hash *(no hash since 2026-12-23)*. It never shows a raw key or any of its characters.
  - Record who performed each key action: the learner through the console, or the system and the planted "other engineer".
- **Gateway.** nginx `auth_request` on edge-01 calls the auth service in front of the business services, with separate production and test listeners. It forwards principal, tenant and scopes upstream, never the key ID.
- **Environments.**
  - `prod` and `test` are namespaces in the existing k3s cluster.
  - One auth service serves both. Each key carries its environment (`nw_live_…` / `nw_test_…`), and the production gateway rejects test keys.
  - Every log event carries `env`, which is also a VictoriaLogs stream field.
  - Test runs at 1 replica. Measure memory on the free tier, because the VMs already total the manifest's 8 GiB.
- **Correlation.**
  - Gateway logs show a redacted key: the environment prefix plus the last 4 characters, e.g. `nw_live_…7Hq2`. This is a clue, not an answer; no key ID or hash prefix appears. *(Superseded 2026-12-23: gateway logs show the key ID.)*
  - Business logs carry principal and tenant only.
  - Per-request auth verification logs stay out of the shared index; key lifecycle events appear in the console's audit tab.
  - Owners hold several active keys in the same environment, so only the hash picks the record.
  - Learners get the full value from the leaked artifact or from the workload's Secret (`kubectl get secret`), then hash it (`printf '%s' "$KEY" | sha256sum`). The Room may hint at this.
- **Scenarios.** There are three, each with its own remediation path (see Settled below). The environment is drawn per run (test about a third of the time). Worker bundle runs have 1 or 2 compromised keys, chosen by the seed.
- **Remediation.** All key actions happen in the console:
  1. Roll the key with a grace period; the new value is shown once.
  2. Give the client the new key with standard kubectl: `kubectl -n prod patch secret NAME -p '{"stringData":{"api_key":"…"}}'`, then `kubectl rollout restart`.
  3. Confirm in the console that the client now uses the new key.
  4. Revoke the old key.

  Remove the `keys` CLI and `sudo keys rotate`.
- **Outcomes are judged automatically, with no findings form.** Remove the evidence form and the evidence gate.
  - **Resolved:** for every compromised key, its replacement is in use by its client, the old key is rejected at the gateway, and this holds for a stable window.
  - **Failed (wrong key):** the learner rolls, revokes or disables any key outside the compromised keys and their replacements, in either environment, decoys included.
    - Only audited learner actions count, so a system hiccup can never fail a run.
    - The Room states this rule up front.
    - Confirm dialogs name the environment, owner, key name and hash prefix.
  - **Failed (outage):** a self-inflicted outage in production, meaning a client's key is rejected before the client uses its replacement. In test, outages under 1 minute are allowed, and the disruption time goes in the debrief.
  - Both outcomes end in a debrief, followed by the existing new-scenario button.
- **UI.**
  - **Build approach:**
    - Build the Room and the key console from components copied and simplified from `/home/adam/projects/floci-ui` (React, Vite, TypeScript; keep its MIT notice).
    - Compose them following the frontend-design plugin.
    - Build in a multi-stage Docker build; Python keeps serving the static files.
    - Bundle Sora and Space Mono locally instead of loading Google Fonts.
  - **Room:**
    - The report that opens the incident is the hero, and it does not name the environment. **User decision 2026-12-15:** each scenario is reported through a different avenue: a ticket from a user (customer), an engineer's message in an internal channel, and an email from a manager.
    - Investigate → Isolate → Remediate is a fixed guide, not a progress tracker.
    - A side area holds the tools (Logs, Key console, terminal), service health, the outcome, hints, the debrief and the new-scenario button.
  - **Console:**
    - floci's app shell with an environment switcher.
    - A key table with an inspector and an audit tab.
    - A panel that shows a new key once.
    - A persistent band in test mode, in a hue distinct from warning amber (proposed teal #2dd4bf).
  - **Text:** sentence-case labels; monospace only for hashes and IDs.
- **Infinite play stays.** The new-scenario reset must cover every new component: both namespaces, the auth database and console state.

### Settled with the user on 2026-12-15

- **Environment:** keep the random draw per run (test about a third of the time), independent of the scenario. This replaces "one scenario in test and two in production".
- **Exposed keys:** only non-human credentials are ever exposed; people's keys appear only as decoys. Every run needs roll-with-grace and a consumer update.
- **Grace and feedback:** keep what phases 3–4 built: grace choices Now, 5, 15 (default) and 60 minutes, or until revoked; the Room's status lists what is still missing, then "Fix holding" during the stable window; no outage allowed in production, under a minute in test.
- **Key count:** 1 or 2 exposed keys at 50/50 where a scenario allows two.
- **Reports:** each scenario reaches the learner through its own avenue (ticket, internal channel message, manager email); built on 2026-12-15.
- **Three remediation paths (user's option 2):** a Kubernetes service, a service on a VM, and a CI secret. Each scenario has its own path:

  | Scenario | Report | Exposed credential | Leak | Fix |
  | --- | --- | --- | --- | --- |
  | Support export | customer ticket | `partner-sync` daemon on edge-01 (systemd, key in an `EnvironmentFile`) | diagnostic capture of one of its requests | `sudoedit` the env file, `systemctl restart`, check `journalctl` |
  | Worker bundle | `#data-platform` message | Kubernetes service keys (export, plus invoice in two-key runs) | support bundle | patch the Secret, `rollout restart` |
  | Release trace | manager email | `billing-reconcile` pipeline's repository secret in Forgejo Actions | a debug run printed the key base64-encoded (past CI masking); its log is public and was downloaded | edit the secret in the CI web UI, re-run or wait for the next scheduled run |

  Release trace has no two-key variant now; only Worker bundle does.
- **CI host: Forgejo with Forgejo Actions.** Forgejo serves at `/ci/` on the Room's origin and opens in a new browser tab from the Room. nginx signs every visitor in as the on-call user with Forgejo's reverse-proxy authentication. The runner is on edge-01 in host mode, with no Docker. A new scenario deletes and recreates the repository, which also clears its runs.
- **CI outage rule:** in production, any pipeline run rejected for its key fails the exercise; in test, one such run is allowed and is reported in the debrief.
- **Leak cleanup:** not part of resolution. The debrief says where each key leaked; for the pipeline that is the run log and the workflow's debug step.
- **Leak hint (settled after the investigation, as the user asked):** feasible and light. The Investigate step of every run gets one neutral sentence about checking whether the exposed copy is still readable. It is the same in all three scenarios, so it names no action and gives nothing away.

### Forgejo findings (prototype, 2026-12-15)

Tested in a throwaway container from the ops image, with Forgejo 15.0.13 (LTS) and runner 13.3.0 (release checksums verified):
- Host-mode runner (`labels: ["edge:host"]`): every-minute schedules, `workflow_dispatch` with inputs, and re-runs all work. `***` masks the plain secret, but not its base64 form.
- A repository is public and anonymous users can download its run logs; that is how the simulated attacker finds the key.
- Reverse-proxy authentication works for web pages, with trusted proxies limited to loopback. The learner's path works through nginx: edit the write-only secret (`POST …/settings/actions/secrets/ID/edit`), re-run, and the next run uses the new key. A cross-site POST is refused (403).
- On loopback the controller drives the API as `lab-admin` with the same header, so no API token is baked into a public image. The API cannot delete a run (405), but deleting the repository clears its runs.
- ROOT_URL is internal (`http://ops-01:8080/ci/`); nginx turns redirects into relative ones. Forgejo's main script reads `appUrl` in only one place.
- Memory: Forgejo about 185–200 MiB RSS with SQLite, and the runner about 25 MiB. A re-run of the engineer's debug run would print the new key too, so the debrief warns about it.

### Phases

Each phase needs its own passing check before it counts as done. Phases 1–5 do not depend on the scenario choice.

1. **Gateway and auth (production only):** the auth service, SHA-256 storage, the nginx gateway with redacted-key logging, and actor attribution. Check: unit and PostgreSQL tests, then the local stack. **Done 2026-12-14** (see Completed). Its k3s wiring passed live as v7 on 2026-12-15.
2. **Test environment:** the test namespace, the `env` field and stream field, the test gateway, seeded target environment and decoys. Measure free-tier memory on a live run. **Built and checked locally 2026-12-15** (see Completed); passed live as v9 on 2026-12-15, memory included.
3. **Key console:** roll-with-grace, revoke, hash search and audit. Remove the `keys` CLI. **Built and checked locally 2026-12-15** (see Completed); passed live as v9 on 2026-12-15.
4. **Evaluator:** the resolved and failed rules plus outage timing. Remove the evidence form and gate. **Built and checked locally 2026-12-15** (see Completed); passed live as v9 on 2026-12-15.
5. **Room:** rebuild it on the floci kit. **Built and checked locally 2026-12-15** (see Completed); passed live as v9 on 2026-12-15.
6. **Scenarios and probes:** the three scenarios, the reset extended, `tools/live_console_probe.py` and `tools/live_new_scenario_probe.py` rewritten, then a live run. **Built and checked locally 2026-12-15** (see Completed); passed live as v9 on 2026-12-15.

## Queue

1. **The iximiuz Room tab (needs the owner).** In a signed-in browser on a fresh run, open the Room tab, follow the CI link (it should open `/ci/platform/billing-jobs` in a new tab, signed in as on-call), open a run's log, and edit a secret in the form. Forgejo's same-site check must accept the proxied origin, and redirects must stay under `/ci/`. If either fails, the fallback is a second Room tab for the CI instead of the in-Room link. While there, try the console's hash search in the UI (the live checks used the console API; vitest covers the UI).
2. **Optional:** a blind usability study and 35–45-minute open-browser-terminal observation. These are separate from the automated acceptance check.
3. **Optional, cosmetic: Room health after a new scenario.** Service health is checked every 30 s and not when a new scenario starts, so it can lag a reset by up to 30 s. Re-check it when a new scenario is started and when the incident becomes ready. UI only (ops image); needs a publish to reach the playground.

## Handoff rules

- Read the plan and this ledger first.
- Keep the controller seed, master copy of initial raw keys, and answer map only on `ops-01` at runtime. Distribute initial raw values only to their service binding (a Kubernetes Secret, the daemon's environment file, or the CI repository secret) or the selected leak (a diagnostics artifact, or the base64 line in the debug run's log). A replacement key is shown to the learner once, in the key console. Ordinary logs never contain raw keys; the gateway log shows only a redacted `key_hint`, and roster responses contain IDs and SHA-256 hashes.
- Do not mark a live playground test or blind run complete until it has actually happened.
- The user's interaction rules for learners:
  - no free-text forms or string parsing in the Room;
  - no custom CLI commands named with domain words (such as `keys`);
  - key actions go in the console, and everything else uses standard tools.
- `playground/publish.sh` pushes public images and updates the remote playground. Ask the user before running it.

## Next actions

1. v10 passed its live check, and `auth-redesign` was merged into `main` on 2026-12-15 (see Current state). The one open planned item is the owner's check through the iximiuz Room tab (queue item 1). Ask before any further publish: `playground/publish.sh` pushes public images and updates the playground. If a push fails with `unknown blob` again, rerun the script. If it fails twice on the same image, run `docker --debug push` on that image to see which layer GHCR rejects.
2. A free-tier run is destroyed about 20 minutes after creation unless a browser terminal stays open; SSH sessions and port-forwards do not count. Stage probes before starting a run, and expect to need a second run for a full check.
3. To drive a live Room from a local browser, forward it through edge-01: `labctl port-forward RUN -m edge-01 -L 127.0.0.1:28480:ops-01:8080`.
4. `tools/live_console_probe.py` passed live on v9 in every mode and path. Its Kubernetes path and outage modes still have no local equivalent, because the local stack has no k3s clients. In a browser check of the CI, wait for `load`, not `networkidle`: Forgejo's pages keep a connection open.
5. The local stack runs VictoriaLogs for the log browser, but its controller has no `LOG_URL`, so index readiness and the outage watch are not exercised there. The outage query was checked separately against the VictoriaLogs binary from the ops image (phase 4 entry).
6. Run a human usability or long browser-session check only on request. Record the participant's first queries, exact-key choice, completion time and browser terminal behavior. Do not describe that as complete until observed.
