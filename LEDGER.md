# Incident Lab implementation ledger

This file is the local handoff record. Update it immediately after each discrete task is finished. A task is complete only when its listed check has passed. Keep unfinished work in the queue below.

## Current state (2026-12-14)

- The implementation is in this repository. The owner-only iximiuz playground is `incident-lab-2a99a5d5` at `https://labs.iximiuz.com/playgrounds/incident-lab-2a99a5d5`. Its manifest uses five neutral-name digest-pinned GHCR rootfs packages and the default Support export scenario. The superseded playground and all five superseded packages have been removed.
- Authored live runs completed Support export one-key, Worker bundle one-key and two-key, and Release trace two-key. Live rotation, interruption, deleted-key repair, two-key failure after one containment, recovery from paused ingestion, and baseline maintenance were observed. The latest full PostgreSQL-backed suite passed (`14 passed`); the later focused mass-revocation test passed (`1 passed`).
- The user clarified on 2026-12-05 that the remaining acceptance check is an automated start-to-remediation run, not an independent blind learner study. A fresh run of the current published playground passed that check with indexed-log discovery and exact-key remediation. The separate 35–45-minute open-browser-terminal behavior has not been measured. Room containment, tab changes and the in-place new-scenario control are in the working tree and were published by the user as v4 on 2026-12-14; the new-scenario probe passed live on that version (see the live validation history). Generated secrets and evidence submissions are under ignored `.build/`.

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
- Check: new `tests/test_shutdown.py` confirms both modules exit 0 on SIGTERM; a handler-less Python process reports -15 under the same signal. `make check` and the disposable PostgreSQL-backed suite passed (`42 passed`). Not yet published.

## Queue

- Open the Room in a browser on a published run and press **Start a new scenario** (mid-incident and from the debrief) to confirm the confirmation dialog, reload and phase label.
- Republish the API image (through the app rootfs images) to ship the SIGTERM handlers below, then confirm on a live run that replaced `platform-api` and client pods no longer stay `Terminating` for about 30 seconds after a new scenario.
- A blind human usability study and 35–45-minute open-browser-terminal observation remain unperformed and are separate from the automated acceptance check.

## Handoff rules

- Read the plan and this ledger first.
- Keep the controller seed, master copy of initial raw keys, and answer map only on `ops-01` at runtime. Distribute initial raw values only to their service binding or the selected leak artifact/Job trace. The new human replacement value is shown to the learner by the Room or CLI; ordinary logs and roster responses contain IDs, never raw secrets.
- Do not mark a live playground test or blind run complete until it has actually happened.

## Next actions

1. For another automated Support check, start a fresh run of `incident-lab-2a99a5d5`, copy `tools/live_e2e.py` to `edge-01`, and run it there as root. The runner requires a fresh `ready` Room and prints only IDs and timing.
2. If a human usability or long browser session check is requested later, run it separately and record the participant's first queries, exact-key choice, completion time and browser terminal behavior. Do not describe that as complete until observed.
