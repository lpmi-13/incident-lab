# Incident Lab

A closed-world incident response lab for a five-VM iximiuz Labs `flexbox` playground. The current scenario covers credential triage through Support export, Worker bundle, and Release trace variants; the lab name and infrastructure can also host other incident types. The repository is private build source. The five GHCR rootfs packages must be publicly readable so iximiuz can boot them, while the playground remains owner-only. The build scripts do not publish automatically.

## Local UI development

From the repository root, install the UI dependencies once and start Vite:

```bash
npm --prefix ui ci
npm --prefix ui run dev
```

Open `http://localhost:5173/` for the Room or `http://localhost:5173/console/` for the key console. Vite reloads UI changes as you edit; no image build or push is needed.

For real scenario data, keep an existing playground run open and forward its Room API in another terminal (replace `RUN_ID` with the run's ID):

```bash
labctl port-forward RUN_ID -m edge-01 -L 127.0.0.1:8080:ops-01:8080
```

Vite proxies `/api` to `127.0.0.1:8080`. Without a running controller, the pages still load but show unavailable data. Actions in the local UI affect the forwarded playground run.

## Local checks

`make check` compiles the Python runtime, and type-checks and tests the browser app in `ui/` (the Room and the key console) (run `npm --prefix ui ci` once first). `make ui` builds the app into `ui/dist` for a local controller (`UI_DIR=ui/dist`); the ops image builds its own copy. Integration tests require a disposable PostgreSQL 18 database:

```bash
TEST_DATABASE_URL=postgresql://postgres:labtest@127.0.0.1:55432/labtest .venv/bin/pytest -q
```

After `make images`, run `.venv/bin/python e2e/local_stack.py` for a disposable local end-to-end smoke through the baked Nginx gateway's two listeners, the Room proxy and the CI. Add `--env test` to put the first incident in the test environment, and `--template release_trace` to work the pipeline instead of the `partner-sync` daemon (the worker bundle's Kubernetes services need the live cluster). It runs Forgejo on the ops container and its runner on the edge container, and a small stand-in (`e2e/systemctl-shim.sh`) plays `systemctl restart` for the daemon. It completes one scenario as a learner would (editing the daemon's environment file and restarting it, or editing the repository secret through the CI's web pages, then re-running), checks that the gateway's access log names keys only by ID, starts a new scenario in place, and checks that the old keys and runs are gone. It uses a temporary Docker network and stops its containers on exit.

For a published check, start a fresh run of the owner-only playground (`rtk labctl playground start --as-free-tier-user --safety-disclaimer-consent --quiet incident-lab-2a99a5d5`). Copy `tools/live_console_probe.py` to `edge-01` and run it as root (add `--static` the first time). It works the current scenario the way a learner would: it follows the attacker's gateway lines to the leak (a diagnostics artifact, or a pipeline run's log), finds the leaked keys by hash in the key console, and rolls them. It gives each workload its new key the way that workload reads it: a Kubernetes Secret and a rollout, the `partner-sync` environment file and `systemctl restart`, or the CI repository secret and a re-run. It then revokes the old keys and expects the scenario to resolve. `--mode wrong-key` and `--mode outage` check the two ways a run fails. It prints IDs, hash prefixes and timings, never key values.

To check in-place replay on the same run, copy `tools/live_new_scenario_probe.py` to `edge-01` and run it as root. It starts a new scenario through the Room API and waits for the next incident. It then checks that the previous scenario's indexed events, credentials, workload keys and pipeline runs are gone and that services are healthy.

## Build for a private substrate spike

1. Run `make images` on an amd64 host with Docker. It generates private build credentials under ignored `.build/`, builds the API image, bakes it into both k3s root filesystems, and builds five VM root filesystems. All packages and images are acquired at build time.
2. Push the five rootfs images to a registry the playground can pull, and collect their immutable digests. Render `playground/manifest.yaml` with `python3 playground/render_manifest.py --image edge=oci://...@sha256:...` (repeat for all five roles). The renderer rejects unpinned refs. Run `python3 tools/check_public_rootfs.py` to verify every rendered GHCR digest is anonymously readable before starting iximiuz; private GHCR packages fail this check.
3. Keep the rendered playground private. A private free-tier spike must measure cold start, 5–15 log events/second, memory/disk, query latency, pod restart behavior, and browser log access before any publication decision.

For subsequent releases, run `bash playground/publish.sh`. The first run changes the current `branding-...` tag to `v1`; later runs publish `v2`, `v3`, and so on. It builds and pushes all five rootfs images, verifies their public digest reads, pins the new digests, and updates the existing owner-only playground. Pass an explicit `vN` tag to override the increment. If only the remote update fails, retry with `bash playground/publish.sh --sync-remote`. Set `PLAYGROUND_NAME` to target a different existing playground.

The manifest asks for five 1-vCPU VMs and 8 GiB total RAM, matching the locally measured Break Team substrate. `ops-01` has `noSSH: true`. The log index contains gateway, CI access, and application events; controller state and controller logs are kept outside it. The PostgreSQL audit tables are append-only and remain outside app pods.

## API, keys and gateway

The cluster has two environments, each a namespace: `prod` and `test`. Each has its own business API, the same four service clients, and its own route through the gateway. The one key service both share runs in the `platform` namespace. The test business API runs one replica with its own database (`incident_lab_test`). Every indexed log event carries `env` (`prod`, `test`, or `shared` for the key service), which is also a VictoriaLogs stream field.

- **Key service** (`lab/auth.py`, Deployment `auth-api` in `platform`, NodePort 30081) follows Unkey's key lifecycle: create, verify, roll with an optional grace period after which the old key expires, and revoke. A key looks like `nw_live_…` (production) or `nw_test_…` (test) and is stored only as its hex SHA-256. People and logs refer to it by its key ID (`cred_…`), which is not a secret. Verification returns Unkey-style codes (`VALID`, `NOT_FOUND`, `REVOKED`, `EXPIRED`, `WRONG_ENVIRONMENT`) and writes nothing to the shared log index. It returns the key's ID with every verdict on a key it has on record, rejected ones included. Each key change goes to the append-only `key_events` table with its actor: `system`, a named `engineer`, or the `learner`.
- **Gateway** (Nginx on `edge-01`) listens on port 80 for production and port 8080 for test. It checks every `/v1/` call with `auth_request` against the key service, which rejects a key from the other environment (`WRONG_ENVIRONMENT`). It forwards only the principal, tenant, scopes and environment to that environment's business API. It does not forward the key or its ID. Its access log records the listener's `env`, the request's source, the `key_id` and the verification result, and no part of the key. It serves nothing but the API.
- **Business API** (`lab/business.py`, Deployment `platform-api` in each environment; NodePort 30080 for `prod` with two replicas, 30082 for `test` with one) acts on the identity the gateway forwards. Its `platform-audit` events name the principal and tenant, never a key. In each namespace the four service clients reach it through the gateway (the `api-gateway` Service → that environment's listener on `edge-01`) with the `api_key` in their Kubernetes Secret. They call it every few seconds; the export and invoice clients read the catalog on most calls and export or credit about every 15 seconds. Every log event has a readable `message`, which the forwarder stores as `_msg`, the log browser's main column.
- **Edge daemon** (`lab/sync_daemon.py`, installed as `partner-sync`) runs on `edge-01` as `partner-sync@prod` and `partner-sync@test` under systemd. Each instance reads `API_URL` and `API_KEY` from `/etc/partner-sync/ENV.env` (root-only) when it starts, and polls the catalog through its environment's listener every few seconds. Its JSON client lines go to the log index and its status lines to the journal. A small agent on `edge-01` (`lab/edge_agent.py`, `incident-edge-agent`) writes these files for the controller and restarts the units.
- **CI** (Forgejo with Forgejo Actions on `ops-01`, at `/ci/` on the Room's origin): the repository `platform/billing-jobs` has a `Billing reconcile` workflow per environment that runs every minute on the `edge-01` runner (host mode, user `ci-runner`) with that environment's key from a repository secret (`PROD_API_KEY`, `TEST_API_KEY`). The Room's nginx signs every browser in as the on-call user through Forgejo's reverse-proxy authentication; the controller drives Forgejo's API on loopback as an administrator. The repository is public, so anyone can read its run logs.
- **Scenario world:** every owner holds the same named keys in both environments. The seed picks the incident's environment (test about a third of the time) independently of the template, and the target's twin in the other environment is a decoy that only the environment separates.

## Learner path

Open the Room tab and keep the edge terminal open for the platform session. The incident starts automatically after service checks, when a report appears at the top of the Room: a customer's support ticket, an engineer's message in an internal channel, or a manager's email, depending on the scenario. The report gives one clue, picked by the scenario's seed: an account ID, an export or credit ID, a time, or a size, depending on who is writing. The first hint matches it, and the debrief records which one it was. No report says which environment is affected. The Room starts with the report, four investigation tools and a map of how requests flow in the main area. Five hints (scope, compare, pivot, trace, confirm and fix) appear one at a time when you request them; service health and session controls sit in the side rail. The linked log search reaches back to just before the report. In the log browser, compare successful actions and follow a request ID to the gateway record, which shows the request's source and the ID of the key it used. Search for the source to find every key it used, and for each key ID to find who else is using it. Then look the IDs up in the key console (`/console`, linked from the Room). The console lists keys per environment with their status, last use and audit trail. Roll the exposed key there with a grace period; the new key is shown once. Only service keys are ever exposed, and each one is still in use by its own client, so revoking it before the client has its replacement is an outage. How the key got out is part of the exercise only in the release trace; in the other two nothing shows it, and the debrief says so. Each scenario's key is held in a different way:

- **Support export** (customer ticket): the `partner-sync` daemon on `edge-01`. Find its environment file with `systemctl cat partner-sync@ENV`, change it with `sudoedit`, restart the unit and check `journalctl`.
- **Worker bundle** (internal channel message): a Kubernetes service. Patch its Secret (`kubectl -n ENV patch secret NAME -p '{"stringData":{"api_key":"…"}}'`) and restart its Deployment. This scenario can expose two keys: the attacker then also uses the invoice service's key to approve a credit, from the same source. The report mentions only the export.
- **Release trace** (manager's email): the `billing-reconcile` pipeline's repository secret. An engineer's debug run printed the key base64-encoded, past the CI's masking, and its public log was downloaded just before the first credit. The key ID is enough to fix it; the run log is the root cause. Edit the secret in the CI (repository settings, Actions, Secrets), then re-run a run or wait for the next scheduled one.

When the console shows the new key in use, revoke the old one. The Room checks the result on its own and ends in a debrief, which also says how the key leaked, when that is known, and whether that copy is still readable. Changing a key that was not exposed, in either environment, fails the run. So does a production client rejected before it uses its new key, or any production pipeline run rejected for its key; test allows a service under a minute offline, and one rejected pipeline run. The app and data machines remain part of the system but have no learner terminal tabs.

The room reveals the seed and answer chain only after success or explicit exercise end. The [ledger](LEDGER.md) records completed work and remaining validation.

The learner can press **Start a new scenario** at any time, without starting a new playground run. The controller then draws a fresh seed and picks the template, the number of exposed keys and the environment from it. It recreates the CI repository (which deletes its runs and their logs), rewrites the daemon's environment files and restarts it, and reapplies the baseline platform and client Deployments. It replaces the key database in one transaction and both environments' business data, rebinds and restarts the workloads in `platform`, `prod` and `test`, and empties the VictoriaLogs index. The new incident then starts. Raw nginx and daemon log files on `edge-01` keep earlier lines on disk; the indexed logs, database, credentials and pod logs start clean.

For private test runs, `playground/render_manifest.py --template worker_bundle --two-key` (or `--template release_trace`) adds a boot-time systemd override only on `ops-01`. The default manifest is Support export. The controller also accepts `TEMPLATE=auto`, `TARGET_ENV=test` (the default is `prod`) and a private 32-byte hex `SCENARIO_SEED` for replay. These settings apply only to the first scenario of a run; each new scenario derives both from its own seed. Keep the seed and answer map on ops; the manifest carries only the authored template choice.
