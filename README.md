# Incident Lab

A closed-world incident response lab for a five-VM iximiuz Labs `flexbox` playground. The current scenario covers credential triage through Support export, Worker bundle, and Release trace variants; the lab name and infrastructure can also host other incident types. The repository is private build source. The five GHCR rootfs packages must be publicly readable so iximiuz can boot them, while the playground remains owner-only. The build scripts do not publish automatically.

## Local checks

`make check` compiles the Python runtime and checks browser JavaScript. Integration tests require a disposable PostgreSQL 18 database:

```bash
TEST_DATABASE_URL=postgresql://postgres:labtest@127.0.0.1:55432/labtest .venv/bin/pytest -q
```

After `make images`, run `.venv/bin/python e2e/local_stack.py` (add `--env test` to put the first incident in the test environment) for a disposable local end-to-end smoke through the baked Nginx gateway's two listeners and the Room proxy. It completes one scenario, checks the gateway's redacted access log, starts a new scenario in place, and checks that the old keys and artifact are gone. It uses a temporary Docker network and stops its containers on exit.

For a published end-to-end check, start a fresh run of the owner-only playground, then run the learner-visible probe from `edge-01`:

```bash
rtk labctl playground start --as-free-tier-user --safety-disclaimer-consent --quiet incident-lab-2a99a5d5
rtk labctl cp -m edge-01 tools/live_interim_probe.py RUN_ID:/tmp/live_interim_probe.py
rtk labctl ssh -m edge-01 -u root RUN_ID -- python3 /tmp/live_interim_probe.py --static
```

Replace `RUN_ID` with the ID printed by the first command. `tools/live_interim_probe.py` matches the published lab (v7) and its interim learner path; redesign phase 6 replaces it. With `--static` it first checks that the gateway and index never hold a full key, that gateway lines carry `env`, `key_hint` and `auth_result`, that business audit events carry no key IDs, and that client Secrets hold only `api_key` and `tenant_id`. It then follows the attacker's gateway lines to the business event, hashes the keys in the leaked artifact (and any release trace) to find their records in `keys list`, and submits the evidence. Human keys are rotated through the Room API and service keys with `keys rotate`; the probe then waits for completion. It works on any of the three templates. It does not inspect private controller state or print raw key values. It does not exercise browser interaction or a long open-terminal session. `tools/live_e2e.py` matches only the retired v5 lab.

To check in-place replay on the same run, copy `tools/live_new_scenario_probe.py` to `edge-01` and run it as root. It starts a new scenario through the Room API and waits for the next incident. It then checks that the previous scenario's indexed events, credentials, bindings and release-trace Jobs are gone and that services are healthy.

## Build for a private substrate spike

1. Run `make images` on an amd64 host with Docker. It generates private build credentials under ignored `.build/`, builds the API image, bakes it into both k3s root filesystems, and builds five VM root filesystems. All packages and images are acquired at build time.
2. Push the five rootfs images to a registry the playground can pull, and collect their immutable digests. Render `playground/manifest.yaml` with `python3 playground/render_manifest.py --image edge=oci://...@sha256:...` (repeat for all five roles). The renderer rejects unpinned refs. Run `python3 tools/check_public_rootfs.py` to verify every rendered GHCR digest is anonymously readable before starting iximiuz; private GHCR packages fail this check.
3. Keep the rendered playground private. A private free-tier spike must measure cold start, 5–15 log events/second, memory/disk, query latency, pod restart behavior, and browser log access before any publication decision.

For subsequent releases, run `bash playground/publish.sh`. The first run changes the current `branding-...` tag to `v1`; later runs publish `v2`, `v3`, and so on. It builds and pushes all five rootfs images, verifies their public digest reads, pins the new digests, and updates the existing owner-only playground. Pass an explicit `vN` tag to override the increment. If only the remote update fails, retry with `bash playground/publish.sh --sync-remote`. Set `PLAYGROUND_NAME` to target a different existing playground.

The manifest asks for five 1-vCPU VMs and 8 GiB total RAM, matching the locally measured Break Team substrate. `ops-01` has `noSSH: true`. The log index contains gateway, diagnostic, and application events; controller state and controller logs are kept outside it. The PostgreSQL audit tables are append-only and remain outside app pods.

## API, keys and gateway

The cluster has two environments, each a namespace: `prod` and `test`. Each has its own business API, the same four service clients, and its own route through the gateway. The one key service both share runs in the `platform` namespace. The test business API runs one replica with its own database (`incident_lab_test`). Every indexed log event carries `env` (`prod`, `test`, or `shared` for the key service), which is also a VictoriaLogs stream field.

- **Key service** (`lab/auth.py`, Deployment `auth-api` in `platform`, NodePort 30081) follows Unkey's key lifecycle: create, verify, roll with an optional grace period after which the old key expires, and revoke. A key looks like `nw_live_…` (production) or `nw_test_…` (test) and is stored only as its hex SHA-256, so `printf '%s' "$KEY" | sha256sum` finds its record. Verification returns Unkey-style codes (`VALID`, `NOT_FOUND`, `REVOKED`, `EXPIRED`, `WRONG_ENVIRONMENT`) and writes nothing to the shared log index. Each key change goes to the append-only `key_events` table with its actor: `system`, a named `engineer`, or the `learner`.
- **Gateway** (Nginx on `edge-01`) listens on port 80 for production and port 8080 for test. It checks every `/v1/` call with `auth_request` against the key service, which rejects a key from the other environment (`WRONG_ENVIRONMENT`). It forwards only the principal, tenant, scopes and environment to that environment's business API. It does not forward the key or its ID. Its access log records the listener's `env`, a redacted key (`nw_live_...7Hq2`) and the verification result. The `/diagnostics/` endpoint exists on the production listener only.
- **Business API** (`lab/business.py`, Deployment `platform-api` in each environment; NodePort 30080 for `prod` with two replicas, 30082 for `test` with one) acts on the identity the gateway forwards. Its `platform-audit` events name the principal and tenant, never a key. In each namespace the four service clients reach it through the gateway (the `api-gateway` Service → that environment's listener on `edge-01`) with the `api_key` in their Kubernetes Secret.
- **Scenario world:** every owner holds the same named keys in both environments. The seed picks the incident's environment (test about a third of the time) independently of the template, and the target's twin in the other environment is a decoy that only the environment separates.

## Learner path

Open the Room tab and keep the edge terminal open for the platform session. The incident starts automatically after service checks. In the Room and log browser, compare successful actions and follow a request ID to the gateway record, which shows only a redacted key. Find where the full key leaked, hash it, and match the hash in `sudo keys list` to get the exact key ID; `sudo keys history ID` shows its privilege changes. Then submit the key and event IDs. (Interim: redesign phases 3–5 replace the `keys` CLI, the evidence form and this Room.) Once the evidence is accepted, inspect the credential in the Room and rotate a human key there; save the replacement value shown by the Room. An in-use service key requires `sudo keys rotate ID` in the edge terminal; that command updates its Kubernetes binding and verifies the replacement before revoking the old key. The edge terminal also offers optional `sudo keys list`, `show`, and `history` commands for deeper inspection. The app and data machines remain part of the system but have no learner terminal tabs.

The room reveals the seed and answer chain only after success or explicit exercise end. The [ledger](LEDGER.md) records completed work and remaining validation.

The learner can press **Start a new scenario** at any time, without starting a new playground run. The controller then draws a fresh seed and picks the template, the number of exposed keys and the environment from it. It clears diagnostic artifacts and release-trace Jobs in both namespaces, and reapplies the baseline platform and client Deployments. It replaces the key database in one transaction and both environments' business data, rebinds and restarts the workloads in `platform`, `prod` and `test`, and empties the VictoriaLogs index. The new incident then starts. Raw nginx and diagnostics log files on `edge-01` keep earlier lines on disk; the indexed logs, database, credentials and pod logs start clean.

For private test runs, `playground/render_manifest.py --template worker_bundle --two-key` (or `release_trace`) adds a boot-time systemd override only on `ops-01`. The default manifest is Support export. The controller also accepts `TEMPLATE=auto`, `TARGET_ENV=test` (the default is `prod`) and a private 32-byte hex `SCENARIO_SEED` for replay. These settings apply only to the first scenario of a run; each new scenario derives both from its own seed. Keep the seed and answer map on ops; the manifest carries only the authored template choice.
