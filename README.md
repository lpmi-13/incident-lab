# Incident Lab

A closed-world incident response lab for a five-VM iximiuz Labs `flexbox` playground. The current scenario covers credential triage through Support export, Worker bundle, and Release trace variants; the lab name and infrastructure can also host other incident types. The repository is private build source. The five GHCR rootfs packages must be publicly readable so iximiuz can boot them, while the playground remains owner-only. The build scripts do not publish automatically.

## Local checks

`make check` compiles the Python runtime and checks browser JavaScript. Integration tests require a disposable PostgreSQL 18 database:

```bash
TEST_DATABASE_URL=postgresql://postgres:labtest@127.0.0.1:55432/labtest .venv/bin/pytest -q
```

After `make images`, run `.venv/bin/python e2e/local_stack.py` for a disposable local end-to-end smoke through both baked Nginx routes. It completes one scenario, starts a new one in place, and checks that the old keys and artifact are gone. It uses a temporary Docker network and stops its containers on exit.

For a published end-to-end check, start a fresh run of the owner-only playground, then run the learner-visible probe from `edge-01`:

```bash
rtk labctl playground start --as-free-tier-user --safety-disclaimer-consent --quiet incident-lab-2a99a5d5
rtk labctl cp -m edge-01 tools/live_e2e.py RUN_ID:/tmp/live_e2e.py
rtk labctl ssh -m edge-01 -u root RUN_ID -- python3 /tmp/live_e2e.py
```

Replace `RUN_ID` with the ID printed by the first command. The probe discovers evidence from indexed logs, identifies the exact key through `keys` commands, submits it to the Room, rotates the key through the Room API, and waits for healthy completion. It does not inspect private controller state or print raw key values. It checks the log UI route over HTTP; it does not exercise browser interaction or a long open-terminal session. It expects a Support export scenario, so run it on a fresh playground run.

To check in-place replay on the same run, copy `tools/live_new_scenario_probe.py` to `edge-01` and run it as root. It starts a new scenario through the Room API and waits for the next incident. It then checks that the previous scenario's indexed events, credentials, bindings and release-trace Jobs are gone and that services are healthy.

## Build for a private substrate spike

1. Run `make images` on an amd64 host with Docker. It generates private build credentials under ignored `.build/`, builds the API image, bakes it into both k3s root filesystems, and builds five VM root filesystems. All packages and images are acquired at build time.
2. Push the five rootfs images to a registry the playground can pull, and collect their immutable digests. Render `playground/manifest.yaml` with `python3 playground/render_manifest.py --image edge=oci://...@sha256:...` (repeat for all five roles). The renderer rejects unpinned refs. Run `python3 tools/check_public_rootfs.py` to verify every rendered GHCR digest is anonymously readable before starting iximiuz; private GHCR packages fail this check.
3. Keep the rendered playground private. A private free-tier spike must measure cold start, 5–15 log events/second, memory/disk, query latency, pod restart behavior, and browser log access before any publication decision.

For subsequent releases, run `bash playground/publish.sh`. The first run changes the current `branding-...` tag to `v1`; later runs publish `v2`, `v3`, and so on. It builds and pushes all five rootfs images, verifies their public digest reads, pins the new digests, and updates the existing owner-only playground. Pass an explicit `vN` tag to override the increment. If only the remote update fails, retry with `bash playground/publish.sh --sync-remote`. Set `PLAYGROUND_NAME` to target a different existing playground.

The manifest asks for five 1-vCPU VMs and 8 GiB total RAM, matching the locally measured Break Team substrate. `ops-01` has `noSSH: true`. The log index contains gateway, diagnostic, and application events; controller state and controller logs are kept outside it. The PostgreSQL audit table is append-only and remains outside app pods.

## Learner path

Open the Room tab and keep the edge terminal open for the platform session. The incident starts automatically after service checks. In the Room and log browser, compare successful actions, follow a request ID to its credential, trace artifact access and effective privilege, then submit the exact credential and event IDs. Once the evidence is accepted, inspect the credential in the Room and rotate a human key there; save the replacement value shown by the Room. An in-use service key requires `sudo keys rotate ID` in the edge terminal; that command updates its Kubernetes binding and verifies the replacement before revoking the old key. The edge terminal also offers optional `sudo keys list`, `show`, and `history` commands for deeper inspection. The app and data machines remain part of the system but have no learner terminal tabs.

The room reveals the seed and answer chain only after success or explicit exercise end. The [ledger](LEDGER.md) records completed work and remaining validation.

The learner can press **Start a new scenario** at any time, without starting a new playground run. The controller then draws a fresh seed and picks the template and the number of exposed keys from it. It clears diagnostic artifacts and release-trace Jobs, and reapplies the baseline platform and client Deployments. It replaces the identity database in one transaction, rebinds and restarts the workloads, and empties the VictoriaLogs index. The new incident then starts. Raw nginx and diagnostics log files on `edge-01` keep earlier lines on disk; the indexed logs, database, credentials and pod logs start clean.

For private test runs, `playground/render_manifest.py --template worker_bundle --two-key` (or `release_trace`) adds a boot-time systemd override only on `ops-01`. The default manifest is Support export. The controller also accepts `TEMPLATE=auto` and a private 32-byte hex `SCENARIO_SEED` for replay. These settings apply only to the first scenario of a run; each new scenario derives both from its own seed. Keep the seed and answer map on ops; the manifest carries only the authored template choice.
