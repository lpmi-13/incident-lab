"""Private scenario controller and fail-closed evaluator. Run only on ops-01."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import random
import re
import secrets
import base64
import shutil
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def utcnow():
    return datetime.now(timezone.utc)


KEY_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
SYSTEM = ("system", None)
LEARNER = ("learner", None)
# Each environment is a Kubernetes namespace with its own business API, clients and gateway
# listener. One key service in the shared `platform` namespace serves both.
ENVS = ("prod", "test")
ENV_PREFIX = {"prod": "nw_live_", "test": "nw_test_"}
PLATFORM_NAMESPACE = "platform"


def derive(seed: bytes, label: str, env: str = "prod") -> str:
    """A key in the auth service's format for this environment, derived from the scenario seed."""
    number = int.from_bytes(hmac.new(seed, label.encode(), hashlib.sha256).digest(), "big")
    chars = []
    for _ in range(32):
        number, digit = divmod(number, len(KEY_ALPHABET))
        chars.append(KEY_ALPHABET[digit])
    return ENV_PREFIX[env] + "".join(chars)


def key_env(secret: str) -> str:
    return "test" if secret.startswith(ENV_PREFIX["test"]) else "prod"


def env_label(env: str, label: str) -> str:
    # Production labels are unchanged from the single-environment lab, so its IDs stay stable.
    return label if env == "prod" else env + ":" + label


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def call(base: str, path: str, *, method="GET", data=None, token=None, secret=None, request_id=None,
         client_label=None, actor=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Lab-Admin"] = token
    if actor:
        headers["X-Actor-Kind"] = actor[0]
        if actor[1]:
            headers["X-Actor-Name"] = actor[1]
    if secret:
        headers["Authorization"] = "Bearer " + secret
    if request_id:
        headers["X-Request-ID"] = request_id
    if client_label:
        headers["X-Client-Label"] = client_label
    body = json.dumps(data).encode() if data is not None else None
    req = Request(base + path, data=body, method=method, headers=headers)

    def decode(raw):
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}  # Error pages from a proxy are not JSON; the status is what matters.

    try:
        with urlopen(req, timeout=5) as response:
            return response.status, decode(response.read()), dict(response.headers)
    except HTTPError as exc:
        return exc.code, decode(exc.read()), dict(exc.headers)


def make_scenario(seed: bytes, template="support_export", two_key=False, env="prod") -> dict:
    """Build a scenario's world. Every owner holds the same named keys in both environments, so
    the target's twin in the other environment is a decoy that only the environment separates."""
    if template not in ("support_export", "worker_bundle", "release_trace"):
        raise ValueError("unknown authored template")
    if env not in ENVS:
        raise ValueError("unknown environment")
    rng = random.Random(int.from_bytes(hashlib.sha256(seed).digest(), "big"))
    humans = ["Morgan", "Reese", "Avery", "Quinn", "Rowan", "Sasha", "Casey"]
    rng.shuffle(humans)
    tenants = [{"tenant_id": "tenant_" + uuid.UUID(bytes=hmac.new(seed, f"tenant{i}".encode(), hashlib.sha256).digest()[:16]).hex[:8],
                "name": name} for i, name in enumerate(("North Quay", "Elm Works", "Blue Finch"))]
    principals = []
    credentials = []
    bindings = {name: {} for name in ENVS}

    def add_key(label, principal_id, name, scopes, key_env_name, **extra):
        cid = "cred_" + hmac.new(seed, env_label(key_env_name, label).encode(), hashlib.sha256).hexdigest()[:16]
        credentials.append({"credential_id": cid, "principal_id": principal_id, "name": name,
                            "env": key_env_name,
                            "secret": derive(seed, env_label(key_env_name, label), key_env_name),
                            "scopes": list(scopes), **extra})
        return cid

    for i, name in enumerate(humans):
        pid = f"user_{i}_{hashlib.sha256((name + seed.hex()).encode()).hexdigest()[:6]}"
        principals.append({"principal_id": pid, "display_name": name + " " + rng.choice(["Vale", "Chen", "Okafor", "Patel"]),
                           "kind": "human", "tenant_id": tenants[i % len(tenants)]["tenant_id"]})
        count = 3 if i < 2 else (2 if i < 4 else 1)
        for j in range(count):
            scopes = ["catalog:read", "orders:write"]
            if i == 1 and j == 0:
                scopes += ["exports:write", "tenant:any"]
            if (i == 2 and j == 0) or (i == 3 and j == 1):
                scopes += ["credits:write"]
            key_name = rng.choice(["desktop", "on-call", "support", "secondary"]) + f" {j+1}"
            for key_env_name in ENVS:
                add_key(f"human{i}key{j}", pid, key_name, scopes, key_env_name)
    for i, service in enumerate(("checkout", "invoice", "catalog", "export")):
        pid = f"svc_{service}_{hashlib.sha256(seed + service.encode()).hexdigest()[:6]}"
        principals.append({"principal_id": pid, "display_name": service + " worker", "kind": "service",
                           "tenant_id": tenants[i % len(tenants)]["tenant_id"]})
        scopes = {"checkout": ["orders:write"], "invoice": ["credits:write"],
                  "catalog": ["catalog:read"], "export": ["exports:write"]}[service]
        scopes = list(dict.fromkeys(["catalog:read", *scopes]))
        bound = rng.randrange(2)
        for key_env_name in ENVS:
            candidates = [add_key(f"service{i}key{j}", pid, service + (" primary" if j == 0 else " standby"),
                                  scopes, key_env_name) for j in range(2)]
            bindings[key_env_name][service] = candidates[bound]
    in_env = [c for c in credentials if c["env"] == env]
    # Each template fixes a causal path; seed-derived IDs, names and environment vary.
    if template == "support_export":
        candidate_user = rng.choice([principals[0]["principal_id"], principals[1]["principal_id"]])
        target_ids = [rng.choice([c["credential_id"] for c in in_env
                                  if c["principal_id"] == candidate_user and c["name"].endswith((" 2", " 3"))])]
        privilege_scopes = ["exports:write"]
        operation = "export"
    elif template == "worker_bundle":
        target_ids = [bindings[env]["export"]]
        privilege_scopes = ["exports:write"]
        operation = "export"
        if two_key:
            target_ids.append(bindings[env]["invoice"])
            privilege_scopes.append("credits:write")
    else:
        credit_human = rng.choice([c for c in in_env if c["principal_id"] in
                                   (principals[2]["principal_id"], principals[3]["principal_id"])
                                   and "credits:write" in c["scopes"]])
        target_ids = [credit_human["credential_id"]]
        privilege_scopes = ["credits:write"]
        operation = "credit"
        if two_key:
            target_ids.append(bindings[env]["export"])
            privilege_scopes.append("exports:write")
    # The retired samples live in the incident's environment, beside the leaked keys.
    add_key("expired", principals[0]["principal_id"], "old diagnostic", ["catalog:read"], env,
            expires_at=(utcnow() - timedelta(days=1)).isoformat())
    add_key("revoked", principals[1]["principal_id"], "retired backup", ["catalog:read"], env,
            state="revoked")
    maintenance_id = "cred_" + hmac.new(seed, env_label(env, "human2key1").encode(), hashlib.sha256).hexdigest()[:16]
    return {"template": template, "env": env, "seed": seed.hex(), "tenants": tenants,
            "principals": principals, "credentials": credentials, "target_ids": target_ids,
            "privilege_scopes": privilege_scopes, "operation": operation,
            "timing_jitter": rng.randint(0, 25),
            # A colleague with no part in the incident makes the routine key changes.
            "engineer": rng.choice(principals[4:7])["display_name"],
            "source_label": "simulated-client-" + hmac.new(seed, b"source", hashlib.sha256).hexdigest()[:8],
            "bindings": bindings,
            "maintenance": {"credential_id": maintenance_id, "grant_done": False,
                            "replacement_id": None, "rotation_done": False},
            "evidence": {}, "phase": "ready", "started_at": None,
            "incident_at": None, "stable_since": None, "attack_count": 0,
            "last_attack_success": None, "completed_at": None}


TEMPLATES = ("support_export", "worker_bundle", "release_trace")
TWO_KEY_TEMPLATES = ("worker_bundle", "release_trace")
SERVICES = ("checkout", "invoice", "catalog", "export")
# Every Kubernetes object a scenario creates carries this label so a reset can remove it.
SCENARIO_LABEL = "incident-lab/scenario-artifact"
# Restarted on reset so `kubectl logs` starts clean and clients load their new bindings at once.
RESTART_ON_RESET = {PLATFORM_NAMESPACE: ("auth-api",),
                    **{env: ("platform-api", *SERVICES) for env in ENVS}}
# About a third of new scenarios happen in the test environment.
TEST_ENV_SHARE = 1 / 3
# How long the old key keeps working after a roll in the key console. None keeps it active
# until the learner revokes it.
GRACE_CHOICES = (0, 300, 900, 3600, None)
CREDENTIAL_ID = r"cred_[a-f0-9]{16}"


def iso(value):
    """A timestamp as ISO 8601 UTC with milliseconds, which every browser parses."""
    if not value:
        return None
    stamp = datetime.fromisoformat(str(value))
    return stamp.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def key_status(row, now=None):
    """What the gateway would do with a key now: revoked and expired keys are both rejected."""
    if row["state"] == "revoked":
        return "revoked"
    if row.get("expires_at"):
        expired = datetime.fromisoformat(str(row["expires_at"])) <= (now or utcnow())
        return "expired" if expired else "expiring"
    return "active"


def console_row(row):
    """A key as the console shows it: its hash and metadata, never the key or any part of it."""
    return {"credential_id": row["credential_id"], "owner": row["display_name"],
            "kind": row["kind"], "name": row["name"], "env": row["env"],
            "key_hash": row["key_hash"], "scopes": list(row["scopes"]),
            "status": key_status(row), "replaces_id": row.get("replaces_id"),
            **{field: iso(row.get(field)) for field in
               ("created_at", "last_used_at", "expires_at", "revoked_at")}}


def choose_variant(seed: bytes) -> tuple[str, bool]:
    """Pick a template and the number of exposed keys from a new scenario's seed."""
    rng = random.Random(int.from_bytes(hashlib.sha256(b"variant" + seed).digest(), "big"))
    template = rng.choice(TEMPLATES)
    return template, template in TWO_KEY_TEMPLATES and rng.random() < 0.5


def choose_env(seed: bytes) -> str:
    """Pick the incident's environment from a new scenario's seed, independently of its template."""
    rng = random.Random(int.from_bytes(hashlib.sha256(b"environment" + seed).digest(), "big"))
    return "test" if rng.random() < TEST_ENV_SHARE else "prod"


class Controller:
    def __init__(self, *, app_url, auth_url, edge_url, diagnostics_url, admin_token, state_path,
                 baseline_seconds=0, retry_seconds=30, stable_seconds=15, log_url=None,
                 kubeconfig=None, template="support_export", two_key=False, seed=None,
                 log_storage=None, log_service="victoria-logs", manifest_dir=None,
                 log_flush_seconds=3, provision_retry_seconds=5, test_app_url=None,
                 test_edge_url=None, env="prod"):
        # app_url is the production business API and edge_url the production gateway listener;
        # the test_ pair is the test environment's. auth_url is the key service both share.
        self.app_url, self.auth_url = app_url, auth_url
        self.edge_url, self.diagnostics_url = edge_url, diagnostics_url
        self.app_urls = {"prod": app_url, "test": test_app_url or app_url}
        self.edge_urls = {"prod": edge_url, "test": test_edge_url or edge_url}
        self.admin_token = admin_token
        self.log_url = log_url
        self.kubeconfig = kubeconfig
        self.log_storage = log_storage
        self.log_service = log_service
        self.manifest_dir = manifest_dir
        self.log_flush_seconds = log_flush_seconds
        self.provision_retry_seconds = provision_retry_seconds
        self.state_path = Path(state_path)
        self.baseline_seconds = baseline_seconds
        self.retry_seconds = retry_seconds
        self.stable_seconds = stable_seconds
        self.lock = threading.RLock()
        self.stop = threading.Event()
        if self.state_path.exists():
            self.state = json.loads(self.state_path.read_text())
        else:
            seed_bytes = bytes.fromhex(seed) if seed else secrets.token_bytes(32)
            chosen = random.Random(int.from_bytes(seed_bytes, "big")).choice(
                list(TEMPLATES)) if template == "auto" else template
            self.state = make_scenario(seed_bytes, chosen, two_key, env)
            self.state.update(phase="provisioning", scenario_number=1)
            self.save()
        if self.state["phase"] == "provisioning" and not self.state.get("reset"):
            # The first scenario provisions before the Room serves; a failure exits so systemd
            # retries with the same saved seed. Later scenarios provision in the loop instead.
            self.provision()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def save(self):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.state_path.with_suffix(".tmp")
        temp.write_text(json.dumps(self.state, indent=2))
        os.chmod(temp, 0o600)
        temp.replace(self.state_path)

    def key(self, credential_id):
        return next(c for c in self.state["credentials"] if c["credential_id"] == credential_id)

    def engineer(self):
        return ("engineer", self.state["engineer"])

    def edge_for(self, secret):
        """The gateway listener for a key's environment, the way its owner would call it."""
        return self.edge_urls[key_env(secret)]

    def bound(self):
        """(environment, service, key ID) for every client binding in both environments."""
        return [(env, service, cid) for env, services in self.state["bindings"].items()
                for service, cid in services.items()]

    def binding_of(self, credential_id):
        return next(((env, service) for env, service, cid in self.bound() if cid == credential_id),
                    (None, None))

    def roster(self):
        status, result, _ = call(self.auth_url, "/v1/keys", token=self.admin_token)
        if status != 200:
            raise RuntimeError("key roster unavailable")
        return {row["credential_id"]: row for row in result["keys"]}

    @staticmethod
    def service_usage(actual):
        # A key's last use is its last successful verification at the gateway.
        return [{"credential_id": cid, "principal_id": row["principal_id"],
                 "last_success": row["last_used_at"]}
                for cid, row in actual.items() if row["kind"] == "service"]

    def kubectl(self, *args, stdin=None, timeout=20):
        env = {**os.environ, "KUBECONFIG": self.kubeconfig}
        try:
            return subprocess.run(["kubectl", *args], input=stdin, env=env, capture_output=True,
                                  check=True, timeout=timeout).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            # Never include command output: binding manifests carry raw synthetic keys.
            raise RuntimeError("kubectl " + args[0] + " unavailable") from exc

    def bind_services(self, restart=False):
        bindings = []
        for env, service, cid in self.bound():
            key = self.key(cid)
            tenant = next(p["tenant_id"] for p in self.state["principals"]
                          if p["principal_id"] == key["principal_id"])
            bindings.append({"apiVersion": "v1", "kind": "Secret",
                             "metadata": {"name": service + "-key", "namespace": env},
                             "type": "Opaque",
                             # Only what the client needs: no key ID, so finding the key's
                             # record still takes its hash.
                             "stringData": {"api_key": key["secret"], "tenant_id": tenant}})
        # Apply rather than patch, so a binding deleted during the last scenario is recreated.
        self.kubectl("apply", "-f", "-", stdin=json.dumps(
            {"apiVersion": "v1", "kind": "List", "items": bindings}).encode())
        if restart:
            for namespace, names in RESTART_ON_RESET.items():
                self.kubectl("-n", namespace, "rollout", "restart",
                             *["deployment/" + name for name in names])
            for namespace, names in RESTART_ON_RESET.items():
                for name in names:
                    self.kubectl("-n", namespace, "rollout", "status", "deployment/" + name,
                                 "--timeout=90s", timeout=100)

    def provision(self):
        """Install the saved scenario. Every step is idempotent, so a failure is retried whole."""
        reset = bool(self.state.get("reset"))
        if reset:
            self.clear_scenario_artifacts()
            self.restore_workloads()
        status, _, _ = call(self.auth_url, "/internal/bootstrap", method="POST", token=self.admin_token,
                            data={**{k: self.state[k] for k in ("principals", "credentials")},
                                  "replace": True})
        if status != 200:
            raise RuntimeError("key bootstrap failed")
        for app_url in dict.fromkeys(self.app_urls.values()):
            status, _, _ = call(app_url, "/internal/bootstrap", method="POST", token=self.admin_token,
                                data={"tenants": self.state["tenants"], "replace": True})
            if status != 200:
                raise RuntimeError("business bootstrap failed")
        if self.kubeconfig:
            self.bind_services(restart=reset)
        if reset:
            self.wipe_logs()
        self.state["phase"] = "ready"
        self.state.pop("reset", None)
        self.save()

    def clear_scenario_artifacts(self):
        status, _, _ = call(self.diagnostics_url, "/internal/artifacts", method="DELETE",
                            token=self.admin_token)
        if status != 200:
            raise RuntimeError("artifact cleanup failed")
        if self.kubeconfig:
            for env in ENVS:
                self.kubectl("-n", env, "delete", "job,secret", "-l", SCENARIO_LABEL + "=true",
                             "--ignore-not-found", "--wait=false")

    def restore_workloads(self):
        # Undo learner changes to the platform and client Deployments (deleted, scaled, edited).
        if self.kubeconfig and self.manifest_dir and Path(self.manifest_dir).is_dir():
            self.kubectl("apply", "-f", str(self.manifest_dir), timeout=60)

    def wipe_logs(self):
        """Start the new scenario with an empty log index."""
        if not (self.log_url and self.log_storage):
            return
        storage = Path(self.log_storage)
        if not storage.is_absolute() or len(storage.parts) < 3:
            raise RuntimeError("refusing to clear an unsafe log storage path")
        time.sleep(self.log_flush_seconds)  # Let forwarders ship lines from the old clients first.
        self.systemctl("stop")
        if storage.exists():
            for child in storage.iterdir():
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
        self.systemctl("start")
        deadline = time.time() + 30
        while not self.log_store_healthy():
            if time.time() > deadline:
                raise RuntimeError("log store did not restart")
            time.sleep(0.5)

    def systemctl(self, action):
        try:
            subprocess.run(["systemctl", action, self.log_service], capture_output=True,
                           check=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("log store " + action + " failed") from exc

    def log_store_healthy(self):
        try:
            with urlopen(self.log_url + "/health", timeout=2) as response:
                return response.status == 200
        except (URLError, OSError):
            return False

    def new_scenario(self):
        """Discard the current scenario and queue a fresh seed for the loop to provision."""
        with self.lock:
            if self.state["phase"] != "provisioning":
                seed = secrets.token_bytes(32)
                template, two_key = choose_variant(seed)
                number = int(self.state.get("scenario_number", 1)) + 1
                self.state = make_scenario(seed, template, two_key, choose_env(seed))
                self.state.update(phase="provisioning", reset=True, scenario_number=number)
                self.save()
            return self.public_status()

    def create_release_job(self, artifact_id, content):
        name = "release-" + artifact_id.split("_", 1)[1]
        event_id = str(uuid.uuid4())
        namespace = self.state.get("env", "prod")
        metadata = {"name": name, "namespace": namespace, "labels": {SCENARIO_LABEL: "true"}}
        trace_secret = {"apiVersion": "v1", "kind": "Secret", "metadata": metadata,
                        "type": "Opaque", "stringData": {"trace": content}}
        script = ("import json,pathlib,datetime; "
                  "print(json.dumps({'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),"
                  "'stream':'release-trace','service':'deployment-job','event':'verbose_trace',"
                  f"'event_id':{event_id!r},'artifact_id':{artifact_id!r},"
                  "'content':pathlib.Path('/run/trace/trace').read_text()}),flush=True)")
        job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": metadata,
               "spec": {"ttlSecondsAfterFinished": 3600,
                        "template": {"spec": {"restartPolicy": "Never",
                                              "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
                                              "containers": [{"name": "trace", "image": "registry.incident.internal/api:1.0.0",
                                                              "imagePullPolicy": "Never", "command": ["python", "-c", script],
                                                              "resources": {"requests": {"cpu": "10m", "memory": "32Mi"},
                                                                            "limits": {"memory": "96Mi"}},
                                                              "volumeMounts": [{"name": "trace", "mountPath": "/run/trace",
                                                                                "readOnly": True}]}],
                                              "volumes": [{"name": "trace", "secret": {"secretName": name}}]}}}}
        env = {**os.environ, "KUBECONFIG": self.kubeconfig}
        try:
            for resource in (trace_secret, job):
                subprocess.run(["kubectl", "apply", "-f", "-"], input=json.dumps(resource).encode(),
                               env=env, capture_output=True, check=True, timeout=15)
            subprocess.run(["kubectl", "-n", namespace, "wait", "--for=condition=complete",
                            "job/" + name, "--timeout=60s"], env=env, capture_output=True,
                           check=True, timeout=65)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("release trace job unavailable") from exc
        self.state["evidence"]["trace"] = event_id

    def log_seen(self, value, field="request_id"):
        if not self.log_url:
            return True  # Local HTTP tests have no VictoriaLogs instance.
        query = urlencode({"query": f'{field}:"{value}"'})
        url = self.log_url + "/select/logsql/query?" + query
        for _ in range(6):
            try:
                with urlopen(url, timeout=3) as response:
                    if value.encode() in response.read():
                        return True
            except (URLError, OSError):
                pass
            time.sleep(0.5)
        return False

    def evidence_indexed(self):
        evidence = self.state["evidence"]
        context = self.state.get("context_event_ids", [])
        if not context or not all(evidence.get(name) for name in ("action", "leak", "privilege")):
            return False
        # Scope grants are key lifecycle events: the key service keeps them in its own audit
        # (key_events) and never ships them to the shared index, so they are not waited on here.
        event_ids = [*context, evidence["action"], evidence["leak"]]
        if evidence.get("trace"):
            event_ids.append(evidence["trace"])
        return all(self.log_seen(event_id, "event_id") for event_id in event_ids)

    def seed_context(self):
        operation = self.state["operation"]
        scope = "exports:write" if operation == "export" else "credits:write"
        path = "/v1/exports" if operation == "export" else "/v1/credits"
        env = self.state.get("env", "prod")
        key = next(c for c in self.state["credentials"] if scope in c["scopes"]
                   and c.get("env", "prod") == env
                   and c["credential_id"] not in self.state["target_ids"]
                   and c.get("state", "active") == "active" and not c.get("expires_at"))
        tenant_id = next(p["tenant_id"] for p in self.state["principals"]
                         if p["principal_id"] == key["principal_id"])
        event_ids = []
        for _ in range(2):
            data = {"tenant_id": tenant_id}
            if operation == "credit":
                data["amount_cents"] = 1000
            else:
                data["row_count"] = 1200
            status, result, _ = call(self.edge_for(key["secret"]), path, method="POST", data=data,
                                     secret=key["secret"], request_id=uuid.uuid4().hex)
            if status != 200 or not result.get("event_id"):
                raise RuntimeError("comparison activity unavailable")
            event_ids.append(result["event_id"])
        self.state["context_event_ids"] = event_ids
        self.save()

    def preflight_checks(self):
        checks = {}
        checks["key_api"] = call(self.auth_url, "/healthz")[0] == 200
        checks["business_api"] = all(call(url, "/healthz")[0] == 200
                                     for url in dict.fromkeys(self.app_urls.values()))
        checks["diagnostics"] = call(self.diagnostics_url, "/healthz")[0] == 200
        journeys = []
        for env in ENVS:
            sample = next(c for c in self.state["credentials"] if c.get("env", "prod") == env
                          and c.get("state", "active") == "active" and not c.get("expires_at")
                          and not c.get("superseded_by")
                          and c["credential_id"] not in self.state["target_ids"])
            request_id = uuid.uuid4().hex
            ok = call(self.edge_urls[env], "/v1/catalog", secret=sample["secret"],
                      request_id=request_id)[0] == 200
            journeys.append((ok, request_id))
        checks["customer_journey"] = all(ok for ok, _ in journeys)
        checks["log_ingestion"] = all(self.log_seen(request_id) for _, request_id in journeys)
        if self.kubeconfig:
            try:
                actual = self.roster()
                checks["service_bindings"] = self.bindings_healthy(actual, self.service_usage(actual))
            except RuntimeError:
                checks["service_bindings"] = False
        return checks

    def start(self):
        with self.lock:
            if self.state["phase"] == "ready":
                privilege_events = []
                for cid, scope in zip(self.state["target_ids"], self.state["privilege_scopes"]):
                    status, grant, _ = call(self.auth_url, "/internal/grants", method="POST",
                                            token=self.admin_token, actor=self.engineer(),
                                            data={"credential_id": cid, "scope": scope})
                    if status != 200:
                        raise RuntimeError("key API unavailable")
                    privilege_events.append(grant["event_id"])
                self.state["evidence"]["privilege"] = privilege_events
                self.state["phase"] = "baseline"
                self.state["started_at"] = utcnow().isoformat()
                self.save()
            return self.public_status()

    def maintain_baseline(self):
        maintenance = self.state.get("maintenance")
        if not maintenance or self.state["phase"] != "baseline":
            return
        elapsed = time.time() - datetime.fromisoformat(self.state["started_at"]).timestamp()
        old = self.key(maintenance["credential_id"])
        if elapsed >= 30 and not maintenance["grant_done"]:
            status, _, _ = call(self.auth_url, "/internal/grants", method="POST",
                                token=self.admin_token, actor=self.engineer(),
                                data={"credential_id": old["credential_id"], "scope": "credits:write"})
            if status != 200:
                return
            old["scopes"] = list(dict.fromkeys([*old["scopes"], "credits:write"]))
            maintenance["grant_done"] = True
            self.save()
        if elapsed < 60 or not maintenance["grant_done"] or maintenance["rotation_done"]:
            return
        # The colleague rolls the key the intended way: a replacement, and a short grace period
        # before the old key expires on its own.
        status, replacement, _ = call(self.auth_url, "/v1/keys/" + old["credential_id"] + "/roll",
                                      method="POST", token=self.admin_token, actor=self.engineer(),
                                      data={"grace_seconds": 60})
        if status != 200:
            return
        self.state["credentials"].append({"credential_id": replacement["credential_id"],
                                          "principal_id": old["principal_id"],
                                          "name": old["name"], "secret": replacement["key"],
                                          "env": old.get("env", "prod"),
                                          "scopes": list(old["scopes"]),
                                          "replaces_id": old["credential_id"]})
        old["expires_at"] = replacement["old_expires_at"]
        maintenance["replacement_id"] = replacement["credential_id"]
        maintenance["rotation_done"] = True
        self.save()

    def _loop(self):
        last_background = 0.0
        last_attack = 0.0
        last_evaluation = 0.0
        last_preflight = 0.0
        last_provision = 0.0
        while not self.stop.wait(0.5):
            with self.lock:
                phase = self.state["phase"]
                if phase == "provisioning":
                    # No scenario traffic runs until the new world is installed.
                    if time.time() - last_provision >= self.provision_retry_seconds:
                        last_provision = time.time()
                        try:
                            self.provision()
                        except (URLError, OSError, KeyError, RuntimeError, ValueError):
                            pass
                    continue
                if phase == "ready" and time.time() - last_preflight >= 5:
                    last_preflight = time.time()
                    try:
                        if all(self.preflight_checks().values()):
                            self.seed_context()
                            self.start()
                            phase = "baseline"
                    except (URLError, OSError, KeyError, RuntimeError, ValueError):
                        pass
                if phase == "baseline":
                    try:
                        self.maintain_baseline()
                    except (URLError, OSError, KeyError, RuntimeError, ValueError):
                        pass
                delay = self.baseline_seconds + (self.state["timing_jitter"] if self.baseline_seconds else 0)
                if phase == "baseline" and time.time() - datetime.fromisoformat(self.state["started_at"]).timestamp() >= delay:
                    try:
                        self.trigger()
                    except (URLError, OSError, RuntimeError, ValueError):
                        continue  # Missing dependency is never an incident or a pass.
                    phase = self.state["phase"]
                if phase in ("baseline", "incident") and time.time() - last_background >= 1.0:
                    self.background()
                    last_background = time.time()
                if phase == "incident" and time.time() - last_attack >= self.retry_seconds:
                    self.attack()
                    last_attack = time.time()
                if phase == "incident" and time.time() - last_evaluation >= 5:
                    self.evaluate()
                    last_evaluation = time.time()
                if phase == "incident" and not self.state.get("logs_ready") and self.state["evidence"].get("action"):
                    self.state["logs_ready"] = self.evidence_indexed()
                    if self.state["logs_ready"]:
                        self.save()

    def background(self):
        # Deterministic cohort order, varied request IDs and realistic rejected traffic.
        human_ids = {p["principal_id"] for p in self.state["principals"] if p["kind"] == "human"}
        active = [c for c in self.state["credentials"] if c["principal_id"] in human_ids
                  and c.get("state", "active") == "active" and not c.get("expires_at")
                  and not c.get("superseded_by")]
        index = int(time.time()) % len(active)
        key = active[index]
        tenant_id = next(p["tenant_id"] for p in self.state["principals"] if p["principal_id"] == key["principal_id"])
        edge = self.edge_for(key["secret"])
        try:
            call(edge, "/v1/catalog", secret=key["secret"], request_id=uuid.uuid4().hex)
            if index % 4 == 0 and "orders:write" in key["scopes"]:
                call(edge, "/v1/orders", method="POST", secret=key["secret"],
                     data={"tenant_id": tenant_id, "amount_cents": 1200}, request_id=uuid.uuid4().hex)
            if index % 7 == 0:
                unknown = derive(bytes.fromhex(self.state["seed"]), f"unknown{index}", key_env(key["secret"]))
                call(edge, "/v1/whoami", secret=unknown, request_id=uuid.uuid4().hex)
            if index % 11 == 0:
                privileged = next(c for c in active if "exports:write" in c["scopes"]
                                  and c.get("env", "prod") == key_env(key["secret"]))
                call(edge, "/v1/exports", method="POST", secret=privileged["secret"],
                     data={"tenant_id": self.state["tenants"][0]["tenant_id"]},
                     request_id=uuid.uuid4().hex)
            if index % 13 == 0:
                call(edge, "/v1/orders", method="POST", secret=key["secret"],
                     data={"tenant_id": self.state["tenants"][1]["tenant_id"],
                           "amount_cents": 1200}, request_id=uuid.uuid4().hex)
            if index % 17 == 0 and key_env(key["secret"]) == "test":
                # A misconfigured tool sends a test key to production: WRONG_ENVIRONMENT noise.
                call(self.edge_urls["prod"], "/v1/catalog", secret=key["secret"],
                     request_id=uuid.uuid4().hex)
        except (URLError, OSError):
            pass

    def artifact_label(self, credential_id):
        # Leaks name keys the way configuration does, never by key ID: the record takes a hash.
        service = self.binding_of(credential_id)[1]
        return service.upper() + "_API_KEY" if service else "DEPLOY_API_KEY"

    def trigger(self):
        target_ids = self.state["target_ids"]
        template = self.state["template"]
        artifact_id = {"support_export": "capture_", "worker_bundle": "bundle_",
                       "release_trace": "trace_"}[template] + uuid.uuid4().hex[:10]
        if template == "support_export":
            content = (f"Diagnostic request capture {artifact_id}\n"
                       f"Authorization: Bearer {self.key(target_ids[0])['secret']}\n"
                       f"X-Request-ID: {uuid.uuid4().hex}\n")
        elif template == "worker_bundle":
            content = "Support bundle " + artifact_id + "\n" + "\n".join(
                f"{self.artifact_label(cid)}={self.key(cid)['secret']}" for cid in target_ids) + "\n"
        else:
            content = "Verbose release trace " + artifact_id + "\n" + "\n".join(
                f"+ export {self.artifact_label(cid)}={self.key(cid)['secret']}"
                for cid in target_ids) + "\n"
        # The seeded expired key, not one still inside a grace period after a roll.
        expired_sample = next(c for c in self.state["credentials"] if c.get("expires_at")
                              and datetime.fromisoformat(c["expires_at"]) <= utcnow())
        content += f"Prior expired sample: {expired_sample['secret']}\n"
        # The artifact belongs to the incident's environment; its access events say so.
        status, _, _ = call(self.diagnostics_url, "/internal/artifacts/" + artifact_id,
                            method="PUT", token=self.admin_token,
                            data={"content": content, "env": self.state.get("env", "prod")})
        if status != 200:
            raise RuntimeError("artifact creation failed")
        status, leak, headers = call(self.edge_url, "/diagnostics/" + artifact_id,
                                     request_id=uuid.uuid4().hex)
        if status != 200:
            raise RuntimeError("artifact acquisition failed")
        self.state["evidence"]["leak"] = headers.get("X-Event-ID") or headers.get("X-Event-Id")
        self.state["artifact_id"] = artifact_id
        if template == "release_trace" and self.kubeconfig:
            self.create_release_job(artifact_id, content)
        self.state["phase"] = "incident"
        self.state["incident_at"] = utcnow().isoformat()
        self.attack()
        self.state["logs_ready"] = self.evidence_indexed()
        self.save()

    def attack(self):
        target = self.key(self.state["target_ids"][0])
        operation = self.state["operation"]
        path = "/v1/exports" if operation == "export" else "/v1/credits"
        tenant_id = next(p["tenant_id"] for p in self.state["principals"]
                         if p["principal_id"] == target["principal_id"])
        data = {"tenant_id": tenant_id}
        if self.state["template"] == "worker_bundle":
            data["row_count"] = 50000
        if operation == "credit":
            data["amount_cents"] = 200000
        try:
            status, result, _ = call(self.edge_for(target["secret"]), path, method="POST", data=data,
                                      secret=target["secret"], request_id=uuid.uuid4().hex,
                                      client_label=self.state["source_label"])
        except (URLError, OSError):
            status, result = 0, {}
        self.state["attack_count"] += 1
        if status == 200:
            self.state["last_attack_success"] = utcnow().isoformat()
            self.state["evidence"].setdefault("action", result["event_id"])
        self.save()

    def evidence_feedback(self, submission):
        expected = self.state["evidence"]
        submitted_ids = set(submission.get("credential_ids", []))
        event_ids = submission.get("event_ids", {})
        missing = []
        if submitted_ids != set(self.state["target_ids"]):
            missing.append("affected credential list")
        for name in ("action", "leak", "privilege", "trace"):
            if name == "trace" and not expected.get(name):
                continue
            required = expected.get(name)
            required_set = set(required if isinstance(required, list) else [required]) if required else set()
            supplied = event_ids.get(name, [])
            supplied_set = set(supplied if isinstance(supplied, list) else [supplied])
            if not required_set or not required_set.issubset(supplied_set):
                missing.append(name + " evidence")
        return {"accepted": not missing, "missing_categories": missing}

    # Key console: the learner's only way to change keys. Every change goes to the key service
    # as the learner, so its audit records who did what.

    def console_keys(self):
        status, result, _ = call(self.auth_url, "/v1/keys", token=self.admin_token)
        if status != 200:
            raise RuntimeError("key roster unavailable")
        return {"keys": [console_row(row) for row in result["keys"]],
                "phase": self.state["phase"],
                "actions_enabled": self.state["phase"] == "incident",
                "grace_choices": list(GRACE_CHOICES)}

    def console_key(self, credential_id):
        status, row, _ = call(self.auth_url, "/v1/keys/" + credential_id, token=self.admin_token)
        if status == 404:
            return 404, {"error": "key_not_found"}
        if status != 200:
            raise RuntimeError("key unavailable")
        status, history, _ = call(self.auth_url, "/v1/keys/" + credential_id + "/events",
                                  token=self.admin_token)
        if status != 200:
            raise RuntimeError("key history unavailable")
        events = [{"event_id": event["event_id"], "occurred_at": iso(event["occurred_at"]),
                   "event": event["event"], "actor_kind": event["actor_kind"],
                   "actor_name": event["actor_name"], "details": event["details"]}
                  for event in history["events"]]
        return 200, {"key": console_row(row), "events": events}

    def console_roll(self, credential_id, grace_seconds):
        if self.state["phase"] != "incident":
            return 409, {"error": "no_active_incident"}
        if not (grace_seconds is None or
                (type(grace_seconds) is int and grace_seconds in GRACE_CHOICES)):
            return 400, {"error": "unsupported_grace_period"}
        data = {} if grace_seconds is None else {"grace_seconds": grace_seconds}
        status, replacement, _ = call(self.auth_url, "/v1/keys/" + credential_id + "/roll",
                                      method="POST", token=self.admin_token, actor=LEARNER, data=data)
        if status == 404:
            return 404, {"error": "key_not_found"}
        if status != 200:
            raise RuntimeError("roll unavailable")
        self.record_learner_roll(credential_id, replacement, grace_seconds)
        # The new key is shown once, to the learner who rolled it.
        return 200, {"credential_id": replacement["credential_id"], "key": replacement["key"],
                     "replaces_id": credential_id, "old_expires_at": iso(replacement["old_expires_at"])}

    def record_learner_roll(self, old_id, replacement, grace_seconds):
        old = next((c for c in self.state["credentials"] if c["credential_id"] == old_id), None)
        kind = next((p["kind"] for p in self.state["principals"]
                     if old and p["principal_id"] == old["principal_id"]), None)
        self.state.setdefault("learner_rolls", []).append(
            {"old_id": old_id, "replacement_id": replacement["credential_id"],
             "grace_seconds": grace_seconds, "at": utcnow().isoformat()})
        if old and kind == "human":
            # A person picks up their new key at once: the console hands it over, and their own
            # traffic moves to it. A service waits for its Secret to be patched.
            self.state["credentials"].append({"credential_id": replacement["credential_id"],
                                              "principal_id": old["principal_id"],
                                              "name": old["name"], "env": old.get("env", "prod"),
                                              "secret": replacement["key"],
                                              "scopes": list(old["scopes"]),
                                              "replaces_id": old_id})
            old["superseded_by"] = replacement["credential_id"]
        self.save()

    def console_revoke(self, credential_id):
        if self.state["phase"] != "incident":
            return 409, {"error": "no_active_incident"}
        status, row, _ = call(self.auth_url, "/v1/keys/" + credential_id, token=self.admin_token)
        if status == 404:
            return 404, {"error": "key_not_found"}
        if status != 200:
            raise RuntimeError("key unavailable")
        if row["state"] == "revoked":
            return 409, {"error": "already_revoked"}
        status, result, _ = call(self.auth_url, "/v1/keys/" + credential_id + "/revoke",
                                 method="POST", token=self.admin_token, actor=LEARNER)
        if status != 200:
            raise RuntimeError("revocation unavailable")
        return 200, {"credential_id": credential_id, "status": "revoked"}

    def bindings_healthy(self, actual, services):
        recent = {row["credential_id"]: row["last_success"] for row in services}
        for _, _, original_id in self.bound():
            lineage = {original_id}
            while True:
                descendants = {cid for cid, row in actual.items() if row["replaces_id"] in lineage}
                if descendants.issubset(lineage):
                    break
                lineage.update(descendants)
            if not any(row["state"] == "active" and (stamp := recent.get(cid)) and
                       (utcnow() - datetime.fromisoformat(stamp)).total_seconds() < 20
                       for cid in lineage if (row := actual.get(cid))):
                return False
        return True

    def service_binding_uses(self, service, expected_hash, principal_id, namespace="prod"):
        """True if the service's Secret holds the key with this hash and the gateway accepts it."""
        if not self.kubeconfig:
            return False
        env = {**os.environ, "KUBECONFIG": self.kubeconfig}
        try:
            output = subprocess.run(
                ["kubectl", "-n", namespace, "get", "secret", service + "-key", "-o", "json"],
                env=env, capture_output=True, check=True, timeout=10).stdout
            bound_key = base64.b64decode(json.loads(output)["data"]["api_key"], validate=True).decode()
            if key_hash(bound_key) != expected_hash:
                return False
            status, identity, _ = call(self.edge_for(bound_key), "/v1/whoami", secret=bound_key)
            return status == 200 and identity.get("principal_id") == principal_id
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired,
                KeyError, ValueError, UnicodeDecodeError):
            return False

    @staticmethod
    def expired(row):
        return bool(row["expires_at"]) and datetime.fromisoformat(row["expires_at"]) <= utcnow()

    @staticmethod
    def used_after(stamp, revoked_at, *, recent=False):
        if not stamp or not revoked_at:
            return False
        used = datetime.fromisoformat(stamp)
        revoked = datetime.fromisoformat(revoked_at)
        age = (utcnow() - used).total_seconds()
        return used > revoked and (not recent or 0 <= age < 20)

    def evaluate(self):
        with self.lock:
            return self._evaluate_locked()

    def _evaluate_locked(self):
        if self.state["phase"] == "complete":
            return {"passed": True, "facts": []}
        if self.state["phase"] != "incident":
            return {"passed": False, "facts": ["incident has not begun"]}
        try:
            actual = self.roster()
            facts = []
            service_targets = []
            for old_id in self.state["target_ids"]:
                old = self.key(old_id)
                s1, _, _ = call(self.edge_for(old["secret"]), "/v1/whoami", secret=old["secret"])
                old_row = actual[old_id]
                if s1 != 401 or old_row["state"] != "revoked":
                    facts.append("an exposed old key is still accepted")
                lineage = {old_id}
                while True:
                    children = {cid for cid, row in actual.items() if row["replaces_id"] in lineage}
                    if children.issubset(lineage):
                        break
                    lineage.update(children)
                replacements = [row for cid, row in actual.items()
                                if cid in lineage - {old_id} and row["state"] == "active"
                                and row["principal_id"] == old_row["principal_id"]
                                and not self.expired(row)
                                and set(old_row["scopes"]).issubset(set(row["scopes"]))]
                if old_row["kind"] == "human":
                    if not any(self.used_after(row["last_used_at"], old_row["revoked_at"])
                               for row in replacements):
                        facts.append("a replacement human key has not accessed the application")
                else:
                    namespace, service = self.binding_of(old_id)
                    service_targets.append((namespace, service, old_row, replacements))
            for namespace, service, old_row, replacements in service_targets:
                if not service or not any(
                    self.service_binding_uses(service, row["key_hash"], old_row["principal_id"],
                                              namespace)
                    and self.used_after(row["last_used_at"], old_row["revoked_at"], recent=True)
                    for row in replacements
                ):
                    facts.append("a replacement service key is not in use by its application")
            remediated = not facts
            if not remediated or not self.state.get("evidence_accepted"):
                self.state["stable_since"] = None
            elif self.state["stable_since"] is None:
                self.state["stable_since"] = utcnow().isoformat()
            elif time.time() - datetime.fromisoformat(self.state["stable_since"]).timestamp() >= self.stable_seconds:
                self.state["phase"] = "complete"
                self.state["completed_at"] = utcnow().isoformat()
            result = {"passed": remediated, "facts": list(dict.fromkeys(facts))}
            self.state["last_verification"] = result
            self.save()
            return result
        except (URLError, OSError, KeyError, RuntimeError, ValueError):
            self.state["stable_since"] = None
            self.state["last_verification"] = {"passed": False, "facts": ["verification unavailable"]}
            self.save()
            return self.state["last_verification"]

    def public_status(self):
        phase = self.state["phase"]
        lead = {
            "support_export": ("A colleague noticed export activity from an unfamiliar client and wants a second opinion.",
                               "Compare successful tenant exports, then follow a request ID to the gateway."),
            "worker_bundle": ("A colleague noticed an unusually large tenant export and wants a second opinion.",
                              "Compare successful tenant exports and check the row count."),
            "release_trace": ("A colleague noticed an unusually large credit approval and wants a second opinion.",
                              "Compare successful credit approvals and check the amount."),
        }[self.state["template"]]
        event = "credit_approved" if self.state["template"] == "release_trace" else "tenant_export"
        result = {"phase": phase, "scenario_number": self.state.get("scenario_number", 1),
                  "alert": "Elevated privileged activity needs investigation" if phase == "incident" else None,
                  "started_at": self.state["started_at"], "incident_at": self.state["incident_at"],
                  "logs_ready": bool(self.state.get("logs_ready")),
                  "evidence_accepted": bool(self.state.get("evidence_accepted")),
                  "lead": {"message": lead[0], "instruction": lead[1],
                           "query": f"stream:platform-audit event:{event} outcome:success"},
                  "session_notice": "Free-tier sessions may end after 20 minutes without an open platform terminal."}
        if phase == "incident":
            result["verification"] = self.state.get("last_verification", {"passed": False, "facts": ["verification pending"]})
        if phase in ("complete", "ended"):
            result["debrief"] = {"template": self.state["template"], "seed": self.state["seed"],
                                 "env": self.state.get("env", "prod"),
                                 "affected_credential_ids": self.state["target_ids"],
                                 "evidence": self.state["evidence"],
                                 "artifact_id": self.state.get("artifact_id"),
                                 "simulated_source": "All attacker traffic and addresses were simulated inside this playground."}
        return result


UI_TYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".woff": "font/woff",
            ".svg": "image/svg+xml", ".json": "application/json"}


class Handler(BaseHTTPRequestHandler):
    controller: Controller
    ui_dir = "/opt/incident-lab/ui"

    def log_message(self, format, *args):
        pass  # Never put private controller state into learner-visible logs.

    def respond(self, status, data):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 8192:
            raise ValueError("body too large")
        data = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(data, dict):
            raise ValueError("expected a JSON object")
        return data

    def do_GET(self):
        if self.path in ("/", "/room"):
            return self.static("room.html", "text/html; charset=utf-8")
        if self.path == "/static/room.css":
            return self.static("room.css", "text/css; charset=utf-8")
        if self.path == "/static/room.js":
            return self.static("room.js", "application/javascript; charset=utf-8")
        if self.path == "/healthz":
            return self.respond(200, {"status": "ok"})
        if self.path == "/api/preflight":
            try:
                checks = self.controller.preflight_checks()
                return self.respond(200, {"ready": all(checks.values()), "checks": checks})
            except (URLError, OSError, KeyError, ValueError):
                return self.respond(200, {"ready": False, "checks": {"dependencies": False}})
        if self.path == "/api/status":
            return self.respond(200, self.controller.public_status())
        if self.path in ("/console", "/console/") or self.path.startswith("/console/"):
            return self.ui_file("index.html")
        match = re.fullmatch(r"/assets/([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.[a-z0-9]+)", self.path)
        if match:
            return self.ui_file("assets/" + match.group(1))
        try:
            if self.path == "/api/console/keys":
                return self.respond(200, self.controller.console_keys())
            match = re.fullmatch(r"/api/console/keys/(" + CREDENTIAL_ID + ")", self.path)
            if match:
                return self.respond(*self.controller.console_key(match.group(1)))
        except (RuntimeError, URLError, OSError, KeyError):
            return self.respond(503, {"error": "key_service_unavailable"})
        if self.path == "/api/hint":
            phase = self.controller.state["phase"]
            tier = int(self.headers.get("X-Hint-Tier", "1"))
            final_hint = {"support_export": "Inspect key history and diagnostic capture access near the earliest odd export.",
                          "worker_bundle": "Inspect worker logs and support bundle access near the bulk job.",
                          "release_trace": "Inspect deployment Job traces and artifact access near the first unusual credit."}[self.controller.state["template"]]
            hints = ["Compare privileged actions against normal activity.",
                     "Follow request IDs from the gateway into the services; hash an exposed key to find its record.",
                     final_hint]
            return self.respond(200, {"hint": hints[max(0, min(2, tier - 1))] if phase == "incident" else "Start the exercise first."})
        return self.respond(404, {"error": "not_found"})

    def static(self, name, content_type):
        raw = (Path(__file__).parent / "static" / name).read_bytes()
        self.send_bytes(raw, content_type)

    def send_bytes(self, raw, content_type, cache="no-store"):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", cache)
        self.end_headers()
        self.wfile.write(raw)

    def ui_file(self, name):
        """A file of the built browser app. Hashed asset names never change, so they cache."""
        path = Path(self.ui_dir) / name
        if not path.is_file():
            return self.respond(404, {"error": "not_found"})
        content_type = UI_TYPES.get(path.suffix, "application/octet-stream")
        cache = "public, max-age=31536000, immutable" if name.startswith("assets/") else "no-store"
        return self.send_bytes(path.read_bytes(), content_type, cache)

    def json_request(self):
        # Every change is JSON-only, so a plain cross-site form cannot make it.
        return self.headers.get("Content-Type", "").split(";", 1)[0] == "application/json"

    def do_POST(self):
        try:
            match = re.fullmatch(r"/api/console/keys/(" + CREDENTIAL_ID + ")/(roll|revoke)", self.path)
            if match:
                if not self.json_request():
                    return self.respond(415, {"error": "json_required"})
                body = self.body()
                with self.controller.lock:
                    if match.group(2) == "roll":
                        return self.respond(*self.controller.console_roll(
                            match.group(1), body.get("grace_seconds")))
                    return self.respond(*self.controller.console_revoke(match.group(1)))
            if self.path == "/api/scenarios":
                # Destructive: JSON-only so a plain cross-site form cannot discard a run.
                if not self.json_request():
                    return self.respond(415, {"error": "json_required"})
                return self.respond(202, self.controller.new_scenario())
            if self.path == "/api/start":
                return self.respond(200, self.controller.start())
            if self.path == "/api/submit":
                with self.controller.lock:
                    feedback = self.controller.evidence_feedback(self.body())
                    self.controller.state["evidence_accepted"] = feedback["accepted"]
                    self.controller.save()
                    return self.respond(200, feedback)
            if self.path == "/api/end":
                with self.controller.lock:
                    if self.controller.state["phase"] == "provisioning":
                        return self.respond(409, {"error": "scenario_preparing"})
                    self.controller.state["phase"] = "ended"
                    self.controller.save()
                    return self.respond(200, self.controller.public_status())
        except (ValueError, json.JSONDecodeError):
            return self.respond(400, {"error": "invalid_request"})
        except (RuntimeError, URLError, OSError):
            return self.respond(503, {"error": "dependency_unavailable"})
        return self.respond(404, {"error": "not_found"})


def main():
    Handler.controller = Controller(
        app_url=os.environ.get("APP_URL", "http://app-01:30080"),
        test_app_url=os.environ.get("TEST_APP_URL", "http://app-01:30082"),
        test_edge_url=os.environ.get("TEST_EDGE_URL", "http://edge-01:8080"),
        env=os.environ.get("TARGET_ENV", "prod"),
        auth_url=os.environ.get("AUTH_URL", "http://app-01:30081"),
        edge_url=os.environ.get("EDGE_URL", "http://edge-01"),
        diagnostics_url=os.environ.get("DIAGNOSTICS_URL", "http://edge-01:8090"),
        admin_token=os.environ["LAB_ADMIN_TOKEN"],
        state_path=os.environ.get("STATE_PATH", "/var/lib/incident-lab/private.json"),
        baseline_seconds=int(os.environ.get("BASELINE_SECONDS", "0")),
        retry_seconds=int(os.environ.get("RETRY_SECONDS", "30")),
        stable_seconds=int(os.environ.get("STABLE_SECONDS", "15")),
        log_url=os.environ.get("LOG_URL", "http://127.0.0.1:9428"),
        kubeconfig=os.environ.get("KUBECONFIG", "/etc/incident-lab/kubeconfig"),
        template=os.environ.get("TEMPLATE", "support_export"),
        two_key=os.environ.get("TWO_KEY", "false").lower() == "true",
        seed=os.environ.get("SCENARIO_SEED"),
        log_storage=os.environ.get("LOG_STORAGE_PATH", "/var/lib/victorialogs") or None,
        log_service=os.environ.get("LOG_SERVICE", "victoria-logs"),
        manifest_dir=os.environ.get("MANIFEST_DIR", "/opt/incident-lab/manifests") or None,
    )
    Handler.ui_dir = os.environ.get("UI_DIR", Handler.ui_dir)
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
