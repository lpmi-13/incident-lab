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

from lab import ci as ci_module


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
    # The daemon on edge-01 and the CI pipeline: each reads the catalog, and each holds a primary
    # and a standby key in both environments, one of them in use.
    for workload, display_name in ((DAEMON, DAEMON + " daemon"), (PIPELINE, PIPELINE + " pipeline")):
        pid = f"svc_{workload}_{hashlib.sha256(seed + workload.encode()).hexdigest()[:6]}"
        principals.append({"principal_id": pid, "display_name": display_name, "kind": "service",
                           "tenant_id": rng.choice(tenants)["tenant_id"]})
        bound = rng.randrange(2)
        for key_env_name in ENVS:
            candidates = [add_key(f"{workload}key{j}", pid, workload + (" primary" if j == 0 else " standby"),
                                  ["catalog:read"], key_env_name) for j in range(2)]
            bindings[key_env_name][workload] = candidates[bound]
    # Each template fixes a causal path and the kind of workload whose key leaks; seed-derived
    # IDs, names and environment vary. Only the worker bundle can expose two keys.
    if template == "support_export":
        target_ids = [bindings[env][DAEMON]]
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
        target_ids = [bindings[env][PIPELINE]]
        privilege_scopes = ["credits:write"]
        operation = "credit"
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
TWO_KEY_TEMPLATES = ("worker_bundle",)
# Kubernetes Deployments, each with its key in a Secret.
SERVICES = ("checkout", "invoice", "catalog", "export")
# A service on edge-01, run by systemd with its key in an environment file, one unit per environment.
DAEMON = "partner-sync"
# A CI pipeline in Forgejo with its key in a repository secret, one workflow per environment.
PIPELINE = "billing-reconcile"
# Where each workload keeps its key, which decides how a new key reaches it.
WORKLOADS = {**{service: "kubernetes" for service in SERVICES}, DAEMON: "systemd", PIPELINE: "ci"}
# Each scenario exposes the key of one kind of workload.
TEMPLATE_WORKLOAD = {"support_export": DAEMON, "worker_bundle": "export", "release_trace": PIPELINE}
# How recently a healthy workload's key was used. The pipeline runs once a minute.
FRESH_SECONDS = {"kubernetes": 20, "systemd": 20, "ci": 90}
# Every Kubernetes object a scenario creates carries this label so a reset can remove it.
# Restarted on reset so `kubectl logs` starts clean and clients load their new bindings at once.
RESTART_ON_RESET = {PLATFORM_NAMESPACE: ("auth-api",),
                    **{env: ("platform-api", *SERVICES) for env in ENVS}}
# Restarted when the first scenario is installed. The clients have been idle since boot, because
# the build's Secrets hold no key; the kubelet would refresh their mounted Secrets only on its next
# sync, a minute or more later. The APIs have just started, so they stay up.
RESTART_ON_FIRST = {env: SERVICES for env in ENVS}
# About a third of new scenarios happen in the test environment.
TEST_ENV_SHARE = 1 / 3
# How long the old key keeps working after a roll in the key console. None keeps it active
# until the learner revokes it.
GRACE_CHOICES = (0, 300, 900, 3600, None)
CREDENTIAL_ID = r"cred_[a-f0-9]{16}"
# Seconds a client may be offline because of the learner's key changes: none in production, and
# under a minute in test, where the disruption is still reported in the debrief.
OUTAGE_ALLOWANCE = {"prod": 0, "test": 60}
# Pipeline runs that may fail because of the learner's key changes: none in production, one in test.
FAILED_RUN_ALLOWANCE = {"prod": 0, "test": 1}
# How the problem is first reported differs by scenario: a customer's support ticket, an
# engineer's message in an internal channel, or a manager's email. No report names the
# environment: finding it is part of the work. Reporters are never principals, so a name in a
# report is not a lead to a key. {customer} is the tenant whose data or account was touched, and
# {clue} is the one detail this reporter gives (see CLUES).
REPORTER_FIRST = ("Dana", "Ari", "Jules", "Imani", "Noor", "Theo", "Lena", "Malik")
REPORTER_LAST = ("Ortiz", "Lindqvist", "Brennan", "Haddad", "Iwata", "Moreau", "Novak", "Reyes")
NOTICES = {
    "support_export": {
        "channel": "ticket", "role": None, "place": "Customer support",
        "subject": "An export we didn't start",
        "body": "Hi, our account activity shows a full data export that nobody on our team started. "
                "{clue} We haven't given anyone new access. Can you find out who ran it and make sure it "
                "can't happen again?"},
    "worker_bundle": {
        "channel": "chat", "role": "Data platform engineer", "place": "#data-platform",
        "subject": None,
        "body": "Heads up: {clue} Can whoever is on call take a look?"},
    "release_trace": {
        "channel": "email", "role": "Finance operations manager", "place": "Platform on-call",
        "subject": "Unapproved credit on {customer}",
        "body": "Hi team,\n\nOur reconciliation just flagged {clue} Nobody in finance approved it, "
                "and it needed my sign-off. Can you find out where it came from and make sure it can't "
                "happen again?\n\nThanks,\n{first}"},
}
# The one detail each report gives, picked by the scenario's seed. A reporter gives only what they
# could know: never the environment, the caller, the source or the leak. Each has the first hint
# that goes with it, which says where in the logs such a detail lives. "object" quotes the ID of
# the attacker's first export or credit, so it needs that request to have succeeded.
CLUES = {
    "support_export": {
        "account": {"text": "Our account ID is {tenant_id}.",
                    "hint": "The customer gave their account ID. Which log event records an export, and which of its fields say whose data it was and who ran it?"},
        "object": {"text": "It's listed as export {object_id}.",
                   "hint": "The customer gave the export's ID. Which field of an export's log event holds it, and which one says who ran it?"},
        "time": {"text": "It's listed as starting at {time} UTC.",
                 "hint": "The customer gave a time. Set the log browser's time range to a few minutes around it. Which field of an export's log event says who ran it?"},
    },
    "worker_bundle": {
        "size": {"text": "an export for {customer} just finished with 50,000 rows. Their scheduled exports are about 1,200 rows, and nobody on our side started this one.",
                 "hint": "The message gives the size of the export. Which log event records an export, and which of its fields hold the row count and the caller?"},
        "object": {"text": "an export for {customer} just finished that nobody on our side started. It's export {object_id}.",
                   "hint": "The message gives the export's ID. Which field of an export's log event holds it, and which ones hold the row count and the caller?"},
        "time": {"text": "an export for {customer} that started around {time} UTC was far larger than their scheduled ones, and nobody on our side started it.",
                 "hint": "The message gives a time. Set the log browser's time range to a few minutes around it. Which fields of an export's log event hold the row count and the caller?"},
    },
    "release_trace": {
        "size": {"text": "a $2,000.00 credit on {customer}'s account, approved a few minutes ago.",
                 "hint": "The email gives the size of the credit. Which log event records a credit, and which of its fields hold the amount, in cents, and the caller?"},
        "object": {"text": "a credit on {customer}'s account, approved a few minutes ago. Its credit ID is {object_id}.",
                   "hint": "The email gives the credit's ID. Which field of a credit's log event holds it, and which ones hold the amount, in cents, and the caller?"},
        "account_time": {"text": "a credit on {customer}'s account ({tenant_id}), approved around {time} UTC.",
                         "hint": "The email gives an account ID and a time. Which fields of a credit's log event hold the account, the amount, in cents, and the caller?"},
    },
}


def choose_clue(seed: str, template: str, with_object: bool) -> str:
    """Pick the detail a report gives from its scenario's seed, each as likely as the others."""
    kinds = [kind for kind in CLUES[template] if with_object or kind != "object"]
    return random.Random(seed + ":clue").choice(kinds)


# Five hints, one per step of the guide in the Room: scope, compare, pivot, trace, confirm and fix.
# Each asks the question an investigator would ask next. None names the caller or the environment.
# The first depends on what the report says, so it comes with the report's clue; these follow it.
HINTS = {
    "support_export": [
        "Several callers export data. Read the caller's name in each line: whose job has nothing to do with exports?",
        "Take the request ID of one odd export and search for it across every stream. What does the gateway's line say about where the request came from?",
        "That source did something else just before its first export: it downloaded a diagnostic capture. Read the same path yourself with curl from the edge-01 terminal. Whose request was captured?",
        "The capture's User-Agent names the service that sent the request. It runs on edge-01 under systemd, and its unit says which file holds its key. The prior sample in the capture has already expired.",
    ],
    "worker_bundle": [
        "Compare row counts with the routine exports. The caller may look ordinary: what about its request is not?",
        "Take the request ID of one oversized export and search for it across every stream. Does it come from the same source as that caller's routine requests?",
        "That source did something else just before its first export: it downloaded a support bundle. Read the same path yourself with curl from the edge-01 terminal, and count the keys in it.",
        "The bundle names each key by the service that uses it. Check every key in it: more than one may still work, and the prior sample has expired. Each service reads its key from a Kubernetes Secret.",
    ],
    "release_trace": [
        "Several callers approve credits. Compare the amounts, then read the caller's name: is approving credits its job?",
        "Take the request ID of one odd credit and search for it across every stream. What does the gateway's line say about where the request came from?",
        "That source did something else just before its first credit: it downloaded a CI run's log. Open the same run in CI. Which step printed something it shouldn't have?",
        "The debug step printed the key base64-encoded, so decode it before you hash it. The pipeline reads its key from a repository secret when each run starts.",
    ],
}


def hint(template, tier, clue):
    hints = [CLUES[template][clue]["hint"], *HINTS[template]]
    return hints[max(0, min(len(hints), tier) - 1)]


RULES = ["Change only keys that were exposed. Rolling or revoking any other key, in either environment, ends the exercise as failed.",
         "Keep clients working. In production, a service or pipeline rejected before it uses its new key fails the exercise. In test, a service may be disrupted for under a minute and a pipeline may fail one run."]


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
    # Defaults for the optional workloads: none runs unless the constructor says so.
    kubeconfig = None
    ci = None
    daemons = False

    def __init__(self, *, app_url, auth_url, edge_url, diagnostics_url, admin_token, state_path,
                 baseline_seconds=0, retry_seconds=30, stable_seconds=15, log_url=None,
                 kubeconfig=None, template="support_export", two_key=False, seed=None,
                 log_storage=None, log_service="victoria-logs", manifest_dir=None,
                 log_flush_seconds=3, provision_retry_seconds=5, test_app_url=None,
                 test_edge_url=None, env="prod", ci=None, daemons=False):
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
        # The CI (a lab.ci.Forgejo, or a stand-in) and whether edge-01 runs the daemon's units.
        # Without them, their workloads are neither installed nor expected to be healthy.
        self.ci = ci
        self.daemons = daemons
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

    def bound(self, kinds=None):
        """(environment, workload, key ID) for every client binding in both environments,
        optionally only for some kinds of workload."""
        return [(env, service, cid) for env, services in self.state["bindings"].items()
                for service, cid in services.items()
                if kinds is None or WORKLOADS.get(service) in kinds]

    def running_kinds(self):
        """The kinds of workload this controller installs and watches."""
        return {kind for kind, on in (("kubernetes", bool(self.kubeconfig)),
                                      ("systemd", self.daemons), ("ci", bool(self.ci))) if on}

    def tenant_of(self, credential_id):
        key = self.key(credential_id)
        return next(p["tenant_id"] for p in self.state["principals"]
                    if p["principal_id"] == key["principal_id"])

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

    def bind_services(self, restart=None):
        """Write each Kubernetes client's Secret, then restart the Deployments in `restart`
        ({namespace: names}) and wait for them, so they use the new keys at once."""
        bindings = []
        for env, service, cid in self.bound({"kubernetes"}):
            key = self.key(cid)
            tenant = self.tenant_of(cid)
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
            for namespace, names in restart.items():
                self.kubectl("-n", namespace, "rollout", "restart",
                             *["deployment/" + name for name in names])
            for namespace, names in restart.items():
                for name in names:
                    self.kubectl("-n", namespace, "rollout", "status", "deployment/" + name,
                                 "--timeout=90s", timeout=100)

    def bind_daemons(self):
        """Write the daemon's environment file for each environment on edge-01 and restart it."""
        data = {env: {"api_key": self.key(cid)["secret"], "tenant_id": self.tenant_of(cid)}
                for env, _, cid in self.bound({"systemd"})}
        status, _, _ = call(self.diagnostics_url, "/internal/bindings/" + DAEMON, method="PUT",
                            token=self.admin_token, data=data)
        if status != 200:
            raise RuntimeError(f"daemon binding failed: HTTP {status}")

    def bind_pipeline(self):
        """Recreate the CI repository with each environment's key as its secret, then run both
        workflows once so the pipeline's keys are in use before the incident."""
        keys = {env: self.key(cid)["secret"] for env, _, cid in self.bound({"ci"})}
        try:
            self.ci.reset(keys, colleagues=[self.state["engineer"]])
            for env in keys:
                self.ci.dispatch(env, ci_module.username(self.state["engineer"]))
        except (URLError, OSError) as exc:
            raise RuntimeError("CI unavailable") from exc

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
            self.bind_services(restart=RESTART_ON_RESET if reset else RESTART_ON_FIRST)
        if self.daemons:
            self.bind_daemons()
        if self.ci:
            self.bind_pipeline()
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

    def post_event(self, event):
        """Add one event to the log index, as an access log would."""
        if not self.log_url:
            return
        line = json.dumps({"timestamp": utcnow().isoformat(), "_msg": event.get("event", "event"), **event})
        query = urlencode({"_stream_fields": "stream,host,env", "_time_field": "timestamp",
                           "_msg_field": "_msg"})
        request = Request(self.log_url + "/insert/jsonline?" + query, data=line.encode() + b"\n",
                          method="POST", headers={"Content-Type": "application/stream+json"})
        with urlopen(request, timeout=5) as response:
            if response.status not in (200, 204):
                raise RuntimeError("log ingestion failed")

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
        if self.ci:
            checks["ci"] = self.ci.healthy()
        if self.running_kinds():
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
            status = call(edge, "/v1/catalog", secret=key["secret"], request_id=uuid.uuid4().hex)[0]
            self.observe_person(key, status)
            if index % 4 == 0 and "orders:write" in key["scopes"]:
                call(edge, "/v1/orders", method="POST", secret=key["secret"],
                     data={"tenant_id": tenant_id, "amount_cents": 1200}, request_id=uuid.uuid4().hex)
            if index % 7 == 0:
                unknown = derive(bytes.fromhex(self.state["seed"]), f"unknown{index}", key_env(key["secret"]))
                call(edge, "/v1/whoami", secret=unknown, request_id=uuid.uuid4().hex)
            if index % 11 == 0:
                # On-call staff export for every customer, so an account ID narrows a search for
                # an export without singling one out.
                privileged = next(c for c in active if "exports:write" in c["scopes"]
                                  and c.get("env", "prod") == key_env(key["secret"]))
                call(edge, "/v1/exports", method="POST", secret=privileged["secret"],
                     data={"tenant_id": random.choice(self.state["tenants"])["tenant_id"]},
                     request_id=uuid.uuid4().hex)
            if index % 11 == 5:
                # Staff approve credits for their own customers, which are not the invoice
                # service's, so an account ID does not single out a credit either.
                approver = random.choice([c for c in active if "credits:write" in c["scopes"]])
                call(self.edge_for(approver["secret"]), "/v1/credits", method="POST",
                     secret=approver["secret"], data={"amount_cents": random.randint(5, 50) * 100},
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
        if self.state["template"] == "release_trace":
            self.leak_pipeline_run()
        else:
            self.leak_artifact()
        # The first request comes before the report, which may quote its ID or time.
        self.attack()
        self.state["clue"] = self.clue()
        self.state["phase"] = "incident"
        self.state["incident_at"] = utcnow().isoformat()
        self.state["logs_ready"] = self.evidence_indexed()
        self.save()

    def leak_artifact(self):
        """A diagnostic capture or support bundle with the key in it, published on the gateway's
        diagnostics endpoint, and the attacker's download of it."""
        target_ids = self.state["target_ids"]
        template = self.state["template"]
        artifact_id = {"support_export": "capture_", "worker_bundle": "bundle_"}[template] + uuid.uuid4().hex[:10]
        if template == "support_export":
            content = (f"Diagnostic request capture {artifact_id}\n"
                       f"GET /v1/catalog\n"
                       f"User-Agent: {DAEMON}/2.4\n"
                       f"Authorization: Bearer {self.key(target_ids[0])['secret']}\n"
                       f"X-Request-ID: {uuid.uuid4().hex}\n")
        else:
            content = "Support bundle " + artifact_id + "\n" + "\n".join(
                f"{self.artifact_label(cid)}={self.key(cid)['secret']}" for cid in target_ids) + "\n"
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
                                     request_id=uuid.uuid4().hex, client_label=self.state["source_label"])
        if status != 200:
            raise RuntimeError("artifact acquisition failed")
        self.state["evidence"]["leak"] = headers.get("X-Event-ID") or headers.get("X-Event-Id")
        self.state["artifact_id"] = artifact_id
        self.state["leak"] = {"kind": "capture" if template == "support_export" else "bundle",
                              "env": self.state.get("env", "prod"), "artifact_id": artifact_id,
                              "path": "/diagnostics/" + artifact_id}

    def leak_pipeline_run(self):
        """The colleague runs the pipeline with debugging on, which prints its key base64-encoded,
        past the runner's masking. The attacker downloads that run's public log.

        Raises until the run has finished, so the loop comes back to it: nothing here blocks.
        """
        if not self.ci:
            raise RuntimeError("CI unavailable")
        env = self.state.get("env", "prod")
        user = ci_module.username(self.state["engineer"])
        debug = self.state.setdefault("ci_debug", {})
        requested = debug.get("requested_at")
        if not requested or (utcnow() - datetime.fromisoformat(requested)).total_seconds() > 120:
            debug["after"] = max((run["number"] for run in self.ci.runs()), default=0)
            self.ci.dispatch(env, user, debug=True)
            debug["requested_at"] = utcnow().isoformat()
            self.save()
            raise RuntimeError("debug run requested")
        run = next((run for run in sorted(self.ci.runs(env), key=lambda run: run["number"])
                    if run["number"] > debug["after"] and run["by"] == user
                    and run["event"] == "workflow_dispatch"), None)
        if not run or run["status"] not in ("success", "failure"):
            raise RuntimeError("debug run pending")
        path, text = self.ci.log(run["number"], anonymous=True)
        if "API key fingerprint:" not in text:
            raise RuntimeError("debug run printed no key")
        event_id = str(uuid.uuid4())
        # The access record names the run, never the key in its log.
        self.post_event({"stream": "ci-access", "service": "forgejo", "host": "ops-01", "env": env,
                         "event": "run_log_downloaded", "outcome": "success", "event_id": event_id,
                         "request_id": uuid.uuid4().hex, "source_label": self.state["source_label"],
                         "_msg": f"anonymous downloaded the log of run {run['number']}",
                         "user": "anonymous", "repository": ci_module.REPO, "run": run["number"],
                         "path": "/ci" + path})
        self.state["evidence"]["leak"] = event_id
        self.state["leak"] = {"kind": "ci_run", "env": env, "run": run["number"],
                              "workflow": ci_module.WORKFLOW_TITLE[env], "step": ci_module.DEBUG_STEP,
                              "by": self.state["engineer"],
                              "path": f"/ci/{ci_module.REPO}/actions/runs/{run['number']}"}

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
        started = utcnow().isoformat()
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
            self.state.setdefault("first_attack", {"object_id": result["id"], "at": started})
        self.save()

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
        self.note_learner_action()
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
                                              "replaces_id": old_id,
                                              "client": old.get("client", old_id)})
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
        self.note_learner_action()
        self.save()
        return 200, {"credential_id": credential_id, "status": "revoked"}

    def bindings_healthy(self, actual, services):
        """Every running workload has used an active key from its binding's lineage recently."""
        recent = {row["credential_id"]: row["last_success"] for row in services}
        for _, workload, original_id in self.bound(self.running_kinds()):
            fresh = FRESH_SECONDS[WORKLOADS[workload]]
            if not any(row["state"] == "active" and (stamp := recent.get(cid)) and
                       (utcnow() - datetime.fromisoformat(str(stamp))).total_seconds() < fresh
                       for cid in self.lineage(actual, [original_id]) if (row := actual.get(cid))):
                return False
        return True

    def service_binding_uses(self, service, expected_hash, namespace="prod"):
        """True if the service's Secret holds the key with this hash.

        The check never sends the key anywhere: a verification call would count as the key's
        use and make an idle replacement look like its client had picked it up.
        """
        if not self.kubeconfig:
            return False
        env = {**os.environ, "KUBECONFIG": self.kubeconfig}
        try:
            output = subprocess.run(
                ["kubectl", "-n", namespace, "get", "secret", service + "-key", "-o", "json"],
                env=env, capture_output=True, check=True, timeout=10).stdout
            bound_key = base64.b64decode(json.loads(output)["data"]["api_key"], validate=True).decode()
            return key_hash(bound_key) == expected_hash
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired,
                KeyError, ValueError, UnicodeDecodeError):
            return False

    def daemon_binding_uses(self, env, expected_hash):
        """True if the daemon's environment file on edge-01 holds the key with this hash. The
        agent there reports the hash only; the key never leaves the host."""
        status, result, _ = call(self.diagnostics_url, f"/internal/bindings/{DAEMON}/{env}",
                                 token=self.admin_token)
        return status == 200 and result.get("key_sha256") == expected_hash

    def pipeline_uses(self, env, row, since):
        """True if a run of the environment's workflow succeeded after the old key stopped
        working, and this key was used during or after that run.

        Forgejo keeps secrets write-only, so the key's own use stands in for reading the secret.
        """
        if not self.ci or since is None or not row["last_used_at"]:
            return False
        used = datetime.fromisoformat(str(row["last_used_at"]))
        for run in self.ci.runs(env):
            if run["status"] != "success" or not run["started"]:
                continue
            started = datetime.fromisoformat(run["started"])
            if started > since and used >= started - timedelta(seconds=2):
                return True
        return False

    @staticmethod
    def expired(row):
        return bool(row["expires_at"]) and datetime.fromisoformat(str(row["expires_at"])) <= utcnow()

    @staticmethod
    def rejected_since(row):
        """When the gateway began rejecting a key (revoked, or past its expiry), or None."""
        moments = []
        if row["state"] == "revoked" and row.get("revoked_at"):
            moments.append(datetime.fromisoformat(str(row["revoked_at"])))
        if row.get("expires_at") and datetime.fromisoformat(str(row["expires_at"])) <= utcnow():
            moments.append(datetime.fromisoformat(str(row["expires_at"])))
        return min(moments) if moments else None

    @staticmethod
    def used_since(stamp, since, *, recent=False):
        if not stamp or since is None:
            return False
        used = datetime.fromisoformat(str(stamp))
        return used > since and (not recent or 0 <= (utcnow() - used).total_seconds() < 20)

    @staticmethod
    def lineage(actual, root_ids):
        """The keys and every replacement issued from them, however many rolls deep."""
        found = set(root_ids)
        while True:
            children = {cid for cid, row in actual.items() if row["replaces_id"] in found}
            if children <= found:
                return found
            found |= children

    def learner_actions(self):
        """The learner's audited key changes. Only these can fail a run, never a system hiccup."""
        status, result, _ = call(self.auth_url, "/v1/events?actor_kind=learner", token=self.admin_token)
        if status != 200:
            raise RuntimeError("key audit unavailable")
        return [event for event in result["events"] if event["event"] in ("key_rolled", "key_revoked")]

    def note_learner_action(self, at=None):
        if not self.state.get("learner_acted_at"):
            self.state["learner_acted_at"] = (at or utcnow()).isoformat()

    # Outage watch: a client is a service Deployment or one person's key. Each one's own requests
    # after the learner's first key change are folded into spans of rejection.

    def observe_person(self, key, status):
        if not self.state.get("learner_acted_at") or status not in (200, 401):
            return
        owner = next(p["display_name"] for p in self.state["principals"]
                     if p["principal_id"] == key["principal_id"])
        client = key.get("client", key["credential_id"])
        fold_observations(self.state.setdefault("clients", {}), [
            (client, key.get("env", "prod"), owner + ", " + key["name"], utcnow(), status == 200)])

    def observe_services(self):
        """Read the service clients' own success and failure lines from the log index."""
        acted = self.state.get("learner_acted_at")
        if not self.log_url or not acted:
            return
        acted = datetime.fromisoformat(acted)
        cursor = datetime.fromisoformat(self.state.get("client_cursor") or acted.isoformat())
        query = urlencode({"query": "stream:client | fields _time, env, service, outcome, status "
                                    "| sort by (_time)",
                           # Overlap the last read: lines reach the index a few seconds late.
                           "start": iso(max(acted, cursor - timedelta(seconds=15))), "limit": 20000})
        now = utcnow()
        with urlopen(self.log_url + "/select/logsql/query?" + query, timeout=5) as response:
            rows = [json.loads(line) for line in response if line.strip()]
        observations = []
        for row in rows:
            env, service = row.get("env"), row.get("service")
            if env not in ENVS or service not in (*SERVICES, DAEMON) or not row.get("_time"):
                continue
            if row.get("outcome") == "success":
                ok = True
            elif str(row.get("status")) in ("401", "403"):
                ok = False  # Rejected for its key. Network and server errors are not the key's doing.
            else:
                continue
            at = datetime.fromisoformat(row["_time"])
            if at >= acted:
                observations.append((env + "/" + service, env, service + " service", at, ok))
        fold_observations(self.state.setdefault("clients", {}), observations)
        self.state["client_cursor"] = now.isoformat()

    def observe_pipelines(self):
        """Record the pipeline's runs that failed because the gateway rejected their key, once
        the learner has changed a key. Other failures (a broken workflow, a network error) are
        not the key's doing."""
        acted = self.state.get("learner_acted_at")
        if not self.ci or not acted:
            return
        acted = datetime.fromisoformat(acted)
        checked = self.state.setdefault("ci_checked", [])
        failures = self.state.setdefault("ci_failures", [])
        for run in self.ci.runs():
            if run["status"] != "failure" or not run["env"] or not run["stopped"]:
                continue
            stopped = datetime.fromisoformat(run["stopped"])
            # A re-run reuses its run's number, so an attempt is its run and its start time.
            attempt_id = f"{run['id']}@{run['started']}"
            if stopped < acted or attempt_id in checked:
                continue
            checked.append(attempt_id)
            _, text = self.ci.log(run["number"])
            if ci_module.REJECTED.search(text):
                failures.append({"env": run["env"], "run": run["number"], "at": iso(run["stopped"])})

    def outage(self):
        """The first client offline for longer than its environment allows, or a pipeline with
        more failed runs than its environment allows, or None."""
        now = utcnow()
        for record in self.state.get("clients", {}).values():
            longest = longest_outage(record, now)
            if longest is None:
                continue
            if longest >= OUTAGE_ALLOWANCE[record["env"]]:
                return {"client": record["label"], "env": record["env"], "seconds": round(longest)}
        for env in ENVS:
            runs = [failure["run"] for failure in self.state.get("ci_failures", []) if failure["env"] == env]
            if len(runs) > FAILED_RUN_ALLOWANCE[env]:
                return {"client": PIPELINE + " pipeline", "env": env, "failed_runs": len(runs),
                        "runs": runs}
        return None

    def evaluate(self):
        with self.lock:
            return self._evaluate_locked()

    def _evaluate_locked(self):
        if self.state["phase"] in ("complete", "failed"):
            return {"passed": self.state["phase"] == "complete", "facts": []}
        if self.state["phase"] != "incident":
            return {"passed": False, "facts": ["incident has not begun"]}
        try:
            actual = self.roster()
            allowed = self.lineage(actual, self.state["target_ids"])
            actions = self.learner_actions()
            if actions:
                self.note_learner_action(min(datetime.fromisoformat(str(e["occurred_at"])) for e in actions))
            wrong = next((e for e in actions if e["credential_id"] not in allowed), None)
            if wrong:
                row = actual.get(wrong["credential_id"], {})
                return self.finish("failed", "wrong_key", {
                    "credential_id": wrong["credential_id"], "owner": row.get("display_name"),
                    "name": row.get("name"), "env": row.get("env"),
                    "action": "rolled" if wrong["event"] == "key_rolled" else "revoked",
                    "at": iso(wrong["occurred_at"])})
            self.observe_services()
            self.observe_pipelines()
            outage = self.outage()
            if outage:
                return self.finish("failed", "outage", outage)
            facts = []
            for old_id in self.state["target_ids"]:
                old_row = actual[old_id]
                # The gateway asks the key service, so its record is the gateway's verdict. Calling
                # the gateway with the key would add the evaluator's own lines to the access log.
                since = self.rejected_since(old_row)
                if since is None:
                    facts.append("an exposed key is still accepted")
                replacements = [row for cid, row in actual.items()
                                if cid in self.lineage(actual, [old_id]) - {old_id}
                                and row["state"] == "active" and not self.expired(row)
                                and row["principal_id"] == old_row["principal_id"]
                                and set(old_row["scopes"]).issubset(set(row["scopes"]))]
                namespace, service = self.binding_of(old_id)
                kind = WORKLOADS.get(service) if old_row["kind"] == "service" else "human"
                if kind == "human":
                    in_use = any(self.used_since(row["last_used_at"], since) for row in replacements)
                elif kind == "kubernetes":
                    in_use = any(self.service_binding_uses(service, row["key_hash"], namespace)
                                 and self.used_since(row["last_used_at"], since, recent=True)
                                 for row in replacements)
                elif kind == "systemd":
                    in_use = any(self.daemon_binding_uses(namespace, row["key_hash"])
                                 and self.used_since(row["last_used_at"], since, recent=True)
                                 for row in replacements)
                elif kind == "ci":
                    in_use = any(self.pipeline_uses(namespace, row, since) for row in replacements)
                else:
                    in_use = False
                if not in_use:
                    facts.append("a replacement is not yet in use by its " +
                                 {"human": "owner", "ci": "pipeline"}.get(kind, "service"))
            remediated = not facts
            if not remediated:
                self.state["stable_since"] = None
            elif self.state["stable_since"] is None:
                self.state["stable_since"] = utcnow().isoformat()
            elif time.time() - datetime.fromisoformat(self.state["stable_since"]).timestamp() >= self.stable_seconds:
                return self.finish("resolved")
            result = {"passed": remediated, "facts": list(dict.fromkeys(facts))}
            self.state["last_verification"] = result
            self.save()
            return result
        except (URLError, OSError, KeyError, RuntimeError, ValueError):
            self.state["stable_since"] = None
            self.state["last_verification"] = {"passed": False, "facts": ["verification unavailable"]}
            self.save()
            return self.state["last_verification"]

    def finish(self, result, reason=None, detail=None):
        # The debrief's summary first, the phase last: /api/status reads the state without the
        # lock, and a finished phase seen before its summary shows an empty debrief.
        self.summarize()
        self.state["completed_at"] = utcnow().isoformat()
        self.state["outcome"] = {"result": result, "reason": reason, "detail": detail}
        self.state["phase"] = "complete" if result == "resolved" else "failed"
        self.save()
        return {"passed": result == "resolved", "facts": [] if result == "resolved" else [reason]}

    def end(self):
        """The learner gives up: reveal the debrief without a verdict."""
        self.summarize()  # Before the phase, as in finish().
        self.state["completed_at"] = utcnow().isoformat()
        self.state["outcome"] = {"result": "ended", "reason": None, "detail": None}
        self.state["phase"] = "ended"
        self.save()

    def summarize(self):
        """What the debrief needs from the key service, kept before a new scenario replaces it."""
        try:
            actual, actions = self.roster(), self.learner_actions()
        except (RuntimeError, URLError, OSError, KeyError, ValueError):
            actual, actions = {}, []

        def describe(cid):
            row = actual.get(cid, {})
            return {"credential_id": cid, "owner": row.get("display_name"), "name": row.get("name"),
                    "env": row.get("env"), "kind": row.get("kind")}

        allowed = self.lineage(actual, self.state["target_ids"])
        now = utcnow()
        self.state["summary"] = {
            "compromised_keys": [describe(cid) for cid in self.state["target_ids"]],
            "actions": [{**describe(event["credential_id"]), "at": iso(event["occurred_at"]),
                         "action": "rolled" if event["event"] == "key_rolled" else "revoked",
                         "grace_seconds": event["details"].get("grace_seconds"),
                         "on_compromised_key": event["credential_id"] in allowed}
                        for event in actions],
            "disruption": [{"client": record["label"], "env": record["env"],
                            "seconds": round(disrupted_seconds(record, now))}
                           for record in self.state.get("clients", {}).values()
                           if disrupted_seconds(record, now) > 0] + [
                {"client": PIPELINE + " pipeline", "env": env, "failed_runs": len(runs), "runs": runs}
                for env in ENVS
                if (runs := [f["run"] for f in self.state.get("ci_failures", []) if f["env"] == env])],
            "leak": self.describe_leak(),
        }

    def describe_leak(self):
        """Where the key leaked, for the debrief. For the pipeline, also whether the leaking run
        was re-run after the learner's first key change, which would print the new key too."""
        leak = dict(self.state.get("leak") or {})
        if leak.get("kind") == "ci_run":
            leak["rerun_printed_key"] = False
        if leak.get("kind") == "ci_run" and self.ci and self.state.get("learner_acted_at"):
            try:
                acted = datetime.fromisoformat(self.state["learner_acted_at"])
                run = next((r for r in self.ci.runs(leak["env"]) if r["number"] == leak["run"]), None)
                if run and run["started"] and datetime.fromisoformat(run["started"]) > acted:
                    attempt = self.ci.latest_attempt(leak["run"])
                    _, text = self.ci.log(leak["run"], attempt)
                    leak["rerun_printed_key"] = attempt > 1 and "API key fingerprint:" in text
            except (RuntimeError, URLError, OSError, KeyError, ValueError):
                pass
        return leak

    def clue(self):
        """Which detail the report gives. Fixed when the incident begins."""
        return self.state.get("clue") or choose_clue(
            self.state["seed"], self.state["template"], bool(self.state.get("first_attack")))

    def notice(self):
        """The report that opens the incident, once it has begun."""
        if not self.state.get("incident_at"):
            return None
        target = self.key(self.state["target_ids"][0])
        tenant_id = next(p["tenant_id"] for p in self.state["principals"]
                         if p["principal_id"] == target["principal_id"])
        customer = next(t["name"] for t in self.state["tenants"] if t["tenant_id"] == tenant_id)
        rng = random.Random(self.state["seed"] + ":notice")
        first, last = rng.choice(REPORTER_FIRST), rng.choice(REPORTER_LAST)
        reference = "T-" + str(rng.randint(1000, 9999))
        notice = NOTICES[self.state["template"]]
        attack = self.state.get("first_attack") or {}
        at = datetime.fromisoformat(attack.get("at") or self.state["incident_at"])
        fill = {"customer": customer, "first": first, "tenant_id": tenant_id,
                "object_id": attack.get("object_id"),
                "time": at.astimezone(timezone.utc).strftime("%H:%M")}
        fill["clue"] = CLUES[self.state["template"]][self.clue()]["text"].format(**fill)
        return {"channel": notice["channel"], "author": first + " " + last,
                # A customer writes as their organization; staff write in their role.
                "role": notice["role"] or customer, "place": notice["place"],
                "reference": reference if notice["channel"] == "ticket" else None,
                "subject": notice["subject"].format(**fill) if notice["subject"] else None,
                "body": notice["body"].format(**fill), "customer": customer,
                "received_at": iso(self.state["incident_at"])}

    def public_status(self):
        phase = self.state["phase"]
        event = "credit_approved" if self.state["template"] == "release_trace" else "tenant_export"
        result = {"phase": phase, "scenario_number": self.state.get("scenario_number", 1),
                  "started_at": self.state["started_at"], "incident_at": self.state["incident_at"],
                  "logs_ready": bool(self.state.get("logs_ready")),
                  "notice": self.notice() if phase != "provisioning" else None,
                  "lead": {"query": f"stream:platform-audit event:{event} outcome:success"},
                  "rules": RULES,
                  # The platform CI, when this lab runs one: the Room links to its repository.
                  "ci_url": f"/ci/{ci_module.REPO}" if self.ci else None,
                  "session_notice": "Free-tier sessions may end after 20 minutes without an open platform terminal."}
        if phase == "incident":
            result["verification"] = self.state.get("last_verification", {"passed": False, "facts": ["verification pending"]})
        if phase in ("complete", "failed", "ended"):
            summary = self.state.get("summary", {})
            result["outcome"] = self.state.get("outcome")
            result["debrief"] = {"outcome": self.state.get("outcome"),
                                 "template": self.state["template"], "seed": self.state["seed"],
                                 "env": self.state.get("env", "prod"),
                                 "clue": self.clue(),
                                 "compromised_keys": summary.get("compromised_keys", []),
                                 "actions": summary.get("actions", []),
                                 "disruption": summary.get("disruption", []),
                                 "incident_at": self.state["incident_at"],
                                 "finished_at": self.state.get("completed_at"),
                                 "attack_requests": self.state.get("attack_count", 0),
                                 "artifact_id": self.state.get("artifact_id"),
                                 "leak": summary.get("leak") or self.state.get("leak"),
                                 "evidence": self.state["evidence"],
                                 "simulated_source": "All attacker traffic and addresses were simulated inside this playground."}
        return result


def fold_observations(clients, observations):
    """Fold a client's requests, in time order, into spans during which its key was rejected."""
    for client, env, label, at, ok in observations:
        at = at if isinstance(at, datetime) else datetime.fromisoformat(at)
        record = clients.setdefault(client, {"env": env, "label": label, "down_since": None,
                                             "spans": [], "last_seen": None})
        if record["last_seen"] and at <= datetime.fromisoformat(record["last_seen"]):
            continue  # Already folded: log reads overlap.
        record["last_seen"] = at.isoformat()
        if not ok and record["down_since"] is None:
            record["down_since"] = at.isoformat()
        elif ok and record["down_since"] is not None:
            record["spans"].append([record["down_since"], at.isoformat()])
            record["down_since"] = None


def outage_lengths(record, now):
    lengths = [(datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
               for start, end in record["spans"]]
    if record["down_since"]:
        lengths.append((now - datetime.fromisoformat(record["down_since"])).total_seconds())
    return lengths


def longest_outage(record, now):
    lengths = outage_lengths(record, now)
    return max(lengths) if lengths else None


def disrupted_seconds(record, now):
    return sum(outage_lengths(record, now))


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
        page = self.path.split("?", 1)[0]
        if page in ("/", "/room", "/console", "/console/") or page.startswith("/console/"):
            return self.ui_file("index.html")
        if page == "/favicon.svg":
            return self.ui_file("favicon.svg")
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
            state = self.controller.state
            tier = int(self.headers.get("X-Hint-Tier", "1"))
            return self.respond(200, {"hint": hint(state["template"], tier, self.controller.clue()) if state["phase"] == "incident"
                                      else "Start the exercise first."})
        return self.respond(404, {"error": "not_found"})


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
            if self.path == "/api/end":
                with self.controller.lock:
                    if self.controller.state["phase"] == "provisioning":
                        return self.respond(409, {"error": "scenario_preparing"})
                    if self.controller.state["phase"] in ("complete", "failed", "ended"):
                        return self.respond(409, {"error": "scenario_over"})
                    self.controller.end()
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
        ci=ci_module.Forgejo(ci_url) if (ci_url := os.environ.get("CI_URL", "http://127.0.0.1:3000")) else None,
        daemons=os.environ.get("DAEMONS", "true").lower() == "true",
    )
    Handler.ui_dir = os.environ.get("UI_DIR", Handler.ui_dir)
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
