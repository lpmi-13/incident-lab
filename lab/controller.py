"""Private scenario controller and fail-closed evaluator. Run only on ops-01."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import random
import secrets
import base64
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


def derive(seed: bytes, label: str) -> str:
    return "cil_" + hmac.new(seed, label.encode(), hashlib.sha256).hexdigest()


def call(base: str, path: str, *, method="GET", data=None, token=None, secret=None, request_id=None,
         client_label=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Lab-Admin"] = token
    if secret:
        headers["Authorization"] = "Bearer " + secret
    if request_id:
        headers["X-Request-ID"] = request_id
    if client_label:
        headers["X-Client-Label"] = client_label
    body = json.dumps(data).encode() if data is not None else None
    req = Request(base + path, data=body, method=method, headers=headers)
    try:
        with urlopen(req, timeout=5) as response:
            raw = response.read()
            return response.status, json.loads(raw or b"{}"), dict(response.headers)
    except HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}"), dict(exc.headers)


def make_scenario(seed: bytes, template="support_export", two_key=False) -> dict:
    if template not in ("support_export", "worker_bundle", "release_trace"):
        raise ValueError("unknown authored template")
    rng = random.Random(int.from_bytes(hashlib.sha256(seed).digest(), "big"))
    humans = ["Morgan", "Reese", "Avery", "Quinn", "Rowan", "Sasha", "Casey"]
    rng.shuffle(humans)
    tenants = [{"tenant_id": "tenant_" + uuid.UUID(bytes=hmac.new(seed, f"tenant{i}".encode(), hashlib.sha256).digest()[:16]).hex[:8],
                "name": name} for i, name in enumerate(("North Quay", "Elm Works", "Blue Finch"))]
    principals = []
    credentials = []
    bindings = {}
    for i, name in enumerate(humans):
        pid = f"user_{i}_{hashlib.sha256((name + seed.hex()).encode()).hexdigest()[:6]}"
        principals.append({"principal_id": pid, "display_name": name + " " + rng.choice(["Vale", "Chen", "Okafor", "Patel"]),
                           "kind": "human", "tenant_id": tenants[i % len(tenants)]["tenant_id"]})
        count = 3 if i < 2 else (2 if i < 4 else 1)
        for j in range(count):
            cid = "cred_" + hmac.new(seed, f"human{i}key{j}".encode(), hashlib.sha256).hexdigest()[:16]
            scopes = ["catalog:read", "orders:write"]
            if i == 1 and j == 0:
                scopes += ["exports:write", "tenant:any"]
            if (i == 2 and j == 0) or (i == 3 and j == 1):
                scopes += ["credits:write"]
            credentials.append({"credential_id": cid, "principal_id": pid,
                                "name": rng.choice(["desktop", "on-call", "support", "secondary"]) + f" {j+1}",
                                "secret": derive(seed, f"human{i}key{j}"), "scopes": scopes})
    for i, service in enumerate(("checkout", "invoice", "catalog", "export")):
        pid = f"svc_{service}_{hashlib.sha256(seed + service.encode()).hexdigest()[:6]}"
        principals.append({"principal_id": pid, "display_name": service + " worker", "kind": "service",
                           "tenant_id": tenants[i % len(tenants)]["tenant_id"]})
        service_candidates = []
        for j in range(2):
            cid = "cred_" + hmac.new(seed, f"service{i}key{j}".encode(), hashlib.sha256).hexdigest()[:16]
            scopes = {"checkout": ["orders:write"], "invoice": ["credits:write"],
                      "catalog": ["catalog:read"], "export": ["exports:write"]}[service]
            scopes = list(dict.fromkeys(["catalog:read", *scopes]))
            credentials.append({"credential_id": cid, "principal_id": pid,
                                "name": service + (" primary" if j == 0 else " standby"),
                                "secret": derive(seed, f"service{i}key{j}"), "scopes": scopes})
            service_candidates.append(cid)
        bindings[service] = rng.choice(service_candidates)
    # Each template fixes a causal path; seed-derived IDs and names vary.
    if template == "support_export":
        candidate_user = rng.choice([principals[0]["principal_id"], principals[1]["principal_id"]])
        target_ids = [rng.choice([c["credential_id"] for c in credentials
                                  if c["principal_id"] == candidate_user and c["name"].endswith((" 2", " 3"))])]
        privilege_scopes = ["exports:write"]
        operation = "export"
    elif template == "worker_bundle":
        target_ids = [bindings["export"]]
        privilege_scopes = ["exports:write"]
        operation = "export"
        if two_key:
            target_ids.append(bindings["invoice"])
            privilege_scopes.append("credits:write")
    else:
        credit_human = rng.choice([c for c in credentials if c["principal_id"] in
                                   (principals[2]["principal_id"], principals[3]["principal_id"])
                                   and "credits:write" in c["scopes"]])
        target_ids = [credit_human["credential_id"]]
        privilege_scopes = ["credits:write"]
        operation = "credit"
        if two_key:
            target_ids.append(bindings["export"])
            privilege_scopes.append("exports:write")
    expired = "cred_" + hmac.new(seed, b"expired", hashlib.sha256).hexdigest()[:16]
    credentials.append({"credential_id": expired, "principal_id": principals[0]["principal_id"],
                        "name": "old diagnostic", "secret": derive(seed, "expired"),
                        "scopes": ["catalog:read"],
                        "expires_at": (utcnow() - timedelta(days=1)).isoformat()})
    revoked = "cred_" + hmac.new(seed, b"revoked", hashlib.sha256).hexdigest()[:16]
    credentials.append({"credential_id": revoked, "principal_id": principals[1]["principal_id"],
                        "name": "retired backup", "secret": derive(seed, "revoked"),
                        "scopes": ["catalog:read"], "state": "revoked"})
    maintenance_id = "cred_" + hmac.new(seed, b"human2key1", hashlib.sha256).hexdigest()[:16]
    return {"template": template, "seed": seed.hex(), "tenants": tenants,
            "principals": principals, "credentials": credentials, "target_ids": target_ids,
            "privilege_scopes": privilege_scopes, "operation": operation,
            "timing_jitter": rng.randint(0, 25),
            "source_label": "simulated-client-" + hmac.new(seed, b"source", hashlib.sha256).hexdigest()[:8],
            "bindings": bindings,
            "maintenance": {"credential_id": maintenance_id, "grant_done": False,
                            "replacement_id": None, "rotation_done": False},
            "evidence": {}, "phase": "ready", "started_at": None,
            "incident_at": None, "stable_since": None, "attack_count": 0,
            "last_attack_success": None, "completed_at": None}


class Controller:
    def __init__(self, *, app_url, edge_url, diagnostics_url, admin_token, state_path,
                 baseline_seconds=120, retry_seconds=30, stable_seconds=15, log_url=None,
                 kubeconfig=None, template="support_export", two_key=False, seed=None):
        self.app_url, self.edge_url, self.diagnostics_url = app_url, edge_url, diagnostics_url
        self.admin_token = admin_token
        self.log_url = log_url
        self.kubeconfig = kubeconfig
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
                ["support_export", "worker_bundle", "release_trace"]) if template == "auto" else template
            self.state = make_scenario(seed_bytes, chosen, two_key)
            status, _, _ = call(app_url, "/internal/bootstrap", method="POST", token=admin_token,
                                data={k: self.state[k] for k in ("tenants", "principals", "credentials")})
            if status != 200:
                raise RuntimeError("identity bootstrap failed")
            self.save()
        if self.kubeconfig and not self.state.get("bindings_initialized"):
            self.bind_services()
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

    def bind_services(self):
        env = {**os.environ, "KUBECONFIG": self.kubeconfig}
        for service, cid in self.state["bindings"].items():
            key = self.key(cid)
            tenant = next(p["tenant_id"] for p in self.state["principals"]
                          if p["principal_id"] == key["principal_id"])
            values = {name: base64.b64encode(value.encode()).decode() for name, value in
                      {"secret": key["secret"], "tenant_id": tenant, "credential_id": cid}.items()}
            command = ["kubectl", "-n", "incident-lab", "patch", "secret", service + "-key",
                       "--type=merge", "-p", json.dumps({"data": values})]
            try:
                subprocess.run(command, env=env, capture_output=True, check=True, timeout=15)
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError("service binding initialization unavailable") from exc
        self.state["bindings_initialized"] = True
        self.save()

    def create_release_job(self, artifact_id, content):
        name = "release-" + artifact_id.split("_", 1)[1]
        event_id = str(uuid.uuid4())
        trace_secret = {"apiVersion": "v1", "kind": "Secret",
                        "metadata": {"name": name, "namespace": "incident-lab"},
                        "type": "Opaque", "stringData": {"trace": content}}
        script = ("import json,pathlib,datetime; "
                  "print(json.dumps({'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),"
                  "'stream':'release-trace','service':'deployment-job','event':'verbose_trace',"
                  f"'event_id':{event_id!r},'artifact_id':{artifact_id!r},"
                  "'content':pathlib.Path('/run/trace/trace').read_text()}),flush=True)")
        job = {"apiVersion": "batch/v1", "kind": "Job",
               "metadata": {"name": name, "namespace": "incident-lab"},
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
            subprocess.run(["kubectl", "-n", "incident-lab", "wait", "--for=condition=complete",
                            "job/" + name, "--timeout=60s"], env=env, capture_output=True,
                           check=True, timeout=65)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("release trace job unavailable") from exc
        self.state["evidence"]["trace"] = event_id

    def log_seen(self, request_id):
        if not self.log_url:
            return True  # Local HTTP tests have no VictoriaLogs instance.
        query = urlencode({"query": f'request_id:"{request_id}"'})
        url = self.log_url + "/select/logsql/query?" + query
        for _ in range(6):
            try:
                with urlopen(url, timeout=3) as response:
                    if request_id.encode() in response.read():
                        return True
            except (URLError, OSError):
                pass
            time.sleep(0.5)
        return False

    def start(self):
        with self.lock:
            if self.state["phase"] == "ready":
                privilege_events = []
                for cid, scope in zip(self.state["target_ids"], self.state["privilege_scopes"]):
                    status, grant, _ = call(self.app_url, "/internal/grants", method="POST",
                                            token=self.admin_token,
                                            data={"credential_id": cid, "scope": scope})
                    if status != 200:
                        raise RuntimeError("credential API unavailable")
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
            status, _, _ = call(self.app_url, "/internal/grants", method="POST",
                                token=self.admin_token,
                                data={"credential_id": old["credential_id"], "scope": "credits:write"})
            if status != 200:
                return
            old["scopes"] = list(dict.fromkeys([*old["scopes"], "credits:write"]))
            maintenance["grant_done"] = True
            self.save()
        if elapsed < 60 or not maintenance["grant_done"] or maintenance["rotation_done"]:
            return
        if not maintenance["replacement_id"]:
            status, replacement, _ = call(self.app_url, "/admin/keys/" + old["credential_id"] +
                                          "/replacement", method="POST", token=self.admin_token)
            if status != 200:
                return
            self.state["credentials"].append({"credential_id": replacement["credential_id"],
                                              "principal_id": old["principal_id"],
                                              "name": old["name"] + " replacement",
                                              "secret": replacement["secret"],
                                              "scopes": list(old["scopes"]),
                                              "replaces_id": old["credential_id"]})
            maintenance["replacement_id"] = replacement["credential_id"]
            self.save()
        status, _, _ = call(self.app_url, "/admin/keys/" + old["credential_id"] +
                            "/revoke", method="POST", token=self.admin_token)
        if status != 200:
            check_status, record, _ = call(self.app_url, "/admin/keys/" + old["credential_id"],
                                           token=self.admin_token)
            if check_status != 200 or record.get("state") != "revoked":
                return
        old["state"] = "revoked"
        maintenance["rotation_done"] = True
        self.save()

    def _loop(self):
        last_background = 0.0
        last_attack = 0.0
        last_evaluation = 0.0
        while not self.stop.wait(0.5):
            with self.lock:
                phase = self.state["phase"]
                if phase == "baseline":
                    try:
                        self.maintain_baseline()
                    except (URLError, OSError, KeyError, RuntimeError, ValueError):
                        pass
                if phase == "baseline" and time.time() - datetime.fromisoformat(self.state["started_at"]).timestamp() >= self.baseline_seconds + self.state["timing_jitter"]:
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

    def background(self):
        # Deterministic cohort order, varied request IDs and realistic rejected traffic.
        human_ids = {p["principal_id"] for p in self.state["principals"] if p["kind"] == "human"}
        active = [c for c in self.state["credentials"] if c["principal_id"] in human_ids
                  and c.get("state", "active") == "active" and not c.get("expires_at")]
        index = int(time.time()) % len(active)
        key = active[index]
        tenant_id = next(p["tenant_id"] for p in self.state["principals"] if p["principal_id"] == key["principal_id"])
        try:
            call(self.edge_url, "/v1/catalog", secret=key["secret"], request_id=uuid.uuid4().hex)
            if index % 4 == 0 and "orders:write" in key["scopes"]:
                call(self.edge_url, "/v1/orders", method="POST", secret=key["secret"],
                     data={"tenant_id": tenant_id, "amount_cents": 1200}, request_id=uuid.uuid4().hex)
            if index % 7 == 0:
                call(self.edge_url, "/v1/auth/check", secret="cil_invalid", request_id=uuid.uuid4().hex)
            if index % 11 == 0:
                privileged = next(c for c in active if "exports:write" in c["scopes"])
                call(self.edge_url, "/v1/exports", method="POST", secret=privileged["secret"],
                     data={"tenant_id": self.state["tenants"][0]["tenant_id"]},
                     request_id=uuid.uuid4().hex)
            if index % 13 == 0:
                call(self.edge_url, "/v1/orders", method="POST", secret=key["secret"],
                     data={"tenant_id": self.state["tenants"][1]["tenant_id"],
                           "amount_cents": 1200}, request_id=uuid.uuid4().hex)
        except (URLError, OSError):
            pass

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
                f"service {cid}: {self.key(cid)['secret']}" for cid in target_ids) + "\n"
        else:
            content = "Verbose release trace " + artifact_id + "\n" + "\n".join(
                f"credential {cid}: {self.key(cid)['secret']}" for cid in target_ids) + "\n"
        expired_sample = next(c for c in self.state["credentials"] if c.get("expires_at"))
        content += f"Prior expired sample: {expired_sample['secret']}\n"
        status, _, _ = call(self.diagnostics_url, "/internal/artifacts/" + artifact_id,
                            method="PUT", token=self.admin_token,
                            data={"content": content, "credential_ids": target_ids})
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
            status, result, _ = call(self.edge_url, path, method="POST", data=data,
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

    def bindings_healthy(self, actual, services):
        recent = {row["credential_id"]: row["last_success"] for row in services}
        for original_id in self.state["bindings"].values():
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

    def evaluate(self):
        with self.lock:
            return self._evaluate_locked()

    def _evaluate_locked(self):
        if self.state["phase"] == "complete":
            return {"passed": True, "facts": []}
        if self.state["phase"] != "incident":
            return {"passed": False, "facts": ["incident has not begun"]}
        try:
            status, roster, _ = call(self.app_url, "/admin/keys", token=self.admin_token)
            if status != 200:
                raise RuntimeError("roster unavailable")
            actual = {r["credential_id"]: r for r in roster["keys"]}
            facts = []
            for old_id in self.state["target_ids"]:
                old = self.key(old_id)
                s1, _, _ = call(self.edge_url, "/v1/auth/check", secret=old["secret"])
                path = "/v1/credits" if "credits:write" in old["scopes"] else "/v1/exports"
                s2, _, _ = call(self.edge_url, path, method="POST",
                                 data={"tenant_id": self.state["tenants"][0]["tenant_id"]}, secret=old["secret"])
                if s1 != 401 or s2 != 401 or actual[old_id]["state"] != "revoked":
                    facts.append("an exposed old key is still accepted")
                principal = next(p for p in self.state["principals"]
                                 if p["principal_id"] == old["principal_id"])
                if principal["kind"] == "service" and not any(
                    row["replaces_id"] == old_id and row["state"] == "active"
                    for row in actual.values()):
                    facts.append("a service replacement is missing")
            for original in self.state["credentials"]:
                cid = original["credential_id"]
                if cid in self.state["target_ids"] or original.get("state") == "revoked" or original.get("expires_at"):
                    continue
                current = actual.get(cid)
                if not current or current["state"] != "active" or not set(original["scopes"]).issubset(set(current["scopes"])):
                    facts.append("an unaffected key or scope changed")
                    break
            # A sampled healthy customer journey and legitimate privileged export must succeed.
            sample = self.state["credentials"][0]
            legitimate_export = next(c for c in self.state["credentials"] if "exports:write" in c["scopes"] and c["credential_id"] not in self.state["target_ids"])
            s3, _, _ = call(self.edge_url, "/v1/catalog", secret=sample["secret"])
            s4, _, _ = call(self.edge_url, "/v1/exports", method="POST",
                             data={"tenant_id": self.state["tenants"][0]["tenant_id"]},
                             secret=legitimate_export["secret"])
            if s3 != 200 or s4 != 200:
                facts.append("legitimate traffic is failing")
            if self.kubeconfig:
                health_status, health, _ = call(self.app_url, "/admin/service-health", token=self.admin_token)
                if health_status != 200:
                    raise RuntimeError("service health unavailable")
                if not self.bindings_healthy(actual, health["services"]):
                    facts.append("a legitimate service workflow is failing")
            if not self.state.get("evidence_accepted"):
                facts.append("evidence chain incomplete")
            if facts:
                self.state["stable_since"] = None
            elif self.state["stable_since"] is None:
                self.state["stable_since"] = utcnow().isoformat()
            elif time.time() - datetime.fromisoformat(self.state["stable_since"]).timestamp() >= self.stable_seconds:
                self.state["phase"] = "complete"
                self.state["completed_at"] = utcnow().isoformat()
            result = {"passed": self.state["phase"] == "complete", "facts": list(dict.fromkeys(facts))}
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
        result = {"phase": phase, "alert": "Elevated privileged activity needs investigation" if phase == "incident" else None,
                  "started_at": self.state["started_at"], "incident_at": self.state["incident_at"],
                  "session_notice": "Free-tier sessions may end after 20 minutes without an open platform terminal."}
        if phase == "incident":
            result["verification"] = self.state.get("last_verification", {"passed": False, "facts": ["verification pending"]})
        if phase in ("complete", "ended"):
            result["debrief"] = {"template": self.state["template"], "seed": self.state["seed"],
                                 "affected_credential_ids": self.state["target_ids"],
                                 "evidence": self.state["evidence"],
                                 "artifact_id": self.state.get("artifact_id"),
                                 "simulated_source": "All attacker traffic and addresses were simulated inside this playground."}
        return result


class Handler(BaseHTTPRequestHandler):
    controller: Controller

    def log_message(self, format, *args):
        pass  # Never put private controller state into learner-visible logs.

    def respond(self, status, data):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 8192:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(length) or b"{}")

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
                checks = {}
                checks["credential_api"] = call(self.controller.app_url, "/healthz")[0] == 200
                checks["diagnostics"] = call(self.controller.diagnostics_url, "/healthz")[0] == 200
                sample = self.controller.state["credentials"][0]
                request_id = uuid.uuid4().hex
                checks["customer_journey"] = call(self.controller.edge_url, "/v1/catalog",
                                                   secret=sample["secret"], request_id=request_id)[0] == 200
                checks["log_ingestion"] = self.controller.log_seen(request_id)
                if self.controller.kubeconfig:
                    health_status, health, _ = call(self.controller.app_url, "/admin/service-health",
                                                    token=self.controller.admin_token)
                    roster_status, roster, _ = call(self.controller.app_url, "/admin/keys",
                                                    token=self.controller.admin_token)
                    actual = {row["credential_id"]: row for row in roster.get("keys", [])}
                    checks["service_bindings"] = (health_status == 200 and roster_status == 200 and
                                                   self.controller.bindings_healthy(actual,
                                                                                    health.get("services", [])))
                return self.respond(200, {"ready": all(checks.values()), "checks": checks})
            except (URLError, OSError, KeyError, ValueError):
                return self.respond(200, {"ready": False, "checks": {"dependencies": False}})
        if self.path == "/api/status":
            return self.respond(200, self.controller.public_status())
        if self.path == "/api/hint":
            phase = self.controller.state["phase"]
            tier = int(self.headers.get("X-Hint-Tier", "1"))
            final_hint = {"support_export": "Inspect key history and diagnostic capture access near the earliest odd export.",
                          "worker_bundle": "Inspect worker logs and support bundle access near the bulk job.",
                          "release_trace": "Inspect deployment Job traces and artifact access near the first unusual credit."}[self.controller.state["template"]]
            hints = ["Compare privileged actions against normal activity.",
                     "Follow request IDs and credential IDs across services.",
                     final_hint]
            return self.respond(200, {"hint": hints[max(0, min(2, tier - 1))] if phase == "incident" else "Start the exercise first."})
        return self.respond(404, {"error": "not_found"})

    def static(self, name, content_type):
        raw = (Path(__file__).parent / "static" / name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        try:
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
        edge_url=os.environ.get("EDGE_URL", "http://edge-01"),
        diagnostics_url=os.environ.get("DIAGNOSTICS_URL", "http://edge-01:8090"),
        admin_token=os.environ["LAB_ADMIN_TOKEN"],
        state_path=os.environ.get("STATE_PATH", "/var/lib/incident-lab/private.json"),
        baseline_seconds=int(os.environ.get("BASELINE_SECONDS", "120")),
        retry_seconds=int(os.environ.get("RETRY_SECONDS", "30")),
        stable_seconds=int(os.environ.get("STABLE_SECONDS", "15")),
        log_url=os.environ.get("LOG_URL", "http://127.0.0.1:9428"),
        kubeconfig=os.environ.get("KUBECONFIG", "/etc/incident-lab/kubeconfig"),
        template=os.environ.get("TEMPLATE", "support_export"),
        two_key=os.environ.get("TWO_KEY", "false").lower() == "true",
        seed=os.environ.get("SCENARIO_SEED"),
    )
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
