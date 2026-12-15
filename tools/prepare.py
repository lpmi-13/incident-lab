#!/usr/bin/env python3
"""Generate build-only VM credentials and manifests; never commit .build/."""

import json
import argparse
import secrets
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / ".build"


def write(name, content, mode=0o600):
    path = OUT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    path.chmod(mode)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rotate-admin-token", action="store_true",
                        help="replace the synthetic build admin token before rebuilding all images")
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    secrets_path = OUT / "credentials.json"
    if secrets_path.exists():
        credentials = json.loads(secrets_path.read_text())
    else:
        credentials = {name: secrets.token_urlsafe(32) for name in
                       ("db_password", "admin_token", "k3s_join", "k3s_admin")}
        write("credentials.json", json.dumps(credentials, indent=2))
    if args.rotate_admin_token:
        credentials["admin_token"] = secrets.token_urlsafe(32)
        write("credentials.json", json.dumps(credentials, indent=2))
    if "ci_runner" not in credentials:
        # Forgejo's offline runner registration takes a 40-character hex secret.
        credentials["ci_runner"] = secrets.token_hex(20)
        write("credentials.json", json.dumps(credentials, indent=2))
    c = credentials
    # The key service and the production business API use incident_lab; the test business API
    # has its own database, as a test environment would.
    write("roles.sql", "CREATE ROLE lab_app LOGIN PASSWORD '" + c["db_password"] + "';\n"
          "CREATE DATABASE incident_lab OWNER lab_app;\n"
          "CREATE DATABASE incident_lab_test OWNER lab_app;\n")
    write("edge.env", "LAB_ADMIN_TOKEN=" + c["admin_token"] + "\n")
    # The CI runner on edge-01 and Forgejo on ops-01 share its registration secret.
    write("ci-runner.env", "CI_RUNNER_SECRET=" + c["ci_runner"] + "\n")
    write("ops.env", "LAB_ADMIN_TOKEN=" + c["admin_token"] + "\n"
          "APP_URL=http://app-01:30080\nAUTH_URL=http://app-01:30081\nEDGE_URL=http://edge-01\n"
          "TEST_APP_URL=http://app-01:30082\nTEST_EDGE_URL=http://edge-01:8080\n"
          "DIAGNOSTICS_URL=http://edge-01:8090\n")
    server = {"token": c["k3s_join"], "node-name": "app-01", "node-ip": "172.16.0.11",
              "flannel-iface": "eth0", "tls-san": ["app-01"], "disable": ["traefik", "servicelb"],
              "disable-helm-controller": True, "kube-apiserver-arg": ["token-auth-file=/etc/rancher/k3s/tokens.csv"]}
    agent = {"server": "https://app-01:6443", "token": c["k3s_join"],
             "node-name": "app-02", "node-ip": "172.16.0.14", "flannel-iface": "eth0"}
    write("k3s-server.json", json.dumps(server, indent=2))
    write("k3s-agent.json", json.dumps(agent, indent=2))
    write("tokens.csv", f"{c['k3s_admin']},lab-admin,lab-admin,system:masters\n")
    kubeconfig = {"apiVersion": "v1", "kind": "Config",
                  "clusters": [{"name": "lab", "cluster": {"server": "https://app-01:6443",
                                                  "insecure-skip-tls-verify": True}}],
                  "users": [{"name": "lab-admin", "user": {"token": c["k3s_admin"]}}],
                  "contexts": [{"name": "lab", "context": {"cluster": "lab", "user": "lab-admin",
                                                      "namespace": "prod"}}],
                  "current-context": "lab"}
    write("kubeconfig.json", json.dumps(kubeconfig, indent=2))
    databases = {"platform": "incident_lab", "prod": "incident_lab", "test": "incident_lab_test"}
    api_secrets = [{"apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": "api-config", "namespace": namespace}, "type": "Opaque",
                    "stringData": {"DATABASE_URL": "postgresql://lab_app:" + c["db_password"] +
                                   "@postgres:5432/" + database,
                                   "LAB_ADMIN_TOKEN": c["admin_token"]}}
                   for namespace, database in databases.items()]
    write("api-secret.json", json.dumps({"apiVersion": "v1", "kind": "List", "items": api_secrets}, indent=2))
    bindings_dir = OUT / "bindings"
    if bindings_dir.is_dir():
        for stale in bindings_dir.glob("*.json"):
            stale.unlink()  # Single-environment bindings from an older build.
    clients = []
    for env, service in [(env, service) for env in ("prod", "test")
                         for service in ("checkout", "invoice", "catalog", "export")]:
        # No key until the controller installs the first scenario: a client with no key sends
        # nothing, so no placeholder ever reaches the gateway or the logs.
        binding = {"apiVersion": "v1", "kind": "Secret",
                   "metadata": {"name": service + "-key", "namespace": env}, "type": "Opaque"}
        write("bindings/" + env + "-" + service + ".json", json.dumps(binding, indent=2))
        clients.append({"apiVersion": "apps/v1", "kind": "Deployment",
                        "metadata": {"name": service, "namespace": env},
                        "spec": {"replicas": 1, "selector": {"matchLabels": {"app": service}},
                                 "template": {"metadata": {"labels": {"app": service}},
                                              "spec": {"securityContext": {"runAsNonRoot": True,
                                                                            "runAsUser": 10001},
                                                       "containers": [{"name": service,
                                                                       "image": "registry.incident.internal/api:1.0.0",
                                                                       "imagePullPolicy": "Never",
                                                                       "command": ["python", "-m", "lab.client"],
                                                                       "env": [{"name": "SERVICE_NAME", "value": service},
                                                               {"name": "API_URL", "value": "http://api-gateway"}],
                                                                       "volumeMounts": [{"name": "binding", "mountPath": "/run/binding", "readOnly": True}],
                                                                       "resources": {"requests": {"cpu": "10m", "memory": "32Mi"},
                                                                                     "limits": {"memory": "96Mi"}}}],
                                                       "volumes": [{"name": "binding", "secret": {"secretName": service + "-key"}}]}}}})
    write("client-deployments.json", json.dumps({"apiVersion": "v1", "kind": "List", "items": clients}, indent=2))
    print("Prepared private build inputs in .build/ (not committed)")


if __name__ == "__main__":
    main()
