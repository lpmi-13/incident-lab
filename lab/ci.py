"""The lab's CI: a Forgejo repository whose scheduled workflows call the API with repository secrets.

Forgejo runs on ops-01 and trusts its reverse-proxy sign-in header only from loopback. The
controller, also on ops-01, uses that header to act as the site admin or as a named colleague,
so no API token exists anywhere. Browsers reach Forgejo through the Room's nginx at /ci/, which
always signs them in as the on-call engineer. The runner is on edge-01, in host mode, and calls
the gateway there.
"""

import base64
import json
import os
import re
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen


ORG = "platform"
NAME = "billing-jobs"
REPO = ORG + "/" + NAME
ADMIN = "lab-admin"
ONCALL = ("oncall", "Platform on-call")
WORKFLOW_TITLE = {"prod": "Billing reconcile (prod)", "test": "Billing reconcile (test)"}
WORKFLOW_FILE = {env: "reconcile-" + env + ".yml" for env in ("prod", "test")}
SECRET_NAME = {"prod": "PROD_API_KEY", "test": "TEST_API_KEY"}
# The runner shares edge-01 with the gateway: port 80 is production and 8080 is test.
GATEWAY = {"prod": "http://127.0.0.1", "test": "http://127.0.0.1:8080"}
# The step that prints the key; the debrief names it.
DEBUG_STEP = "Check credentials"
# A run's log says this when the gateway turned its key away. Other failures are not the key's.
REJECTED = re.compile(r"The API rejected the key \(HTTP (401|403)\)")


def workflow(env):
    """One environment's reconcile job. Its debug step prints the key base64-encoded, which
    the runner's masking of the plain value does not catch."""
    return f"""name: {WORKFLOW_TITLE[env]}
on:
  schedule:
    - cron: '* * * * *'
  workflow_dispatch:
    inputs:
      debug:
        description: Print credential diagnostics ('true' or 'false')
        default: 'false'
jobs:
  reconcile:
    runs-on: edge
    env:
      API_URL: {GATEWAY[env]}
      API_KEY: ${{{{ secrets.{SECRET_NAME[env]} }}}}
    steps:
      - name: {DEBUG_STEP}
        if: ${{{{ inputs.debug == 'true' }}}}
        run: |
          echo "API key fingerprint: $(printf '%s' "$API_KEY" | base64 -w0)"
      - name: Reconcile prices
        run: |
          code=$(curl -sS -o /dev/null -w '%{{http_code}}' -H "Authorization: Bearer $API_KEY" "$API_URL/v1/catalog" || true)
          case "$code" in
            200) echo "Reconciled against the price list (HTTP 200)." ;;
            401|403) echo "The API rejected the key (HTTP $code)."; exit 1 ;;
            *) echo "The API call failed (HTTP $code)."; exit 1 ;;
          esac
"""


README = f"""# Billing jobs

Scheduled billing reconciliation. Each job runs every minute on the `edge` runner and calls the
platform API through the gateway with its environment's key:

| Workflow | Secret |
| --- | --- |
| `.forgejo/workflows/{WORKFLOW_FILE['prod']}` | `{SECRET_NAME['prod']}` |
| `.forgejo/workflows/{WORKFLOW_FILE['test']}` | `{SECRET_NAME['test']}` |

Secrets are in Settings, under Actions. A job reads its secret when it starts, so a changed secret
takes effect from the next run.
"""


def username(display_name):
    """A colleague's Forgejo login: "Quinn Okafor" becomes "quinn.okafor"."""
    return re.sub(r"[^a-z0-9.]+", "", display_name.lower().replace(" ", "."))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Forgejo:
    def __init__(self, url, timeout=10):
        self.url = url.rstrip("/")
        self.timeout = timeout

    def call(self, method, path, data=None, *, user=ADMIN, ok=(200, 201, 204)):
        """An API call as `user`, or anonymously when user is None. Returns (status, body)."""
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if user:
            headers["X-WEBAUTH-USER"] = user
        body = json.dumps(data).encode() if data is not None else None
        request = Request(self.url + path, data=body, method=method, headers=headers)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                status, raw = response.status, response.read()
        except HTTPError as exc:
            status, raw = exc.code, exc.read()
        if ok and status not in ok:
            # Never include the request body: secrets travel in it.
            raise RuntimeError(f"CI {method} {path.split('?')[0]} returned {status}")
        try:
            return status, json.loads(raw) if raw else {}
        except ValueError:
            return status, raw.decode(errors="replace")

    def healthy(self):
        try:
            return self.call("GET", "/api/healthz", user=None)[0] == 200
        except (OSError, RuntimeError):
            return False

    def ensure_user(self, login, full_name):
        status, _ = self.call("GET", "/api/v1/users/" + quote(login), ok=None)
        if status == 404:
            self.call("POST", "/api/v1/admin/users", {
                "username": login, "full_name": full_name, "email": login + "@ci.invalid",
                # Nobody signs in with a password: browsers arrive through the proxy header.
                "password": base64.urlsafe_b64encode(os.urandom(24)).decode(),
                "must_change_password": False, "visibility": "public"})

    def reset(self, keys, colleagues=()):
        """Recreate the repository from nothing: its secrets, workflows and an empty run history.

        keys maps each environment to the raw key its workflow should use.
        """
        self.ensure_user(*ONCALL)
        for display_name in colleagues:
            self.ensure_user(username(display_name), display_name)
        status, _ = self.call("GET", "/api/v1/orgs/" + ORG, ok=None)
        if status == 404:
            self.call("POST", "/api/v1/orgs", {"username": ORG, "full_name": "Platform",
                                               "visibility": "public"})
        # Deleting the repository is the only way to remove its runs and their logs.
        self.call("DELETE", "/api/v1/repos/" + REPO, ok=(204, 404))
        self.call("POST", f"/api/v1/orgs/{ORG}/repos", {
            "name": NAME, "description": "Scheduled billing jobs", "private": False,
            "auto_init": False, "default_branch": "main"})
        files = [{"operation": "create", "path": "README.md",
                  "content": base64.b64encode(README.encode()).decode()}]
        files += [{"operation": "create", "path": ".forgejo/workflows/" + WORKFLOW_FILE[env],
                   "content": base64.b64encode(workflow(env).encode()).decode()} for env in keys]
        self.call("POST", f"/api/v1/repos/{REPO}/contents", {
            "branch": "main", "new_branch": "main", "message": "Add the billing reconcile jobs",
            "files": files})
        for login in [ONCALL[0], *(username(name) for name in colleagues)]:
            permission = "admin" if login == ONCALL[0] else "write"
            self.call("PUT", f"/api/v1/repos/{REPO}/collaborators/{quote(login)}",
                      {"permission": permission})
        for env, key in keys.items():
            self.set_secret(env, key)

    def set_secret(self, env, key):
        self.call("PUT", f"/api/v1/repos/{REPO}/actions/secrets/{SECRET_NAME[env]}", {"data": key})

    def dispatch(self, env, as_user, debug=False):
        self.call("POST", f"/api/v1/repos/{REPO}/actions/workflows/{WORKFLOW_FILE[env]}/dispatches",
                  {"ref": "main", "inputs": {"debug": "true" if debug else "false"}}, user=as_user)

    def runs(self, env=None, limit=50):
        """Recent runs, newest first: number, status, trigger, and start and stop times."""
        _, result = self.call("GET", f"/api/v1/repos/{REPO}/actions/runs?" + urlencode({"limit": limit}))
        runs = []
        for run in result.get("workflow_runs") or []:
            run_env = next((e for e, name in WORKFLOW_FILE.items() if run.get("workflow_id") == name), None)
            if env and run_env != env:
                continue
            runs.append({"id": run["id"], "number": run["index_in_repo"], "env": run_env,
                         "status": run["status"], "event": run.get("trigger_event") or run.get("event"),
                         "by": (run.get("trigger_user") or {}).get("login"),
                         "started": run.get("started"), "stopped": run.get("stopped")})
        return runs

    def log(self, number, attempt=None, anonymous=False):
        """A run's job log as the run page offers it for download. Its latest attempt by default."""
        user = None if anonymous else ADMIN
        if attempt is None:
            attempt = self.latest_attempt(number)
        path = f"/{REPO}/actions/runs/{number}/jobs/0/attempt/{attempt}/logs"
        headers = {"X-WEBAUTH-USER": user} if user else {}
        try:
            with urlopen(Request(self.url + path, headers=headers), timeout=self.timeout) as response:
                return path, response.read().decode(errors="replace")
        except HTTPError as exc:
            raise RuntimeError(f"CI run log returned {exc.code}") from exc

    def latest_attempt(self, number):
        """The run page redirects to its job's latest attempt."""
        try:
            build_opener(NoRedirect).open(Request(f"{self.url}/{REPO}/actions/runs/{number}/jobs/0",
                                headers={"X-WEBAUTH-USER": ADMIN}), timeout=self.timeout)
        except HTTPError as exc:
            match = re.search(r"/attempt/(\d+)$", exc.headers.get("Location", ""))
            if exc.code in (301, 302, 303, 307, 308) and match:
                return int(match.group(1))
        return 1
