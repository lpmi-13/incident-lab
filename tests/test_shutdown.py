import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("module,env", [
    ("lab.client", {"SERVICE_NAME": "catalog", "API_URL": "http://127.0.0.1:9"}),
    ("lab.business", {"DATABASE_URL": "postgresql://invalid@127.0.0.1:9/none",
                      "LAB_ADMIN_TOKEN": "test-admin-token", "PORT": "0"}),
    ("lab.auth", {"DATABASE_URL": "postgresql://invalid@127.0.0.1:9/none",
                  "LAB_ADMIN_TOKEN": "test-admin-token", "PORT": "0"}),
])
def test_pod_processes_exit_cleanly_on_sigterm(module, env):
    # A process killed by an unhandled SIGTERM reports -15; the handler turns it into exit 0,
    # which is also what lets a container's PID 1 stop without waiting for SIGKILL.
    process = subprocess.Popen([sys.executable, "-m", module], cwd=ROOT,
                               env={**os.environ, "PYTHONPATH": str(ROOT), **env},
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        time.sleep(1.0)
        assert process.poll() is None, process.stderr.read().decode()
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=5) == 0
    finally:
        if process.poll() is None:
            process.kill()
