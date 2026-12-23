"""Small file-tail agent for the bounded lab workload. Never run on ops-01."""

import glob
import json
import os
import time
from datetime import datetime, timezone
from urllib.error import URLError
from urllib.request import Request, urlopen


# Environment namespaces; anything else in the cluster (the shared key service) is "shared".
ENV_NAMESPACES = ("prod", "test")


def pod_env(path):
    """A pod log path is /var/log/pods/NAMESPACE_POD_UID/CONTAINER/N.log."""
    namespace = path.split("/var/log/pods/", 1)[1].split("_", 1)[0]
    return namespace if namespace in ENV_NAMESPACES else "shared"


def parse(line, path, host, default_env="shared"):
    env = default_env
    if "/var/log/pods/" in path:
        parts = line.split(" ", 3)
        if len(parts) != 4:
            return None
        line = parts[3]
        env = pod_env(path)
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    obj.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    obj.setdefault("host", host)
    # Every event carries env, which is also a stream field. Pod events take their namespace's,
    # whatever they claim; edge lines carry their own (the gateway listener or the artifact's).
    if "/var/log/pods/" in path or obj.get("env") not in ENV_NAMESPACES:
        obj["env"] = env
    obj.setdefault("stream", "gateway-access" if "nginx" in path else "service")
    # A line's own summary is what the log browser shows before a row is expanded.
    message = obj.pop("message", None)
    obj.setdefault("_msg", message or obj.get("event", "log event"))
    return obj


def main():
    patterns = os.environ.get(
        "LOG_PATTERNS",
        "/var/log/pods/prod_*/*/*.log:/var/log/pods/test_*/*/*.log:/var/log/pods/platform_*/*/*.log").split(":")
    endpoint = os.environ.get("LOG_ENDPOINT", "http://ops-01:9428/insert/jsonline?_stream_fields=stream,host,env&_time_field=timestamp&_msg_field=_msg")
    host = os.environ.get("LOG_HOST", os.uname().nodename)
    default_env = os.environ.get("LOG_ENV", "shared")
    positions = {}
    pending = []
    while True:
        for pattern in patterns:
            for path in glob.glob(pattern):
                try:
                    stat = os.stat(path)
                    previous = positions.get(path)
                    offset = previous[1] if previous and previous[0] == stat.st_ino and stat.st_size >= previous[1] else 0
                    with open(path, encoding="utf-8", errors="replace") as file:
                        file.seek(offset)
                        while line := file.readline():
                            obj = parse(line, path, host, default_env)
                            if obj:
                                pending.append(obj)
                        positions[path] = (stat.st_ino, file.tell())
                except (OSError, UnicodeError):
                    pass
        if pending:
            payload = "\n".join(json.dumps(item) for item in pending[:500]).encode() + b"\n"
            try:
                req = Request(endpoint, data=payload, method="POST",
                              headers={"Content-Type": "application/stream+json"})
                with urlopen(req, timeout=5) as response:
                    if response.status != 204 and response.status != 200:
                        raise URLError("log ingestion failed")
                del pending[:500]
            except URLError:
                pass
        # Bound memory if the store is down for a long time; missing logs fail preflight/evaluation.
        if len(pending) > 10000:
            pending = pending[-10000:]
        time.sleep(0.5)


if __name__ == "__main__":
    main()
