"""Preview or apply a single stage of an ordered rule rollout."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit

from waf_api import call


def request(replica, path, data=None):
    prefix = replica.get("credentials", "WAF")
    status, response = call(
        "GET" if data is None else "POST", path,
        b"" if data is None else json.dumps(data).encode(),
        base_url=replica["url"], access_key=os.environ[prefix + "_ACCESS_KEY"],
        secret_key=os.environ[prefix + "_SECRET_KEY"],
    )
    if status != 200:
        raise RuntimeError(f"{replica['url']} returned HTTP {status} for {path}")
    return json.loads(response)


def versions(stage):
    states = []
    for replica in stage["replicas"]:
        if not request(replica, "/v1/readyz")["ready"]:
            raise RuntimeError(f"{stage['name']} is not ready")
        state = request(replica, "/v1/rules/versions")
        if not state["version"] or (len(stage["replicas"]) > 1 and not state["persistent"]):
            raise RuntimeError(f"{stage['name']} has no shared active rule version")
        states.append(state)
    return states


def converged(states, digest):
    return all(s["digest"] == digest and s["version"] == states[0]["version"] for s in states)


def rollout(plan, name, apply=False, rollback=False):
    old, new = plan["base_digest"], plan["target_digest"]
    if old == new or not all(re.fullmatch("[a-f0-9]{64}", value) for value in (old, new)):
        raise ValueError("supply two different SHA-256 digests")
    stages = plan["stages"]
    names = [s["name"] for s in stages]
    if name not in names or len(set(names)) != len(names):
        raise ValueError("select a unique stage name")
    seen = set()
    for stage in stages:
        if not stage["replicas"]:
            raise ValueError("each stage needs at least one replica")
        for replica in stage["replicas"]:
            url = urlsplit(replica["url"])
            if (url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("127.0.0.1", "::1", "localhost"))
                    or not url.hostname or url.username or url.password or url.query or url.fragment
                    or url.path not in ("", "/") or url.netloc in seen):
                raise ValueError("use unique direct HTTPS or loopback endpoints")
            seen.add(url.netloc)
    index = names.index(name)
    stage = stages[index]
    if rollback:
        old, new = new, old
    else:
        for previous in stages[:index]:
            if not converged(versions(previous), new):
                raise RuntimeError(f"{previous['name']} has not converged on the target")

    states = versions(stage)
    if converged(states, new):
        return {"stage": name, "status": "already active", "digest": new}
    if not converged(states, old):
        raise RuntimeError(f"{name} replicas disagree or have an unexpected base digest")
    if rollback:
        if new not in states[0]["history"]:
            raise RuntimeError("rollback snapshot is no longer available")
    elif any(s["source_digest"] != new for s in states):
        raise RuntimeError(f"{name} files differ from the planned digest")

    choice = {"base_digest": old, "base_version": states[0]["version"], "digest": new, "source": not rollback}
    previews = [request(r, "/internal/rules/preview", choice) for r in stage["replicas"]]
    if any(diff != previews[0] for diff in previews):
        raise RuntimeError("replicas produced different previews")
    result = {"stage": name, "status": "preview", "selection": choice, **previews[0]}
    if not apply:
        return result
    # A shared PostgreSQL cohort needs a single writer. Never retry a write.
    published = request(stage["replicas"][0], "/internal/rules/activate", choice)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        states = versions(stage)
        if converged(states, new) and states[0]["version"] == published["version"]:
            return {**result, "status": "verified", "version": published["version"],
                    "replicas": len(states)}
        time.sleep(0.5)
    raise RuntimeError(f"{name} was published but convergence could not be confirmed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("stage")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--rollback", action="store_true")
    args = parser.parse_args()
    try:
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        print(json.dumps(rollout(plan, args.stage, args.apply, args.rollback), indent=2))
    except (KeyError, ValueError, RuntimeError, OSError) as error:
        sys.exit(f"Rollout stopped: {error}")
