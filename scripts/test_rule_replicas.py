"""Check publication across replicas using a fresh disposable PostgreSQL database."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import sys
import tempfile
import threading
import time

from local_waf import exchange, running_waf

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docs/api/examples"))
from rollout_rules import rollout

VERSIONS = "/v1/rules/versions"
PREVIEW = "/internal/rules/preview"
ACTIVATE = "/internal/rules/activate"


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def write_rules(directory, marker):
    directory.mkdir(exist_ok=True)
    path = directory / "request.yaml"
    temp = path.with_suffix(".tmp")
    temp.write_text(f"""version: 1
kind: request
patterns:
  - name: rule-{marker}
    category: acceptance
    targets: [path]
    pattern: '^/{marker}$'
""")
    temp.replace(path)


def wait_for_version(waf, version):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        state = waf.get("/v1/rules/status")
        if state["persistent_version"] >= version:
            assert state["persistent_version"] == version, state
            return state
        time.sleep(0.1)
    raise TimeoutError(f"Expected version {version}, last status {state}")


def check_rules(waf, active, inactive):
    headers = {"User-Agent": "replica-test"}
    assert exchange(waf.proxy, "GET", "/" + active, headers)[0] == 403
    assert exchange(waf.proxy, "GET", "/" + inactive, headers)[0] == 200


def selection(state, digest, source=False):
    return {"base_digest": state["digest"], "base_version": state["version"],
            "digest": digest, "source": source}


def check_local(binary, root, origin):
    path = root / "local"
    write_rules(path, "original")
    with running_waf(binary, path, origin, mode="block") as waf:
        assert exchange(waf.admin, "POST", ACTIVATE, body=b"{}")[0] == 401
        write_rules(path, "new")
        state = waf.get(VERSIONS)
        change = selection(state, state["source_digest"], source=True)
        diff = waf.signed("POST", PREVIEW, change)
        assert {(c["name"], c["change"]) for c in diff["changes"]} == {
            ("rule-original", "removed"), ("rule-new", "added")}
        check_rules(waf, "original", "new")
        write_rules(path, "changed")
        waf.signed("POST", ACTIVATE, change, expected=409)
        write_rules(path, "new")
        assert waf.signed("POST", ACTIVATE, change)["version"] == 2
        check_rules(waf, "new", "original")
        current = waf.get(VERSIONS)
        assert current["history"] == [state["digest"]]
        rollback = selection(current, state["digest"])
        assert waf.signed("POST", ACTIVATE, rollback)["version"] == 3
        check_rules(waf, "original", "new")
        waf.signed("POST", ACTIVATE, change, expected=409)


def check_stages(binary, root, origin, postgres):
    canary = root / "canary"
    fleet = root / "fleet"
    for path in (canary, fleet):
        write_rules(path, "next")
    with (running_waf(binary, canary, origin, mode="monitor") as trial,
          running_waf(binary, fleet, origin, mode="block", postgres=postgres) as a,
          running_waf(binary, fleet, origin, mode="block", postgres=postgres) as b):
        def replica(waf, prefix):
            os.environ[prefix + "_ACCESS_KEY"] = waf.key
            os.environ[prefix + "_SECRET_KEY"] = waf.secret
            return {"url": f"http://127.0.0.1:{waf.admin}", "credentials": prefix}
        for path in (canary, fleet):
            write_rules(path, "candidate")
        state = trial.get(VERSIONS)
        plan = {"base_digest": state["digest"], "target_digest": state["source_digest"],
                "stages": [{"name": "trial", "replicas": [replica(trial, "TRIAL")]},
                           {"name": "fleet", "replicas": [replica(a, "FIRST"), replica(b, "SECOND")]}]}
        try:
            rollout(plan, "fleet", apply=True)
        except RuntimeError as err:
            assert "trial has not converged" in str(err)
        else:
            raise AssertionError("out-of-order publication succeeded")
        assert rollout(plan, "trial")["status"] == "preview"
        assert trial.get(VERSIONS)["digest"] == state["digest"]
        assert rollout(plan, "trial", apply=True)["status"] == "verified"
        assert exchange(trial.proxy, "GET", "/candidate", {"User-Agent": "test"})[0] == 200
        event = trial.get("/v1/events")[0]
        assert event["action"] == "monitored" and event["rule"] == "rule-candidate"
        check_rules(a, "next", "candidate")
        assert rollout(plan, "fleet", apply=True)["replicas"] == 2
        for waf in (a, b):
            check_rules(waf, "candidate", "next")
        assert rollout(plan, "fleet", apply=True, rollback=True)["status"] == "verified"
        for waf in (a, b):
            check_rules(waf, "next", "candidate")


def check(binary, root, origin):
    check_local(binary, root, origin)
    postgres = {"url": os.environ["WAF_TEST_POSTGRES_URL"]}
    publisher, stale = root / "publisher", root / "stale"
    write_rules(publisher, "current")
    write_rules(stale, "previous")
    with running_waf(binary, publisher, origin, mode="block", reload_seconds=1, postgres=postgres) as first:
        initial = wait_for_version(first, 1)
        assert not initial["source_changed"]
        with running_waf(binary, stale, origin, mode="block", postgres=postgres) as second:
            follower = wait_for_version(second, 1)
            assert follower["source_changed"] and follower["digest"] == initial["digest"]
            for waf in (first, second):
                check_rules(waf, "current", "previous")
            write_rules(publisher, "next")
            for waf in (first, second):
                wait_for_version(waf, 2)
                check_rules(waf, "next", "current")
        with running_waf(binary, stale, origin, mode="block", reload_seconds=1, postgres=postgres) as restarted:
            wait_for_version(restarted, 2)
            check_rules(restarted, "next", "previous")
            state = restarted.get(VERSIONS)
            assert state["persistent"] and state["history"] == [initial["digest"]]
            rollback = selection(state, initial["digest"])
            assert restarted.signed("POST", PREVIEW, rollback)["changes"]
            assert restarted.signed("POST", ACTIVATE, rollback)["version"] == 3
            first.signed("POST", ACTIVATE, rollback, expected=409)
            audit = restarted.get("/v1/audit")
            assert audit["source"] == "postgres" and not audit["write_errors"]
            assert [(row["path"], row["status"]) for row in audit["entries"][:2]] == [
                (ACTIVATE, 409), (ACTIVATE, 200)]
            assert audit["entries"][0]["actor"] != audit["entries"][1]["actor"]
            for waf in (first, restarted):
                wait_for_version(waf, 3)
                check_rules(waf, "current", "next")
            state = first.get(VERSIONS)
            publish = selection(state, state["source_digest"], source=True)
            assert first.signed("POST", ACTIVATE, publish)["version"] == 4
            for waf in (first, restarted):
                wait_for_version(waf, 4)
                check_rules(waf, "next", "current")
    check_stages(binary, root, origin, postgres)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            check(sys.argv[1], Path(tmp), origin)
        finally:
            origin.shutdown()
    print("Local and shared previews, publication, stale restarts and rollback passed")
