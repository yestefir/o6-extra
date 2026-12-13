"""Check publication across replicas using a fresh disposable PostgreSQL database."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import sys
import tempfile
import threading
import time

from local_waf import exchange, running_waf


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


def check(binary, root, origin):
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


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            check(sys.argv[1], Path(tmp), origin)
        finally:
            origin.shutdown()
    print("Restarting an older replica preserved the shared rules")
