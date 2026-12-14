"""Exercise oversized assets, partial responses and RSC in both policy modes."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading

from local_waf import exchange, running_waf

ASSETS = {
    "/big.js": ("text/javascript", b"var a=1;" * 100_000),
    "/image.png": ("image/png", bytes(range(256)) * 3200),
    "/partial": ("application/octet-stream", bytes(range(16))),
}


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        kind, body = ASSETS.get(self.path, ("text/html", b"ok"))
        partial = self.path == "/partial" and self.headers.get("Range") == "bytes=0-15"
        self.send_response(206 if partial else 200)
        if partial:
            self.send_header("Content-Range", "bytes 0-15/256")
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (ConnectionResetError, BrokenPipeError):
            # Block mode can stop reading as soon as it receives the length.
            pass

    do_POST = do_GET

    def log_message(self, *_):
        pass


def run(binary, rules, origin, mode):
    with running_waf(binary, rules, origin, mode=mode,
                     frameworks_dir=str(Path(rules, "frameworks").resolve())) as waf:
        def request(path, method="GET", headers=None, data=None):
            status, _, body = exchange(waf.proxy, method, path, {"User-Agent": "test", **(headers or {})}, data)
            return status, len(body)

        assets = {}
        for path, (kind, content) in ASSETS.items():
            headers = {"User-Agent": "test"}
            partial = path == "/partial"
            if partial:
                headers["Range"] = "bytes=0-15"
            status, fields, body = exchange(waf.proxy, "GET", path, headers)
            assets[path] = status
            if mode == "monitor":
                assert status == (206 if partial else 200), (path, status)
                assert fields.get_content_type() == kind and body == content
                if partial:
                    assert fields["Content-Range"] == "bytes 0-15/256"
            else:
                assert status == 502 and body != content, (path, status)
        events = waf.get("/v1/events?limit=100")
        for path in ASSETS:
            rule = "partial-response-uninspectable" if path == "/partial" else "response-inspection-limit"
            action = "monitored" if mode == "monitor" else "blocked"
            assert any(e["path"] == path and e["rule"] == rule and e["action"] == action for e in events), path
        forged = request("/", "POST", {"Content-Type": "text/x-component", "Next-Action": "made-up-id"},
                         b'{"status":"resolved_model"}')
        after = request("/")
        return assets, forged[0], after[0]


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            monitor = run(*sys.argv[1:], origin, "monitor")
            block = run(*sys.argv[1:], origin, "block")
        finally:
            origin.shutdown()
    print("monitor", monitor, "block", block)
    assert monitor[1:] == (200, 200)
    assert block[1:] == (403, 403)
