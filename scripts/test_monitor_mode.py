"""Exercise oversized responses and RSC handling in monitor and block mode."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading

from local_waf import exchange, running_waf


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        big = self.path == "/big.js"
        body = b"var a=1;" * 100_000 if big else b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/javascript" if big else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *_):
        pass


def run(binary, rules, origin, mode):
    with running_waf(binary, rules, origin, mode=mode,
                     frameworks_dir=str(Path(rules, "frameworks").resolve())) as waf:
        def request(path, method="GET", headers=None, data=None):
            status, _, body = exchange(waf.proxy, method, path, {"User-Agent": "test", **(headers or {})}, data)
            return status, len(body)

        big = request("/big.js")
        forged = request("/", "POST", {"Content-Type": "text/x-component", "Next-Action": "made-up-id"},
                         b'{"status":"resolved_model"}')
        after = request("/")
        return big, forged[0], after[0]


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            monitor = run(*sys.argv[1:], origin, "monitor")
            block = run(*sys.argv[1:], origin, "block")
        finally:
            origin.shutdown()
    print("monitor", monitor, "block", block)
    assert monitor == ((200, 800000), 200, 200)
    assert block[0][0] == 502 and block[1:] == (403, 403)
