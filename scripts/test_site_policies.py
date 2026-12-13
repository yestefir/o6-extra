"""Verify distinct policies on one listener, including draft and restore."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
import threading

from local_waf import exchange, running_waf


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"AWS_SECRET_ACCESS_KEY=example-secret-value" if self.path == "/sample" else b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def check(waf):
    def status(host, path, **headers):
        return exchange(waf.proxy, "GET", path, {"Host": host, "User-Agent": "site-test", **headers})[0]

    published = waf.get("/v1/config")["published"]
    base = published["sites"][0]
    private = {**base, "name": "private", "hosts": ["private.test"],
               "paths": {"no_inspect": [], "shielded": ["^/private$"]}}
    sites = [base, private]
    draft = waf.signed("PUT", "/internal/config/draft", {"sites": sites})
    assert draft["draft"]["sites"][1]["paths"] == private["paths"]
    assert status("private.test", "/sample") == 200
    result = waf.signed("POST", "/internal/config/publish", {"base_revision": published["revision"]})
    first = result["published"]["revision"]
    assert status("private.test", "/sample") == 500
    assert status("other.test", "/sample") == 200
    cross_site = {"Sec-Fetch-Site": "cross-site"}
    assert status("private.test", "/private", **cross_site) == 403
    assert status("other.test", "/private", **cross_site) == 200
    assert status("other.test", "/shared", **cross_site) == 403
    assert status("private.test", "/shared", **cross_site) == 200
    private["paths"] = {}
    waf.signed("PUT", "/internal/config/draft", {"sites": sites})
    waf.signed("POST", "/internal/config/publish", {"base_revision": first})
    assert status("private.test", "/sample") == 200
    assert status("private.test", "/shared", **cross_site) == 403
    waf.signed("POST", "/internal/config/rollback", {"revision": first})
    assert status("private.test", "/sample") == 500
    assert status("other.test", "/sample") == 200


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            with running_waf(*sys.argv[1:], origin, mode="block",
                             paths={"no_inspect": ["^/sample$"], "shielded": ["^/shared$"]}) as waf:
                check(waf)
        finally:
            origin.shutdown()
    print("Site policies remain isolated through draft, publication and restore")
