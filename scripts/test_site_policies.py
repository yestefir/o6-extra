"""Verify distinct policies on one listener, including draft and restore."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
import threading

from local_waf import exchange, running_waf


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"AWS_SECRET_ACCESS_KEY=example-secret-value" if self.path in ("/sample", "/stream") else b"ok"
        self.send_response(200)
        if self.path == "/stream":
            body = b"data: " + body + b"\n\n"
        self.send_header("Content-Type", "text/event-stream" if self.path == "/stream" else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def check(waf):
    def status(host, path, **headers):
        return exchange(waf.proxy, "GET", path, {
            "Host": host, "User-Agent": "site-test", "X-Forwarded-For": "198.51.100.11", **headers,
        })[0]

    published = waf.get("/v1/config")["published"]
    base = published["sites"][0]
    private = {**base, "name": "private", "hosts": ["private.test"],
               "paths": {"no_inspect": [], "shielded": ["^/private$"]}}
    custom = {**base, "name": "custom", "hosts": ["custom.test"], "paths": {"no_inspect": []},
              "rules": {"sql_injection": False, "data_leak": False}}
    restricted = {**base, "name": "restricted", "hosts": ["restricted.test"],
                  "ip_filter": {"block": ["::ffff:198.51.100.11"]}}
    partner = {**base, "name": "partner", "hosts": ["partner.test"],
               "ip_filter": {"allow": ["198.51.100.11"], "block": ["198.51.100.0/24"]}}
    custom["ip_filter"] = {"block": [], "block_empty_user_agent": False}
    sites = [base, private, custom, restricted, partner]
    draft = waf.signed("PUT", "/internal/config/draft", {"sites": sites})
    assert draft["draft"]["sites"][1]["paths"] == private["paths"]
    assert status("private.test", "/sample") == 200
    assert status("restricted.test", "/") == 200
    result = waf.signed("POST", "/internal/config/publish", {"base_revision": published["revision"]})
    first = result["published"]["revision"]
    assert status("restricted.test", "/") == 403
    assert status("partner.test", "/") == 200
    assert status("private.test", "/", **{"User-Agent": ""}) == 403
    assert status("custom.test", "/", **{"User-Agent": ""}) == 200
    forwarded = {"X-Forwarded-For": "192.0.2.8"}
    assert status("other.test", "/", **forwarded) == 403
    assert status("custom.test", "/", **forwarded) == 200
    assert status("private.test", "/sample") == 500
    assert status("other.test", "/sample") == 200
    assert status("custom.test", "/sample") == 200
    query = "/search?q=1%20UNION%20SELECT%20password%20FROM%20users"
    endpoint = "/internal/rules/simulate"
    sample = {"site": "private", "method": "GET", "target": query}
    before = waf.get("/v1/events")
    result = waf.signed("POST", endpoint, sample)
    assert result["current"]["category"] == "sql_injection"
    assert result["candidate"] == result["current"]
    exclusion = {"path": "^/search$", "methods": ["GET"], "rules": [result["current"]["rule"]]}
    result = waf.signed("POST", endpoint, {**sample, "extra_exclusions": [exclusion]})
    assert result["current"] and result["candidate"] != result["current"]
    assert waf.signed("POST", endpoint, {**sample, "site": "custom"})["current"] is None
    for invalid in ({"site": "missing"}, {"target": "https://example.test/"},
                    {"headers": {"Cookie": "sample"}}):
        waf.signed("POST", endpoint, {**sample, **invalid}, expected=400)
    assert waf.get("/v1/events") == before
    assert status("custom.test", query) == 200
    assert status("private.test", query) == 403
    assert status("custom.test", "/stream") == 200
    counts = waf.get("/v1/rules/status")["site_rules"]
    for field in ("enabled_request_rules", "enabled_response_rules"):
        assert counts["custom"][field] < counts["private"][field]
    cross_site = {"Sec-Fetch-Site": "cross-site"}
    assert status("private.test", "/private", **cross_site) == 403
    assert status("other.test", "/private", **cross_site) == 200
    assert status("other.test", "/shared", **cross_site) == 403
    assert status("private.test", "/shared", **cross_site) == 200
    private["paths"] = {}
    custom["rules"] = {}
    del restricted["ip_filter"]
    del custom["ip_filter"]
    waf.signed("PUT", "/internal/config/draft", {"sites": sites})
    waf.signed("POST", "/internal/config/publish", {"base_revision": first})
    assert status("restricted.test", "/") == 200
    assert status("custom.test", "/", **forwarded) == 403
    assert status("private.test", "/sample") == 200
    assert status("private.test", "/shared", **cross_site) == 403
    assert status("custom.test", query) == 403
    waf.signed("POST", "/internal/config/rollback", {"revision": first})
    assert status("restricted.test", "/") == 403
    assert status("custom.test", "/", **forwarded) == 200
    assert status("custom.test", query) == 200
    assert status("private.test", "/sample") == 500
    assert status("other.test", "/sample") == 200


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            with running_waf(*sys.argv[1:], origin, mode="block",
                             trusted_proxies=["127.0.0.1"],
                             ip_filter={"block": ["192.0.2.0/24"], "block_empty_user_agent": True},
                             paths={"no_inspect": ["^/sample$"], "shielded": ["^/shared$"]}) as waf:
                check(waf)
        finally:
            origin.shutdown()
    print("Site policies remain isolated through draft, publication and restore")
