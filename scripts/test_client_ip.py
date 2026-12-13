"""Compare signed IP diagnostics with the actual proxy and its event history."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
import threading

from local_waf import exchange, running_waf

ENDPOINT = "/internal/client-ip/resolve"


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append((self.headers.get("X-Real-IP"), self.headers.get("X-Forwarded-For")))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def check(waf, origin):
    assert exchange(waf.admin, "POST", ENDPOINT, body=b"{}")[0] == 401
    chain = "203.0.113.19, 192.0.2.1"
    for peer, trusted, expected in [
        ("198.51.100.5", False, ("198.51.100.5", "peer", 0)),
        ("192.0.2.1", True, ("203.0.113.25", "cf-connecting-ip", 0)),
        ("127.0.0.1", True, ("203.0.113.19", "x-forwarded-for", 1)),
    ]:
        result = waf.signed("POST", ENDPOINT, {
            "peer": peer, "forwarded_for": chain, "cf_connecting_ip": "203.0.113.25",
        })
        assert result["trusted_peer"] == trusted
        resolution = result["resolution"]
        assert (resolution["ip"], resolution["source"], resolution["skipped_hops"]) == expected

    headers = {"User-Agent": "proxy-test", "CF-Connecting-IP": "203.0.113.25",
               "X-Forwarded-For": chain, "X-Forwarded-Proto": "https"}
    assert exchange(waf.proxy, "GET", "/", headers)[0] == 200
    assert origin.seen == [("203.0.113.19", "203.0.113.19, 127.0.0.1")], origin.seen
    path = "/search?q=1%20UNION%20SELECT%20password%20FROM%20users"
    status, fields, _ = exchange(waf.proxy, "GET", path, headers)
    assert status == 403
    events = waf.get("/v1/events?ray=" + fields["X-WAF-Ray"])
    assert len(events) == 1 and events[0]["ip"] == "203.0.113.19"
    for invalid in ["", "not-an-ip", "192.0.2.1", ", ".join(["192.0.2.1"] * 33)]:
        result = waf.signed("POST", ENDPOINT, {"peer": "127.0.0.1", "forwarded_for": invalid,
                                               "cf_connecting_ip": "203.0.113.25"})
        assert result["resolution"] is None
        headers["X-Forwarded-For"] = invalid
        assert exchange(waf.proxy, "GET", "/", headers)[0] == 400
    assert len(origin.seen) == 1


def main(binary, rules):
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        origin.seen = []
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            with running_waf(binary, rules, origin, mode="block", trusted_proxies=["127.0.0.1/32"],
                             cloudflare_proxies=["192.0.2.1/32"]) as waf:
                check(waf, origin)
        finally:
            origin.shutdown()
    print("IP diagnostics agree with proxy headers and event history")


if __name__ == "__main__":
    main(*sys.argv[1:])
