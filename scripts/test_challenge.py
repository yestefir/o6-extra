"""Exercise browser and data requests through a local WAF and a stub origin."""
import hashlib
import json
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from local_waf import exchange, running_waf


ROUTES = {
    "/": ("text/html", b"<p>home</p>"),
    "/workspace?_rsc=sample": ("text/x-component", b'0:["workspace"]'),
    "/workspace?view=list&_rsc=sample": ("text/x-component", b'0:["list"]'),
    "/_payload.json": ("application/json", b'["nuxt"]'),
    "/api/items": ("application/json", b'{"items":[]}'),
    "/files/raw": ("application/octet-stream", bytes(range(256))),
}


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append(self.path)
        kind, payload = ROUTES.get(self.path, ("text/plain", b"unexpected"))
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


def solve(page, bits):
    token = re.search(r'var TOKEN = "([^"]+)"', page)[1]
    target = re.search(r'var TARGET = "([^"]+)"', page)[1]
    assert f"var DIFFICULTY = {bits};" in page
    nonce = next(str(i) for i in range(4096)
                 if hashlib.sha256(f"{token}:{i}".encode()).digest()[0] < (256 >> bits))
    return json.dumps({"token": token, "target_id": target, "nonce": nonce})


def check_profiles(waf):
    def publish(sites):
        draft = waf.signed("PUT", "/internal/config/draft", {"sites": sites})
        return waf.signed("POST", "/internal/config/publish", {
            "base_revision": draft["draft"]["base_revision"],
        })["published"]["revision"]

    base = waf.get("/v1/config")["published"]["sites"][0]
    profile = {"difficulty": 6, "ttl_seconds": 120, "mode": "pow"}
    shop = {**base, "name": "shop", "hosts": ["shop.test"], "challenge_profile": profile}
    revision = publish([base, shop])
    assert waf.get("/v1/challenge/sites")["sites"]["shop"]["profile"] == profile
    headers = {"Host": "shop.test", "User-Agent": "profile-test", "Accept": "text/html"}
    status, _, body = exchange(waf.proxy, "GET", "/", headers)
    assert status == 503
    proof = solve(body.decode(), 6)
    status, fields, _ = exchange(waf.proxy, "POST", "/__waf/challenge",
                                 {**headers, "Content-Type": "application/json"}, proof)
    assert status == 200 and "Max-Age=120" in fields["Set-Cookie"]
    headers["Cookie"] = fields["Set-Cookie"].split(";")[0]
    assert exchange(waf.proxy, "GET", "/", headers)[0] == 200
    status, _, body = exchange(waf.proxy, "GET", "/", {**headers, "Host": "other.test"})
    assert status == 503 and b"var DIFFICULTY = 4;" in body
    profile.update(mode="interactive", difficulty=7)
    publish([base, shop])
    status, _, body = exchange(waf.proxy, "GET", "/", headers)
    assert status == 503 and b'var MODE = "interactive";' in body and b"var DIFFICULTY = 7;" in body
    waf.signed("POST", "/internal/config/rollback", {"revision": revision})
    assert exchange(waf.proxy, "GET", "/", headers)[0] == 200
    shop["challenge_profile"] = {"ttl_seconds": 1}
    publish([base, shop])
    time.sleep(1.1)
    assert exchange(waf.proxy, "GET", "/", headers)[0] == 503


def check(port, origin):
    def request(path, headers, data=None):
        return exchange(port, "GET" if data is None else "POST", path,
                        {"User-Agent": "challenge-integration-test", **headers}, data)

    cases = {
        "/workspace?_rsc=sample": {"RSC": "1", "Accept": "text/x-component"},
        "/workspace?view=list&_rsc=sample": {"Accept": "text/html"},
        "/_payload.json": {"Accept": "*/*", "Sec-Fetch-Dest": "empty"},
        "/api/items": {"Accept": "application/json"},
        "/files/raw": {"Accept": "*/*", "Sec-Fetch-Mode": "cors"},
    }
    for path, headers in cases.items():
        status, fields, body = request(path, headers)
        assert status == 403 and fields.get_content_type() == "application/json", (path, status, fields)
        assert json.loads(body)["reason"] == "challenge_required"
        assert fields["X-WAF-Challenge"] == "1" and fields["X-WAF-Ray"]
        assert fields["Cache-Control"] == "no-store" and not fields["Set-Cookie"]

    navigation = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                  "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
    status, fields, body = request("/", navigation)
    assert status == 503 and fields.get_content_type() == "text/html", (status, fields)
    forwarded_navigation = {**navigation, "Sec-Fetch-Dest": "empty"}
    status, fields, body = request("/", forwarded_navigation)
    assert status == 503 and fields.get_content_type() == "text/html", (status, fields)
    assert not origin.seen, origin.seen
    proof = solve(body.decode(), 4)
    status, fields, body = request("/__waf/challenge", {"Content-Type": "application/json"}, proof)
    assert status == 200 and json.loads(body)["ok"], (status, body)
    cookie = fields["Set-Cookie"].split(";")[0]
    for path, headers in {"/": navigation, **cases}.items():
        status, fields, body = request(path, {**headers, "Cookie": cookie})
        assert status == 200 and (fields.get_content_type(), body) == ROUTES[path], (path, status, fields)
    assert origin.seen == list(ROUTES), origin.seen
    status, fields, _ = request("/search?q=1%20UNION%20SELECT%20password%20FROM%20users",
                                {"Cookie": cookie, "Accept": "application/json"})
    assert status == 403 and not fields["X-WAF-Challenge"] and origin.seen == list(ROUTES)
    # Denials affect subsequent risk decisions for this client address.
    for path, headers in [("/", navigation), ("/_payload.json", cases["/_payload.json"])]:
        status, fields, body = request(path, {**headers, "Cookie": cookie, "User-Agent": "Playwright"})
        assert status == 403 and json.loads(body)["reason"] == "automation"
        assert not fields["Set-Cookie"] and origin.seen == list(ROUTES)


def main(binary, rules):
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        origin.seen = []
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        challenge = {"enabled": True, "difficulty": 4, "allow_local_replay_storage": True}
        try:
            with running_waf(binary, rules, origin, mode="block", challenge=challenge) as waf:
                check_profiles(waf)
                origin.seen.clear()
                check(waf.proxy, origin)
        finally:
            origin.shutdown()
    print("Challenge navigation, data requests, clearance and rule enforcement passed")


if __name__ == "__main__":
    main(*sys.argv[1:])
