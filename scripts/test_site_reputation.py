"""Run against an empty disposable PostgreSQL database."""
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import sys
import tempfile
import threading
import time

from local_waf import exchange, running_waf
from test_site_policies import Origin

SHARED = "/v1/bans"
SITE = "/internal/site-bans?site="
IP = "198.51.100.42"


def check(waf):
    def status(site, path="/", ip=IP):
        return exchange(waf.proxy, "GET", path, {
            "Host": site + ".test", "User-Agent": "site-test", "X-Forwarded-For": ip,
        })[0]

    def publish(sites):
        draft = waf.signed("PUT", "/internal/config/draft", {"sites": sites})
        revision = draft["published"]["revision"]
        return waf.signed("POST", "/internal/config/publish", {
            "base_revision": revision,
        })["published"]["revision"]

    base = waf.get("/v1/config")["published"]["sites"][0]
    sites = [base]
    for name, settings in [("a", {"threshold": 2, "ban_hours": 1}),
                           ("b", {"threshold": 4}), ("off", {"enabled": False}),
                           ("manual", {"auto_ban": False})]:
        sites.append({**base, "hosts": [name + ".test"], "name": name, "reputation": settings})
    first = publish(sites)
    waf.signed("GET", SITE + "off", expected=404)
    waf.signed("GET", SITE + "missing", expected=404)
    assert exchange(waf.admin, "GET", SITE + "a")[0] == 401
    ban = {"ip": IP, "hours": 0, "reason": "local check"}
    assert status("a") == 200
    waf.signed("POST", SITE + "a", ban)
    assert status("a") == 403 and status("b") == status("shared") == 200
    assert waf.get(SITE + "a")[0]["expires_at"] is None
    assert waf.get(SITE + "b") == waf.get(SHARED) == []
    waf.signed("DELETE", SITE + "a&ip=" + IP)
    assert status("a") == 200
    waf.signed("POST", SHARED, ban)
    assert status("shared") == 403 and status("b") == status("off") == 200
    waf.signed("DELETE", SHARED + "?ip=" + IP)

    for site in ("a", "b", "off", "manual"):
        for path in ("/check-one", "/check-two"):
            assert status(site, path) == 403
    # An independent IP triggers the shared scan in the same database.
    other = "198.51.100.43"
    for path in ("/check-one", "/check-two"):
        assert status("shared", path, other) == 403
    deadline = time.monotonic() + 15
    while not (waf.get(SITE + "a") and waf.get(SHARED)):
        if time.monotonic() > deadline:
            raise TimeoutError("automatic site and shared bans")
        time.sleep(0.2)
    assert [entry["ip"] for entry in waf.get(SHARED)] == [other]
    assert waf.get(SITE + "b") == waf.get(SITE + "manual") == []
    assert status("a") == 403 and status("b") == status("shared") == 200
    assert status("a", ip=other) == 200 and status("shared", ip=other) == 403
    assert waf.get(SITE + "a")[0]["source"] == "auto"
    sites[1]["reputation"] = {"enabled": False}
    publish(sites)
    assert status("a") == 200
    waf.signed("POST", "/internal/config/rollback", {"revision": first})
    assert status("a") == 403 and status("b") == 200


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        Path(root, "request.yaml").write_text("version: 1\nkind: request\npatterns:\n" + "".join(
            f"  - name: check-{name}\n    category: acceptance\n    targets: [path]\n"
            f"    pattern: '^/check-{name}$'\n" for name in ("one", "two")))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            with running_waf(sys.argv[1], root, origin, mode="block", trusted_proxies=["127.0.0.1"],
                             postgres={"url": os.environ["WAF_TEST_POSTGRES_URL"]},
                             reputation={"enabled": True, "threshold": 2, "scan_interval_seconds": 1}) as waf:
                check(waf)
        finally:
            origin.shutdown()
    print("Shared, isolated, manual and disabled reputation policies passed")
