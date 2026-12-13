"""Verify site permissions at the signed management listener."""
from http.server import ThreadingHTTPServer
import secrets
import hashlib
import sys
import threading

from local_waf import exchange, running_waf
from test_site_policies import Origin


def account(role):
    return {"role": role, "site": "test", "access_key": secrets.token_hex(16),
            "secret_key": secrets.token_hex(32)}


def check(root, viewer, admin):
    assert root.get("/v1/auth/verify")["role"] == "admin"
    published = root.get("/v1/config")["published"]
    base = published["sites"][0]
    base["traffic_endpoints"] = ["/", "/catalog", "/catalog/items"]
    other = {**base, "name": "other", "hosts": ["other.test"], "challenge": True}
    root.signed("PUT", "/internal/config/draft", {"sites": [base, other]})
    root.signed("POST", "/internal/config/publish", {"base_revision": published["revision"]})
    for host in ("test.test", "other.test"):
        assert exchange(root.proxy, "GET", "/", {"Host": host, "User-Agent": "test"})[0] == 403
    assert {row["site"] for row in root.get("/v1/events")} == {"test", "other"}

    for role, client in [("viewer", viewer), ("site_admin", admin)]:
        info = client.get("/v1/auth/verify")
        assert info["role"] == role and info["site"] == "test" and info["access_key_id"] == client.key
        for path in ("/v1/events", "/v1/history?site=test"):
            assert [row["site"] for row in client.get(path)] == ["test"]
        for path in ("/v1/events?site=other", "/v1/history?site=test&site=other",
                     "/v1/config", "/v1/stats", "/v1/bans", "/v1/rules/versions",
                     "/v1/challenge/sites", "/v1/maintenance", "/internal/site-bans?site=other"):
            client.signed("GET", path, expected=403)
        assert list(client.get("/v1/challenge/sites?site=test")["sites"]) == ["test"]
        client.signed("PUT", "/internal/maintenance", {"enabled": True, "version": 1}, expected=403)
        client.signed("PUT", "/internal/challenge/sites", {"site": "other", "enabled": False}, expected=403)
        client.signed("POST", "/internal/config/publish", {}, expected=403)
        client.signed("POST", "/internal/rules/activate", {}, expected=403)
        client.signed("POST", "/internal/rules/simulate", {}, expected=403)
    update = {"site": "test", "enabled": False}
    viewer.signed("PUT", "/internal/challenge/sites", update, expected=403)
    viewer.signed("POST", "/internal/site-bans?site=test", {"ip": "192.0.2.10"}, expected=403)
    admin.signed("PUT", "/internal/challenge/sites", update)
    states = root.get("/v1/challenge/sites?site=test&site=other")["sites"]
    assert not states["test"]["enabled"] and states["other"]["enabled"]
    viewer.signed("GET", "/v1/audit", expected=403)
    audit = root.get("/v1/audit")
    assert audit["source"] == "memory"
    rows = audit["entries"]
    assert rows[0]["status"] == 403 and rows[0]["role"] == "viewer"
    assert rows[1]["actor"] == hashlib.sha256(admin.key.encode()).hexdigest()[:16]
    assert rows[1]["site"] == "test" and rows[1]["status"] == 200
    assert any(row["path"] == "/internal/config/publish" for row in rows)
    assert all(value not in str(rows) for value in [admin.key, admin.secret, "192.0.2.10", "?site="])
    for path in ("/catalog/items/123?secret=token", "/catalog/item", "/catalogue"):
        assert exchange(root.proxy, "GET", path, {"Host": "test.test", "User-Agent": "test"})[0] == 403
    traffic = viewer.get("/v1/traffic?minutes=5")
    assert list(traffic["sites"]) == ["test"] and "secret" not in str(traffic)
    buckets = list(traffic["sites"]["test"].values())
    assert {name for bucket in buckets for name in bucket} == {"/", "/catalog", "/catalog/items", "other"}
    for bucket in buckets:
        for row in bucket.values():
            assert row["requests"] == row["client_errors"] == sum(row["latency"]) == 1
            assert row["server_errors"] == 0
    assert set(root.get("/v1/traffic")["sites"]) == {"test", "other"}
    viewer.signed("GET", "/v1/traffic?site=other", expected=403)
    root.signed("GET", "/v1/traffic?minutes=61", expected=400)


if __name__ == "__main__":
    keys = [account("viewer"), account("site_admin")]
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            with running_waf(*sys.argv[1:], origin, mode="block", site_keys=keys,
                             ip_filter={"block": ["127.0.0.1"]},
                             challenge={"enabled": True, "allow_local_replay_storage": True}) as waf:
                check(waf, *[waf.as_account(key) for key in keys])
        finally:
            origin.shutdown()
    print("Site viewer, site administrator and global permissions passed")
