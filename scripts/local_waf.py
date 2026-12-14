"""Run an isolated WAF on loopback for acceptance tests."""
from contextlib import contextmanager
from hashlib import sha256
import hmac
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


def exchange(port, method, path, headers=None, body=None):
    client = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        client.request(method, path, body, headers or {})
        response = client.getresponse()
        return response.status, response.headers, response.read()
    finally:
        client.close()


class LocalWaf:
    def __init__(self, proxy, admin):
        self.proxy = proxy
        self.admin = admin
        self.key = secrets.token_hex(16)
        self.secret = secrets.token_hex(32)

    def get(self, path):
        return self.signed("GET", path)

    def as_account(self, account):
        client = LocalWaf(self.proxy, self.admin)
        client.key, client.secret = account["access_key"], account["secret_key"]
        return client

    def signed(self, method, path, data=None, *, expected=200):
        stamp, nonce = str(int(time.time())), secrets.token_hex(16)
        body = json.dumps(data).encode() if data is not None else None
        digest = sha256(body or b"").hexdigest()
        canonical = "\n".join([method, path, stamp, nonce, digest])
        signature = hmac.new(self.secret.encode(), canonical.encode(), sha256).hexdigest()
        status, _, body = exchange(self.admin, method, path, {
            "Authorization": f"WAF-HMAC-SHA256 Credential={self.key}, Signature={signature}",
            "X-WAF-Date": stamp, "X-WAF-Nonce": nonce, "X-WAF-Content-SHA256": digest,
            "Content-Type": "application/json",
        }, body)
        if status != expected:
            raise RuntimeError(f"Management request failed with HTTP {status}")
        return json.loads(body)


@contextmanager
def running_waf(binary, rules, origin, *, mode, reload_seconds=0, site_keys=None, **options):
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as proxy, socket.socket() as admin:
            for sock in (proxy, admin):
                sock.bind(("127.0.0.1", 0))
            waf = LocalWaf(proxy.getsockname()[1], admin.getsockname()[1])
        config = Path(tmp) / "waf.yml"
        config.write_text(json.dumps({
            **options,
            "mode": mode,
            "sites": [{"name": "test", "listen": f"127.0.0.1:{waf.proxy}",
                       "upstream": f"http://127.0.0.1:{origin.server_port}"}],
            "rules_dir": str(Path(rules).resolve()),
            "rule_reload_interval_seconds": reload_seconds,
            "data_api": {"enabled": True, "listen": f"127.0.0.1:{waf.admin}",
                         **({"site_keys": site_keys} if site_keys else {}),
                         "access_key": waf.key, "secret_key": waf.secret},
        }))
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("WAF_")}
        env["WAF_CHALLENGE_SECRET"] = secrets.token_hex(32)
        with subprocess.Popen([Path(binary).resolve(), config], cwd=tmp, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            waf.pid = process.pid
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError(f"WAF exited with {process.returncode} during startup")
                    try:
                        if exchange(waf.proxy, "GET", "/__waf/ready")[0] == 200:
                            break
                    except ConnectionError:
                        pass
                    time.sleep(0.1)
                else:
                    raise TimeoutError("WAF readiness")
                yield waf
            finally:
                process.terminate()
