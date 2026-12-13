"""Run a clean Compose installation using two already built local images."""
from pathlib import Path
import argparse
import json
import os
import secrets
import socket
import subprocess
import tempfile

from local_waf import exchange


def test(version, shell):
    source = Path(__file__).resolve().parents[1]
    project = "install-" + secrets.token_hex(10)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for path in [".env.example", "compose.yaml", "apps/engine/waf.compose.yml",
                     "scripts/up.sh", "scripts/up.ps1"]:
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes((source / path).read_bytes().replace(b"\r\n", b"\n"))
        (root / "apps/console").mkdir()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(
            ("COMPOSE_", "WAF_", "CONSOLE_", "NUXT_", "WEBXTRA_", "O6_EXTRA_"))}
        env.update(COMPOSE_PROJECT_NAME=project, WAF_PORT=str(port), O6_EXTRA_VERSION=version)

        def run(*args, **options):
            return subprocess.run(args, cwd=root, env=env, check=True, timeout=210,
                                  stdout=subprocess.PIPE, text=True, **options).stdout

        def compose(*args):
            return run("docker", "compose", "-p", project, "--profile", "console", *args)

        def setup(prepare=False):
            if Path(shell).stem == "pwsh":
                return run(shell, "-NoProfile", "-File", "scripts/up.ps1",
                           "-Prepare" if prepare else "-NoBuild")
            return run(shell, "scripts/up.sh", "--prepare" if prepare else "--no-build")

        def credentials():
            settings = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines()
                            if "=" in line)
            return [settings[key] for key in ("WAF_ACCESS_KEY", "WAF_SECRET_KEY", "NUXT_SESSION_PASSWORD")]

        output = setup(prepare=True)
        keys = credentials()
        assert len(set(keys)) == 3 and all(len(key) >= 32 and key not in output for key in keys)
        assert not compose("ps", "-aq").strip()
        try:
            for enabled in (True, False, True):
                env["console_enabled"] = str(enabled).lower()
                output = setup()
                assert keys == credentials() and all(key not in output for key in keys)
                assert exchange(port, "GET", "/__waf/ready")[0] == 200
                services = set(compose("ps", "--services", "--status", "running").split())
                assert services == ({"waf", "console"} if enabled else {"waf"}), services
                waf = compose("ps", "-q", "waf").strip()
                ports = json.loads(run("docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", waf))
                assert ports == {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}, ports
                if enabled:
                    status, _, body = exchange(port, "GET", "/api/auth/session", {
                        "Host": "console.localhost", "User-Agent": "install-test"})
                    assert status == 200 and isinstance(json.loads(body), dict), status
        finally:
            compose("down", "--volumes")
    print("Clean install, credential reuse, loopback port and console on/off/on passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="Local image tag for both engine and console")
    parser.add_argument("--shell", default="pwsh" if os.name == "nt" else "bash")
    args = parser.parse_args()
    test(args.version, args.shell)
