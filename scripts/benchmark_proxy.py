"""Measure an isolated WAF and synthetic loopback origin with a fixed request mix."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import threading
import time

from local_waf import running_waf


CASES = [
    ("/", "text/html", b"<p>news</p>" * 128),
    ("/catalog?_rsc=sample", "text/x-component", b'0:["catalog"]\n'),
    ("/api/items", "application/json", b'{"items":[1,2,3]}'),
    ("/assets/app.js", "text/javascript", b"var a=1;" * 8192),
]
RESPONSES = {path: (kind, body) for path, kind, body in CASES}


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # Terminating the test proxy closes its idle keep-alive pool.
            pass

    def do_GET(self):
        kind, body = RESPONSES[self.path]
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def rss_kib(pid):
    if os.name == "nt":
        import ctypes as c
        from ctypes import wintypes as w
        kernel = c.WinDLL("kernel32", use_last_error=True)
        memory = c.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
        kernel.OpenProcess.restype = w.HANDLE
        kernel.CloseHandle.argtypes = [w.HANDLE]
        memory.argtypes = [w.HANDLE, c.c_void_p, w.DWORD]

        class Counters(c.Structure):
            _fields_ = [("size", w.DWORD), ("faults", w.DWORD), ("peak", c.c_size_t),
                        ("working_set", c.c_size_t), ("remaining", c.c_size_t * 6)]

        counters = Counters()
        counters.size = c.sizeof(counters)
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            raise c.WinError(c.get_last_error())
        try:
            if not memory(handle, c.byref(counters), counters.size):
                raise c.WinError(c.get_last_error())
            return counters.working_set // 1024
        finally:
            kernel.CloseHandle(handle)
    if platform.system() == "Linux":
        lines = Path(f"/proc/{pid}/status").read_text().splitlines()
        return next(int(line.split()[1]) for line in lines if line.startswith("VmRSS:"))
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)]))


def run_worker(port, deadline, offset):
    latency, errors = Counter(), Counter()
    client = HTTPConnection("127.0.0.1", port, timeout=10)
    index = offset
    try:
        while time.monotonic() < deadline:
            path, kind, expected = CASES[index % len(CASES)]
            index += 1
            start = time.perf_counter_ns()
            try:
                client.request("GET", path, headers={"User-Agent": "waf-local-benchmark", "Accept": kind})
                reply = client.getresponse()
                body = reply.read()
                elapsed_us = (time.perf_counter_ns() - start + 999) // 1000
                if reply.status != 200:
                    errors[str(reply.status)] += 1
                elif body != expected:
                    errors["body_mismatch"] += 1
                else:
                    latency[elapsed_us] += 1
            except (HTTPException, OSError) as error:
                errors[type(error).__name__] += 1
                client.close()
                time.sleep(0.05)
    finally:
        client.close()
    return latency, errors


def percentile(histogram, p):
    rank = math.ceil(sum(histogram.values()) * p / 100)
    for elapsed, count in sorted(histogram.items()):
        rank -= count
        if rank <= 0:
            return elapsed / 1000


def measure(waf, args):
    version = waf.get("/v1/rules/status")["digest"]
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        warm = time.monotonic() + 2
        jobs = [pool.submit(run_worker, waf.proxy, warm, i) for i in range(args.workers)]
        for job in jobs:
            job.result()
        rss = [rss_kib(waf.pid)]
        start = time.monotonic()
        end = start + args.seconds
        jobs = [pool.submit(run_worker, waf.proxy, end, i) for i in range(args.workers)]
        while time.monotonic() < end:
            time.sleep(min(1, max(0, end - time.monotonic())))
            rss.append(rss_kib(waf.pid))
        histogram, errors = Counter(), Counter()
        for job in jobs:
            samples, failures = job.result()
            histogram.update(samples)
            errors.update(failures)
        seconds = time.monotonic() - start
    successes = sum(histogram.values())
    return {
        "profile": "loopback-v1", "build": args.build, "revision": os.getenv("GITHUB_SHA", "local"),
        "rules_digest": version, "os": platform.system(), "arch": platform.machine(), "cpus": os.cpu_count(),
        "python": platform.python_version(), "workers": args.workers, "seconds": round(seconds, 3),
        "successes": successes, "errors": errors, "successful_rps": round(successes / seconds, 2),
        "latency_ms": {f"p{p}": percentile(histogram, p) for p in (50, 95, 99)},
        "rss_kib": {"start": rss[0], "peak_sampled": max(rss), "end": rss[-1], "samples": rss},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("rules")
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--build", choices=["debug", "release"], default="debug")
    args = parser.parse_args()
    if not 1 <= args.workers <= 32 or not 1 <= args.seconds <= 86400:
        parser.error("choose 1–32 workers and 1–86400 seconds")
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            with running_waf(args.binary, args.rules, origin, mode="block", rate_limit={"enabled": False}) as waf:
                report = measure(waf, args)
        finally:
            origin.shutdown()
    print(json.dumps(report, indent=2))
    return int(not report["successes"] or bool(report["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
