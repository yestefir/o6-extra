"""Measure labelled, anonymized HTTP samples against local rules in monitor mode."""
import argparse
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import re
import threading
from time import perf_counter

from local_waf import exchange, running_waf


class Origin(BaseHTTPRequestHandler):
    def respond(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.hits += 1
        status, kind, body = self.server.reply
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = respond

    def log_message(self, *_):
        pass


def validate(profile):
    limits = profile["limits"]
    for key in ("max_false_positive_rate", "max_p95_ms", "max_error_rate"):
        value = limits[key]
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError(f"invalid limit {key}")
        if key.endswith("_rate") and value > 1:
            raise ValueError(f"{key} must be between 0 and 1")
    if not any(row["expected"] == "allow" for row in profile["samples"]):
        raise ValueError("include legitimate requests to measure false positives")
    seen = set()
    for row in profile["samples"]:
        name = row["id"]
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", name) or name in seen:
            raise ValueError("provide a unique opaque id for each sample")
        seen.add(name)
        if row["expected"] not in ("allow", "match") or row.get("method", "GET") not in (
            "GET", "POST", "PATCH", "PUT", "DELETE"
        ):
            raise ValueError(f"invalid method or expectation for {name}")
        if not re.match(r"^/(?!/)", row["path"]) or row["path"].startswith("/__waf/"):
            raise ValueError(f"expected an application path for {name}")
        if set(row.get("headers", {})) - {"Accept", "Content-Type", "RSC", "Sec-Fetch-Dest", "Sec-Fetch-Mode"}:
            raise ValueError(f"unsupported request header for {name}")
        reply = row.get("response", {})
        if not 200 <= reply.get("status", 200) <= 599 or re.search(r"[\r\n]", reply.get("type", "")):
            raise ValueError(f"invalid origin response for {name}")
        if type(row.get("critical", False)) is not bool:
            raise ValueError(f"invalid critical flag for {name}")


def measure(waf, origin, samples):
    results = []
    last_id = 0
    for row in samples:
        reply = row.get("response", {})
        origin.reply = (reply.get("status", 200), reply.get("type", "text/plain"),
                        reply.get("body", "ok").encode())
        origin.hits = 0
        body = row["body"].encode() if "body" in row else None
        headers = {"User-Agent": "local-acceptance", **row.get("headers", {})}
        started = perf_counter()
        status, _, content = exchange(waf.proxy, row.get("method", "GET"), row["path"], headers, body)
        elapsed = (perf_counter() - started) * 1000
        # One request at a time, fresh event ring and no other proxy traffic.
        events = [event for event in waf.get("/v1/events?limit=1000") if event["id"] > last_id]
        if events:
            if len(events) == 1000 or min(e["id"] for e in events) != last_id + 1:
                raise RuntimeError("event history truncated")
            last_id = max(e["id"] for e in events)
        matched = sorted({event["rule"] for event in events if event["action"] == "monitored"})
        results.append({
            "id": row["id"], "expected": row["expected"], "critical": row.get("critical", False),
            "status": status, "ms": round(elapsed, 3), "rules": matched,
            "error": origin.hits != 1 or status != origin.reply[0] or content != origin.reply[2]
                     or any(e["action"] == "blocked" for e in events),
        })
    return results


def report(results, limits):
    times = sorted(row["ms"] for row in results)
    allowed = [row for row in results if row["expected"] == "allow"]
    false_hits = [row for row in allowed if row["rules"]]
    misses = [row["id"] for row in results if row["expected"] == "match" and not row["rules"]]
    critical = [row["id"] for row in false_hits if row["critical"]]
    timings = {f"p{p}_ms": times[math.ceil(len(times) * p / 100) - 1] for p in (50, 95, 99)}
    errors = sum(row["error"] for row in results) / len(results)
    rate = len(false_hits) / len(allowed)
    return {
        "passed": not critical and not misses and rate <= limits["max_false_positive_rate"]
                  and errors <= limits["max_error_rate"] and timings["p95_ms"] <= limits["max_p95_ms"],
        "limits": limits, "samples": len(results), "legitimate": len(allowed),
        "false_positive_rate": rate, "critical_false_positives": critical, "misses": misses,
        "false_positives_by_rule": Counter(rule for row in false_hits for rule in row["rules"]),
        "error_rate": errors, **timings, "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("rules")
    parser.add_argument("profile", type=Path)
    parser.add_argument("--exclusions", type=Path, help="candidate JSON exclusion list")
    parser.add_argument("--baseline-rules", help="compare against a second installed rules directory")
    args = parser.parse_args()
    profile = json.loads(args.profile.read_text(encoding="utf-8"))
    validate(profile)
    exclusions = json.loads(args.exclusions.read_text(encoding="utf-8")) if args.exclusions else []
    baseline = None
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            if args.baseline_rules or args.exclusions:
                with running_waf(args.binary, args.baseline_rules or args.rules, origin, mode="monitor",
                                 rate_limit={"enabled": False}) as waf:
                    baseline = measure(waf, origin, profile["samples"])
            with running_waf(args.binary, args.rules, origin, mode="monitor", exclusions=exclusions,
                             rate_limit={"enabled": False}) as waf:
                results = measure(waf, origin, profile["samples"])
        finally:
            origin.shutdown()
    summary = report(results, profile["limits"])
    if baseline is not None:
        summary["baseline"] = report(baseline, profile["limits"])
        summary["changes"] = [
            {"id": new["id"], "before": old["rules"], "after": new["rules"]}
            for old, new in zip(baseline, results) if old["rules"] != new["rules"]
        ]
    print(json.dumps(summary, indent=2))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
