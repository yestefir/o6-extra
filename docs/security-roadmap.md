# Security and production roadmap

o6-extra aims to protect web applications against common attacks reliably. Work is
prioritized by real security impact, measurable evidence and a safe way back.

## Open work

1. **Acceptance with live traffic and false positives**
   - Run anonymized real request and response samples in monitor mode.
   - Set false positive tolerance for critical routes, and latency and error
     thresholds, before measuring.
   - Record block decisions, p50/p95/p99 latency, throughput and upstream errors.

2. **Dependency outages and multiple replicas**
   - Verify readiness and request decisions during Redis, PostgreSQL, DNS/GeoIP
     and module RPC outages.
   - Measure whether rate limits, challenge, maintenance state and replay
     protection stay consistent across replica failover.
   - Rehearse restart, data migration and restore on a backup.

3. **Deployment and operations acceptance**
   - Verify a clean Compose installation, secret storage, the console enabled and
     disabled flows, and access only through the WAF.
   - Check that alerts, metrics and logs are sufficient to investigate an
     incident.
   - Complete a canary and rollback rehearsal against thresholds set in advance.

4. **Extend security coverage from evidence**
   - Rank protection gaps and bypasses seen in live samples.
   - Evaluate new rules in monitor mode first; move to block mode only after
     measuring false positives.
   - Verify that memory, body size, concurrency and time limits hold at peak load.

## Known gaps

- **Next.js background requests and browser challenge:** On 2026-12-09,
  Upelix Workspace received challenge HTML for Next.js RSC navigation and raw
  file requests, which expect application data. The production workaround
  disables challenge for `upelix-workspace` only; WAF block mode remains enabled.
  The proxy now returns a JSON verification requirement for background requests.
  `scripts/test_challenge.py` covers representative requests against a local
  origin. Verify the actual application's recovery flow, browser navigation,
  file access and blocking in staging before re-enabling the challenge. Events also showed
  Cloudflare addresses rather than visitor addresses; investigate trusted proxy
  handling and verify the complete Cloudflare → Traefik → WAF chain before
  changing client-IP trust settings. Do not assume this caused the challenge
  failures.
- Browser challenge automation signals are reported by the client and can be
  bypassed ([details](challenge.md#automation-blocking)).
- Inspection path settings are shared across sites
  ([details](multi-site.md#what-can-differ-per-site)).

## Current acceptance status

Builds, CI and local smoke checks do not replace acceptance with live traffic.
Production use requires completed traffic samples, thresholds, dependency outage
results and rollback evidence. Steps and records are kept in the
[production acceptance checklist](production-acceptance.md).
