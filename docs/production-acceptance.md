# Production acceptance and staged rollout

This checklist separates code and CI results from acceptance in a live
environment. Production traffic and service dependencies are not represented in
this repository, so the WAF is not considered ready for production until the
steps below are completed in the real environment.

## Record before acceptance

Agree and record with the service owner before starting a canary:

- representative routes, methods, content types and anonymized request and
  response samples;
- expected normal traffic, peak traffic and concurrent connection profile;
- baseline measurements for the Go WAF or the existing protection: 4xx/5xx,
  p50/p95/p99 latency, throughput, upstream error rate, and block and monitor
  counts per rule;
- acceptable latency and error increases, and the critical flows with zero
  tolerance for false positives;
- the previous image tag, a configuration backup and a working way back.

The site owner sets thresholds before measuring. They are not changed afterwards
to make results look successful.

## Compare decisions offline

Start in **False positives** in the console. It groups blocked and monitored
events from the latest 1000 records by site, rule, method and path. Counts
refer to events and distinct IP addresses. Several visitors can share an
address, and one request may produce several events. Search by Ray ID to
locate a group, then review its individual events against application records.
The review labels are temporary. Export them before leaving the view or
before the events age out.

After marking a legitimate request, use **Export test exclusion** to get a
candidate for the request's exact path, method and rule. Check the site and
rule name against your configuration. Exclusions only affect rule checks,
so a policy such as rate limiting needs a separate review. The export
changes no live settings. Replay the candidate against the site's labelled
samples with `--exclusions exclusions.json` before considering a site change.

From `apps/engine`, run the labelled synthetic profile used in CI:

```sh
cargo build --locked --bin waf
target/debug/waf --update-rules target/acceptance-rules --from rules-bundle
python ../../scripts/replay_traffic.py target/debug/waf target/acceptance-rules tests/acceptance/traffic.json
```

For a site review, copy the profile outside the checkout. Replace the synthetic
limits before measuring. Use anonymized UTF-8 requests and responses, an
opaque unique `id`, and reviewed labels. Mark legitimate requests as `allow`
and positive controls as `match`. Set `critical: true` on legitimate flows
that must never match. Omit credentials, cookies, personal data and secrets.
The optional `response` holds the origin's `status`, MIME `type` and text
`body`. Supported request headers are Accept, Content-Type, RSC,
Sec-Fetch-Mode and Sec-Fetch-Dest.

Pass `--baseline-rules PATH` to compare a previous rules directory or
`--exclusions FILE` to simulate a JSON array of candidate exclusions. Both
options run the baseline without exclusions and list changed matches by id.
Only the candidate determines the exit code. A missed control, a critical
false positive or a breached limit fails the run. Rates are fractions from
0 to 1. Each legitimate request counts once even if multiple rules match.
An error means the proxy blocked the request, failed to reach the stub once,
or changed the expected status or body. An expected origin 404 is valid.

The runner starts a local WAF in monitor mode with rate limiting disabled
and a loopback stub origin. It measures serial latency through the last byte
and queries the signed event API between samples. It emits ids, rules and
measurements without request or response bodies. Use staging for the complete
site configuration, concurrency, peak throughput and live acceptance.

## Repeatable performance checks

CI runs a 15-second debug smoke workload. Tag builds and manual CI runs use
a five-minute release soak before publishing can proceed. Download the
`proxy-performance-<commit>` artifact and compare like builds, worker counts,
runner hardware and rule digests. To run the release workload from
`apps/engine` on Linux:

```sh
cargo build --release --locked --bin waf
target/release/waf --update-rules target/perf-rules --from rules-bundle
python ../../scripts/benchmark_proxy.py target/release/waf target/perf-rules --build release --seconds 300
```

The loopback workload cycles through HTML, RSC, JSON and 64 KiB JavaScript
responses on four persistent clients after a two-second warmup. Rate limits
are off. Reported p50/p95/p99 include the local origin and body transfer.
RSS samples cover only the proxy process. Compare the start, sampled peak,
end and one-second series for drift. HTTP failures or incorrect response
bodies fail the run. These synthetic values cannot set production thresholds.

## Stages

1. **Staging:** reproduce TLS termination, proxy chain, rules, Redis and
   PostgreSQL schema and DNS conditions of production. Verify a clean
   installation and the migration on a backed-up copy.
2. **Traffic shadowing:** run anonymized real samples and synthetic attacks
   against the existing protection and the Rust WAF. Review Rust decisions in
   monitor mode first; do not keep raw records containing sensitive data.
3. **Canary:** send a small, measurable share of traffic from the external load
   balancer to the Rust WAF, using a separate staging host or an existing edge
   rule.
4. **Load and resilience:** observe latency, errors, capacity rejections and
   upstream behaviour under normal and peak profiles. In a test environment cut
   Redis, PostgreSQL and DNS one at a time and record readiness, request
   decisions, alerts and recovery.
5. **Expansion:** complete the agreed observation period after every traffic
   increase. Do not increase traffic if any threshold is exceeded.

## Signals to watch

- WAF ingress: `waf_ingress_responses_total`,
  `waf_ingress_request_duration_seconds`, `waf_ingress_active_requests`,
  `waf_ingress_active_connections` and
  `waf_ingress_request_admission_rejected_total`.
- Upstream and edge: 5xx, timeouts, connection errors, latency percentiles and
  real user transaction success.
- Security decisions: block and monitor counts per rule and category, especially
  unexpected blocks in canary samples.
- Dependencies: `/__waf/ready` on the proxy listener, the signed management
  `/readyz` and detailed `/v1/readyz`, PostgreSQL and Redis health, and the
  DNS/GeoIP error rate.

Metrics alone do not prove total time up to the last byte of a request; combine
them with application and edge measurements.

## Rollback

1. If a recorded threshold is exceeded, route the canary share back to the
   existing protection.
2. Restore the previous image tag together with its configuration; do not change
   only the image and leave the new schema or rules.
3. If a path around the WAF is needed, use only the predefined, access-restricted
   emergency route; never expose the WAF upstream to the internet directly.
4. Record the incident time, last change, metrics and sample ray IDs. Do not send
   traffic to the Rust WAF until the root cause is found and acceptance repeated.

## Current evidence and open acceptance

On 2026-12-08 the deployed `0.1.0-alpha.12` instance answered HTTPS health and
readiness probes with `200`. The console session endpoint also answered `200`.
These were read-only checks.

On the same date a separate local Compose deployment used two WAF replicas,
Nginx ingress, Redis and PostgreSQL. The `2cd8283` build produced manifest
`sha256:ee93846191c48550174b393ab55fe3ae254147967fa5628ec723e008788d7c1e`.
All 256 ordinary test requests returned `200` with 16 concurrent clients.
Throughput was 582 requests/s and p50/p95/p99 latency was 18.46/69.06/92.46 ms.
Stopping Redis returned `503` for readiness and requests. Readiness returned
about one second after Redis restarted. With the baseline configuration and
reputation disabled, readiness stayed `200` during the PostgreSQL outage. With
reputation enabled in the acceptance fixture, PostgreSQL loss returned `503`
for readiness and `403` for requests, as expected for that policy. Both returned
to `200` after recovery. Locally reverting the two replicas from `alpha.12`
to `alpha.11` with the PostgreSQL volume retained restored `200` for readiness
and the test application.

Production acceptance still requires the agreed thresholds and rollback target,
anonymized route samples, and a staging environment for load, false positive
review and rollback with production-equivalent configuration.

On 2026-12-01 commit `c2a816d` was run with the distribution example on local
Docker 27.5.1. The temporary image manifest digest was
`sha256:61677a46b147edbbea220f7fe3b193e9cc1eb54292e89d8b7a91c4a3da292979`. Two WAF
replicas, Redis, PostgreSQL and Nginx started healthy, and a normal GET through
the ingress returned `200`. XInclude with an alternative namespace prefix got
`403`, as did Next.js image targets with a non-standard port on an allowed host,
URL userinfo and a host that was not allowed. An ordinary XML request reached the
upstream, which answered `404`. Temporary containers, network, volumes and image
were removed.

The `1e59738` readiness change was also observed on Docker 29.9.2 with one WAF,
Redis and PostgreSQL. With `challenge.enabled` and the authenticated data API, the
normal state of `/v1/readyz` was `ready=true`, `challenge=ok` and
`rate_limit=ok`. With Redis stopped it was `ready=false`, `challenge=unavailable`,
`rate_limit=unavailable` and `redis=degraded`; readiness returned after Redis was
restarted. That run used a temporary challenge HTML template; containers,
network, volumes and temporary files were removed.

For `af97699` the image was rebuilt on Docker 27.5.1 and run with a temporary
upstream, Redis, PostgreSQL, WAF and Nginx ingress. An HTTP/1.1 request with
`Connection: keep-alive,,close` got `400` from the WAF listener; a valid GET got
`200` both directly and through the Nginx ingress. Nginx normalizes the broken
header in front of the ingress, so that check was sent to the WAF listener
directly. The test project's containers, network, volumes, image and temporary
configuration and environment files were removed.

CI also verifies Redis and PostgreSQL outage and recovery with two replicas, that
a crawler decision under an unreachable DNS resolver continues with normal WAF
checks instead of failing open, and a controlled synthetic load. Local smoke and
CI evidence do not replace real traffic, peak load and latency, outages and delays
of production dependencies, false positive acceptance or a production rollback
rehearsal. Set acceptance thresholds before measuring, and add results, image
digest and the decision against the thresholds to this document or the release
records.
