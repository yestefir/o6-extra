# Operations

## Health checks

| Endpoint | Listener | Meaning |
|---|---|---|
| `GET /__waf/health` | proxy | The process is running |
| `GET /__waf/ready` | proxy | Protection is usable: module RPCs, maintenance state and rate limit decisions; PostgreSQL for local reputation, Redis for the challenge, GeoIP and PostgreSQL for strict identity |
| `GET /healthz`, `GET /readyz`, `GET /v1/readyz` | management | Same purpose, **signed requests only** |

Use `/__waf/health` for container liveness and `/__waf/ready` for load balancer
checks; neither needs credentials, and both answer for any `Host` header.

## Logs and events

Every block returns an `X-WAF-Ray` header. Look the ray up with
`GET /v1/events?ray=<ray>`.

- `log.file` appends events as JSON Lines. Query values in event paths are
  redacted.
- Without PostgreSQL the management API serves the latest 1000 events held in
  memory.

## Metrics

Two Prometheus endpoints exist:

| Endpoint | Content |
|---|---|
| `GET /metrics` on the management listener (signed) | Request and event counters, rule reloads and rule counts, rate limit state, log and database errors, events by category |
| `GET /metrics` on `metrics_listen` (unsigned, loopback only) | Ingress: `waf_ingress_responses_total`, `waf_ingress_request_duration_seconds`, `waf_ingress_active_requests`, `waf_ingress_active_connections`, `waf_ingress_limit`, `waf_ingress_request_admission_rejected_total` |

`metrics_listen` is unset by default for the single binary; the proxy module
template uses `127.0.0.1:9100`. Ingress durations end at the response headers, so
combine them with application and edge measurements.

A Prometheus server cannot sign requests by itself, so scrape the ingress
listener from the same network namespace, or put a signing sidecar in front of
the management endpoint.

## Storage

### PostgreSQL

Provides persistent event history and counters shared between replicas, IP
reputation, shared rule versions, visitor history and identity links.

```yaml
postgres:
  url: "${WAF_DB_URL}"
  retention_days: 90
  purge_interval_minutes: 60
```

- On first connection the WAF uses existing tables of the previous Go version or
  creates them. Rust migration steps are tracked in `waf_rust_migrations`; the
  Go-compatible records stay in `waf_migrations`, which the migration status
  endpoint reports. The first run needs permission to create tables and triggers.
- `migrations_run: false` expects a prepared schema; pending or drifted records
  show in the status endpoint.
- Events are written in batches of up to 200 or once a second, and appear in the
  API after the write completes.
- During an outage `/v1/events`, `/v1/stats` and `/metrics` answer `503` and
  `/v1/history` `500`. Queue overflow and write errors are visible in the
  database counters afterwards.
- Expired events are purged at startup and periodically.
- With the built-in writer, set `event_retention_days` inside a site to keep
  its events for a shorter or longer period than `postgres.retention_days`.
  The initial purge reads published settings. Changes apply at the next purge.
  Unnamed events and sites without an override use the global retention period,
  as do events from removed or renamed sites. Shared visitor and identity data
  keep their own global policies.
- Match retention settings across all database writers before extending a
  retention period. Rolling back settings cannot recover deleted events.

### Redis

| Use | Setting |
|---|---|
| Challenge replay protection, site overrides, adaptive state, API nonce protection, crawler quotas | `redis` |
| Shared rate limit quotas | `rate_limit.redis` |
| Maintenance switches | `maintenance.redis_url` |

`checks.redis` in `/v1/readyz` is `disabled` without `redis.url` and `degraded`
when the connection fails.

## Several replicas

- Run replicas behind a load balancer that checks `/__waf/ready`.
- List the balancer in `trusted_proxies` if it forwards the client address.
- Share `rate_limit.redis`, `redis`, PostgreSQL, secrets, site names and
  policies. See [Shared quotas](rate-limiting.md#shared-quotas-with-redis).

## Shutdown

On a shutdown signal all listeners stop accepting requests; requests in progress
get `timeouts.shutdown_seconds` to finish.

## Upgrading

1. Save the running image digest, configuration, rule files and plugins.
   Take a PostgreSQL backup and rehearse restoring it into an empty database.
   Record the current `waf_rust_migrations` versions and the active rule digest.
2. Run `waf --check waf.yml` with the candidate image and the intended mounts.
   Test startup against a separate restored copy to exercise migrations.
3. Upgrade one replica first. Wait for `/__waf/ready`, check logs and verify
   the signed `/v1/migrations` response and the Rust migration records.
   Check `source_changed` in `/v1/rules/status` and compare active digests
   across replicas. See [rule versions](rules.md#rule-versions-with-postgresql).
4. Check representative requests in monitor mode before expanding the rollout.
   Keep site-specific policies disabled until all writers support them.
5. To roll back, drain new replicas and restore the previous image, settings
   and plugins together. Each migration commits separately. If the old version
   cannot use the upgraded schema, stop writers, preserve the newer data,
   restore the pre-upgrade backup into a separate database and point the old
   replicas at it. Reconcile writes since the backup before resuming traffic.
   Verify readiness, rule digest, events and aggregates again.

CI exercises migrations 1–9 through 11 using a failed index creation, restart,
dump recovery and a second upgrade. To repeat it from `apps/engine`, use a
disposable PostgreSQL 16 Docker service with the CI user and password, its
5432 port published on loopback and an installed test rule set.

```sh
python ../../scripts/test_migrations.py target/debug/waf target/acceptance-rules "$POSTGRES_CONTAINER"
```

The test creates two randomly named databases and drops them on exit. It
requires a test superuser to install the temporary failure trigger.

## Troubleshooting

| Symptom | Cause and action |
|---|---|
| `403 request blocked by waf` | A rule or client policy matched; look up the ray and add a narrow exclusion if it is a false positive |
| `403 user-agent required` | `ip_filter.block_empty_user_agent` |
| `400 invalid forwarding metadata` | A trusted proxy sent a missing or malformed forwarding header |
| `400 non-canonical request path` | The path contains encodings or segments that are never forwarded |
| `421 unknown host` | No site matches the `Host` header |
| `413` | Body over the limit, no declared length, or inspection budget exceeded |
| `429` | Rate limit ban; honour `Retry-After` |
| `500 response withheld by waf` | A response rule matched |
| `502` | Upstream unreachable, response too large to inspect, unsupported encoding, or a [stream](protection.md#streaming-responses) while a custom response rule is unbounded |
| `503` | Concurrency or inspection memory exhausted, or a required dependency unavailable; check `/__waf/ready` and the logs |
| Console does not start | The WAF container is not healthy; run `docker compose logs waf` |
| Console sign-in does not persist | The session cookie needs HTTPS or a `localhost` address |

Run `waf --check` after every configuration change.

## Tests

```sh
cd apps/engine
cargo test --locked
# Tests that need a writable Redis; they use unique namespaces:
export WAF_TEST_REDIS_URL=redis://127.0.0.1:6379/
cargo test --locked -- --ignored
```
