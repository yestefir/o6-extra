# Management API

Base URL: the `data_api.listen` address (default `http://127.0.0.1:9090`; HTTPS
when `tls.enabled`). Every request must be [signed](README.md#authentication).

## Conventions

- Responses are JSON (`/metrics` is Prometheus text) with
  `Cache-Control: no-store`.
- Errors use the format `{"error": "<message>"}` with an English message.
- Paths containing `%`, `//`, `.` or `..` segments, or a trailing slash, get
  `400 invalid path`.
- Request bodies are JSON. Unknown fields are rejected.

| Status | Meaning |
|---|---|
| `400` | Invalid path, parameter or body |
| `401` | `unauthorized`, `expired signature` or `replayed request` |
| `404` | `not found` or `unknown maintenance site` |
| `405` | `method not allowed` |
| `408` | `request body timeout` |
| `409` | Stale maintenance version |
| `413` | `request body too large` |
| `503` | Feature not configured or a dependency unavailable |

## Endpoints

| Method and path | Purpose |
|---|---|
| [`GET /healthz`](#health-and-readiness) | Management process is up |
| [`GET /readyz`](#health-and-readiness) | Readiness |
| [`GET /v1/readyz`](#health-and-readiness) | Readiness with details |
| [`GET /v1/auth/verify`](#authentication-check) | Test credentials |
| [`GET /v1/stats`](#statistics-and-runtime) | Counters and summaries |
| [`GET /v1/runtime/status`](#statistics-and-runtime) | Mode and enabled features |
| [`GET /v1/frameworks`](#statistics-and-runtime) | Framework each site was found to run |
| [`GET /metrics`](#statistics-and-runtime) | Prometheus metrics |
| [`GET /v1/migrations`](#statistics-and-runtime) | Database migrations |
| [`GET /v1/events`](#events) | Recent events |
| [`GET /v1/history`](#events) | Event history |
| [`GET /v1/traffic`](#traffic) | Per-site and endpoint traffic on this replica |
| [`GET /v1/top-ips`](#events) | Most active offending addresses |
| [`GET /v1/rules`](#rules) | Category switches |
| [`GET /v1/rules/status`](#rules) | Loaded rule version |
| [`GET /v1/rules/versions`](#review-and-activate-rules) | Source, active and retained digests |
| [`POST /internal/rules/preview`](#review-and-activate-rules) | Compare rules before publication |
| [`POST /internal/rules/simulate`](#request-rule-simulation) | Test an anonymized request against candidate exclusions |
| [`POST /internal/rules/activate`](#review-and-activate-rules) | Publish files or restore a retained set |
| [`GET /v1/rate-limit`](#rate-limit) | Quota state |
| [`GET /v1/bans`](#bans) | Active bans |
| [`GET /v1/audit`](#management-audit) | Recent management requests, global administrator only |
| [`POST /v1/bans`](#bans) | Ban an address |
| [`DELETE /v1/bans`](#bans) | Remove a ban |
| [`GET, POST, DELETE /internal/site-bans`](#site-bans) | Manage isolated site bans |
| [`GET /v1/challenge`](#challenge) | Challenge statistics |
| [`GET /v1/challenge/sites`](#challenge) | Per-site challenge state |
| [`PUT /internal/challenge/sites`](#challenge) | Switch a site |
| [`GET /v1/defense`](#challenge) | Adaptive defense state |
| [`GET /v1/maintenance`](#maintenance) | Global and site switches |
| [`PUT /internal/maintenance`](#maintenance) | Change maintenance state |
| [`POST /internal/identity/link`](#identity-link) | Vouch for a user's new address |
| [`POST /internal/identity/device/v1`](#member-device-association) | Link or revoke a member's browser device |
| [`POST /internal/client-ip/resolve`](#client-ip-diagnostics) | Test a proxy chain without changing trust settings |
| [`GET /v1/config`](#site-settings) | Live sites and the draft |
| [`GET /v1/config/revisions`](#site-settings) | Published revisions |
| [`GET /v1/config/revision`](#site-settings) | One revision with its sites |
| [`GET /v1/config/pages`](#pages-in-the-draft) | Page files, published and in the draft |
| [`GET /v1/config/page`](#pages-in-the-draft) | One page file |
| [`PUT /internal/config/page`](#pages-in-the-draft) | Save a page file in the draft |
| [`DELETE /internal/config/page`](#pages-in-the-draft) | Remove a page file in the draft |
| [`POST /internal/config/validate`](#site-settings) | Check sites without saving |
| [`PUT /internal/config/draft`](#site-settings) | Save a draft |
| [`DELETE /internal/config/draft`](#site-settings) | Discard the draft |
| [`POST /internal/config/publish`](#site-settings) | Make the draft live |
| [`POST /internal/config/rollback`](#site-settings) | Publish an earlier revision again |

## Health and readiness

`GET /healthz`

```json
{"status": "ok"}
```

`GET /readyz` returns `200`, or `503` when not ready. The result is cached for one
second; a request arriving during a check gets
`503 readiness check in progress`.

```json
{"ready": true, "status": "ready"}
```

`GET /v1/readyz` adds each check:

```json
{
  "ready": true,
  "status": "ready",
  "checks": {
    "rules": "ok",
    "database": "ok",
    "redis": "ok",
    "maintenance": "ok",
    "rate_limit": "ok",
    "reputation": "ok",
    "challenge": "ok",
    "protection_modules": "disabled"
  },
  "rules": {"version": 1, "digest": "bcdeb67a…"}
}
```

A check is `ok`, `disabled`, `degraded`, `unavailable` or, for rules,
`not_ready`.

## Authentication check

`GET /v1/auth/verify`

```json
{
  "authenticated": true,
  "api_version": "v1",
  "access_key_id": "<access key>",
  "role": "admin",
  "site": null,
  "permissions": ["data.read", "bans.write", "sites.write", "rules.write"]
}
```

### Site access

The primary key remains the global administrator. On the built-in management
listener, give each additional credential one site and a role. Use a separate
random secret for every credential. Keep secrets outside version control.

```yaml
data_api:
  enabled: true
  access_key: "${WAF_ACCESS_KEY}"
  secret_key: "${WAF_SECRET_KEY}"
  site_keys:
    - site: shop
      role: viewer
      access_key: "${SHOP_VIEWER_KEY}"
      secret_key: "${SHOP_VIEWER_SECRET}"
    - site: shop
      role: site_admin
      access_key: "${SHOP_ADMIN_KEY}"
      secret_key: "${SHOP_ADMIN_SECRET}"
```

Use an existing site with a lowercase challenge site ID. Remove its key
assignments before removing or renaming the site. Restart all replicas when
changing credentials. The signature format stays the same. Verification
reports the key's own `role` and `site`.

| Operation | viewer | site_admin |
|---|---|---|
| Read own events and history, including Ray searches | Yes | Yes |
| Read own traffic buckets | Yes | Yes |
| Read own maintenance, challenge and isolated bans | Yes | Yes |
| Change own maintenance and challenge switches | No | Yes |
| Add or remove isolated bans for own site | No | Yes |
| Global data, configuration, rule changes and other sites | No | No |

The server supplies the site for event and history queries when omitted.
For other reads and the site ban endpoints include `?site=shop`. Use the
body's `site` field for switch updates. Out-of-scope requests return 403.

## Management audit

`GET /v1/audit` returns up to 500 entries, newest first. The built-in
listener records signed POST, PUT and DELETE requests, including previews,
and permission denials after authentication. Each entry contains `at`
(Unix seconds), `actor` (first 16 hexadecimal characters of SHA-256 of the
access key ID), `role`, target `site` when available, `method`, `path` and
HTTP `status`. The log omits request bodies, headers and query strings.

`source` is `postgres` for shared history, `memory` for one process without
database storage, or `fallback` for the local log during a database read
failure. Global PostgreSQL retention applies. Writes are best effort and
do not roll back the original operation. Check `write_errors` on each
replica for missed database writes since startup. Invalid signatures and
successful reads are outside this log.

## Request rule simulation

The main administrator can send a signed `POST /internal/rules/simulate` to the
built-in engine. Use synthetic or sanitized data only.

```json
{
  "site": "shop",
  "method": "GET",
  "target": "/catalog?q=books",
  "headers": {"Accept": "application/json"},
  "body": "",
  "extra_exclusions": []
}
```

The response contains the site's `mode` and the first request rule match
(`rule`, `category`, `severity`) for `current` and `candidate`, or `null` for
no match. Both runs use the same installed snapshot. The candidate appends
the supplied exclusions. The endpoint accepts up to 64 KiB of JSON, 32
headers and 16 additional exclusions. Cookie and authorization headers are
refused. It never forwards traffic, changes policy or creates traffic events.
The management audit records the operation. IP policies, routing, challenge,
rate limits, response rules and streaming are outside this comparison.

## Traffic

`GET /v1/traffic?site=shop&minutes=15` returns the receiving replica's most
recent 1–60 minute buckets (default 60), including the current minute.
Site credentials are restricted to their site. Each key in `sites` is a site
name. Within a site the keys are Unix minutes, then configured endpoint
labels. `minute` is the server's current Unix minute.

The longest matching `traffic_endpoints` prefix wins at a path segment
boundary. The label `/` matches only the root. Unmatched paths use `other`.
Counters include `requests`, `client_errors` (4xx), `server_errors` (5xx)
and a non-cumulative `latency` histogram. Bucket upper bounds in milliseconds
are in `latency_ms`. The last bucket is unbounded. A request counts when
response headers are ready, including upstream wait and excluding subsequent
streaming. Requests that fail site or client identification are excluded.
The window survives site edits within the same process. A restart resets it.

## Statistics and runtime

### `GET /v1/stats`

| Field | Description |
|---|---|
| `stats.total_requests`, `stats.total_events` | Counters |
| `stats.by_category` | Events per category |
| `mode` | `block` or `monitor` |
| `db` | PostgreSQL in use |
| `capabilities` | `database`, `reputation`, `challenge`, `maintenance` |
| `rate_limit` | Same object as [`/v1/rate-limit`](#rate-limit) |
| `rules` | Same object as [`/v1/rules/status`](#rules) |
| `log_dropped`, `log_write_errors` | Event log file counters |
| `db_written`, `db_dropped`, `db_write_errors`, `db_request_write_errors`, `db_request_dropped` | Present with PostgreSQL |

With PostgreSQL the counters cover all replicas. `503` when the database cannot
be read.

### `GET /v1/runtime/status`

```json
{
  "available": true,
  "mode": "block",
  "challenge_enabled": true,
  "rate_limit_enabled": true,
  "categories": {"sql_injection": true, "xss": true},
  "persistent": false,
  "version": 0,
  "applied_version": 0,
  "updated_at": null
}
```

Settings cannot be changed through the API; `persistent`, `version`,
`applied_version` and `updated_at` are placeholders.

### `GET /v1/frameworks`

What the engine has learned about the framework of each site, from the
[framework rules](../playbooks.md#frameworks) in `frameworks_dir`. Without
`frameworks_dir` the answer is `{"enabled": false}`.

```json
{
  "enabled": true,
  "frameworks": ["nextjs"],
  "sites": [
    {"site": "shop", "frameworks": [
      {"name": "nextjs", "status": "detected", "signals": 2, "threshold": 1,
       "version": null, "clean_pages": 0}
    ]}
  ]
}
```

`status` is `detected`, `absent` (500 HTML pages without a signal) or `unknown`
(not enough seen yet). Sites that have not sent a request yet are not listed.
What a site has learned is kept in memory and starts over after a restart.

### `GET /metrics`

```text
# TYPE waf_requests_total counter
waf_requests_total 12135
# TYPE waf_events_total counter
waf_events_total 129
# TYPE waf_events_by_category counter
waf_events_by_category{category="sql_injection"} 26
```

Metric families: `waf_requests_total`, `waf_events_total`,
`waf_events_by_category`, `waf_rule_reload_{attempts,successes,failures}_total`,
`waf_rule_snapshot_version`, `waf_rule_persistent_version`,
`waf_rule_{request,response}_count`,
`waf_rate_limit_{enabled,configurable,fallback,redis_errors}`,
`waf_event_log_{dropped,write_errors}_total` and, with PostgreSQL, `waf_db_*`.

### `GET /v1/migrations`

`{"enabled": false}` without PostgreSQL, otherwise:

```json
{
  "enabled": true,
  "status": {
    "table": "waf_migrations",
    "clean": true,
    "applied": [{"id": 1791326328638, "name": "InitialState", "applied_at": "2026-12-01T04:26:02Z"}],
    "pending": [],
    "drifted": [],
    "unknown": []
  }
}
```

## Client IP diagnostics

Send a signed `POST /internal/client-ip/resolve` with the direct socket peer
and optional `forwarded_for` and `cf_connecting_ip` strings. For example:

```json
{"peer":"192.0.2.10","forwarded_for":"203.0.113.19, 192.0.2.1"}
```

With both proxies trusted, the result is
`{"trusted_peer":true,"resolution":{"ip":"203.0.113.19","source":"x-forwarded-for","skipped_hops":1}}`.
The source may also be `peer` or `cf-connecting-ip`. A null resolution
means the proxy would reject the metadata. HTTP 400 indicates invalid input.
The single-process WAF uses the same resolver as ingress. This endpoint
does not inspect live packets or update any proxy list. It is unavailable
with a separate client IP module.

## Events

### `GET /v1/events` and `GET /v1/history`

Both return the newest events first.

| Query | Description |
|---|---|
| `limit` | 1 to 1000, default 100 |
| `before_id` | Return events older than this id (pagination) |
| `site`, `category`, `severity`, `ip` | Exact filters |
| `ray` | 16 hexadecimal characters from `X-WAF-Ray` |

```json
[
  {
    "id": 3717,
    "time": "2026-12-01T08:33:23.929845Z",
    "site": "api",
    "ip": "172.31.77.1",
    "method": "GET",
    "path": "/search?q=%5BREDACTED%5D",
    "category": "sql_injection",
    "rule": "sqli-union-select",
    "severity": "high",
    "action": "blocked",
    "user_agent": "curl/8.19.0",
    "detail": "ray=f0bcef09d2b09209"
  }
]
```

To page, pass the smallest `id` you received as `before_id`. Without PostgreSQL
the latest 1000 events in memory are searched. If the database fails,
`/v1/events` answers `503` and `/v1/history` `500`.

### `GET /v1/top-ips`

Addresses with block or challenge events. Requires PostgreSQL; returns `[]`
without it.

| Query | Description |
|---|---|
| `hours` | Window, 1 to 8760, default 24 |
| `limit` | 1 to 200, default 20 |

```json
[
  {
    "ip": "172.31.77.1",
    "count": 5,
    "categories": ["data_leak", "sql_injection", "xss"],
    "sites": ["api"],
    "last_seen": "2026-12-01T08:33:23.929845Z"
  }
]
```

## Rules

### `GET /v1/rules`

```json
{"sql_injection": true, "xss": true, "ssrf": true}
```

### `GET /v1/rules/status`

```json
{
  "version": 1,
  "persistent_version": 1,
  "directory": "/opt/waf/rules",
  "loaded_at": "2026-12-01T08:32:57.571080004Z",
  "request_rules": 57,
  "response_rules": 7,
  "site_rules": {
    "web": {"request_rules": 57, "response_rules": 7, "enabled_request_rules": 57, "enabled_response_rules": 7}
  },
  "digest": "bcdeb67a…",
  "source_digest": "bcdeb67a…",
  "source_changed": false,
  "categories": {"sql_injection": true},
  "reload_attempts": 0,
  "reload_successes": 0,
  "reload_failures": 0,
  "rollback_available": false,
  "history_depth": 0,
  "history_persistent": true
}
```

`source_changed: true` means the local rule files differ from the active set; see
[rule versions](../rules.md#rule-versions-with-postgresql).

### Review and activate rules

On the single-process proxy, `GET /v1/rules/versions` returns the active
`digest`, `version`, the current on-disk `source_digest` (null if unreadable),
`persistent` and a `history` array of up to five previous digests, newest
first. With PostgreSQL, `version` is the shared version installed on this
replica. Wait for a nonzero version before making changes.

Send the following fields as JSON to `POST /internal/rules/preview`.

| Field | Meaning |
|---|---|
| `base_digest`, `base_version` | Active digest and version returned by the versions endpoint |
| `source` | True to publish the files on disk, false to restore a retained snapshot |
| `digest` | Reviewed source digest or a retained digest |

The response lists `changes` with a rule name, site (null for the core rules)
and change type (`added`, `removed`, `changed`, `moved`). An empty list can
mean only file formatting changed. To activate, submit the same selection to
`POST /internal/rules/activate`. A successful response gives the new version
and digest. A restore creates a new version. A stale selection returns 409,
invalid rules return 422 and unavailable storage returns 503.

With PostgreSQL, publication commits before the replicas poll. Check each
replica's installed version and digest after publishing. Without PostgreSQL
history is process-local and restarting reloads the rules from disk. Neither
operation modifies the source files. To review every change before it becomes
active, set `rule_reload_interval_seconds: 0` on every replica.

## Rate limit

`GET /v1/rate-limit`

```json
{
  "enabled": true,
  "configurable": true,
  "backend": "redis",
  "fallback": false,
  "redis_errors": 0,
  "profiles": [
    {"name": "login", "path": "^/login$", "methods": ["POST"], "navigation_only": false,
     "requests_per_second": 1.0, "burst": 5.0, "ban_seconds": 10},
    {"name": "default", "path": ".*", "methods": null, "navigation_only": false,
     "requests_per_second": 100.0, "burst": 300.0, "ban_seconds": 5}
  ],
  "skip_paths": ["^/_next/static/"],
  "active_bans": [
    {"site": "api", "ip": "172.31.77.1", "profile": "login", "until": "2026-12-01T08:34:02.809494018Z", "level": 1}
  ],
  "ban_scope": "observed_on_this_instance"
}
```

`active_bans` lists unexpired bans seen by this process only.

## Bans

Requires reputation (PostgreSQL); otherwise `503 Reputation is disabled`
("reputation disabled").

### `GET /v1/bans`

```json
[
  {
    "ip": "203.0.113.10",
    "reason": "documentation example",
    "source": "manual",
    "created_at": "2026-12-01T08:33:24.731975Z",
    "expires_at": "2026-12-01T09:33:24.731665Z"
  }
]
```

`expires_at` is `null` for permanent bans.

### `POST /v1/bans`

| Field | Required | Description |
|---|---|---|
| `ip` | yes | IPv4 or IPv6 address (not a range) |
| `reason` | no | Default `manuel ban` ("manual ban") |
| `hours` | no | 0 to 8760; `0`, the default, is **permanent** |

```json
{"ip": "203.0.113.10", "reason": "credential stuffing", "hours": 24}
```

```json
{"status": "banned", "ip": "203.0.113.10"}
```

| Error message | Meaning |
|---|---|
| `ip is required` | Missing `ip`, invalid JSON or unknown field |
| `A valid IP address is required` | Not a valid address |
| `Duration must be between 0 and 8760 hours` | `hours` out of range |

### `DELETE /v1/bans?ip=<address>`

```json
{"status": "unbanned", "ip": "203.0.113.10"}
```

The answer is the same when the address was not banned.

### Site bans

For a site with [isolated reputation](../client-policies.md#site-reputation),
use the following signed endpoints. The body and response formats match the
shared ban operations above. Include the query string in the signature.

| Method | Path |
|---|---|
| GET | `/internal/site-bans?site=shop` |
| POST | `/internal/site-bans?site=shop` |
| DELETE | `/internal/site-bans?site=shop&ip=203.0.113.10` |

Unknown, shared and disabled sites return 404. The endpoints require the
built-in reputation service. `/v1/bans` always targets the shared list.

## Challenge

Statistics and site endpoints answer `503 Challenge is not configured`
("challenge not configured") when the challenge is disabled.

### `GET /v1/challenge`

```json
{
  "enabled": true,
  "pages_issued_total": 0,
  "verification_attempts_total": 0,
  "verified_total": 0,
  "rejected_total": {},
  "storage_errors_total": 0,
  "replay_entries": 0,
  "replay_capacity": 100000,
  "solve_duration_count": 0,
  "solve_duration_sum_seconds": 0.0,
  "solve_duration_buckets": [{"le": 0.1, "count": 0}, {"le": 0.5, "count": 0}]
}
```

### `GET /v1/challenge/sites`

Optional, repeatable `site` parameters (at most 64) add sites to the answer.

`GET /v1/challenge/sites?site=web`

```json
{
  "sites": {
    "api": {"configured": false, "enabled": false, "override": null},
    "web": {"configured": null, "enabled": true, "override": null}
  }
}
```

| Field | Description |
|---|---|
| `configured` | Value of `challenge.sites.<site>.enabled`; `null` when unset |
| `override` | Run-time override; `null` when none |
| `enabled` | Effective state |

The listing contains configured and overridden sites. The API does not check that
a requested name is a real site.

### `PUT /internal/challenge/sites`

Both fields are required. `null` removes the override.

```json
{"site": "web", "enabled": false}
```

```json
{"sites": {"web": {"configured": null, "enabled": false, "override": false}}}
```

Invalid input: `400 site and enabled (true, false, or null) are required`.

### `GET /v1/defense`

```json
{
  "enabled": true,
  "store_enabled": true,
  "store_errors_total": 0,
  "known_visitors_tracked": 1,
  "sites": [
    {"site": "api", "level": "normal", "level_num": 0, "rps": 4.0, "baseline_rps": 20.0,
     "difficulty_floor": 0, "escalations_total": 0,
     "window_requests": 4, "window_blocked": 4, "window_offenders": 1}
  ]
}
```

Without adaptive difficulty: `{"enabled": false, ..., "sites": []}`.

## Maintenance

`503 maintenance state unavailable` when maintenance is not configured or the
switch cannot be read. There is a global switch and one per site; a site is in
maintenance when either is on.

### `GET /v1/maintenance`

The global switch and an overview of the sites:

```json
{
  "enabled": false,
  "version": 1796116976,
  "sites": {
    "blog": {"enabled": false, "version": 0, "managed": true, "active": false},
    "console": {"enabled": false, "version": 0, "managed": false, "active": false},
    "shop": {"enabled": true, "version": 1796116988, "managed": true, "active": true}
  }
}
```

| Field | Description |
|---|---|
| `enabled`, `version` | The switch |
| `managed` | `false` for sites excluded in the configuration |
| `active` | Whether the site's visitors currently get the maintenance response |

`GET /v1/maintenance?site=shop` returns only that switch:
`{"enabled": true, "version": 1796116988}`.

### `PUT /internal/maintenance`

| Field | Required | Description |
|---|---|---|
| `site` | no | Site to switch; omit it for the global switch |
| `enabled` | yes | |
| `version` | yes | Positive; a timestamp is convenient |

```json
{"site": "shop", "enabled": true, "version": 1796116988}
```

The response is the new switch: `{"enabled": true, "version": 1796116988}`.
Unknown fields are rejected, so a misspelled `site` cannot switch every site.

| Status | Message |
|---|---|
| `400` | `enabled and a positive version are required` (invalid body), `site is excluded from maintenance` |
| `404` | `unknown maintenance site` |
| `409` | `stale maintenance version`: older than the current version of that switch |

> `"enabled": true` takes the site, or all managed sites, out of service
> immediately.

## Site settings

Sites, their hosts, upstreams, modes, allowed methods and paths and limits can
be edited while the proxy runs. An edit is a **draft** first; it changes
nothing until it is **published**. Every publish becomes a numbered revision
that can be restored. See [Managing sites](../site-settings.md) for the
workflow, what applies immediately and what does not.

These endpoints answer `501` when the proxy runs on the
[modular runtime](../modules.md), which has no live settings yet.

### `GET /v1/config`

```json
{
  "source": "managed",
  "published": {"revision": 3, "updated_at": 1796156536, "note": "add shop", "sites": [ ... ]},
  "draft": {
    "base_revision": 3,
    "updated_at": 1796156600,
    "sites": [ ... ],
    "changes": [{"site": "shop", "kind": "changed", "fields": ["upstream"]}]
  },
  "pending_restart": []
}
```

- `source` is `file` until the first publish, then `managed`.
- `draft` is `null` when nothing is being edited. `changes` lists sites
  that are `added`, `removed` or `changed`, with the names of the changed settings.
- `pending_restart` lists listen addresses that no listener serves yet.
- `pages.enabled` is `true` when [`pages_dir`](../configuration.md) is set, and
  `draft.page_changes` lists [page files](#pages-in-the-draft) edited in the draft.

A site has the keys of a [site in the configuration file](../configuration.md#sites).

### `POST /internal/config/validate`

Checks sites with the rules used at startup and reports what would change.

```json
{"sites": [ ... ]}
```

```json
{"valid": true, "changes": [{"site": "shop", "kind": "added", "fields": []}]}
```

Invalid sites answer `422` with the reason, for example
`{"error": "duplicate or empty host \"shop.example.com\""}`.

### `PUT /internal/config/draft`

Saves the complete set of sites as the draft after validating it. It answers like
`GET /v1/config`. An invalid draft is refused with `422` and nothing is saved.

### `DELETE /internal/config/draft`

Discards the draft and answers like `GET /v1/config`.

### `POST /internal/config/publish`

```json
{"note": "add shop", "base_revision": 3}
```

`note` is optional (200 characters). `base_revision` is the revision the editor
saw; if the published settings moved since, the answer is `409`. Without a draft
the answer is `409` too. On success the new revision is live and the answer is
like `GET /v1/config`. A configuration the proxy cannot apply answers `500` and
leaves the live settings and the draft untouched.

### `GET /v1/config/revisions`

```json
{"revisions": [{"revision": 3, "updated_at": 1796156536, "note": "add shop", "sites": 2, "pages": 3}]}
```

Newest first. The last 100 revisions are kept.

### `GET /v1/config/revision?revision=<n>`

Returns `{revision, updated_at, note, sites, pages}`, where `pages` maps page paths to file text (absent when pages were not managed); `404` for an unknown revision.

### Pages in the draft

Challenge and maintenance [page files](../page-templates.md) are edited in the
same draft as the sites. Saving a file changes nothing that is live; **publish**
makes the sites and the pages live together, and a revision keeps both, so
rollback restores both. Requires [`pages_dir`](../configuration.md); without it
these calls answer `409`.

A page is addressed as `<host>/<challenge|maintenance>/<file>`, for example
`shop.example.com/maintenance/index.html`. The host is a lowercase host name or
`_default`; the file is one of `index.html`, `theme.css`, `vars.json`,
`src/styles.css`, `src/runtime.js`, `src/app.js` and, per kind, `src/pow.js`
(challenge) or `src/api.js` (maintenance). Files are limited to 256 KiB, a page
set to 256 files and 2 MiB.

`GET /v1/config/pages` answers
`{"published": [{"path", "size"}], "draft": [...] | null, "changes": [{"path", "kind"}]}`.
`draft` is `null` until a page is edited; `kind` is `added`, `removed` or `changed`.

`GET /v1/config/page?path=<path>[&source=published]` answers
`{"path", "source": "draft" | "published", "content"}`, taken from the draft when
pages were edited there.

`PUT /internal/config/page` with `{"path": "...", "content": "..."}` saves one
file in the draft. The first edit starts the page set from the live files. `index.html`
must parse as a Liquid template, `vars.json` must be a JSON object; otherwise `422`.
It answers like `GET /v1/config`, where `draft.page_changes` lists the edits.

`DELETE /internal/config/page?path=<path>` removes a file from the draft
(`404` if the draft does not have it).

Publishing writes the files below `pages_dir`, applies the settings and, if the
proxy cannot apply them, puts the previous files back. Other files in `pages_dir`
are left alone.

### `POST /internal/config/rollback`

```json
{"revision": 2}
```

Publishes the sites of that revision as a new revision (`Restored revision 2`).
An unknown revision answers `404`.

## Identity link

`POST /internal/identity/link` tells the WAF that a signed-in user moved to a new
address, which then gets a time-limited exemption from the browser challenge.
Requires `identity.link_trust_hours`; see
[upstream integration](upstream-integration.md#identity-links).

| Field | Required | Description |
|---|---|---|
| `account_ref` | yes | 1 to 128 characters: letters, digits, `_ - . :` |
| `new_ip` | yes | Public address |
| `old_ip` | no | Public address the user had before |

```json
{"account_ref": "user-1024", "new_ip": "198.51.100.20", "old_ip": "198.51.100.7"}
```

```json
{"vouched": true}
```

`vouched: false` means no trust was granted, for example because of an active ban
or a recent block.

| Status | Message |
|---|---|
| `400` | `account_ref and new_ip are required`, `new_ip must be a public IP address`, `old_ip must be a public IP address` |
| `503` | `identity linking is not enabled`, `waf data unavailable` |

## Member device association

`POST /internal/identity/device/v1` is a signed server-to-server management API.
Enable `challenge.device_recognition` and shared Redis first. In the built-in
management API only the primary administrator key can call it; the modular API
requires the `identity.link` scope. Never expose management credentials to a
browser. The application must authenticate the member itself and obtain the
`__Host-waf_device` cookie from that same authenticated request.

```json
{"site":"shop","host":"shop.example.com","account_ref":"opaque-member-reference","device_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","action":"link"}
```

`site` and `host` must match the device's challenge scope. Use a stable,
site-specific pseudonymous account reference, not an email address or other
direct personal identifier. `account_ref` accepts 1–128 ASCII letters, digits,
`_`, `-`, `.` and `:`. The WAF stores only a keyed digest of the account
reference, never the raw reference or device cookie. Protect request bodies and
avoid logging them in applications, proxies and clients.

Actions are `link`, `status`, `unlink` and `revoke_all`. The first three require
`device_id`; `revoke_all` requires it to be omitted and invalidates all links
for that account within the given site and host. Responses contain `outcome`:
`linked`, `unlinked` or `revoked`. A device linked to another account returns
`409`; unlink it from that account before linking it to another. Missing or
expired devices return `404`. Invalid input returns `400`; unavailable or
disabled device recognition returns `503`.

When `challenge.device_score_observation` is enabled, the same signed endpoint
accepts `action: "score"` with the same site, host, account and device ID.
It returns `{"outcome":"score","score":{"version":1,"score":45,"history":[...]}}`
only while the device is linked to that account and the account generation is
current. A missing score, expired device or revoked link returns 404. A disabled
score feature or storage failure returns 503. Score and event history contain
no raw device ID or account reference. The score is observational and must not be
used to grant clearance, block requests or make account decisions.

Associations do not extend device expiry, grant clearance, change challenge
policy or revoke the application session. After bulk revocation a new verified
login may explicitly link a device again. On logout the application may unlink
that browser; for a compromised account it can revoke all links in the scope.
Revoking a browser's device cookie
also removes its association. Site and host boundaries remain independent.

## Modular runtime

In the [modular runtime](../modules.md) the `rest-api` and `admin` modules serve
the same paths with the same signature scheme. `HEAD` is treated as `GET`, and
`GET /__waf/modules` returns module status. An endpoint is available only when
the module behind it is enabled; request bodies are limited to 64 KiB.
