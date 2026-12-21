# Browser challenge

The challenge makes a visitor's browser solve a proof of work before the request
reaches your application, and refuses clients that show signs of browser
automation.

## Requirements

- `WAF_CHALLENGE_SECRET`, at least 32 bytes, identical on all replicas.
- Redis (`redis.url`) so a proof cannot be reused across replicas. A single
  process may set `allow_local_replay_storage: true` instead; with several
  replicas that setting lets each replica accept the same token once.

The challenge page is built in; [change it](#custom-pages) globally or per site.

```yaml
challenge:
  enabled: true
  mode: pow            # or: interactive
  difficulty: 15
  ttl_seconds: 86400

redis:
  url: "${WAF_REDIS_URL}"
```

If a configured Redis is unreachable, proofs are rejected.

## Enable it in the Compose setup

The default Compose setup has no Redis, so the challenge is off. To turn it on:

1. Create `compose.override.yaml` next to `compose.yaml`:

   ```yaml
   services:
     redis:
       image: redis:7-alpine
       restart: unless-stopped
       command: [redis-server, --maxmemory-policy, noeviction]

     waf:
       depends_on: [redis]
   ```

2. Add `WAF_CHALLENGE_SECRET=<random value of 32 bytes or more>` to `.env`.
3. In `apps/engine/waf.compose.yml` or your own
   [`WAF_CONFIG`](multi-site.md#with-docker-compose) file, set `redis.url` to the
   Redis service address. Add the top-level `redis` section if it is missing.

   ```yaml
   redis:
     url: "redis://redis:6379/0"
   ```

   Add `enabled` and the `console` site override to the existing `challenge`
   section. The section in the default Compose configuration then looks like
   this:

   ```yaml
   challenge:
     site_overrides_file: /var/lib/waf/site-overrides.json
     enabled: true
     sites:
       console:
         enabled: false
   ```

4. Rerun the setup script.

The `console` entry keeps the management console free of the challenge.

## When a request is challenged

All of these must hold:

- the WAF runs in `block` mode;
- the challenge is enabled for the site;
- the client address is not in `ip_filter.allow`;
- the request is a `GET` for a non-exempt path, **or** the path is
  [shielded](protection.md#shielded-paths);
- the current policy requires a proof (`always_challenge`, or a raised
  [adaptive level](#adaptive-difficulty)).

Verified search crawlers reading public pages are exempt.

A page request without a valid clearance receives the challenge page with status
`503` and the headers `x-waf-challenge: 1`, `x-waf-challenge-level` and
`x-waf-ray`. A shielded path answers `403` with `"reason": "path_shield"`
instead of a page.

The proxy only sends HTML for a GET accepting `text/html`. When present,
`Sec-Fetch-Mode` and `Sec-Fetch-Dest` must indicate a document navigation.
An explicit `navigate` mode also accepts destination `empty`, which browsers
may send when a service worker forwards a navigation with `fetch(request)`.
Background requests such as Next.js RSC, Nuxt payloads, prefetches, range
reads and API calls without HTML acceptance get `403` JSON with
`reason: "challenge_required"` and the same challenge headers when they
need verification. Neither response reaches the application. The explicit
`challenge.page` RPC still returns the HTML template.

Handle that response before parsing application data. Offer a full browser
navigation to a protected page on the same origin, then retry the read after
verification. Do not automatically replay writes. A legacy client requesting
HTML without fetch metadata can still receive the page.

The browser tests in `apps/console/tests/challenge.spec.mjs` exercise the
shipped page in Chromium with a local verification stub. They check proof
generation, a failed attempt, manual retry, cookie delivery and navigation
back to the original query string. `scripts/test_challenge.py` separately
tests proxy enforcement, including automation rejection with a cookie.

> Because only `GET` requests (and shielded paths) are challenged, the challenge
> does not protect other methods. Use [rate limits](rate-limiting.md) and
> shielded paths for those.

### Exempt paths

Without `exempt_paths` these are exempt, together with `paths.static_paths` and
everything under `/__waf/`:

```text
^/_next/static/
\.(?:js|mjs|css|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|bmp|webmanifest)$
^/robots\.txt$
^/sitemap
^/\.well-known/
^/health$
^/(?:api/)?(?:auth/|search)
```

Note the last entry: authentication and search routes are exempt by default.
Setting `exempt_paths` replaces the list. `allowed_paths` does not disable the
challenge, and the verification endpoint stays reachable regardless of it.

### Per-site settings

`challenge.sites.<site>` accepts `enabled`, `always_challenge`, `exempt_paths`,
`profile` and [`pages_dir`](multi-site.md#site-pages). Omitted values come from
the global policy. A site list replaces
the global one, and `[]` removes all exemptions. The legacy
`sites[].challenge: true` turns `always_challenge` on when the site setting is
absent.

With `challenge.enabled: true`, a built-in proxy can publish a site profile
through the same draft and rollback workflow as other site settings.

```yaml
sites:
  - name: shop
    listen: "0.0.0.0:8080"
    upstream: "http://shop:3000"
    challenge_profile:
      mode: interactive
      difficulty: 16
      ttl_seconds: 3600
```

The site field replaces the entire `challenge.sites.shop.profile` block when
present. Each omitted key uses the global default. The challenge module accepts
the same profile under `sites.shop.profile` in its own settings.
Modes are `pow` and `interactive`, difficulty is 1–20 bits, and clearance
lifetime is 1–2,591,940 seconds. The effective base profile appears in
`GET /v1/challenge/sites?site=shop`. Risk and adaptive settings can still
adjust the proof. Each request checks an existing cookie against the current
mode, difficulty and lifetime. Extending the lifetime cannot extend a signed
expiry. IP trust and risk history remain shared.

Sites can be switched at run time through the
[management API](api/management-api.md#challenge). Changes are shared through
Redis; a single process without Redis stores them in `site_overrides_file`.

## Proof

The page computes a nonce such that `SHA-256(token + ":" + nonce)` starts with
the required number of zero bits, then posts it to `/__waf/challenge`. On success
the WAF sets the `__waf_clearance` cookie (`HttpOnly`, `SameSite=Lax`). Proof and
cookie are bound to the site, host, scheme, client address and User-Agent. In
`interactive` mode, and for risky clients, the visitor also confirms with a
click.

## Automation blocking

On challenged requests:

- a `User-Agent` or `Sec-CH-UA` containing HeadlessChrome, Playwright,
  Puppeteer, PhantomJS or Selenium gets `403` with `"reason": "automation"`,
  even with a clearance cookie;
- the bundled page reports `navigator.webdriver`, attempts to hide it, headless
  browser traces and an emulated viewport. Such a client gets no clearance.
- in interactive mode the bundled page ignores script-dispatched clicks and
  pointer or touch events and does not invent missing interaction counts.
  Keyboard and assistive-technology button activation remain supported.

Crawler and scraper policies run first, so some automated clients are already
refused with `"reason": "ai_bots"` or by User-Agent rules.

**Limits.** This is a deterrent, not proof of a human:

- page signals are reported by the client. A browser started with the automation
  flag off and without an emulated viewport, a patched browser, or a script that
  builds its own proof can pass. Trusted browser events can also be generated by
  browser automation; the event checks only deter basic in-page scripts;
- exempt paths and requests that need no challenge are not checked;
- known visitors exempted by `adaptive.exempt_known` do not see the page and only
  get the header check. Set it to `false` for the strictest behaviour;
- a clearance solved in an ordinary browser may be reused by a script that
  presents the same address and User-Agent;
- your own end-to-end tests and monitoring are blocked too. Give them an allowed
  address or an exempt path.

## Device recognition (observation only)

Device recognition is disabled by default. To enable it, configure the WAF or
challenge module with:

```yaml
challenge:
  device_recognition: true
```

In standalone challenge module settings, put `device_recognition: true` at the
top level instead. Shared Redis and HTTPS are required. After a successful
proof the WAF sets a host-only `__Host-waf_device` cookie with `Secure`,
`HttpOnly`, `SameSite=Lax`, `Path=/` and a 30-day lifetime. The random 256-bit
value is not an account identifier. Redis stores a hash of the value under a
site, scheme and host scoped key with the same expiry; it stores no IP address
or User-Agent in this record. A valid existing cookie is retained after a
subsequent proof, even when the client's IP address changes. Cookie deletion,
expiry, a new browser, or a different site/host produces a new device.

Recognition is observation only. It does not issue clearance, exempt a request,
change risk, or override a ban or any WAF rule. Existing clearance remains
bound to the original IP. Recognition is checked only when a request reaches
the challenge gate; the process-local `device_issued_total`,
`device_recognized_total` and `device_storage_errors_total` in
`GET /v1/challenge` describe events, not unique visitors. A storage failure
does not deny or grant access and does not replace the existing device cookie.

To revoke the current browser's device record, send a same-origin HTTPS `POST`
to `/__waf/challenge` with header `X-WAF-Device: forget` and the browser's
cookies. A `204` response deletes the record and expires the device cookie;
`503` means deletion was unavailable. This does not revoke clearance or an
application session. The browser can revoke an existing record even after the
operator disables device recognition. A deleted cookie or expired Redis record is not recognized.
Clients cannot use this endpoint to identify or revoke another browser unless
they possess its cookie. Plan retention and disclosure for your deployment.

## Risk

With `risk.enabled` the WAF weighs recent blocks, active PostgreSQL bans and an
optional reputation service. Clients rated `unknown`, `suspicious` or
`malicious` must complete an interactive proof with 1, 3 or 5 extra bits, and
the following clearance is limited to `risky_ttl_seconds`. An active ban or a
`malicious` rating cannot be bypassed with a clearance or a visitor exemption.

With `reputation_url` the resolved client address is sent to that service as the
`ip` query parameter. If it fails, `fail_mode: challenge` rates the client
`unknown`; `allow` keeps using local signals.

## Adaptive difficulty

`adaptive.enabled` watches a sliding traffic window per site and raises the level
and difficulty during attacks; the level drops one step per `cooldown_seconds`
once traffic calms. With Redis, counters and levels are shared between replicas;
if Redis then fails, requests that cannot complete the decision are not
forwarded. Without Redis every replica keeps its own window.

Known visitors are recognized by clean request count, distinct five-minute
activity slots, first seen time and recent blocks. PostgreSQL persists this
history; without it the history lives in process memory.

`GET /v1/defense` shows levels and counters.

## Statistics

`GET /v1/challenge` reports issued pages, attempts, successes, rejections by
reason and solve time buckets.

It also reports `decisions_total`, a process-local counter by decision reason.
The same counts are exported as `waf_challenge_decisions_total{reason="..."}`.
Reasons include `challenge_required`, `clearance_or_vouch`, `known_visitor`,
`shield_required`, `verified_crawler`, `policy_not_required` and automation
decisions. Available reasons depend on the proxy or module gateway path. The
clearance and database vouch checks share a reason because they use the same
existing pass check. Counts reset when the process restarts; collect them from
each replica and use a monitoring system for time ranges. They describe decisions,
not unique visitors or completed challenges. Requests outside the challenge gate
are not counted. At debug level, structured `challenge decision` logs include the
site and reason; separate `challenge assessment` logs include the risk level,
proof mode and difficulty. They omit the client address, cookie, token and path.
Page issuance and verification success or rejection also emit site-scoped debug
logs; rejections include their reason.

`site_stats` contains per-site page, verification and decision counts for this
process. It tracks site names of at most 128 bytes; updates with an empty or
longer name are counted in `site_stats_dropped_total`. It resets on restart and
is not aggregated across replicas. Memory usage grows with the number of distinct
site names recorded by the process.
The console displays the connected process's counters, not cluster totals.
Redis-backed measurement site discovery uses the shared registry.

`measurement` reports observed session outcomes by site over the last 23 hours.
The reported exit rate excludes pending and unknown outcomes and is calculated
only from tracked sessions. See [session measurement](challenge-session-measurement.md)
for coverage and capacity limits.

Page issuance and successful verification are separate counters, not a direct
abandonment measure: retries, expiry and cross-replica handling can affect them.

## Custom pages

A page directory (`challenge.pages_dir` or `challenge.sites.<site>.pages_dir`)
may contain `index.html`, `src/styles.css`, `theme.css`, `src/runtime.js`,
`src/pow.js` and `src/app.js`. Files you leave out come from the
[next level](multi-site.md#site-pages), ending with the built-in page.

The page is a [Liquid template](page-templates.md). It must print `{{ waf.token }}`,
`{{ waf.difficulty }}`, `{{ waf.mode }}` and `{{ waf.target }}` and stay under
256 KiB when rendered; `{{ waf.ray }}`, `{{ waf.risk }}`, `site` and `vars` are
optional. The built-in scripts expect the element ids of the built-in
`index.html`.


## Device score observation

Enable `challenge.device_recognition: true` and shared Redis, then set
`challenge.device_score_observation: true` (or the same top-level setting in
the standalone challenge module). It defaults to false. The model is version 1
and applies only to a previously verified, scoped device. Its starting score is
20; a successful challenge proof adds 10 once per UTC day, and a successful
signed member-device `link` assertion adds 15 once per UTC day, capped at 100.
The Redis server supplies the clock and applies updates atomically across
replicas. Retried or concurrent events on the same UTC day cannot earn extra
points. Applications must send `link` only after an actual authenticated login;
a link assertion is not independent evidence that login occurred.

This initial model measures positive evidence only. It does not incorporate
failed challenges, WAF blocks, inactivity decay, or a calibrated fraud
probability. Scores are not comparable to an established risk threshold and
must not influence clearance or any enforcement decision. The signed
[member-device API](api/management-api.md#member-device-association) exposes
the current score and up to 16 recent changes for a currently linked account.
Scores are scoped by site and HTTPS host, expire no later than their device, and
are atomically removed when the browser forgets its device. Storage failures
do not stop challenge verification; `device_score_errors_total` in challenge
status reports recording failures and `device_score_observation_enabled`
reports whether collection is enabled. Existing devices receive a score on their
next successful proof or link event; they are not backfilled.
