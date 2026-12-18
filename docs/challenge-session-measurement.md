# Challenge session measurement design

The built-in page reports exit events and the WAF records successful proofs.
Redis stores a hashed token identifier and session state, with an atomic hourly
index. The status endpoint reads recorded sessions from the last 23 hours.
Only recorded sessions are included; missed writes and missing browser reports
mean that the rate is a sample and its coverage is not known. The process-local
`measurement_errors_total` counts observed write errors, not failures on every
replica. A missing Redis dependency or read errors can make the initial metric
unavailable. The status endpoint starts a background refresh at most once per
30 seconds and returns the last successful snapshot while a refresh is running.
If a refresh fails, the last snapshot is marked stale and its last successful
time is reported. Site/hour buckets are read in pages of 512; the newest
second is excluded to reduce interference from concurrent index writes. Sessions
expire 24 hours after issuance. Local-only deployments do
not report this measurement. Custom page scripts may not report exits.

Each newly recorded session atomically registers its site in a shared hourly
Redis registry, so replicas discover sites independently of their local
diagnostic counters. Records created before the registry was introduced may not
be discoverable unless their site is configured or receives another recorded
session within the retained window.

## Definitions

One session is one rendered challenge page, identified by a random opaque ID.
It is not a user, login, browser or IP address. A retry that reloads the page
starts another session. A proof submission on the same page belongs to that
session. Successful verification is recorded by the server, not asserted by
the browser.

The measurement distinguishes:

* `pending`: the session has not reached a terminal outcome;
* `verified`: the WAF successfully issued clearance for its proof;
* `reported_exit`: the browser reported leaving before verification;
* `unknown`: the observation window ended without a reliable terminal event.

An exit report is an observed event, not proof of intent. Browsers can suppress
unload requests, lose network connectivity or terminate without running page
code. Page reloads and navigation to another verification page also generate
exit events. Therefore an exact count of human abandonment is not observable.
Report the *reported exit rate* as `reported_exit / (verified + reported_exit)`
and show the unknown count and its share alongside it. Do not include pending
sessions in a completed cohort. Always identify the observation window and time
range, and display no percentage when the denominator is zero.

## Required implementation properties

* Record creation before issuing the page, with an independent, short-lived,
  integrity-protected session identifier. Do not log raw tokens or addresses.
* Atomically associate a valid proof with its session and mark verification
  successful only after clearance has been issued. Duplicate submissions and
  reports must not increment outcomes twice.
* A browser exit report must be authenticated and bound to its originating
  challenge. Treat it as untrusted telemetry, never as an authorization signal.
  Do not accept raw site names or arbitrary identifiers as authority.
* Resolve races between a report and verification atomically: verification
  wins, including when an exit report arrives first. A late verification must
  correct the previously reported outcome exactly once.
* Use shared, durable state with atomic transitions and an expiry index so any
  replica can create, complete and finalize a session. A process restart or
  cross-replica request must not reset or double-count the cohort. Session
  retention, aggregate retention, capacity and clock semantics must be explicit.
* Track observation failures and coverage. A missing, expired, dropped or
  storage-failed session must not silently count as an exit or success. During
  a storage outage, preserve challenge enforcement and show the measurement as
  incomplete rather than producing a misleading percentage.
* Restrict site access, bound per-site cardinality and retention, and expose
  totals for the selected time window without leaking session IDs. Custom
  challenge pages that do not emit telemetry need an explicit coverage state.

## Validation before enabling the metric

Exercise success, duplicate events, reports arriving before and after success,
reloads, expiry, no-JavaScript and missing beacons. Test concurrent transitions,
multiple replicas, storage outages, restarts, cleanup, capacity limits, and
site isolation. Confirm that telemetry failure cannot grant or deny clearance.
