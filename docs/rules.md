# Rules

Rules are YAML files in `rules_dir`. Edit the rule sources in
[`o6-extra-rules/rules/commons`](https://github.com/yestefir/o6-extra-rules/tree/main/rules/commons).
Framework signatures and playbooks are also maintained in the separate
[o6-extra-rules repository](https://github.com/yestefir/o6-extra-rules). Its
[releases](https://github.com/yestefir/o6-extra-rules/releases) supply the signed
bundles used by the engine; changing the source repository alone does not update
an installed deployment.
The container verifies the pinned, signed rules release during its build and
installs it at `/opt/waf/rules`. The installed common files are:

| File | `kind` | Applies to |
|---|---|---|
| `request.yaml` | `request` | Requests |
| `response.yaml` | `response` | Upstream responses |
| `user-agents.yaml` | `user_agents` | The `User-Agent` header |

## Format

```yaml
version: 1
kind: request

patterns:
  - name: internal-debug-parameter
    category: reconnaissance
    severity: medium
    description: Blocks the debug switch of the legacy application.
    targets: [query, body]
    pattern: '(?i)\bdebug_token='
```

| Field | Description |
|---|---|
| `name` | Unique rule name, reported in events |
| `category` | Category used for toggles and exclusions |
| `detector` | Optional request detector. `regex` uses the pattern alone. `libinjection`, `xss_entities`, and `ssrf_urls` also run the named engine detector. Legacy rules without this field retain their category defaults. |
| `severity` | Free text such as `low`, `medium`, `high` or `critical` |
| `description` | Optional description of what the rule detects |
| `targets` | Request rules: `path`, `query`, `headers`, `body`. Response rules: `body`, `headers`. Omitted means all |
| `pattern` | Regular expression with Go (RE2) syntax: no lookaround or backreferences |
| `min_status` | Response rules only: apply when the status is at least this value |

Prefer patterns with a bounded match width, for example `\w{1,64}` instead of
`\w+`. Unbounded rules force a full-body scan, and an unbounded response rule
blocks streaming responses; see
[Streaming responses](protection.md#streaming-responses).

## Categories

The rules in o6-extra-rules use these categories: `auth_bypass`, `bad_user_agent`, `command_injection`,
`data_leak`, `deserialization`, `file_upload`, `header_injection`, `ldap_injection`,
`path_traversal`, `protocol`, `prototype_pollution`, `reconnaissance`,
`sql_injection`, `ssrf`, `template_injection`, `xss`, `xxe`.

Disable a category for all sites:

```yaml
rules:
  template_injection: false
```

## Exclusions

An exclusion skips checks for matching paths. Narrow it as far as you can.

```yaml
exclusions:
  - path: '^/admin/query$'
    rules: [sqli-union-select]
    methods: [POST]
    targets: [body]
```

| Field | Description |
|---|---|
| `path` | Required regular expression on the decoded path |
| `rules` | Rule names to skip |
| `categories` | Categories to skip |
| `methods` | Limit to these HTTP methods |
| `targets` | Limit to `path`, `query`, `headers`, `body` |

An exclusion with a path and no rule selector skips **every** rule within its
scope. Exclusions narrowed by method or target do not apply to response leak
rules.

For all request targets, the default null-byte rule treats Base64-decoded null
bytes as traversal indicators only in textual data. The rule continues to
check explicit percent-encoded null markers.

Response leak signatures also inspect request bodies to catch uploaded secrets.
The stack-trace signature is limited to responses because client error telemetry
can legitimately contain stack traces.

The libinjection SQL heuristic also evaluates Base64-decoded text. Explicit
request signatures still examine binary Base64 candidates. The
`binary_base64_libinjection` selector from alpha.9 is accepted for upgrade
compatibility. Remove its entire exclusion entry if it is the only rule
selector in that entry.

## Site overlays

`sites[].rules_overlay_dir` loads additional rule files for one site. An overlay
can disable base rules:

```yaml
version: 1
kind: request
disable: [sqli-comment-terminator]
patterns: []
```

Duplicate rule names and unknown names in `disable` are errors.

## Loading and reload

Rules are compiled at startup. An invalid file, a duplicate rule name or a
pattern that does not compile stops startup. Each site needs at least one active
request or response rule unless `allow_empty_rules: true`.

Every `rule_reload_interval_seconds` (30 by default, `0` disables) changed files
are validated for all sites and activated in one step. After an invalid change,
or a reload that would leave a site without rules, the last valid set stays
active.

## Rule versions with PostgreSQL

With PostgreSQL, the first replica seeds an empty database from its validated
local rules. Replicas joining an existing deployment adopt the shared active
version. Restarting a replica with different files no longer publishes them.
This also applies when `rule_reload_interval_seconds: 0`. If the proxy starts
without PostgreSQL, it uses validated local rules until it can connect and
follow the shared version. During later outages the last active set stays in use.

When upgrading, compare `source_digest` with `digest` in `/v1/rules/status`.
If they differ, confirm which version you want to run. With file reload enabled,
apply changes to a running replica after it has joined the shared version.
Keep the same rule sources on every replica. Rolling back an image alone
does not roll back the active rules.

Later file changes are published after validation and a database transaction.
Of concurrent publishers working from the same version, the first successful
publication wins. The active snapshot plus up to five earlier ones are kept.
`GET /v1/rules/status` shows the local and active digests as well as the active
database version.

## Checking the active rules

In the console, open **Rule versions**. Choose **Compare** next to the files
on disk or a saved version. Review changes to the base rules and each site
overlay. **Publish** activates the local files and **Restore** activates a
saved version. Both leave the files on disk untouched. The confirmation
reports the version observed on the responding replica. Check every other
replica before expanding traffic.

Set `rule_reload_interval_seconds: 0` on all replicas if you want to review
files before they become active. Otherwise the file watcher can publish
independently. See [review and activate rules](api/management-api.md#review-and-activate-rules)
for the signed API and conflict handling.

- `GET /v1/rules` lists category switches.
- `GET /v1/rules/status` reports versions, digests, reload counters and per-site
  rule counts.

See the [management API](api/management-api.md#rules).

## Stage a rollout

Use [rollout_rules.py](api/examples/rollout_rules.py) with Python 3.10 or
later. Each stage represents an independent deployment with its own rule
storage. A process without PostgreSQL occupies a stage by itself. Within a
shared deployment list each replica by its direct management URL. The first
is the publisher. Do not use a load-balanced address or split one database
across stages. The tool checks version agreement, not database identity.

Set `rule_reload_interval_seconds: 0` on all replicas before staging the
files. Use a separate monitor deployment for the trial. Keep the previous
rules and sign requests with the management credentials in environment
variables. For example, `TRIAL` selects `TRIAL_ACCESS_KEY` and
`TRIAL_SECRET_KEY`. The default prefix is `WAF`.

Create a local plan, replacing the placeholders with the full active and
candidate SHA-256 digests from `GET /v1/rules/versions`:

```json
{
  "base_digest": "<active digest>",
  "target_digest": "<source digest>",
  "stages": [
    {"name": "trial", "replicas": [{"url": "https://trial.internal", "credentials": "TRIAL"}]},
    {"name": "fleet", "replicas": [{"url": "https://a.internal"}, {"url": "https://b.internal"}]}
  ]
}
```

```sh
python docs/api/examples/rollout_rules.py plan.json trial
python docs/api/examples/rollout_rules.py plan.json trial --apply
# Review monitor matches and the agreed latency and error thresholds first.
python docs/api/examples/rollout_rules.py plan.json fleet
python docs/api/examples/rollout_rules.py plan.json fleet --apply
# If needed, restore the retained base snapshot, one stage at a time.
python docs/api/examples/rollout_rules.py plan.json fleet --rollback --apply
```

Without `--apply`, the command only previews the selected change. Promotion
requires the preceding stages to be ready and running the target digest.
Each publication checks the base version, file digests and previews, then
waits for all listed replicas in that stage to report the same new version.
If verification fails after the write, inspect the actual versions before
retrying or rolling back. Traffic weighting and the observation window
remain under the operator's control.

## Attack playbooks

Rules match one request. To follow an attack over several requests, as ordered
stages per visitor, use [playbooks](playbooks.md). A playbook can react to a
rule with `rule("name")`.
