# o6-extra WAF documentation

o6-extra is a Rust web application firewall and reverse proxy. It inspects
requests and responses, applies protection policies, and routes traffic to
your applications.

The project is in alpha. Read [Production acceptance](production-acceptance.md)
before deploying it to protect production traffic.

Start with [Getting started](getting-started.md) to run the WAF, then use the
configuration and protection guides to adapt it to your sites.

Detection rules and playbooks are maintained separately in
[o6-extra-rules](https://github.com/yestefir/o6-extra-rules). The engine uses a
pinned, signed release bundle from that project. To build an extension, start
with the [Wasm plugin guide](plugins.md) and [plugin API](api/plugin-api.md).

## Start here

| Guide | Contents |
|---|---|
| [Getting started](getting-started.md) | Installation, first configuration, monitor mode |
| [Configuration reference](configuration.md) | Every setting, default and environment variable |
| [Multiple sites](multi-site.md) | Host routing, per-site settings, pages and maintenance |
| [Management console](../apps/console/README.md) | Console setup and language selection |
| [Managing sites](site-settings.md) | Editing sites from the console or API: drafts, publishing, rollback |

## Protection

| Guide | Contents |
|---|---|
| [Traffic inspection](protection.md) | Requests, responses, streams and WebSockets |
| [Rules](rules.md) | Format, categories, exclusions, reload |
| [Attack playbooks](playbooks.md) | Multi-stage attack detection |
| [Rate limiting](rate-limiting.md) | Profiles, bans, shared quotas |
| [Browser challenge](challenge.md) | Proof of work, automation blocking, adaptive difficulty |
| [Page templates](page-templates.md) | Liquid templates for the challenge and maintenance pages |
| [Client policies](client-policies.md) | IP lists, reputation, crawlers, GeoIP, identity, maintenance |

## Running it

| Guide | Contents |
|---|---|
| [Operations](operations.md) | Health, logs, metrics, storage, replicas, troubleshooting |
| [Modular runtime](modules.md) | Protection stages as separate processes |
| [Wasm plugins](plugins.md) | Installing and building response observers |
| [Production acceptance](production-acceptance.md) | Staged rollout checklist and evidence |
| [Security roadmap](security-roadmap.md) | Open work and known gaps |

## API

| Guide | Contents |
|---|---|
| [Overview and authentication](api/README.md) | Signing requests, clients, Postman |
| [Management API](api/management-api.md) | Endpoint reference |
| [Plugin API](api/plugin-api.md) | Wasm observer contract, events and counters |
| [Proxy behaviour](api/proxy.md) | Reserved endpoints, status codes, headers |
| [Upstream integration](api/upstream-integration.md) | Forwarded headers and signed client identity |
| [OpenAPI description](api/openapi.yaml) | Machine readable specification |
