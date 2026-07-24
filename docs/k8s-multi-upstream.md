<!--
Copyright (c) Twingate Inc.
SPDX-License-Identifier: MPL-2.0
-->

# Kubernetes Multi-Upstream

Route Kubernetes API connections to different clusters — each with its own
credentials, CA, and dial endpoint — from a **single** Gateway, selected by the
connection's resource address. This replaces the stock behavior of always using
`kubernetes.upstreams[0]`.

**Opt-in and backward compatible.** With zero or one upstream and no `match` /
`address`, behavior is byte-for-byte identical to stock upstream (see
`TestMultiUpstreamDisabled`). The feature activates only when you add `match`
and/or `address` to an entry.

Motivation: one Gateway fronting many clusters (customer ask: 1 Gateway for
~300 clusters instead of 300 deployments) and the durable fix for live-test
finding **F5** — a k3s API on `:6443` behind a portless resource address that
nothing in the resource, console, or gateway config could previously express.

## Config

```yaml
kubernetes:
  upstreams:
    # Glob match: any resource address under 10.0.0.0/24-ish by shell glob.
    - name: prod
      match: "10.0.0.*"
      bearerTokenFile: /etc/gateway/prod.token
      caFile: /etc/gateway/prod-ca.crt

    # Exact match with a dial override: the resource address is 10.0.1.16
    # (portless), but the k3s API listens on :6443 (F5).
    - name: k3s-lab
      match: "10.0.1.16"
      address: "10.0.1.16:6443"
      bearerTokenFile: /etc/gateway/k3s.token
      caFile: /etc/gateway/k3s-ca.crt

    # Matchless default entry (at most one): fallback for any resource address
    # that matched no entry above. Omit it to reject unmatched connections.
    - name: default
      bearerTokenFile: /etc/gateway/default.token
      caFile: /etc/gateway/default-ca.crt
```

### Fields

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Label, unique across entries. |
| `match` | no | Resource-address selector: exact string, or a glob with `*` (via the vendored `github.com/ryanuber/go-glob`). At most one entry may omit `match` — the default. Duplicate `match` values are rejected. |
| `address` | no | Dial-target override, `host` or `host:port`. Use when the resource address is not directly reachable (F5). Must parse as `host[:port]` with a valid 1–65535 port when a port is given. |
| `bearerToken` / `bearerTokenFile` | one required | Upstream credential. `bearerTokenFile` is re-read on refresh (token rotation without restart), per entry. |
| `caFile` | effectively yes | PEM CA bundle used to verify the upstream API server certificate. |

## Selection

First-match-wins over the configured entries: entries **with** `match` are
tried in file order, then the matchless **default** as the fallback. The
comparison is against the connection's resource address (`conn.GetAddress()`).

If nothing matches and no default is configured, the connection is **rejected**
with a loud, specific log line (the resource address and the configured matches)
and an HTTP 502 — never silently routed to the wrong cluster.

## Dial override & TLS verification (SNI decision)

When an entry has `address`, the **TCP connection** goes to that host/port while
**TLS verification** follows this rule (documented in `rewriteForUpstream`):

- **No override, or an IP-address override** → the request URL host stays the
  *resource address*, so the upstream certificate is verified against the
  resource address. For an IP override the socket is redirected to the override
  by the transport's `DialContext`, but SNI is unchanged. This keeps
  verification consistent with the SANs gwops mints from the resource address
  (gwops `required_sans()`), which is the common F5 shape (same IP, different
  port).
- **A DNS-host override** → the operator is naming a real endpoint whose
  certificate covers that DNS name, so SNI/verification use the override host.

## Config validation / capability probing

`config validate` must reject **unknown keys** (strict decode) so gwops's
capability probe can tell a multi-upstream binary apart from one that would
silently drop `match`/`address`. This branch provides the strict entry point
`config.LoadStrict` (`KnownFields(true)`); the start path (`config.Load`) stays
lenient/stock. **Integration coupling:** at the Session-13 merge, the `config
validate` subcommand (from `feat/config-lifecycle`) must call `LoadStrict`, and
these `match`/`address` fields must be added to `docs/config.schema.json` (which
lives on that branch). Until then this doc's schema fragment is canonical.

### JSON Schema fragment (`kubernetes.upstreams[]` item)

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["name"],
  "properties": {
    "name": { "type": "string" },
    "match": {
      "type": "string",
      "description": "Resource-address selector: exact string or a '*' glob. At most one entry may omit match (the default)."
    },
    "address": {
      "type": "string",
      "description": "Dial-target override host[:port]. TLS verification follows the resource address for IP overrides, the override host for DNS overrides."
    },
    "bearerToken": { "type": "string", "description": "Inline bearer token. Provide either bearerToken or bearerTokenFile." },
    "bearerTokenFile": { "type": "string", "description": "Path to a file containing the bearer token; re-read on refresh." },
    "caFile": { "type": "string", "description": "Path to the API server CA bundle." }
  }
}
```
