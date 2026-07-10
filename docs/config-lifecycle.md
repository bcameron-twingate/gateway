<!--
Copyright (c) Twingate Inc.
SPDX-License-Identifier: MPL-2.0
-->

# Config Lifecycle & Health Endpoints

This fork adds opt-in configuration lifecycle tooling and health/readiness
endpoints to the Twingate Gateway. Every capability here is additive: a gateway
launched with an unchanged `config.yaml` and no new flags behaves like stock
upstream, except that it also answers `/healthz` and `/readyz` on the metrics
port (see [Health endpoints](#health-endpoints)).

## `gateway config validate`

Validate a configuration — including any drop-in fragments — before starting the
service, so misconfiguration fails at the command line instead of at first
connection:

```console
$ gateway config validate --config /etc/gateway/config.yaml
Configuration is valid.

$ gateway config validate --config /etc/gateway/config.yaml --conf-dir /etc/gateway/conf.d
```

The command loads the base config, merges drop-ins (if `--conf-dir` is given),
and runs the full set of `Validate()` rules. It exits non-zero with an
actionable message when the resulting configuration would prevent startup.

A JSON Schema for `config.yaml` is published at
[`docs/config.schema.json`](config.schema.json) for editor integration and
CI-side linting.

## `conf.d/` drop-in directory

Pass `--conf-dir <dir>` (to `start` or `config validate`) to merge every
`*.yaml` / `*.yml` fragment in that directory over the base config. Fragments
are applied in lexical filename order. This lets you add a resource as a small
fragment instead of rewriting the whole file:

```yaml
# /etc/gateway/conf.d/20-extra-cluster.yaml
kubernetes:
  upstreams:
    - name: cluster-b
      bearerTokenFile: /run/secrets/cluster-b-token
```

Merge semantics:

- **Mappings** merge recursively (a fragment can set `twingate.host` without
  restating `twingate.network`).
- **Sequences append** (base entries first, then fragment entries) — appending
  an upstream is a fragment, not a full-file rewrite.
- **Scalars** are replaced (last fragment wins).

Omitting `--conf-dir` disables drop-ins entirely; loading is then byte-for-byte
identical to stock upstream.

## Hot reload

Pass `--enable-reload` to `start` to reload configuration in place on `SIGHUP`
or whenever the config file or drop-in directory changes:

```bash
gateway start --config /etc/gateway/config.yaml --conf-dir /etc/gateway/conf.d --enable-reload
kill -HUP "$(pidof gateway)"   # or just edit a file under conf.d/
```

On reload the gateway re-reads and re-validates the configuration. **If the new
configuration is invalid, it is rejected loudly and the previous configuration
is kept** — a bad edit never takes the gateway down and never drops active
sessions. Serving TLS material continues to hot-reload independently via the
existing certificate watcher.

Reload is off by default. Without `--enable-reload`, `SIGHUP` retains its stock
behavior (process termination).

> **Scope note.** On this branch the reloader validates and swaps in the new
> configuration and exposes a subscription hook for components that hold
> reloadable state; it does not rebuild live listeners or handlers (doing so
> would drop sessions). Feature branches that own reloadable state (for example
> a policy table) register a subscriber to apply changes live.

## Health endpoints

Two endpoints are served on the metrics port (`metricsPort`, default `9090`):

| Endpoint   | Meaning                                                                 |
|------------|-------------------------------------------------------------------------|
| `/healthz` | Liveness — the process is up and serving. Always `200` once listening.  |
| `/readyz`  | Readiness — returns `200` only when every readiness check passes, `503` otherwise, with a JSON body naming the failing checks. |

Readiness checks:

- **control-plane** — the Twingate control-plane JWKS endpoint is reachable
  (result cached briefly to avoid hammering it).
- **tls-certificate** — the serving certificate is loadable and not expired.

The CA, when configured, is validated at startup — the gateway refuses to start
otherwise — so it needs no runtime readiness probe.

Example `/readyz` body when unhealthy (`503`):

```json
{
  "status": "unavailable",
  "checks": {
    "control-plane": "ok",
    "tls-certificate": "certificate expired at 2026-07-01T00:00:00Z"
  }
}
```

> **Not to be confused with** the listener-level `/healthz` the Twingate Client
> sends over the CONNECT/TLS path on the main port — that is an internal
> connection probe, unrelated to these HTTP endpoints on the metrics port.

## Metrics

The following gateway-health metrics are added (all in the
`twingate_gateway_` namespace), additive to the existing connection metrics:

| Metric                                    | Type       | Meaning                                                      |
|-------------------------------------------|------------|--------------------------------------------------------------|
| `control_plane_connected`                 | gauge      | `1` when the control plane is reachable, `0` otherwise.      |
| `tls_certificate_expiry_seconds`          | gauge      | Serving certificate `NotAfter` as a Unix timestamp.          |
| `tls_handshake_errors_total`              | counter    | Failed TLS handshakes on the connect listener.               |

Active sessions (`active_tcp_connections`), per-connection counts
(`tcp_connections_total`), and CONNECT authentication results
(`client_authentication_total`) are already exported by the connect listener.
