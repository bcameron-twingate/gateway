<!--
Copyright (c) Twingate Inc.
SPDX-License-Identifier: MPL-2.0
-->

# Config Lifecycle & Health Endpoints

This fork adds opt-in configuration lifecycle tooling and health/readiness
endpoints to the Twingate Gateway. Every capability here is additive and
disabled by default: a gateway launched with an unchanged `config.yaml` and no
new flags behaves like stock upstream byte-for-byte — no `/healthz` or `/readyz`
endpoints, no extra metrics, and no additional outbound requests. The health
surface is enabled only when an explicit `health:` section is present (see
[Health endpoints](#health-endpoints)).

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

### Drop-in directory permissions

Because a drop-in fragment can override any configuration scalar (including
security-relevant ones) or append a sink, the drop-in directory and every
fragment must **not** be group- or world-writable. At load time the gateway
`stat`s the directory and each fragment and refuses to start (or fails
`config validate`) if any is more permissive than owner-write — POSIX mode bits
`& 0o022 != 0`. Keep the directory at `0700`/`0750` and fragments at
`0600`/`0640`, owned by the gateway's user. (The check is a no-op on Windows,
where POSIX permission bits are not meaningful; production gateways run on
Linux.)

## Hot reload

Pass `--enable-reload` to `start` to reload configuration in place on `SIGHUP`
or whenever the config file or drop-in directory changes:

```bash
gateway start --config /etc/gateway/config.yaml --conf-dir /etc/gateway/conf.d --enable-reload
kill -HUP "$(pidof gateway)"   # or just edit a file under conf.d/
```

On reload the gateway re-reads and re-validates the configuration, then applies
it to every registered subscriber. The swap is **transactional**: the new
config becomes current only if load, validation, and every subscriber all
succeed. **If the new configuration is unreadable, invalid, or a subscriber
cannot apply it, the reload fails loudly and the previous configuration is
kept** — a bad edit never takes the gateway down and never drops active
sessions. Serving TLS material continues to hot-reload independently via the
existing certificate watcher.

Reload is off by default. Without `--enable-reload`, `SIGHUP` retains its stock
behavior (process termination).

> **Scope note — what a reload actually re-applies.** A successful reload
> re-validates and swaps the in-memory configuration and notifies subscribers,
> but it does **not** reconfigure every running subsystem. A subsystem picks up
> a change only if it has its own watcher (the serving TLS certificate and key
> reload this way) or registers a subscriber that applies the change to its live
> state. Listener ports, protocol handlers, the SSH CA, and audit-log sinks are
> read once at startup and **require a gateway restart** to take effect. The
> success log line states this explicitly; do not read "reload succeeded" as
> "every setting is now live". This scoping is deliberate — reporting success
> for a change that was not applied would be a security hazard (an operator
> could believe a tightened policy took effect when it did not).

## Health endpoints

Health endpoints are **opt-in**. Add a `health:` section to enable them; with no
`health:` section the metrics server serves only `/metrics` and the gateway
makes no control-plane readiness requests, exactly like stock upstream.

```yaml
# Enable /healthz, /readyz, and the health gauges (control-plane probe on).
health: {}

# Serve the endpoints but do not probe (or export a gauge for) the control
# plane — useful when outbound egress to the control plane is restricted.
health:
  controlPlane: false
```

When enabled, two endpoints are served on the metrics port (`metricsPort`,
default `9090`):

| Endpoint   | Meaning                                                                 |
|------------|-------------------------------------------------------------------------|
| `/healthz` | Liveness — the process is up and serving. Always `200` once listening.  |
| `/readyz`  | Readiness — returns `200` only when every readiness check passes, `503` otherwise, with a JSON body naming the failing checks. |

Readiness checks:

- **control-plane** — the Twingate control-plane JWKS endpoint is reachable
  (result cached briefly to avoid hammering it). Included only when
  `health.controlPlane` is not set to `false`.
- **tls-certificate** — the serving certificate is loadable and not expired.
  Included only when a static `tls.certificateFile` is configured; when no
  static certificate file is set (for example when the serving leaf is managed
  in memory) this file-based check is **not applicable and is skipped** rather
  than failing readiness.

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
`twingate_gateway_` namespace), additive to the existing connection metrics.
**They are exported only when the `health:` section is present**; without it the
metric set is byte-for-byte identical to stock upstream:

| Metric                                    | Type       | Meaning                                                      | Exported when |
|-------------------------------------------|------------|--------------------------------------------------------------|---------------|
| `control_plane_connected`                 | gauge      | `1` when the control plane is reachable, `0` otherwise.      | `health.controlPlane` not `false` |
| `tls_certificate_expiry_seconds`          | gauge      | Serving certificate `NotAfter` as a Unix timestamp.          | `tls.certificateFile` set |
| `tls_handshake_errors_total`              | counter    | Failed TLS handshakes on the connect listener.               | `health:` section present |

Active sessions (`active_tcp_connections`), per-connection counts
(`tcp_connections_total`), and CONNECT authentication results
(`client_authentication_total`) are already exported by the connect listener.
