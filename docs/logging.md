<!--
Copyright (c) Twingate Inc.
SPDX-License-Identifier: MPL-2.0
-->

# Logging and Log Sinks

The gateway logs structured JSON to **stderr** by default. This is stock behavior
and requires no configuration — a container runtime or `systemd` unit captures
stderr as usual.

The optional `logging` section adds two things on top of that default:

1. **Level and format control** — set the log level and switch between JSON and
   human-readable console output.
2. **Native log sinks** — tee log records to one or more destinations (rotated
   file, syslog, or HTTP) *in addition to* stderr.

Everything here is opt-in. **If the `logging` section is absent, the gateway
behaves exactly as it always has**: JSON to stderr at `info` level (or `debug`
when started with `--debug`).

## Configuration

```yaml
logging:
  level: info          # debug | info | warn | error   (default: info)
  format: json         # json | console                (default: json)
  sinks:               # absent => stderr only (stock behavior)
    - type: file
      path: /var/log/gateway/audit.log
      maxSizeMB: 100   # rotate when the active file would exceed this (default 100)
      maxBackups: 5    # rotated files to retain (default 5)

    - type: syslog
      address: siem.internal:6514
      network: tcp     # tcp | udp                      (default: tcp)
      framing: octet   # octet | newline                (default: octet)

    - type: http
      url: https://sink.internal/ingest
      auth: bearer                 # bearer | (omit for none)
      tokenFile: /etc/gateway/sink-token   # preferred over inline token
      buffer:
        maxLines: 10000            # buffered records before drop-oldest (default 10000)
        retry: exponential         # only supported strategy
```

Notes:

- `--debug` always forces `debug` level regardless of `logging.level`.
- `format` and `level` apply to **all** outputs (stderr and every sink); sinks
  do not have per-sink formats.
- Sinks are validated at startup. A malformed sink (bad type, missing `path`/
  `url`/`address`, unusable file path) **fails the process at boot** rather than
  silently dropping logs later.

## What flows to sinks

Sinks are wired as additional [zap](https://github.com/uber-go/zap) cores teed
onto the root logger. Because the audit logger is a named child of the root
logger, **both operational logs and audit events reach every configured sink**,
and stderr is always preserved.

> If the recording sink (`recording.sink`, see the recording docs) is enabled,
> session recordings travel over that durable, at-least-once path instead of a
> log sink. Log sinks carry operational and audit *log lines*, not recording
> payloads.

## Sink types

### `file` — rotated file

Writes records to `path`, creating parent directories as needed. When appending
a record would push the active file past `maxSizeMB`, the active file is renamed
to `<path>.1` (existing `<path>.N` backups shift up by one, and any beyond
`maxBackups` are deleted) and a fresh active file is opened. Files are opened
`O_APPEND`, so a restart continues the current file rather than truncating it.

### `syslog` — TCP/UDP syslog

Sends each record as an RFC 5424 message (`<PRI>1 TIMESTAMP HOST gateway - - -
<json>`, facility `local0`, severity `info`) framed per RFC 6587:

- `octet` (default) — octet-counting: `<byte-count> <record>`. Robust over TCP
  and the recommended choice for a SIEM collector.
- `newline` — non-transparent framing: one LF-terminated record per line.

A failed write triggers a single reconnect-and-retry, which recovers from the
common case of a collector or load balancer dropping an idle TCP connection.

### `http` — buffered, retrying HTTP

POSTs newline-delimited (`application/x-ndjson`) batches to `url`. Records are
buffered in memory (`buffer.maxLines`) and shipped by a background worker;
`Write` never blocks the logging hot path. Failed POSTs are retried with
exponential backoff (5xx and 429 responses, and connection errors).

`auth: bearer` adds an `Authorization: Bearer <token>` header. Provide the token
via `tokenFile` (read once at startup; preferred) or an inline `token`
(dev/test only — avoid committing secrets to config).

**The HTTP sink is best-effort.** On sustained buffer overflow the newest records
are dropped and counted (the count is reported to stderr on shutdown). It has no
durable spool — durable, at-least-once delivery is the recording sink's job, and
log sinks deliberately never share fate with it.

## The journald privilege-drop trap (why native sinks exist)

A common deployment ships container/process `stdout`/`stderr` into
`systemd-journald`, then forwards the journal to a SIEM with rsyslog's
`imjournal` module. On LXC hosts — including unprivileged containers, which is
the layout in several of our environments — this path has a well-known failure
mode:

- After rsyslog drops privileges (`$PrivDropToUser` / `$PrivDropToGroup`), the
  `imjournal` reader can lose the access it needs to read the journal. Combined
  with restricted journal access inside an (unprivileged) LXC container,
  `imjournal` returns empty reads and **silently stops forwarding** — logs vanish
  from the SIEM with no error at the application layer.

The gateway's native `file` and `http` sinks **sidestep this entirely**: the
gateway process writes log records directly to the file or endpoint, never
touching `journald` or `imjournal`. If you are on LXC (or anywhere the
journald→imjournal chain is fragile), prefer a `file` or `http` sink over relying
on stdout capture.

The `syslog` sink also bypasses `imjournal` (it speaks to the collector directly)
but still depends on the network path to the collector being healthy.
