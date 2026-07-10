// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package recordingsink is the opt-in reliable egress for session recordings. It
// takes the versioned envelope records produced by internal/recording and
// delivers them to a durable destination with at-least-once semantics, so a
// recording never shares fate with best-effort stdout logging.
//
// The reliability contract has three parts:
//
//   - Durability: every enqueued record is appended to a per-session on-disk
//     spool and fsynced before Enqueue returns. A crash cannot lose an accepted
//     record.
//   - Ordered at-least-once delivery: a per-session worker delivers records to
//     the destination in spool order and only advances a persisted cursor once
//     the destination acknowledges the batch. A crash between delivery and cursor
//     advance re-sends the batch on restart, so consumers must deduplicate on
//     (conn_id, seq).
//   - Crash recovery: on startup Recover re-adopts any spool left behind by a
//     previous process and resumes delivery from its cursor.
//
// The package depends only on internal/recording, the standard library, zap, and
// prometheus, so its reliability behavior is fully unit-testable with a mock
// Destination and no live gateway.
package recordingsink

import "context"

// Destination is the pluggable delivery target for spooled recording records.
// Deliver receives an ordered batch of newline-free JSON record lines for a
// single session (connID). A nil return means the whole batch is durably
// accepted and the sink may advance its cursor past it; any error causes the
// batch to be retried with backoff, indefinitely, until it succeeds or the sink
// shuts down. Deliver must honor ctx cancellation so shutdown is prompt.
type Destination interface {
	Deliver(ctx context.Context, connID string, batch [][]byte) error
}
