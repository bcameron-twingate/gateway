// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package recording defines the versioned session-recording envelope and the
// encoder that turns a stream of asciicast events into bounded, self-describing
// records.
//
// The envelope is an opt-in replacement for the legacy single-log-line emission
// used by the session recorder. It addresses the recording limitations captured
// in GATEWAY_RECORDING_LIMITATIONS.md: header-per-chunk (L1), unbounded chunks
// vs journald's LineMax (L3), string-based session end (L5), invalid UTF-8
// (L10), missing self-describing context (L6/L12/L13), and the absence of a
// schema version (L15).
//
// This package is deliberately free of any logging or transport dependency: it
// produces plain record values that a caller emits however it likes (the
// session recorder emits them via zap today; the reliable sink in a later
// session will spool them). That keeps the chunking, header-once, and UTF-8
// contracts fully unit-testable without a live gateway.
package recording

import "encoding/json"

// SchemaVersion is stamped on every envelope record so consumers can branch on
// the envelope format independently of the gateway version.
const SchemaVersion = "2"

// DefaultMaxChunkBytes is the default upper bound on a recording chunk's event
// payload. It sits well under journald's 48 KB LineMax so that a chunk always
// survives as a single valid log line.
const DefaultMaxChunkBytes = 16 * 1024

// Record types.
const (
	TypeSessionStart   = "session_start"
	TypeRecordingChunk = "recording_chunk"
	TypeSessionEnd     = "session_end"
)

// encodingUTF8 marks a chunk whose events payload is valid UTF-8. The encoder
// guarantees this by replacing invalid runes; a future byte-exact mode may set
// a different encoding.
const encodingUTF8 = "utf-8"

// Record is a single envelope record. It is a sealed interface: only the three
// record types in this package implement it, so callers can safely type-switch
// on the concrete types when they need to.
type Record interface {
	// RecordType reports the record's "type" discriminator.
	RecordType() string

	isRecord()
}

// Resource identifies the target resource the session connected to. All fields
// are optional so the envelope degrades gracefully when the gateway build does
// not yet carry full resource identity (e.g. the isolated recording branch).
type Resource struct {
	Address string `json:"address,omitempty"`
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
}

// Authz carries the authorization context that granted the session. These
// fields are populated where the access-policy event stream is available and
// omitted otherwise.
type Authz struct {
	PolicyID   string `json:"policy_id,omitempty"`
	PolicyName string `json:"policy_name,omitempty"`
	MFA        string `json:"mfa,omitempty"`
	DeviceID   string `json:"device_id,omitempty"`
}

// SessionMeta is the self-describing context carried on the session_start
// record. Every field is optional; the encoder populates whatever the caller
// supplies. The sso_user/shell_user split (L12) and inline resource + authz
// context (L6/L13) remove the need for consumers to join across log lines.
type SessionMeta struct {
	ConnID    string
	SSOUser   string
	ShellUser string
	Groups    []string
	Resource  *Resource
	Authz     *Authz
	ClientIP  string
}

// SessionStart is emitted once, before any chunk, and carries the session-level
// identity and authorization context.
type SessionStart struct {
	SchemaVersion string    `json:"schema_version"`
	Type          string    `json:"type"`
	ConnID        string    `json:"conn_id,omitempty"`
	SSOUser       string    `json:"sso_user,omitempty"`
	ShellUser     string    `json:"shell_user,omitempty"`
	Groups        []string  `json:"groups,omitempty"`
	Resource      *Resource `json:"resource,omitempty"`
	Authz         *Authz    `json:"authz,omitempty"`
	ClientIP      string    `json:"client_ip,omitempty"`
	StartedAt     string    `json:"started_at,omitempty"`
}

// RecordType implements Record.
func (SessionStart) RecordType() string { return TypeSessionStart }
func (SessionStart) isRecord()          {}

// Chunk carries a bounded, newline-terminated run of asciicast events.
// The asciicast Header rides only on seq 1 (L1); subsequent chunks are pure
// continuations. Events is guaranteed valid UTF-8 (L10) and Bytes reports its
// length so consumers can verify reassembly (L4).
type Chunk struct {
	SchemaVersion string `json:"schema_version"`
	Type          string `json:"type"`
	ConnID        string `json:"conn_id,omitempty"`
	Seq           int    `json:"seq"`
	// Final is advisory. A session's terminal flush often carries no events, so no
	// chunk is guaranteed to be flagged Final; consumers must use the session_end
	// record as the authoritative end-of-session marker.
	Final    bool            `json:"final"`
	Header   json.RawMessage `json:"header,omitempty"`
	Events   string          `json:"events"`
	Bytes    int             `json:"bytes"`
	Encoding string          `json:"encoding"`
}

// RecordType implements Record.
func (Chunk) RecordType() string { return TypeRecordingChunk }
func (Chunk) isRecord()          {}

// SessionEnd is emitted once, after the final chunk. It is a structured record
// rather than a message string (L5) and carries the totals and integrity digest
// needed to verify a complete reassembly (L9).
//
// SHA256 is a completeness/corruption checksum over the concatenated chunk event
// payloads, not a tamper seal: it is a plain digest (no HMAC/signature) that
// travels in the same envelope over the same channel, and it does not cover the
// session_start identity/authz metadata. It detects lost, reordered, or
// truncated chunks; it does not prove authenticity against an actor who can
// rewrite the stream.
type SessionEnd struct {
	SchemaVersion   string  `json:"schema_version"`
	Type            string  `json:"type"`
	ConnID          string  `json:"conn_id,omitempty"`
	FinalSeq        int     `json:"final_seq"`
	TotalChunks     int     `json:"total_chunks"`
	TotalBytes      int64   `json:"total_bytes"`
	DurationSeconds float64 `json:"duration_seconds"`
	ExitStatus      *int    `json:"exit_status,omitempty"`
	SHA256          string  `json:"sha256,omitempty"`
}

// RecordType implements Record.
func (SessionEnd) RecordType() string { return TypeSessionEnd }
func (SessionEnd) isRecord()          {}
