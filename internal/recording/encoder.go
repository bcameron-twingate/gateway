// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"strings"
	"time"
)

// replacementRune is substituted for invalid UTF-8 byte sequences (L10).
const replacementRune = "�"

// Encoder turns successive recorder flushes into ordered envelope records. It is
// stateful — it tracks the chunk sequence, whether the header and session_start
// have been emitted, and running totals for the session_end record. A single
// Encoder serves one session and is not safe for concurrent use; the session
// recorder drives it under its own flush lock.
type Encoder struct {
	maxChunkBytes int
	meta          SessionMeta

	seq           int
	startEmitted  bool
	headerEmitted bool
	totalChunks   int
	totalBytes    int64
	hasher        hash.Hash
}

// NewEncoder returns an Encoder for a session described by meta. A maxChunkBytes
// of zero (or negative) selects DefaultMaxChunkBytes.
func NewEncoder(meta SessionMeta, maxChunkBytes int) *Encoder {
	if maxChunkBytes <= 0 {
		maxChunkBytes = DefaultMaxChunkBytes
	}

	return &Encoder{
		maxChunkBytes: maxChunkBytes,
		meta:          meta,
		hasher:        sha256.New(),
	}
}

// Start returns the session_start record. It returns nil on every call after
// the first so callers can invoke it unconditionally on each flush.
func (e *Encoder) Start(startedAt time.Time) Record {
	if e.startEmitted {
		return nil
	}

	e.startEmitted = true

	return &SessionStart{
		SchemaVersion: SchemaVersion,
		Type:          TypeSessionStart,
		ConnID:        e.meta.ConnID,
		SSOUser:       e.meta.SSOUser,
		ShellUser:     e.meta.ShellUser,
		Groups:        e.meta.Groups,
		Resource:      e.meta.Resource,
		Authz:         e.meta.Authz,
		ClientIP:      e.meta.ClientIP,
		StartedAt:     startedAt.UTC().Format(time.RFC3339Nano),
	}
}

// Chunks splits a flush's accumulated event lines into bounded recording_chunk
// records. header is the raw asciicast header JSON ("" if not yet written); it
// is attached to the first chunk only (seq 1). When markLastFinal is true the
// last chunk produced across the whole session is flagged final; callers pass
// the recorder's isFinal flag so the terminal flush marks its last chunk.
func (e *Encoder) Chunks(header string, lines []string, markLastFinal bool) []Record {
	payloads := splitChunks(lines, e.maxChunkBytes)

	records := make([]Record, 0, len(payloads))

	for i, payload := range payloads {
		payload = ToValidUTF8(payload)

		e.seq++
		e.totalChunks++
		e.totalBytes += int64(len(payload))
		_, _ = e.hasher.Write([]byte(payload))

		chunk := &Chunk{
			SchemaVersion: SchemaVersion,
			Type:          TypeRecordingChunk,
			ConnID:        e.meta.ConnID,
			Seq:           e.seq,
			Final:         markLastFinal && i == len(payloads)-1,
			Events:        payload,
			Bytes:         len(payload),
			Encoding:      encodingUTF8,
		}

		if !e.headerEmitted && header != "" {
			chunk.Header = json.RawMessage(header)
			e.headerEmitted = true
		}

		records = append(records, chunk)
	}

	return records
}

// End returns the session_end record with the running totals and integrity
// digest. duration is the session wall-clock time in seconds; exitStatus is nil
// when the upstream exit status is not available.
func (e *Encoder) End(duration float64, exitStatus *int) Record {
	return &SessionEnd{
		SchemaVersion:   SchemaVersion,
		Type:            TypeSessionEnd,
		ConnID:          e.meta.ConnID,
		FinalSeq:        e.seq,
		TotalChunks:     e.totalChunks,
		TotalBytes:      e.totalBytes,
		DurationSeconds: duration,
		ExitStatus:      exitStatus,
		SHA256:          hex.EncodeToString(e.hasher.Sum(nil)),
	}
}

// ToValidUTF8 returns s with every run of invalid UTF-8 bytes replaced by
// U+FFFD, guaranteeing a chunk payload is a valid UTF-8 string (L10).
func ToValidUTF8(s string) string {
	return strings.ToValidUTF8(s, replacementRune)
}

// splitChunks packs whole event lines into newline-terminated payloads, each no
// larger than maxBytes. Splitting only ever happens on line boundaries so every
// chunk remains individually parseable. A single line that alone exceeds maxBytes
// becomes its own chunk (splitting a JSON event would corrupt it); this is the
// only case where a payload can exceed the cap.
func splitChunks(lines []string, maxBytes int) []string {
	var (
		chunks  []string
		builder strings.Builder
	)

	flush := func() {
		if builder.Len() > 0 {
			chunks = append(chunks, builder.String())
			builder.Reset()
		}
	}

	for _, line := range lines {
		piece := line + "\n"

		// Close the current chunk before it would overflow, so whole lines stay
		// together.
		if builder.Len() > 0 && builder.Len()+len(piece) > maxBytes {
			flush()
		}

		builder.WriteString(piece)

		// Emit eagerly once full; also handles a single oversized line.
		if builder.Len() >= maxBytes {
			flush()
		}
	}

	flush()

	return chunks
}
