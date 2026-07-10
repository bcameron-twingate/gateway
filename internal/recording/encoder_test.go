// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// eventLine builds an asciicast-style output event line of roughly n bytes.
func eventLine(t float64, n int) string {
	data := strings.Repeat("x", n)

	line, err := json.Marshal([]any{t, "o", data})
	if err != nil {
		panic(err)
	}

	return string(line)
}

func TestSplitChunks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		lines    []string
		maxBytes int
		// wantChunks is the expected number of chunks; 0 means "assert only the
		// invariants below".
		wantChunks int
	}{
		{
			name:       "empty input yields no chunks",
			lines:      nil,
			maxBytes:   1024,
			wantChunks: 0,
		},
		{
			name:       "single small line yields one chunk",
			lines:      []string{`[0.1,"o","hi"]`},
			maxBytes:   1024,
			wantChunks: 1,
		},
		{
			name:       "lines under cap coalesce into one chunk",
			lines:      []string{eventLine(0.1, 100), eventLine(0.2, 100), eventLine(0.3, 100)},
			maxBytes:   1024,
			wantChunks: 1,
		},
		{
			name:       "single oversized line becomes its own chunk",
			lines:      []string{eventLine(0.1, 5000)},
			maxBytes:   1024,
			wantChunks: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chunks := splitChunks(tc.lines, tc.maxBytes)

			if tc.wantChunks > 0 {
				assert.Len(t, chunks, tc.wantChunks)
			}

			// Reassembly is lossless: concatenated chunks equal the newline-
			// terminated input.
			var want strings.Builder
			for _, line := range tc.lines {
				want.WriteString(line + "\n")
			}

			assert.Equal(t, want.String(), strings.Join(chunks, ""))
		})
	}
}

func TestSplitChunks_TUIBurstSplitsIntoBoundedChunks(t *testing.T) {
	t.Parallel()

	// A synthetic TUI redraw: many event lines totalling ~120 KB. Under the
	// legacy emitter this produced one >48 KB log line that journald dropped,
	// leaving zero valid chunks (the P0/L3 failure).
	const (
		lineSize = 400
		numLines = 300
		maxBytes = 16 * 1024
	)

	lines := make([]string, numLines)
	for i := range lines {
		lines[i] = eventLine(float64(i)/10.0, lineSize)
	}

	chunks := splitChunks(lines, maxBytes)

	require.Greater(t, len(chunks), 1, "a large burst must split into multiple chunks")

	for i, chunk := range chunks {
		assert.LessOrEqualf(t, len(chunk), maxBytes,
			"chunk %d must not exceed the cap", i)
		assert.Truef(t, strings.HasSuffix(chunk, "\n"),
			"chunk %d must be newline-terminated", i)

		// Every line in the chunk must be a complete, parseable asciicast event.
		for line := range strings.SplitSeq(strings.TrimRight(chunk, "\n"), "\n") {
			var event []any
			require.NoErrorf(t, json.Unmarshal([]byte(line), &event),
				"chunk %d contains a corrupt event line", i)
			require.Len(t, event, 3)
		}
	}
}

func TestEncoder_Start(t *testing.T) {
	t.Parallel()

	meta := SessionMeta{
		ConnID:    "conn-1",
		SSOUser:   "alice@corp",
		ShellUser: "ubuntu",
		Groups:    []string{"eng"},
		Resource:  &Resource{Address: "prod-db-01", ID: "res_123", Name: "Prod DB"},
		Authz:     &Authz{PolicyID: "pol_9", MFA: "webauthn", DeviceID: "dev_7"},
		ClientIP:  "203.0.113.9",
	}
	enc := NewEncoder(meta, 0)

	started := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)

	rec := enc.Start(started)
	require.NotNil(t, rec)

	start, ok := rec.(*SessionStart)
	require.True(t, ok, "Start must return a *SessionStart")

	assert.Equal(t, SchemaVersion, start.SchemaVersion)
	assert.Equal(t, TypeSessionStart, start.Type)
	assert.Equal(t, "conn-1", start.ConnID)
	assert.Equal(t, "alice@corp", start.SSOUser)
	assert.Equal(t, "ubuntu", start.ShellUser)
	assert.Equal(t, []string{"eng"}, start.Groups)
	assert.Equal(t, meta.Resource, start.Resource)
	assert.Equal(t, meta.Authz, start.Authz)
	assert.Equal(t, "203.0.113.9", start.ClientIP)
	assert.Equal(t, "2026-07-09T12:00:00Z", start.StartedAt)

	// Start is emitted at most once.
	assert.Nil(t, enc.Start(started), "Start must return nil after the first call")
}

func TestEncoder_HeaderOnceOnSeqOne(t *testing.T) {
	t.Parallel()

	enc := NewEncoder(SessionMeta{ConnID: "c"}, 1024)
	header := `{"version":2,"width":200,"height":50,"timestamp":1000}`

	// First flush across two flushes, then a second flush; header must appear
	// on seq 1 only.
	first := enc.Chunks(header, []string{`[0.1,"o","a"]`}, false)
	require.Len(t, first, 1)

	c1, ok := first[0].(*Chunk)
	require.True(t, ok)
	assert.Equal(t, 1, c1.Seq)
	assert.JSONEq(t, header, string(c1.Header), "seq 1 must carry the header")
	assert.False(t, c1.Final)

	second := enc.Chunks(header, []string{`[0.2,"o","b"]`}, false)
	require.Len(t, second, 1)

	c2, ok := second[0].(*Chunk)
	require.True(t, ok)
	assert.Equal(t, 2, c2.Seq)
	assert.Nil(t, c2.Header, "continuation chunks must not repeat the header")
}

func TestEncoder_ChunkFieldsAndFinalFlag(t *testing.T) {
	t.Parallel()

	enc := NewEncoder(SessionMeta{ConnID: "c"}, 16*1024)

	lines := []string{eventLine(0.1, 200), eventLine(0.2, 200)}

	records := enc.Chunks("", lines, true)
	require.Len(t, records, 1)

	chunk, ok := records[0].(*Chunk)
	require.True(t, ok)

	assert.Equal(t, SchemaVersion, chunk.SchemaVersion)
	assert.Equal(t, TypeRecordingChunk, chunk.Type)
	assert.Equal(t, "c", chunk.ConnID)
	assert.Equal(t, "utf-8", chunk.Encoding)
	assert.Equal(t, len(chunk.Events), chunk.Bytes, "Bytes must equal payload length")
	assert.True(t, chunk.Final, "the last chunk of the final flush must be flagged final")
}

func TestEncoder_OnlyLastChunkOfFinalFlushIsFinal(t *testing.T) {
	t.Parallel()

	enc := NewEncoder(SessionMeta{ConnID: "c"}, 1024)

	// A final flush that splits into several chunks: only the last is final.
	lines := make([]string, 50)
	for i := range lines {
		lines[i] = eventLine(float64(i), 100)
	}

	records := enc.Chunks("", lines, true)
	require.Greater(t, len(records), 1)

	for i, rec := range records {
		chunk := rec.(*Chunk)
		if i == len(records)-1 {
			assert.True(t, chunk.Final, "last chunk must be final")
		} else {
			assert.False(t, chunk.Final, "non-terminal chunk %d must not be final", i)
		}
	}
}

func TestEncoder_EndTotalsAndDigest(t *testing.T) {
	t.Parallel()

	enc := NewEncoder(SessionMeta{ConnID: "c"}, 1024)

	lines := make([]string, 30)
	for i := range lines {
		lines[i] = eventLine(float64(i), 200)
	}

	records := enc.Chunks("", lines, true)
	require.NotEmpty(t, records)

	exit := 0
	end := enc.End(465.4, &exit).(*SessionEnd)

	assert.Equal(t, SchemaVersion, end.SchemaVersion)
	assert.Equal(t, TypeSessionEnd, end.Type)
	assert.Equal(t, "c", end.ConnID)
	assert.Equal(t, len(records), end.TotalChunks)
	assert.Equal(t, len(records), end.FinalSeq)
	assert.InDelta(t, 465.4, end.DurationSeconds, 1e-9)
	require.NotNil(t, end.ExitStatus)
	assert.Equal(t, 0, *end.ExitStatus)

	// TotalBytes is the sum of the chunk payload lengths.
	var wantBytes int64

	wantHash := sha256.New()

	for _, rec := range records {
		chunk := rec.(*Chunk)
		wantBytes += int64(chunk.Bytes)
		_, _ = wantHash.Write([]byte(chunk.Events))
	}

	assert.Equal(t, wantBytes, end.TotalBytes)
	assert.Equal(t, hex.EncodeToString(wantHash.Sum(nil)), end.SHA256)
}

func TestEncoder_EndWithNoChunks(t *testing.T) {
	t.Parallel()

	// A session that produced no output still yields a structured end.
	enc := NewEncoder(SessionMeta{ConnID: "c"}, 0)

	end := enc.End(1.0, nil).(*SessionEnd)
	assert.Equal(t, 0, end.TotalChunks)
	assert.Equal(t, 0, end.FinalSeq)
	assert.Equal(t, int64(0), end.TotalBytes)
	assert.Nil(t, end.ExitStatus)
	// sha256 of empty input is well-defined.
	assert.Equal(t, hex.EncodeToString(sha256.New().Sum(nil)), end.SHA256)
}

func TestToValidUTF8(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "valid ascii is unchanged", in: "hello", want: "hello"},
		{name: "valid multibyte is unchanged", in: "café ☕", want: "café ☕"},
		{name: "lone continuation byte is replaced", in: "a\x80b", want: "a" + replacementRune + "b"},
		{name: "truncated sequence is replaced", in: "\xe2\x28\xa1", want: replacementRune + "(" + replacementRune},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, ToValidUTF8(tc.in))
		})
	}
}

func TestEncoder_ChunkEventsAreValidUTF8(t *testing.T) {
	t.Parallel()

	enc := NewEncoder(SessionMeta{ConnID: "c"}, 1024)

	// A raw event line carrying invalid UTF-8 bytes.
	line := "[0.1,\"o\",\"bad\x80bytes\"]"

	records := enc.Chunks("", []string{line}, false)
	require.Len(t, records, 1)

	chunk := records[0].(*Chunk)
	assert.Contains(t, chunk.Events, replacementRune,
		"invalid bytes must be replaced with U+FFFD")
	assert.NotContains(t, chunk.Events, "\x80", "raw invalid byte must not survive")
}

func TestRecords_MarshalToSelfDescribingJSON(t *testing.T) {
	t.Parallel()

	enc := NewEncoder(SessionMeta{ConnID: "c", SSOUser: "alice@corp"}, 1024)

	for _, rec := range []Record{
		enc.Start(time.Unix(0, 0)),
		enc.Chunks(`{"version":2}`, []string{`[0.1,"o","x"]`}, false)[0],
		enc.End(1.0, nil),
	} {
		raw, err := json.Marshal(rec)
		require.NoError(t, err)

		var decoded map[string]any
		require.NoError(t, json.Unmarshal(raw, &decoded))

		assert.Equal(t, SchemaVersion, decoded["schema_version"],
			"every record must stamp schema_version (L15)")
		assert.Equal(t, rec.RecordType(), decoded["type"],
			"every record must be self-describing via type")
	}
}

// Ensures the header is emitted on the first chunk even when the first flush is
// empty and a later flush carries the first events.
func TestEncoder_HeaderRidesFirstNonEmptyChunk(t *testing.T) {
	t.Parallel()

	enc := NewEncoder(SessionMeta{ConnID: "c"}, 1024)
	header := `{"version":2,"width":80,"height":24}`

	// Empty first flush produces no chunks.
	require.Empty(t, enc.Chunks(header, nil, false))

	records := enc.Chunks(header, []string{`[0.1,"o","x"]`}, false)
	require.Len(t, records, 1)

	chunk := records[0].(*Chunk)
	assert.Equal(t, 1, chunk.Seq)
	assert.JSONEq(t, header, string(chunk.Header))
}

func TestEncoder_HeaderDroppedIfSuppliedAfterSeqOne(t *testing.T) {
	t.Parallel()

	enc := NewEncoder(SessionMeta{ConnID: "c"}, 1024)

	// The first chunk-producing flush carries no header yet (seq 1).
	first := enc.Chunks("", []string{`[0.1,"o","a"]`}, false)
	require.Len(t, first, 1)
	assert.Equal(t, 1, first[0].(*Chunk).Seq)
	assert.Nil(t, first[0].(*Chunk).Header)

	// A header supplied only on a later flush (seq 2) is dropped: the header rides
	// seq 1 only (L1), enforced by the encoder rather than trusted from the caller.
	second := enc.Chunks(`{"version":2}`, []string{`[0.2,"o","b"]`}, false)
	require.Len(t, second, 1)
	assert.Equal(t, 2, second[0].(*Chunk).Seq)
	assert.Nil(t, second[0].(*Chunk).Header, "header must not attach after seq 1")
}

func TestNewEncoder_DefaultsMaxChunkBytes(t *testing.T) {
	t.Parallel()

	for _, in := range []int{0, -1, -100} {
		enc := NewEncoder(SessionMeta{}, in)
		assert.Equalf(t, DefaultMaxChunkBytes, enc.maxChunkBytes,
			"non-positive maxChunkBytes %d must fall back to default", in)
	}
}
