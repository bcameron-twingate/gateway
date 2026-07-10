// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sessionrecorder

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"gateway/internal/recording"
)

func TestNewRecorder_DefaultsToLegacyEmitter(t *testing.T) {
	r := NewRecorder(zap.NewNop()).(*asciicastRecorder)
	_, ok := r.emitter.(*legacyEmitter)
	assert.True(t, ok, "recorder without WithEnvelope must use the legacy emitter")
}

func TestNewRecorder_WithEnvelopeSelectsEnvelopeEmitter(t *testing.T) {
	r := NewRecorder(zap.NewNop(), WithEnvelope(recording.SessionMeta{}, 0)).(*asciicastRecorder)
	_, ok := r.emitter.(*envelopeEmitter)
	assert.True(t, ok, "WithEnvelope must select the envelope emitter")
}

// collectEnvelopeRecords replays the recorder's log entries into typed records.
func collectEnvelopeRecords(t *testing.T, entries []observer.LoggedEntry) []recording.Record {
	t.Helper()

	records := make([]recording.Record, 0, len(entries))

	for _, entry := range entries {
		assert.Equal(t, "session recording", entry.Message,
			"envelope records share one message, keyed by their type field")

		rec, ok := entry.ContextMap()["recording"].(recording.Record)
		require.True(t, ok, "each envelope log line must carry a recording record")

		records = append(records, rec)
	}

	return records
}

func TestRecorder_EnvelopeMode_BurstSplitsWithHeaderOnceAndStructuredEnd(t *testing.T) {
	testRegistry := prometheus.NewRegistry()
	RegisterRecordedSessionMetrics("test", testRegistry)

	core, logs := observer.New(zap.DebugLevel)

	meta := recording.SessionMeta{ConnID: "conn-1", SSOUser: "alice@corp", ShellUser: "ubuntu"}
	r := NewRecorder(zap.New(core), WithEnvelope(meta, 1024)).(*asciicastRecorder)

	require.NoError(t, r.WriteHeader(AsciicastHeader{Version: 2, Width: 80, Height: 24, User: "ubuntu"}))

	// A burst that comfortably exceeds the 1 KB chunk cap.
	for range 50 {
		require.NoError(t, r.WriteOutputEvent([]byte(strings.Repeat("x", 100))))
	}

	r.Stop()

	records := collectEnvelopeRecords(t, logs.All())
	require.NotEmpty(t, records)

	// Ordering: session_start first, session_end last.
	start, ok := records[0].(*recording.SessionStart)
	require.True(t, ok, "first record must be session_start")
	assert.Equal(t, "conn-1", start.ConnID)
	assert.Equal(t, "alice@corp", start.SSOUser)
	assert.Equal(t, "ubuntu", start.ShellUser)

	end, ok := records[len(records)-1].(*recording.SessionEnd)
	require.True(t, ok, "last record must be a structured session_end")

	// The burst produced multiple bounded, individually-valid chunks.
	var chunks []*recording.Chunk

	for _, rec := range records {
		if chunk, ok := rec.(*recording.Chunk); ok {
			chunks = append(chunks, chunk)
			assert.LessOrEqual(t, chunk.Bytes, 1024, "each chunk must respect the cap")
			assert.Equal(t, recording.SchemaVersion, chunk.SchemaVersion)
		}
	}

	require.Greater(t, len(chunks), 1, "a burst over the cap must split into multiple chunks")

	// Header rides seq 1 only (L1).
	assert.Equal(t, 1, chunks[0].Seq)
	assert.NotNil(t, chunks[0].Header, "seq 1 must carry the asciicast header")

	for _, chunk := range chunks[1:] {
		assert.Nil(t, chunk.Header, "continuation chunks must not repeat the header")
	}

	assert.True(t, chunks[len(chunks)-1].Final, "the terminal chunk must be flagged final")

	// session_end totals reconcile with the chunks.
	assert.Equal(t, len(chunks), end.TotalChunks)
	assert.Equal(t, chunks[len(chunks)-1].Seq, end.FinalSeq)
	assert.Equal(t, "conn-1", end.ConnID)
	assert.NotEmpty(t, end.SHA256)
}

// fakeSink captures the records enqueued to it, in order.
type fakeSink struct {
	connIDs []string
	records []recording.Record
}

func (f *fakeSink) Enqueue(connID string, rec recording.Record) error {
	f.connIDs = append(f.connIDs, connID)
	f.records = append(f.records, rec)

	return nil
}

func TestRecorder_WithSink_RoutesRecordsToSinkNotLog(t *testing.T) {
	testRegistry := prometheus.NewRegistry()
	RegisterRecordedSessionMetrics("test", testRegistry)

	core, logs := observer.New(zap.DebugLevel)
	sink := &fakeSink{}

	meta := recording.SessionMeta{ConnID: "conn-9", ShellUser: "ubuntu"}
	r := NewRecorder(zap.New(core), WithEnvelope(meta, 1024), WithSink(sink)).(*asciicastRecorder)

	require.NoError(t, r.WriteHeader(AsciicastHeader{Version: 2, Width: 80, Height: 24, User: "ubuntu"}))
	require.NoError(t, r.WriteOutputEvent([]byte("hello world")))
	r.Stop()

	// Recordings must not ride the best-effort zap path when a sink is set.
	for _, entry := range logs.All() {
		assert.NotEqual(t, "session recording", entry.Message,
			"records must go to the sink, not the log, when a sink is configured")
	}

	require.NotEmpty(t, sink.records)

	_, isStart := sink.records[0].(*recording.SessionStart)
	assert.True(t, isStart, "first enqueued record must be session_start")

	_, isEnd := sink.records[len(sink.records)-1].(*recording.SessionEnd)
	assert.True(t, isEnd, "last enqueued record must be session_end")

	for _, connID := range sink.connIDs {
		assert.Equal(t, "conn-9", connID, "every record must be keyed by the session conn id")
	}
}

func TestRecorder_EnvelopeMode_EmptySessionStillStructured(t *testing.T) {
	testRegistry := prometheus.NewRegistry()
	RegisterRecordedSessionMetrics("test", testRegistry)

	core, logs := observer.New(zap.DebugLevel)

	r := NewRecorder(zap.New(core), WithEnvelope(recording.SessionMeta{ConnID: "c"}, 0)).(*asciicastRecorder)
	r.Stop()

	records := collectEnvelopeRecords(t, logs.All())
	require.Len(t, records, 2, "an empty session still emits session_start and session_end")

	_, ok := records[0].(*recording.SessionStart)
	assert.True(t, ok)
	end, ok := records[1].(*recording.SessionEnd)
	require.True(t, ok)
	assert.Equal(t, 0, end.TotalChunks)
}
