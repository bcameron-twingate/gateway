// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"gateway/internal/recording"
)

func countSpools(t *testing.T, dir string) int {
	t.Helper()

	matches, err := filepath.Glob(filepath.Join(dir, "*"+spoolExt))
	require.NoError(t, err)

	return len(matches)
}

// mockDest is a Destination that records every batch it receives, in order, and
// can be told to fail its first failN calls to exercise retry/backoff.
type mockDest struct {
	mu       sync.Mutex
	received [][]byte
	calls    int
	failN    int
	err      error
}

func (m *mockDest) Deliver(_ context.Context, _ string, batch [][]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.calls++
	if m.calls <= m.failN {
		return assert.AnError
	}

	if m.err != nil {
		return m.err
	}

	for _, line := range batch {
		cp := make([]byte, len(line))
		copy(cp, line)
		m.received = append(m.received, cp)
	}

	return nil
}

func (m *mockDest) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.calls
}

func (m *mockDest) seqs() []float64 {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []float64

	for _, line := range m.received {
		var rec struct {
			Seq  float64 `json:"seq"`
			Type string  `json:"type"`
		}

		_ = json.Unmarshal(line, &rec)

		if rec.Type == recording.TypeRecordingChunk {
			out = append(out, rec.Seq)
		}
	}

	return out
}

// records parses every delivered line back into its envelope record type, in
// delivery order, and reports whether a session_end was seen.
func (m *mockDest) records(t *testing.T) (chunks []recording.Chunk, end recording.SessionEnd, hasEnd bool) {
	t.Helper()

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, line := range m.received {
		var probe struct {
			Type string `json:"type"`
		}

		require.NoError(t, json.Unmarshal(line, &probe))

		switch probe.Type {
		case recording.TypeRecordingChunk:
			var c recording.Chunk

			require.NoError(t, json.Unmarshal(line, &c))

			chunks = append(chunks, c)
		case recording.TypeSessionEnd:
			require.NoError(t, json.Unmarshal(line, &end))

			hasEnd = true
		default:
		}
	}

	return chunks, end, hasEnd
}

func testConfig(dir string) Config {
	return Config{
		SpoolDir:      dir,
		BatchMaxLines: 100,
		BatchMaxBytes: 1 << 20,
		RetryInitial:  time.Millisecond,
		RetryMax:      5 * time.Millisecond,
	}
}

func chunk(seq int, final bool) recording.Record {
	return &recording.Chunk{
		SchemaVersion: recording.SchemaVersion,
		Type:          recording.TypeRecordingChunk,
		ConnID:        "conn-1",
		Seq:           seq,
		Final:         final,
		Events:        "[0.1,\"o\",\"x\"]\n",
		Bytes:         12,
		Encoding:      "utf-8",
	}
}

func enqueueSession(t *testing.T, s *Sink, chunks int) {
	t.Helper()

	require.NoError(t, s.Enqueue("conn-1", &recording.SessionStart{
		SchemaVersion: recording.SchemaVersion, Type: recording.TypeSessionStart, ConnID: "conn-1",
	}))

	for i := 1; i <= chunks; i++ {
		require.NoError(t, s.Enqueue("conn-1", chunk(i, i == chunks)))
	}

	require.NoError(t, s.Enqueue("conn-1", &recording.SessionEnd{
		SchemaVersion: recording.SchemaVersion, Type: recording.TypeSessionEnd, ConnID: "conn-1",
		FinalSeq: chunks, TotalChunks: chunks,
	}))
}

func TestSink_DeliversChunksInOrder(t *testing.T) {
	dir := t.TempDir()
	dest := &mockDest{}

	s, err := NewSink(testConfig(dir), dest, zap.NewNop(), nil)
	require.NoError(t, err)

	enqueueSession(t, s, 5)

	require.Eventually(t, func() bool {
		return len(dest.seqs()) == 5
	}, 2*time.Second, 5*time.Millisecond)

	require.NoError(t, s.Close(context.Background()))

	assert.Equal(t, []float64{1, 2, 3, 4, 5}, dest.seqs())
}

func TestSink_RetriesUntilDelivered(t *testing.T) {
	dir := t.TempDir()
	dest := &mockDest{failN: 3}

	s, err := NewSink(testConfig(dir), dest, zap.NewNop(), nil)
	require.NoError(t, err)

	enqueueSession(t, s, 2)

	require.Eventually(t, func() bool {
		return len(dest.seqs()) == 2
	}, 2*time.Second, 5*time.Millisecond)

	require.NoError(t, s.Close(context.Background()))

	assert.Equal(t, []float64{1, 2}, dest.seqs())
	assert.Greater(t, dest.callCount(), 3, "should have retried past the failing calls")
}

func TestSink_RemovesSpoolAfterCompleteDelivery(t *testing.T) {
	dir := t.TempDir()
	dest := &mockDest{}

	s, err := NewSink(testConfig(dir), dest, zap.NewNop(), nil)
	require.NoError(t, err)

	enqueueSession(t, s, 3)

	require.Eventually(t, func() bool {
		return countSpools(t, dir) == 0
	}, 2*time.Second, 5*time.Millisecond)

	require.NoError(t, s.Close(context.Background()))
}

func TestSink_CrashRecoveryResendsUnackedSpool(t *testing.T) {
	dir := t.TempDir()

	// First process: destination always fails, so nothing is acked. The spool
	// persists on disk after Close (a crash leaves it exactly like this).
	failing := &mockDest{err: assert.AnError}

	s1, err := NewSink(testConfig(dir), failing, zap.NewNop(), nil)
	require.NoError(t, err)

	enqueueSession(t, s1, 4)

	require.Eventually(t, func() bool { return failing.callCount() > 0 }, time.Second, 5*time.Millisecond)
	require.NoError(t, s1.Close(context.Background()))

	require.Positive(t, countSpools(t, dir), "spool must survive the crash")

	// Second process: healthy destination re-adopts the orphaned spool.
	dest := &mockDest{}

	s2, err := NewSink(testConfig(dir), dest, zap.NewNop(), nil)
	require.NoError(t, err)
	require.NoError(t, s2.Recover())

	require.Eventually(t, func() bool {
		return len(dest.seqs()) == 4
	}, 2*time.Second, 5*time.Millisecond)

	require.NoError(t, s2.Close(context.Background()))

	assert.Equal(t, []float64{1, 2, 3, 4}, dest.seqs())
}

func TestSink_DisabledWhenDestinationNil(t *testing.T) {
	// A sink is only constructed when configured; the recorder path decides
	// whether to build one. This guards that NewSink validates its inputs.
	_, err := NewSink(testConfig(t.TempDir()), nil, zap.NewNop(), nil)
	require.Error(t, err)
}
