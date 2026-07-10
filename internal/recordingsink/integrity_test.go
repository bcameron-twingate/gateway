// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"gateway/internal/recording"
)

// TestSink_DeliveredSessionIntegrityHashValidates drives a real encoder through
// the sink and proves the L9 contract end-to-end: reassembling the delivered
// chunk payloads and hashing them reproduces the sha256 the encoder stamped on
// session_end, and the chunk count matches. A consumer can therefore verify a
// full session reassembled without loss or reorder.
func TestSink_DeliveredSessionIntegrityHashValidates(t *testing.T) {
	dir := t.TempDir()
	dest := &mockDest{}

	s, err := NewSink(testConfig(dir), dest, zap.NewNop(), nil)
	require.NoError(t, err)

	// Small chunk cap + a large event burst forces multiple bounded chunks.
	enc := recording.NewEncoder(recording.SessionMeta{ConnID: "conn-1"}, 512)
	start := time.Now()

	require.NoError(t, s.Enqueue("conn-1", enc.Start(start)))

	lines := make([]string, 0, 200)
	for i := range 200 {
		lines = append(lines, fmt.Sprintf(`[%d.0,"o","event-line-%d"]`, i, i))
	}

	header := `{"version":2,"width":80,"height":24,"timestamp":0}`
	for _, rec := range enc.Chunks(header, lines, true) {
		require.NoError(t, s.Enqueue("conn-1", rec))
	}

	require.NoError(t, s.Enqueue("conn-1", enc.End(1.0, nil)))

	require.Eventually(t, func() bool {
		_, _, hasEnd := dest.records(t)

		return hasEnd
	}, 2*time.Second, 5*time.Millisecond)

	require.NoError(t, s.Close(context.Background()))

	chunks, end, hasEnd := dest.records(t)
	require.True(t, hasEnd)
	require.Greater(t, len(chunks), 1, "burst should have split into multiple chunks")

	hasher := sha256.New()

	var totalBytes int64

	for i, c := range chunks {
		assert.Equal(t, i+1, c.Seq, "chunks must arrive in seq order")

		hasher.Write([]byte(c.Events))
		totalBytes += int64(c.Bytes)
	}

	assert.Equal(t, end.SHA256, hex.EncodeToString(hasher.Sum(nil)), "reassembled hash must match session_end")
	assert.Equal(t, len(chunks), end.TotalChunks)
	assert.Equal(t, totalBytes, end.TotalBytes)
}
