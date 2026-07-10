// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpool_AppendReadBatchInOrder(t *testing.T) {
	dir := t.TempDir()

	s, err := openSpool(dir, "conn-1")
	require.NoError(t, err)

	require.NoError(t, s.append([]byte(`{"seq":1}`)))
	require.NoError(t, s.append([]byte(`{"seq":2}`)))
	require.NoError(t, s.append([]byte(`{"seq":3}`)))

	lines, end, err := s.readBatch(10, 1<<20)
	require.NoError(t, err)

	require.Len(t, lines, 3)
	assert.Equal(t, `{"seq":1}`, string(lines[0]))
	assert.Equal(t, `{"seq":2}`, string(lines[1]))
	assert.Equal(t, `{"seq":3}`, string(lines[2]))
	assert.Positive(t, end)
}

func TestSpool_AckAdvancesCursor(t *testing.T) {
	dir := t.TempDir()

	s, err := openSpool(dir, "conn-1")
	require.NoError(t, err)

	require.NoError(t, s.append([]byte(`{"seq":1}`)))
	require.NoError(t, s.append([]byte(`{"seq":2}`)))

	lines, end, err := s.readBatch(1, 1<<20)
	require.NoError(t, err)
	require.Len(t, lines, 1)
	require.NoError(t, s.ack(end))

	lines, _, err = s.readBatch(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, lines, 1)
	assert.Equal(t, `{"seq":2}`, string(lines[0]))
}

func TestSpool_DrainedAfterAllAcked(t *testing.T) {
	dir := t.TempDir()

	s, err := openSpool(dir, "conn-1")
	require.NoError(t, err)

	require.NoError(t, s.append([]byte(`{"seq":1}`)))
	assert.False(t, s.drained())

	_, end, err := s.readBatch(10, 1<<20)
	require.NoError(t, err)
	require.NoError(t, s.ack(end))

	assert.True(t, s.drained())
}

func TestSpool_ReopenResumesFromCursor(t *testing.T) {
	dir := t.TempDir()

	s, err := openSpool(dir, "conn-1")
	require.NoError(t, err)
	require.NoError(t, s.append([]byte(`{"seq":1}`)))
	require.NoError(t, s.append([]byte(`{"seq":2}`)))

	_, end, err := s.readBatch(1, 1<<20)
	require.NoError(t, err)
	require.NoError(t, s.ack(end))
	require.NoError(t, s.close())

	// Simulate a restart: reopen the same spool on disk.
	reopened, err := openSpool(dir, "conn-1")
	require.NoError(t, err)

	lines, _, err := reopened.readBatch(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, lines, 1)
	assert.Equal(t, `{"seq":2}`, string(lines[0]))
}

func TestSpool_BatchRespectsMaxLines(t *testing.T) {
	dir := t.TempDir()

	s, err := openSpool(dir, "conn-1")
	require.NoError(t, err)

	for range 5 {
		require.NoError(t, s.append([]byte(`{"o":"x"}`)))
	}

	lines, _, err := s.readBatch(2, 1<<20)
	require.NoError(t, err)
	assert.Len(t, lines, 2)
}

func TestSpool_RemoveDeletesFiles(t *testing.T) {
	dir := t.TempDir()

	s, err := openSpool(dir, "conn-1")
	require.NoError(t, err)
	require.NoError(t, s.append([]byte(`{"seq":1}`)))

	require.NoError(t, s.remove())

	assert.NoFileExists(t, filepath.Join(dir, "conn-1.spool"))
	assert.NoFileExists(t, filepath.Join(dir, "conn-1.cursor"))
}
