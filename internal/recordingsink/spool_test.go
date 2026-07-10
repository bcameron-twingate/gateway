// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"os"
	"path/filepath"
	"strings"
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

func TestSpool_RejectsUnsafeConnID(t *testing.T) {
	dir := t.TempDir()

	unsafe := []string{
		"",
		"..",
		"../evil",
		"a/b",
		"a.b", // '.' is excluded so "." and ".." can never appear
		"with space",
		"tab\tid",
		"new\nline",
		strings.Repeat("x", maxSpoolIDLen+1),
	}

	for _, id := range unsafe {
		_, err := openSpool(dir, id)
		require.ErrorIs(t, err, ErrInvalidConnID, "id %q must be rejected", id)
	}

	// A UUID and a hex SSH session id (the real gateway-generated ids) are accepted.
	for _, id := range []string{"550e8400-e29b-41d4-a716-446655440000", "deadbeefcafe", "conn_1-2"} {
		s, err := openSpool(dir, id)
		require.NoError(t, err, "id %q must be accepted", id)
		require.NoError(t, s.close())
	}
}

func TestSpool_AppendAfterCloseReturnsClosed(t *testing.T) {
	dir := t.TempDir()

	s, err := openSpool(dir, "conn-1")
	require.NoError(t, err)
	require.NoError(t, s.close())

	require.ErrorIs(t, s.append([]byte(`{"seq":1}`)), errSpoolClosed)
}

func TestSpool_ClampsNegativeCursor(t *testing.T) {
	dir := t.TempDir()

	s, err := openSpool(dir, "conn-1")
	require.NoError(t, err)
	require.NoError(t, s.append([]byte(`{"seq":1}`)))
	require.NoError(t, s.close())

	// A corrupt (negative) persisted cursor must clamp to 0 rather than making the
	// worker seek before the start and stall forever.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "conn-1"+cursorExt), []byte("-50"), 0o600))

	reopened, err := openSpool(dir, "conn-1")
	require.NoError(t, err)

	lines, _, err := reopened.readBatch(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, lines, 1)
}
