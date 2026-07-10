// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileSyncerWritesAndAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.log")

	s, err := newFileSyncer(path, 1024, 3)
	require.NoError(t, err)

	_, err = s.Write([]byte("first\n"))
	require.NoError(t, err)
	require.NoError(t, s.Close())

	// Reopen: existing content is preserved (append, not truncate).
	s, err = newFileSyncer(path, 1024, 3)
	require.NoError(t, err)

	_, err = s.Write([]byte("second\n"))
	require.NoError(t, err)
	require.NoError(t, s.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "first\nsecond\n", string(data))
}

func TestFileSyncerRotatesOnSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.log")

	// maxSize 10 bytes forces rotation after the first record.
	s, err := newFileSyncer(path, 10, 3)
	require.NoError(t, err)

	defer s.Close()

	_, err = s.Write([]byte("aaaaaaaa\n")) // 9 bytes -> fits
	require.NoError(t, err)
	_, err = s.Write([]byte("bbbbbbbb\n")) // would overflow -> rotate first
	require.NoError(t, err)

	active, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "bbbbbbbb\n", string(active), "active file holds the newest record")

	backup, err := os.ReadFile(path + ".1")
	require.NoError(t, err)
	assert.Equal(t, "aaaaaaaa\n", string(backup), ".1 holds the rotated record")
}

func TestFileSyncerPrunesBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.log")

	s, err := newFileSyncer(path, 5, 2) // keep at most 2 backups
	require.NoError(t, err)

	defer s.Close()

	// Each 5-byte record triggers a rotation on the next write.
	for _, rec := range []string{"1111\n", "2222\n", "3333\n", "4444\n"} {
		_, err = s.Write([]byte(rec))
		require.NoError(t, err)
	}

	// Newest in active, two backups retained, none beyond maxBackups.
	assertFileContent(t, path, "4444\n")
	assertFileContent(t, path+".1", "3333\n")
	assertFileContent(t, path+".2", "2222\n")

	_, err = os.Stat(path + ".3")
	assert.True(t, os.IsNotExist(err), "backups beyond maxBackups are pruned")
}

func TestFileSyncerCreatesParentDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "dir", "gateway.log")

	s, err := newFileSyncer(path, 1024, 3)
	require.NoError(t, err)

	defer s.Close()

	_, err = s.Write([]byte("hi\n"))
	require.NoError(t, err)

	assert.FileExists(t, path)
}

func assertFileContent(t *testing.T, path, want string) {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, string(data))
}
