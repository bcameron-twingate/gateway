// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const baseConfigYAML = `
twingate:
  network: acme
port: 8443
kubernetes:
  upstreams:
    - name: cluster-a
      bearerToken: token-a
`

func writeFile(t *testing.T, dir, name, contents string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))

	return path
}

func TestLoadWithDropins_NoDropinDirMatchesLoad(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	withDropins, err := LoadWithDropins(base, "")
	require.NoError(t, err)

	plain, err := Load(base)
	require.NoError(t, err)

	assert.Equal(t, plain, withDropins)
}

func TestLoadWithDropins_FragmentOverridesScalar(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	writeFile(t, dropinDir, "10-port.yaml", "port: 9443\n")

	cfg, err := LoadWithDropins(base, dropinDir)
	require.NoError(t, err)

	assert.Equal(t, 9443, cfg.Port)
	// Untouched scalar from base is preserved.
	assert.Equal(t, "acme", cfg.Twingate.Network)
}

func TestLoadWithDropins_ListsAppend(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	writeFile(t, dropinDir, "20-cluster-b.yaml", `
kubernetes:
  upstreams:
    - name: cluster-b
      bearerToken: token-b
`)

	cfg, err := LoadWithDropins(base, dropinDir)
	require.NoError(t, err)

	require.NotNil(t, cfg.Kubernetes)
	require.Len(t, cfg.Kubernetes.Upstreams, 2)
	assert.Equal(t, "cluster-a", cfg.Kubernetes.Upstreams[0].Name)
	assert.Equal(t, "cluster-b", cfg.Kubernetes.Upstreams[1].Name)
}

func TestLoadWithDropins_NestedMapMerge(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	writeFile(t, dropinDir, "30-host.yaml", `
twingate:
  host: example.com
`)

	cfg, err := LoadWithDropins(base, dropinDir)
	require.NoError(t, err)

	// host set by fragment, network preserved from base.
	assert.Equal(t, "example.com", cfg.Twingate.Host)
	assert.Equal(t, "acme", cfg.Twingate.Network)
}

func TestLoadWithDropins_FragmentsAppliedInSortedOrder(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	writeFile(t, dropinDir, "20-second.yaml", "port: 2222\n")
	writeFile(t, dropinDir, "10-first.yaml", "port: 1111\n")

	cfg, err := LoadWithDropins(base, dropinDir)
	require.NoError(t, err)

	// Lexical order: 10-first then 20-second, so 20-second wins.
	assert.Equal(t, 2222, cfg.Port)
}

func TestLoadWithDropins_IgnoresNonYAMLFiles(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	writeFile(t, dropinDir, "notes.txt", "port: 9999\n")
	writeFile(t, dropinDir, "README.md", "# ignore me\n")

	cfg, err := LoadWithDropins(base, dropinDir)
	require.NoError(t, err)

	assert.Equal(t, 8443, cfg.Port)
}

func TestLoadWithDropins_EmptyDropinDir(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	cfg, err := LoadWithDropins(base, t.TempDir())
	require.NoError(t, err)

	assert.Equal(t, 8443, cfg.Port)
	assert.Equal(t, "acme", cfg.Twingate.Network)
}

func TestLoadWithDropins_MissingDropinDirErrors(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	_, err := LoadWithDropins(base, filepath.Join(dir, "does-not-exist"))
	require.Error(t, err)
}

func TestLoadWithDropins_InvalidFragmentErrors(t *testing.T) {
	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	writeFile(t, dropinDir, "bad.yaml", "port: : : not valid\n")

	_, err := LoadWithDropins(base, dropinDir)
	require.Error(t, err)
}

func TestLoadWithDropins_RejectsWorldWritableDir(t *testing.T) {
	if runtime.GOOS == goosWindows {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}

	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	writeFile(t, dropinDir, "10-port.yaml", "port: 9443\n")
	require.NoError(t, os.Chmod(dropinDir, 0o777)) //nolint:gosec // deliberately insecure perms under test

	_, err := LoadWithDropins(base, dropinDir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInsecureDropinPerms)
}

func TestLoadWithDropins_RejectsGroupWritableDir(t *testing.T) {
	if runtime.GOOS == goosWindows {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}

	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	writeFile(t, dropinDir, "10-port.yaml", "port: 9443\n")
	require.NoError(t, os.Chmod(dropinDir, 0o770)) //nolint:gosec // deliberately insecure perms under test

	_, err := LoadWithDropins(base, dropinDir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInsecureDropinPerms)
}

func TestLoadWithDropins_RejectsWorldWritableFragment(t *testing.T) {
	if runtime.GOOS == goosWindows {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}

	dir := t.TempDir()
	base := writeFile(t, dir, "config.yaml", baseConfigYAML)

	dropinDir := t.TempDir()
	require.NoError(t, os.Chmod(dropinDir, 0o750)) //nolint:gosec // parent dir must be traversable for the test
	fragment := writeFile(t, dropinDir, "10-port.yaml", "port: 9443\n")
	require.NoError(t, os.Chmod(fragment, 0o666)) //nolint:gosec // deliberately insecure perms under test

	_, err := LoadWithDropins(base, dropinDir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInsecureDropinPerms)
}

func TestLoadWithDropins_AllowsSecureDirModes(t *testing.T) {
	if runtime.GOOS == goosWindows {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}

	for _, mode := range []os.FileMode{0o755, 0o750, 0o700} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := t.TempDir()
			base := writeFile(t, dir, "config.yaml", baseConfigYAML)

			dropinDir := t.TempDir()
			writeFile(t, dropinDir, "10-port.yaml", "port: 9443\n")
			require.NoError(t, os.Chmod(dropinDir, mode)) //nolint:gosec // secure-but-nonrestrictive perms under test

			cfg, err := LoadWithDropins(base, dropinDir)
			require.NoError(t, err)
			assert.Equal(t, 9443, cfg.Port)
		})
	}
}
