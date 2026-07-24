// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeConfig(t *testing.T, dir, name, contents string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))

	return path
}

const validConfigYAML = `
twingate:
  network: acme
tls:
  certificateFile: /tmp/tls.crt
  privateKeyFile: /tmp/tls.key
webApp:
  headers:
    X-Test: value
`

func TestValidateConfig_Valid(t *testing.T) {
	path := writeConfig(t, t.TempDir(), "config.yaml", validConfigYAML)

	require.NoError(t, validateConfig(path, ""))
}

func TestValidateConfig_MissingFile(t *testing.T) {
	err := validateConfig(filepath.Join(t.TempDir(), "nope.yaml"), "")
	require.Error(t, err)
}

func TestValidateConfig_InvalidRejected(t *testing.T) {
	// No twingate.network and no protocol -> invalid.
	path := writeConfig(t, t.TempDir(), "config.yaml", "port: 8443\n")

	err := validateConfig(path, "")
	require.Error(t, err)
}

func TestValidateConfig_MergesDropins(t *testing.T) {
	// Base is missing a protocol; a drop-in supplies one, making it valid.
	base := writeConfig(t, t.TempDir(), "config.yaml", `
twingate:
  network: acme
tls:
  certificateFile: /tmp/tls.crt
  privateKeyFile: /tmp/tls.key
`)

	dropinDir := t.TempDir()
	writeConfig(t, dropinDir, "10-webapp.yaml", "webApp:\n  headers: {}\n")

	require.NoError(t, validateConfig(base, dropinDir))
}

func TestConfigValidateCommand_IsRegistered(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"config", "validate"})
	require.NoError(t, err)
	assert.Equal(t, "validate", cmd.Name())
}
