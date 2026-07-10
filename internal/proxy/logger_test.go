// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"gateway/internal/config"
)

func TestNewLogger(t *testing.T) {
	tests := []struct {
		name      string
		debug     bool
		logCfg    *config.LoggingConfig
		wantLevel zapcore.Level
	}{
		{
			name:      "info level when debug is false and no config",
			debug:     false,
			wantLevel: zapcore.InfoLevel,
		},
		{
			name:      "debug level when debug is true",
			debug:     true,
			wantLevel: zapcore.DebugLevel,
		},
		{
			name:      "level from config when debug is false",
			debug:     false,
			logCfg:    &config.LoggingConfig{Level: "warn"},
			wantLevel: zapcore.WarnLevel,
		},
		{
			name:      "debug flag overrides config level",
			debug:     true,
			logCfg:    &config.LoggingConfig{Level: "error"},
			wantLevel: zapcore.DebugLevel,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, closeFn, err := NewLogger("test-logger", tt.debug, tt.logCfg)
			require.NoError(t, err)
			require.NotNil(t, logger)

			t.Cleanup(func() { _ = closeFn() })

			assert.Equal(t, "test-logger", logger.Name())
			assert.Equal(t, tt.wantLevel, logger.Level())
		})
	}
}

func TestNewLogger_OutputFormat(t *testing.T) {
	line := captureStderr(t, func() {
		logger, closeFn, err := NewLogger("test-logger", false, nil)
		require.NoError(t, err)

		logger.Info("hello world", zap.String("foo", "bar"))

		_ = closeFn()
	})

	payload := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(line), &payload))

	assert.NotEmpty(t, payload["ts"])
	delete(payload, "ts")

	assert.Equal(t, map[string]any{
		"caller":    "proxy/logger_test.go:72",
		"logger":    "test-logger",
		"version":   "dev",
		"levelname": "info",
		"message":   "hello world",
		"foo":       "bar",
	}, payload)
}

// TestNewLogger_SinkTeePreservesStderr proves the opt-in contract: with a sink
// configured, records still reach stderr AND the sink.
func TestNewLogger_SinkTeePreservesStderr(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logCfg := &config.LoggingConfig{
		Sinks: []config.SinkConfig{{Type: config.SinkTypeFile, Path: path}},
	}

	line := captureStderr(t, func() {
		logger, closeFn, err := NewLogger("gateway", false, logCfg)
		require.NoError(t, err)

		logger.Info("teed message")

		require.NoError(t, closeFn())
	})

	assert.Contains(t, line, "teed message", "stderr is preserved when a sink is configured")

	fileData, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(fileData), "teed message", "the sink also received the record")
}

func TestNewLogger_ConsoleFormat(t *testing.T) {
	line := captureStderr(t, func() {
		logger, closeFn, err := NewLogger("gateway", false, &config.LoggingConfig{Format: config.LogFormatConsole})
		require.NoError(t, err)

		logger.Info("console line")

		_ = closeFn()
	})

	// Console encoding is tab-delimited text, not JSON.
	assert.Contains(t, line, "console line")
	assert.Error(t, json.Unmarshal([]byte(line), &map[string]any{}), "console output is not JSON")
}

// captureStderr redirects os.Stderr for the duration of fn and returns the
// single trimmed line written to it.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()

	origStderr := os.Stderr
	r, w, err := os.Pipe()
	require.NoError(t, err)

	os.Stderr = w

	t.Cleanup(func() { os.Stderr = origStderr })

	fn()

	require.NoError(t, w.Close())

	output, err := io.ReadAll(r)
	require.NoError(t, err)
	require.NoError(t, r.Close())

	return strings.TrimSpace(string(output))
}
