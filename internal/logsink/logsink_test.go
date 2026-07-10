// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"gateway/internal/config"
)

func jsonEncoder() zapcore.Encoder {
	return zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
}

func TestBuildCoresEmptyReturnsNoCores(t *testing.T) {
	cores, closers, err := BuildCores(nil, jsonEncoder, zapcore.InfoLevel)
	require.NoError(t, err)
	assert.Empty(t, cores)
	assert.Empty(t, closers)
}

func TestBuildCoresFileSinkReceivesLogs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	sinks := []config.SinkConfig{{Type: config.SinkTypeFile, Path: path}}

	cores, closers, err := BuildCores(sinks, jsonEncoder, zapcore.InfoLevel)
	require.NoError(t, err)
	require.Len(t, cores, 1)
	require.Len(t, closers, 1)

	logger := zap.New(zapcore.NewTee(cores...))
	logger.Info("hello sink", zap.String("k", "v"))
	require.NoError(t, logger.Sync())

	for _, c := range closers {
		require.NoError(t, c.Close())
	}

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(data), "hello sink")
	assert.Contains(t, string(data), `"k":"v"`)
}

func TestBuildCoresExcludesAuditSubtree(t *testing.T) {
	tests := []struct {
		name       string
		loggerName string // relative to the root "gateway" logger
		wantInSink bool
	}{
		{name: "normal logger reaches sink", loggerName: "", wantInSink: true},
		{name: "proxy child logger reaches sink", loggerName: "proxy", wantInSink: true},
		{name: "audit logger excluded", loggerName: "audit", wantInSink: false},
		{name: "audit child excluded", loggerName: "audit.recorder", wantInSink: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sink.log")
			sinks := []config.SinkConfig{{Type: config.SinkTypeFile, Path: path}}

			cores, closers, err := BuildCores(sinks, jsonEncoder, zapcore.InfoLevel)
			require.NoError(t, err)

			// Mirror the production topology: root logger named "gateway".
			root := zap.New(zapcore.NewTee(cores...)).Named("gateway")

			logger := root
			for _, part := range splitName(tt.loggerName) {
				logger = logger.Named(part)
			}

			const marker = "sentinel-marker-line"
			logger.Info(marker)
			require.NoError(t, root.Sync())

			for _, c := range closers {
				require.NoError(t, c.Close())
			}

			data, rerr := os.ReadFile(path)
			require.NoError(t, rerr)

			if tt.wantInSink {
				assert.Contains(t, string(data), marker)
			} else {
				assert.NotContains(t, string(data), marker,
					"audit/recording subtree must never reach a generic sink")
			}
		})
	}
}

// splitName splits a dotted logger suffix into its .Named() segments.
func splitName(name string) []string {
	if name == "" {
		return nil
	}

	var (
		parts []string
		cur   string
	)

	for _, r := range name {
		if r == '.' {
			parts = append(parts, cur)
			cur = ""

			continue
		}

		cur += string(r)
	}

	return append(parts, cur)
}

func TestBuildCoresFailsLoudlyOnBadSink(t *testing.T) {
	// A file sink under a path whose parent is a regular file cannot be created;
	// BuildCores must surface the error rather than silently skipping the sink.
	dir := t.TempDir()
	notADir := filepath.Join(dir, "regular-file")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))

	sinks := []config.SinkConfig{{Type: config.SinkTypeFile, Path: filepath.Join(notADir, "nested.log")}}

	_, _, err := BuildCores(sinks, jsonEncoder, zapcore.InfoLevel)
	require.Error(t, err)
}
