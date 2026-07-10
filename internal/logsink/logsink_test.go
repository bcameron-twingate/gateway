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
