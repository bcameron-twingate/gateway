// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package logsink builds optional zap log destinations (rotated file, syslog,
// buffered HTTP) from the gateway's logging configuration. Sinks are wired as
// additional zapcore cores teed alongside stderr, so enabling a sink never
// removes stdout/stderr output. Absent configuration yields no sinks and thus
// stock behavior.
package logsink

import (
	"errors"
	"fmt"
	"io"

	"go.uber.org/zap/zapcore"

	"gateway/internal/config"
)

// ErrUnknownSinkType is returned for a sink type that passed config validation
// but is not constructible here (should be unreachable if the two stay in sync).
var ErrUnknownSinkType = errors.New("unknown log sink type")

// Sink is a closable zap WriteSyncer.
type Sink interface {
	zapcore.WriteSyncer
	io.Closer
}

// NewSyncer constructs the Sink for a single validated sink configuration.
func NewSyncer(cfg config.SinkConfig) (Sink, error) {
	switch cfg.Type {
	case config.SinkTypeFile:
		return newFileSyncer(cfg.Path, cfg.EffectiveMaxSizeBytes(), cfg.EffectiveMaxBackups())
	case config.SinkTypeSyslog:
		return newSyslogSyncer(cfg.EffectiveNetwork(), cfg.Address, cfg.EffectiveFraming())
	case config.SinkTypeHTTP:
		return newHTTPSyncer(cfg)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownSinkType, cfg.Type)
	}
}

// BuildCores constructs one zapcore.Core per configured sink, each using a fresh
// clone of newEncoder() and gated at level. It returns the cores and their
// closers (for flush-on-shutdown). On any sink failure it closes everything
// already opened and returns the error, so a misconfigured sink fails loudly at
// startup rather than silently dropping logs later.
//
// Each sink core is wrapped to exclude the audit/recording logger subtree (see
// excludeAuditSubtree): secrets-bearing recorded I/O and audit command lines
// must never be mirrored to generic file/syslog/HTTP sinks. They still reach
// stderr and their own dedicated pipeline.
func BuildCores(
	sinks []config.SinkConfig,
	newEncoder func() zapcore.Encoder,
	level zapcore.LevelEnabler,
) ([]zapcore.Core, []io.Closer, error) {
	cores := make([]zapcore.Core, 0, len(sinks))
	closers := make([]io.Closer, 0, len(sinks))

	for i := range sinks {
		syncer, err := NewSyncer(sinks[i])
		if err != nil {
			closeAll(closers)

			return nil, nil, fmt.Errorf("sink[%d] (type: %q): %w", i, sinks[i].Type, err)
		}

		core := zapcore.NewCore(newEncoder(), zapcore.Lock(syncer), level)
		cores = append(cores, excludeAuditSubtree(core))
		closers = append(closers, syncer)
	}

	return cores, closers, nil
}

func closeAll(closers []io.Closer) {
	for _, c := range closers {
		_ = c.Close()
	}
}
