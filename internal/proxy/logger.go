// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"fmt"
	"io"
	"os"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"gateway/internal/config"
	"gateway/internal/logsink"
	"gateway/internal/version"
)

const DefaultLoggerName = "gateway"

// CloseFunc flushes and releases any resources (log sinks) held by a logger.
// It is safe to call once, typically deferred at process shutdown.
type CloseFunc func() error

// NewLogger builds the root gateway logger. It always writes JSON (or console,
// per logCfg.Format) to stderr; when logCfg declares sinks, records are teed to
// each sink as well, so stderr output is never lost. A nil logCfg reproduces
// stock behavior byte-for-byte (JSON to stderr, info level, debug via --debug).
//
// The returned CloseFunc flushes the logger and closes every sink; call it on
// shutdown to drain buffered HTTP records and close files.
func NewLogger(name string, debug bool, logCfg *config.LoggingConfig) (*zap.Logger, CloseFunc, error) {
	level := resolveLevel(debug, logCfg)
	newEncoder := encoderFactory(logCfg)

	cores := []zapcore.Core{
		zapcore.NewCore(newEncoder(), zapcore.Lock(os.Stderr), level),
	}

	var closers []io.Closer

	if logCfg != nil && len(logCfg.Sinks) > 0 {
		sinkCores, sinkClosers, err := logsink.BuildCores(logCfg.Sinks, newEncoder, level)
		if err != nil {
			return nil, nil, fmt.Errorf("build log sinks: %w", err)
		}

		cores = append(cores, sinkCores...)
		closers = sinkClosers
	}

	logger := zap.New(
		zapcore.NewTee(cores...),
		zap.AddCaller(),
		zap.AddStacktrace(zapcore.ErrorLevel),
		zap.ErrorOutput(zapcore.Lock(os.Stderr)),
	)
	logger = logger.Named(name).With(zap.String("version", version.Version))

	return logger, makeCloseFunc(logger, closers), nil
}

func makeCloseFunc(logger *zap.Logger, closers []io.Closer) CloseFunc {
	return func() error {
		// Sync is best-effort: stderr often reports ENOTTY/EINVAL on sync.
		_ = logger.Sync()

		var firstErr error

		for _, closer := range closers {
			if err := closer.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}

		return firstErr
	}
}

// resolveLevel maps the --debug flag and optional logging.level to a zap level.
// --debug always wins; otherwise logging.level applies; default is info.
func resolveLevel(debug bool, logCfg *config.LoggingConfig) zapcore.Level {
	if debug {
		return zapcore.DebugLevel
	}

	if logCfg != nil {
		switch logCfg.Level {
		case "debug":
			return zapcore.DebugLevel
		case "warn":
			return zapcore.WarnLevel
		case "error":
			return zapcore.ErrorLevel
		case "info":
			return zapcore.InfoLevel
		}
	}

	return zapcore.InfoLevel
}

// encoderFactory returns a constructor for a fresh encoder (each core needs its
// own). Format defaults to JSON; console is opt-in via logging.format.
func encoderFactory(logCfg *config.LoggingConfig) func() zapcore.Encoder {
	encoderConfig := zapcore.EncoderConfig{
		TimeKey:        "ts",
		LevelKey:       "levelname",
		NameKey:        "logger",
		CallerKey:      "caller",
		MessageKey:     "message",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.ISO8601TimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
		EncodeCaller:   zapcore.ShortCallerEncoder,
	}

	console := logCfg != nil && logCfg.Format == config.LogFormatConsole

	return func() zapcore.Encoder {
		if console {
			return zapcore.NewConsoleEncoder(encoderConfig)
		}

		return zapcore.NewJSONEncoder(encoderConfig)
	}
}
