// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"fmt"
	"os"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	gatewayconfig "gateway/internal/config"
	"gateway/internal/metrics"
	"gateway/internal/recordingsink"
)

// newRecordingSink maps the opt-in recording sink config onto a live
// recordingsink.Sink, resolving the bearer token from the environment (never
// from config, never logged) and re-adopting any spool left by a previous
// process. The caller guarantees cfg.Sink is non-nil (config validation has
// already run).
func newRecordingSink(cfg *gatewayconfig.RecordingConfig, registry *prometheus.Registry, logger *zap.Logger) (*recordingsink.Sink, error) {
	sinkCfg := cfg.Sink

	var token string
	if sinkCfg.HTTP.Auth == "bearer" {
		token = os.Getenv(sinkCfg.HTTP.BearerTokenEnv)
	}

	dest, err := recordingsink.NewHTTPDestination(recordingsink.HTTPConfig{
		URL:         sinkCfg.HTTP.URL,
		BearerToken: token,
		Timeout:     sinkCfg.HTTP.Timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("create recording sink destination: %w", err)
	}

	sinkMetrics := recordingsink.RegisterMetrics(metrics.Namespace, registry)

	sink, err := recordingsink.NewSink(recordingsink.Config{
		SpoolDir:          sinkCfg.SpoolDir,
		BatchMaxLines:     sinkCfg.Buffer.MaxLines,
		BatchMaxBytes:     sinkCfg.Buffer.MaxBytes,
		RetryInitial:      sinkCfg.Retry.InitialInterval,
		RetryMax:          sinkCfg.Retry.MaxInterval,
		HeartbeatInterval: sinkCfg.HeartbeatInterval,
		MaxSpoolBytes:     sinkCfg.MaxSpoolBytes,
	}, dest, logger, sinkMetrics)
	if err != nil {
		return nil, fmt.Errorf("create recording sink: %w", err)
	}

	// Re-adopt any recordings the previous process left spooled. A recovery error
	// is logged but non-fatal: new sessions can still spool and deliver.
	if err := sink.Recover(); err != nil {
		logger.Error("failed to re-adopt spooled recordings on startup", zap.Error(err))
	}

	return sink, nil
}
