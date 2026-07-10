// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package kuberneteshandler

import (
	"go.uber.org/zap"
	"k8s.io/client-go/rest"

	"gateway/internal/config"
	"gateway/internal/metrics"
	"gateway/internal/sessionrecorder"
)

type Config struct {
	auditLog            *config.AuditLogConfig
	recording           *config.RecordingConfig
	recordSink          sessionrecorder.RecordSink
	roundTripperMetrics *metrics.RoundTripperMetrics

	bearerToken     string
	bearerTokenFile string
	caFile          string
	logger          *zap.Logger
}

// NewConfig creates a Kubernetes handler config. recordSink is nil unless the
// reliable recording sink is enabled; when set it receives envelope records for
// durable delivery.
func NewConfig(auditLogConfig *config.AuditLogConfig, recordingConfig *config.RecordingConfig, recordSink sessionrecorder.RecordSink, k8sConfig *config.KubernetesConfig, roundTripperMetrics *metrics.RoundTripperMetrics, logger *zap.Logger) (*Config, error) {
	cfg := &Config{
		auditLog:            auditLogConfig,
		recording:           recordingConfig,
		recordSink:          recordSink,
		roundTripperMetrics: roundTripperMetrics,
		logger:              logger,
	}

	if len(k8sConfig.Upstreams) == 0 {
		if err := cfg.loadInClusterCredentials(); err != nil {
			return nil, err
		}

		return cfg, nil
	}

	upstream := k8sConfig.Upstreams[0]
	cfg.bearerToken = upstream.BearerToken
	cfg.bearerTokenFile = upstream.BearerTokenFile
	cfg.caFile = upstream.CAFile

	return cfg, nil
}

func (c *Config) loadInClusterCredentials() error {
	inCluster, err := rest.InClusterConfig()
	if err != nil {
		return err
	}

	c.bearerToken = inCluster.BearerToken
	c.bearerTokenFile = inCluster.BearerTokenFile
	c.caFile = inCluster.CAFile

	return nil
}
