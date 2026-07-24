// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package kuberneteshandler

import (
	"go.uber.org/zap"
	"k8s.io/client-go/rest"

	"gateway/internal/config"
	"gateway/internal/metrics"
)

// upstreamSpec is one resolved Kubernetes upstream: its selection match, its
// optional dial-address override, and its credentials/CA. A spec with an empty
// match is the fallback default entry.
type upstreamSpec struct {
	match           string
	dialAddress     string
	bearerToken     string
	bearerTokenFile string
	caFile          string
}

type Config struct {
	auditLog            *config.AuditLogConfig
	roundTripperMetrics *metrics.RoundTripperMetrics

	// upstreams preserves the configured order. When no upstreams are configured
	// it holds a single matchless spec sourced from in-cluster credentials, which
	// keeps the stock single-upstream/in-cluster behavior byte-for-byte.
	upstreams []upstreamSpec
	logger    *zap.Logger
}

func NewConfig(auditLogConfig *config.AuditLogConfig, k8sConfig *config.KubernetesConfig, roundTripperMetrics *metrics.RoundTripperMetrics, logger *zap.Logger) (*Config, error) {
	cfg := &Config{
		auditLog:            auditLogConfig,
		roundTripperMetrics: roundTripperMetrics,
		logger:              logger,
	}

	if len(k8sConfig.Upstreams) == 0 {
		spec, err := loadInClusterCredentials()
		if err != nil {
			return nil, err
		}

		cfg.upstreams = []upstreamSpec{spec}

		return cfg, nil
	}

	cfg.upstreams = make([]upstreamSpec, 0, len(k8sConfig.Upstreams))
	for _, upstream := range k8sConfig.Upstreams {
		cfg.upstreams = append(cfg.upstreams, upstreamSpec{
			match:           upstream.Match,
			dialAddress:     upstream.Address,
			bearerToken:     upstream.BearerToken,
			bearerTokenFile: upstream.BearerTokenFile,
			caFile:          upstream.CAFile,
		})
	}

	return cfg, nil
}

func loadInClusterCredentials() (upstreamSpec, error) {
	inCluster, err := rest.InClusterConfig()
	if err != nil {
		return upstreamSpec{}, err
	}

	return upstreamSpec{
		bearerToken:     inCluster.BearerToken,
		bearerTokenFile: inCluster.BearerTokenFile,
		caFile:          inCluster.CAFile,
	}, nil
}
