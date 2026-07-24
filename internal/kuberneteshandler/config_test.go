// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package kuberneteshandler

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"gateway/internal/config"
)

func TestNewConfig(t *testing.T) {
	auditLogConfig := &config.AuditLogConfig{
		FlushInterval:      60,
		FlushSizeThreshold: 1000,
	}

	t.Run("Success with external upstream credentials", func(t *testing.T) {
		k8sConfig := &config.KubernetesConfig{
			Upstreams: []config.KubernetesUpstream{
				{
					Name:        "test-upstream",
					BearerToken: "test-token",
					CAFile:      "/path/to/ca.crt",
				},
			},
		}

		cfg, err := NewConfig(auditLogConfig, k8sConfig, nil, zap.NewNop())

		require.NoError(t, err)
		require.Len(t, cfg.upstreams, 1)
		assert.Equal(t, "test-token", cfg.upstreams[0].bearerToken)
		assert.Empty(t, cfg.upstreams[0].bearerTokenFile)
		assert.Equal(t, "/path/to/ca.crt", cfg.upstreams[0].caFile)
		assert.Empty(t, cfg.upstreams[0].match)
		assert.Empty(t, cfg.upstreams[0].dialAddress)
	})

	t.Run("Preserves match and address for multi-upstream", func(t *testing.T) {
		k8sConfig := &config.KubernetesConfig{
			Upstreams: []config.KubernetesUpstream{
				{Name: "prod", Match: "10.0.0.*", Address: "10.0.0.16:6443", BearerToken: "t"},
				{Name: "default", BearerToken: "t"},
			},
		}

		cfg, err := NewConfig(auditLogConfig, k8sConfig, nil, zap.NewNop())

		require.NoError(t, err)
		require.Len(t, cfg.upstreams, 2)
		assert.Equal(t, "10.0.0.*", cfg.upstreams[0].match)
		assert.Equal(t, "10.0.0.16:6443", cfg.upstreams[0].dialAddress)
		assert.Empty(t, cfg.upstreams[1].match)
	})

	t.Run("Error when in-cluster discovery fails (no upstreams)", func(t *testing.T) {
		t.Setenv("KUBERNETES_SERVICE_HOST", "")

		k8sConfig := &config.KubernetesConfig{}

		cfg, err := NewConfig(auditLogConfig, k8sConfig, nil, zap.NewNop())

		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to load in-cluster configuration")
		assert.Nil(t, cfg)
	})
}
