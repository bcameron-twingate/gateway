// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHealthConfig_ControlPlaneEnabled(t *testing.T) {
	tests := []struct {
		name string
		cfg  HealthConfig
		want bool
	}{
		{name: "unset defaults to enabled", cfg: HealthConfig{}, want: true},
		{name: "explicitly enabled", cfg: HealthConfig{ControlPlane: new(true)}, want: true},
		{name: "explicitly disabled", cfg: HealthConfig{ControlPlane: new(false)}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.cfg.ControlPlaneEnabled())
		})
	}
}

func TestHealthConfig_Validate(t *testing.T) {
	assert.NoError(t, (&HealthConfig{}).Validate())
	assert.NoError(t, (&HealthConfig{ControlPlane: new(false)}).Validate())
}

func TestConfig_Validate_WithHealthSection(t *testing.T) {
	cfg := &Config{
		Twingate:    TwingateConfig{Network: "acme"},
		Port:        8443,
		MetricsPort: 9090,
		TLS:         TLSConfig{CertificateFile: "/tmp/cert", PrivateKeyFile: "/tmp/key"},
		WebApp:      &WebAppConfig{},
		Health:      &HealthConfig{},
	}

	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_NilHealthSection(t *testing.T) {
	cfg := &Config{
		Twingate:    TwingateConfig{Network: "acme"},
		Port:        8443,
		MetricsPort: 9090,
		TLS:         TLSConfig{CertificateFile: "/tmp/cert", PrivateKeyFile: "/tmp/key"},
		WebApp:      &WebAppConfig{},
	}

	require.NoError(t, cfg.Validate())
	assert.Nil(t, cfg.Health)
}
