// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegisterGatewayMetrics_ControlPlaneConnected(t *testing.T) {
	reg := prometheus.NewRegistry()
	connected := 1.0

	m := RegisterGatewayMetrics(reg, GatewayMetricsOpts{
		ControlPlaneConnected: func() float64 { return connected },
	})
	require.NotNil(t, m)

	assert.InDelta(t, 1.0, testutil.ToFloat64(m.controlPlaneConnected), 0.0001)

	connected = 0.0

	assert.InDelta(t, 0.0, testutil.ToFloat64(m.controlPlaneConnected), 0.0001)
}

func TestRegisterGatewayMetrics_CertificateExpiry(t *testing.T) {
	reg := prometheus.NewRegistry()

	m := RegisterGatewayMetrics(reg, GatewayMetricsOpts{
		CertificateExpiryUnix: func() float64 { return 1_800_000_000 },
	})

	assert.InDelta(t, float64(1_800_000_000), testutil.ToFloat64(m.certExpiry), 0.5)
}

func TestRegisterGatewayMetrics_NilGaugeFuncsAreSkipped(t *testing.T) {
	reg := prometheus.NewRegistry()

	m := RegisterGatewayMetrics(reg, GatewayMetricsOpts{})

	assert.Nil(t, m.controlPlaneConnected)
	assert.Nil(t, m.certExpiry)

	// Gauges are simply absent when their source funcs are nil.
	families, err := reg.Gather()
	require.NoError(t, err)

	for _, f := range families {
		assert.NotEqual(t, "twingate_gateway_control_plane_connected", f.GetName())
		assert.NotEqual(t, "twingate_gateway_tls_certificate_expiry_seconds", f.GetName())
	}
}
