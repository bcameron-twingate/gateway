// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package connect

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"gateway/internal/metrics/testutil"
)

func TestProxyConnMetricsTracker(t *testing.T) {
	testRegistry := prometheus.NewRegistry()
	metrics := CreateProxyConnMetrics(testRegistry)

	proxyConnMetrics := NewProxyConnMetricsTracker(ConnCategoryProxy, metrics)

	proxyConnMetrics.RecordConnMetrics()
	proxyConnMetrics.RecordConnectMetrics(200)

	metricFamilies, err := testRegistry.Gather()
	require.NoError(t, err)

	labelsByMetric := testutil.ExtractLabelsFromMetrics(metricFamilies)
	expectedLabels := map[string]map[string]string{
		"twingate_gateway_active_tcp_connections": {},
		"twingate_gateway_tcp_connections_total": {
			"connection_category": "proxy",
		},
		"twingate_gateway_tcp_connection_duration_seconds": {
			"connection_category": "proxy",
		},
		"twingate_gateway_client_authentication_total": {
			"code": "200",
		},
		"twingate_gateway_client_connection_duration_seconds": {
			"code": "200",
		},
	}

	assert.Equal(t, expectedLabels, labelsByMetric)

	count := promtestutil.ToFloat64(metrics.connTotal)
	assert.Equal(t, 1, int(count))

	histogram := testutil.GetHistogram("twingate_gateway_tcp_connection_duration_seconds", metricFamilies)
	require.NotNil(t, histogram)
	assert.Equal(t, uint64(1), histogram.GetSampleCount())
	assert.Positive(t, histogram.GetSampleSum())

	count = promtestutil.ToFloat64(metrics.connectTotal)
	assert.Equal(t, 1, int(count))

	histogram = testutil.GetHistogram("twingate_gateway_client_connection_duration_seconds", metricFamilies)
	require.NotNil(t, histogram)
	assert.Equal(t, uint64(1), histogram.GetSampleCount())
	assert.Positive(t, histogram.GetSampleSum())
}

func TestProxyConnMetrics_TLSHandshakeErrors(t *testing.T) {
	reg := prometheus.NewRegistry()
	metrics := CreateProxyConnMetrics(reg, WithTLSHandshakeErrorMetric())

	tracker := NewProxyConnMetricsTracker(ConnCategoryProxy, metrics)

	assert.InDelta(t, 0.0, promtestutil.ToFloat64(metrics.tlsHandshakeErrors), 0.0001)

	tracker.RecordTLSHandshakeError()
	tracker.RecordTLSHandshakeError()

	assert.InDelta(t, 2.0, promtestutil.ToFloat64(metrics.tlsHandshakeErrors), 0.0001)
}

func TestProxyConnMetrics_TLSHandshakeErrorsNotRegisteredByDefault(t *testing.T) {
	reg := prometheus.NewRegistry()
	metrics := CreateProxyConnMetrics(reg)

	// Without the opt-in option the counter is absent and recording is a no-op,
	// keeping the exported metric set byte-for-byte identical to upstream.
	assert.Nil(t, metrics.tlsHandshakeErrors)

	tracker := NewProxyConnMetricsTracker(ConnCategoryProxy, metrics)
	tracker.RecordTLSHandshakeError()

	families, err := reg.Gather()
	require.NoError(t, err)

	for _, f := range families {
		assert.NotEqual(t, "twingate_gateway_tls_handshake_errors_total", f.GetName())
	}
}
