// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitMetricCollectors(t *testing.T) {
	testRegistry := prometheus.NewRegistry()
	registerCoreMetrics(testRegistry)

	metricFamilies, err := testRegistry.Gather()
	require.NoError(t, err)

	// Note that this list only contain a subset of Go and process metrics.
	// We want to make sure that the Go and process collectors are registered.
	expectedMetrics := []string{
		// Go Metric
		"go_gc_duration_seconds",
		// Process Metric
		"process_cpu_seconds_total",
	}

	registeredMetrics := make([]string, len(metricFamilies))
	for i, mf := range metricFamilies {
		registeredMetrics[i] = mf.GetName()
	}

	assert.Subset(t, registeredMetrics, expectedMetrics)
}

func TestNewServer_ServesExtraHandlers(t *testing.T) {
	srv := NewServer(Config{
		Registry: prometheus.NewRegistry(),
		ExtraHandlers: map[string]http.Handler{
			"/healthz": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("live"))
			}),
		},
	})

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	srv.server.Handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "live", rr.Body.String())
}

func TestNewServer_NoExtraHandlersStillServesMetrics(t *testing.T) {
	srv := NewServer(Config{Registry: prometheus.NewRegistry()})

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	srv.server.Handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
}
