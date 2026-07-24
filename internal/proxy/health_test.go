// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	gatewayconfig "gateway/internal/config"
)

func gatheredNames(t *testing.T, reg *prometheus.Registry) []string {
	t.Helper()

	families, err := reg.Gather()
	require.NoError(t, err)

	names := make([]string, 0, len(families))
	for _, f := range families {
		names = append(names, f.GetName())
	}

	return names
}

func testConfig(certFile string) *gatewayconfig.Config {
	return &gatewayconfig.Config{
		Twingate: gatewayconfig.TwingateConfig{Network: "acme", Host: "twingate.com"},
		TLS:      gatewayconfig.TLSConfig{CertificateFile: certFile, PrivateKeyFile: "/tmp/key"},
		WebApp:   &gatewayconfig.WebAppConfig{},
	}
}

func TestHealthHandlers_ExposeHealthzAndReadyz(t *testing.T) {
	cfg := testConfig("/nonexistent/cert.pem")
	probe := newControlPlaneProbe(cfg, zap.NewNop())
	handlers := healthHandlers(newHealthChecker(cfg, probe))

	_, hasHealthz := handlers["/healthz"]
	_, hasReadyz := handlers["/readyz"]

	assert.True(t, hasHealthz)
	assert.True(t, hasReadyz)
}

func TestHealthHandlers_HealthzAlwaysOK(t *testing.T) {
	cfg := testConfig("/nonexistent/cert.pem")
	probe := newControlPlaneProbe(cfg, zap.NewNop())
	handlers := healthHandlers(newHealthChecker(cfg, probe))

	rr := httptest.NewRecorder()
	handlers["/healthz"].ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	assert.Equal(t, http.StatusOK, rr.Code)
}

func TestHealthHandlers_ReadyzUnavailableWhenCertMissing(t *testing.T) {
	cfg := testConfig(filepath.Join(t.TempDir(), "missing-cert.pem"))
	probe := newControlPlaneProbe(cfg, zap.NewNop())
	handlers := healthHandlers(newHealthChecker(cfg, probe))

	rr := httptest.NewRecorder()
	handlers["/readyz"].ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	// Missing serving certificate => not ready.
	require.Equal(t, http.StatusServiceUnavailable, rr.Code)
}

// R4: an empty CertificateFile means no static cert is configured (the serving
// leaf may be managed in memory), so the file-based readiness check must be
// skipped rather than failing forever.
func TestReadyz_SkipsCertCheckWhenNoStaticCertFile(t *testing.T) {
	cfg := testConfig("") // no static cert file configured
	// probe nil => control-plane check omitted; with the cert check skipped no
	// checks remain and readiness is OK.
	handlers := healthHandlers(newHealthChecker(cfg, nil))

	rr := httptest.NewRecorder()
	handlers["/readyz"].ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	assert.Equal(t, http.StatusOK, rr.Code)
}

// R4: a configured-but-missing cert file is still a real failure.
func TestReadyz_MissingCertFileStillUnhealthy(t *testing.T) {
	cfg := testConfig(filepath.Join(t.TempDir(), "missing.pem"))
	handlers := healthHandlers(newHealthChecker(cfg, nil))

	rr := httptest.NewRecorder()
	handlers["/readyz"].ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/readyz", nil))

	assert.Equal(t, http.StatusServiceUnavailable, rr.Code)
}

// R5: with no health section the gateway registers none of the health gauges,
// matching stock upstream behavior byte-for-byte.
func TestNewProxy_HealthDisabledRegistersNoHealthMetrics(t *testing.T) {
	cfg := testConfig("/some/cert.pem") // Health is nil
	reg := prometheus.NewRegistry()

	_, err := NewProxy(cfg, reg, zap.NewNop())
	require.NoError(t, err)

	names := gatheredNames(t, reg)
	assert.NotContains(t, names, "twingate_gateway_control_plane_connected")
	assert.NotContains(t, names, "twingate_gateway_tls_certificate_expiry_seconds")
}

// R5: a present health section (with the outbound control-plane probe disabled
// to keep the test offline) registers the certificate expiry gauge and mounts
// the endpoints, without the control-plane gauge.
func TestNewProxy_HealthEnabledRegistersCertGauge(t *testing.T) {
	cfg := testConfig("/some/cert.pem")
	cfg.Health = &gatewayconfig.HealthConfig{ControlPlane: new(false)}
	reg := prometheus.NewRegistry()

	_, err := NewProxy(cfg, reg, zap.NewNop())
	require.NoError(t, err)

	names := gatheredNames(t, reg)
	assert.Contains(t, names, "twingate_gateway_tls_certificate_expiry_seconds")
	assert.NotContains(t, names, "twingate_gateway_control_plane_connected")
}

// R5: buildHealth honors the control-plane opt-in. When enabled it registers
// the control_plane_connected gauge; a second RegisterGatewayMetrics call for
// the same gauge then panics, which we recover to prove the gauge was already
// registered — this avoids a network scrape of the live probe.
func TestBuildHealth_ControlPlaneEnabledRegistersGauge(t *testing.T) {
	cfg := testConfig("") // no cert file, so only the control-plane gauge is in play
	cfg.Health = &gatewayconfig.HealthConfig{ControlPlane: new(true)}
	reg := prometheus.NewRegistry()

	handlers := buildHealth(cfg, reg, zap.NewNop())
	_, hasReadyz := handlers["/readyz"]
	assert.True(t, hasReadyz)

	// Re-registering the same gauge name on the same registry must fail,
	// proving the control-plane gauge was registered by buildHealth.
	err := reg.Register(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: "twingate_gateway",
		Name:      "control_plane_connected",
		Help:      "duplicate for test",
	}, func() float64 { return 0 }))
	require.Error(t, err)
}
