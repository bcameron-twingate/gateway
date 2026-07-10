// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	gatewayconfig "gateway/internal/config"
)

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
