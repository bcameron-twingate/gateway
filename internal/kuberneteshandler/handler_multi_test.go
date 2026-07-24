// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package kuberneteshandler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"gateway/internal/config"
	"gateway/internal/connect"
	"gateway/internal/httpproxy"
	"gateway/internal/metrics"
	"gateway/internal/token"
)

// stubUpstream returns a resolvedUpstream whose proxy records that it was hit.
func stubUpstream(match string, hit *string) resolvedUpstream {
	return resolvedUpstream{
		match: match,
		proxy: http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { *hit = match }),
	}
}

func TestSelectUpstream(t *testing.T) {
	handler := &Handler{
		logger: zap.NewNop(),
		upstreams: []resolvedUpstream{
			{match: "10.0.0.*"},
			{match: "10.1.0.16"},
			{match: ""}, // default, always last
		},
	}

	tests := []struct {
		name      string
		address   string
		wantMatch string
		wantNil   bool
	}{
		{name: "glob match", address: "10.0.0.16", wantMatch: "10.0.0.*"},
		{name: "exact match wins by order only after glob miss", address: "10.1.0.16", wantMatch: "10.1.0.16"},
		{name: "falls back to default", address: "192.168.1.1", wantMatch: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sel := handler.selectUpstream(tt.address)
			require.NotNil(t, sel)
			assert.Equal(t, tt.wantMatch, sel.match)
		})
	}

	t.Run("no match and no default returns nil", func(t *testing.T) {
		noDefault := &Handler{
			logger:    zap.NewNop(),
			upstreams: []resolvedUpstream{{match: "10.0.0.*"}},
		}
		assert.Nil(t, noDefault.selectUpstream("192.168.1.1"))
	})
}

func TestServeHTTP_NoMatchIsRejected(t *testing.T) {
	hit := ""
	handler := &Handler{
		logger:    zap.NewNop(),
		upstreams: []resolvedUpstream{stubUpstream("10.0.0.*", &hit)},
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/pods", nil).WithContext(
		connContext(newProxyConn(t, "192.168.9.9")),
	)

	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadGateway, rec.Code)
	assert.Empty(t, hit, "no upstream should have been invoked")
}

func TestServeHTTP_RoutesToMatchedUpstreamAndDialsOverride(t *testing.T) {
	// Two fake upstreams reachable on 127.0.0.1 but presenting certs whose SANs
	// are the *resource addresses* (10.0.0.5, 10.1.0.16). A successful request
	// proves: the right upstream is selected, the TCP dial goes to the override
	// (127.0.0.1:port), and TLS is verified against the resource address.
	prodURL, prodCA := startFakeUpstream(t, "prod", net.ParseIP("10.0.0.5"))
	stagingURL, stagingCA := startFakeUpstream(t, "staging", net.ParseIP("10.1.0.16"))

	k8sCfg := &config.KubernetesConfig{
		Upstreams: []config.KubernetesUpstream{
			{Name: "prod", Match: "10.0.0.*", Address: hostPort(prodURL), BearerToken: "prod-token", CAFile: prodCA},
			{Name: "staging", Match: "10.1.0.16", Address: hostPort(stagingURL), BearerToken: "staging-token", CAFile: stagingCA},
		},
	}

	handler := buildHandler(t, k8sCfg)

	assert.Equal(t, "prod", roundTrip(t, handler, "10.0.0.5"))
	assert.Equal(t, "staging", roundTrip(t, handler, "10.1.0.16"))
}

func TestServeHTTP_DefaultFallbackUpstream(t *testing.T) {
	defaultURL, defaultCA := startFakeUpstream(t, "default", net.ParseIP("10.2.2.2"))

	k8sCfg := &config.KubernetesConfig{
		Upstreams: []config.KubernetesUpstream{
			{Name: "prod", Match: "10.0.0.*", Address: "127.0.0.1:1", BearerToken: "t", CAFile: defaultCA},
			{Name: "default", Address: hostPort(defaultURL), BearerToken: "t", CAFile: defaultCA},
		},
	}

	handler := buildHandler(t, k8sCfg)

	assert.Equal(t, "default", roundTrip(t, handler, "10.2.2.2"))
}

func TestMultiUpstreamDisabled(t *testing.T) {
	// Stock parity: exactly one upstream, no match, no address. The connection's
	// resource address is dialed verbatim (127.0.0.1 here so the test can reach
	// the fake upstream without any override).
	url, ca := startFakeUpstream(t, "stock", net.ParseIP("127.0.0.1"))

	cfg, err := NewConfig(
		&config.AuditLogConfig{},
		&config.KubernetesConfig{Upstreams: []config.KubernetesUpstream{
			{Name: "only", BearerToken: "t", CAFile: ca},
		}},
		metrics.RegisterRoundTripperMetrics(prometheus.NewRegistry()),
		zap.NewNop(),
	)
	require.NoError(t, err)
	require.Len(t, cfg.upstreams, 1)
	assert.Empty(t, cfg.upstreams[0].match, "single upstream has no match")
	assert.Empty(t, cfg.upstreams[0].dialAddress, "single upstream has no dial override")

	handler, err := NewHandler(*cfg)
	require.NoError(t, err)

	// Stock mode dials the resource address verbatim, so the resource address
	// here carries the fake server's port (127.0.0.1:port). SNI is 127.0.0.1.
	assert.Equal(t, "stock", roundTrip(t, handler, hostPort(url)))
}

// --- helpers ---

func buildHandler(t *testing.T, k8sCfg *config.KubernetesConfig) *Handler {
	t.Helper()

	cfg, err := NewConfig(
		&config.AuditLogConfig{},
		k8sCfg,
		metrics.RegisterRoundTripperMetrics(prometheus.NewRegistry()),
		zap.NewNop(),
	)
	require.NoError(t, err)

	handler, err := NewHandler(*cfg)
	require.NoError(t, err)

	return handler
}

// roundTrip drives one request through the handler with the given resource
// address and returns the fake upstream's identifying response body.
func roundTrip(t *testing.T, handler *Handler, resourceAddress string) string {
	t.Helper()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil).WithContext(
		connContext(newProxyConn(t, resourceAddress)),
	)

	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	return rec.Body.String()
}

func newProxyConn(t *testing.T, address string) *connect.ProxyConn {
	t.Helper()

	conn := connect.NewProxyConn(nil, nil, nil, zap.NewNop(), connect.CreateProxyConnMetrics(prometheus.NewRegistry()))
	conn.Address = address
	conn.Claims = &token.GATClaims{
		User:     token.User{Username: "user@acme.com", Groups: []string{"Engineering"}},
		Resource: token.Resource{Address: address},
	}

	return conn
}

func connContext(conn *connect.ProxyConn) context.Context {
	return context.WithValue(context.Background(), httpproxy.ConnContextKey{}, conn)
}

func hostPort(rawURL string) string {
	// rawURL is like "https://127.0.0.1:53535"
	return rawURL[len("https://"):]
}

// startFakeUpstream launches a TLS server on 127.0.0.1 whose leaf certificate
// carries sanIP as a SAN (so a client verifying against sanIP succeeds). It
// returns the server URL and the path to a PEM file with the server's cert,
// usable as an upstream caFile.
func startFakeUpstream(t *testing.T, name string, sanIP net.IP) (serverURL, caFile string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{sanIP, net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, name)
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	caPath := filepath.Join(t.TempDir(), name+"-ca.crt")
	require.NoError(t, os.WriteFile(caPath, certPEM, 0600))

	return server.URL, caPath
}
