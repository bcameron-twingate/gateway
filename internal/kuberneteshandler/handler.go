// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package kuberneteshandler

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"

	"github.com/ryanuber/go-glob"
	"go.uber.org/zap"
	"k8s.io/streaming/pkg/httpstream/wsstream"

	k8stransport "k8s.io/client-go/transport"

	"gateway/internal/config"
	"gateway/internal/connect"
	"gateway/internal/httpproxy"
	"gateway/internal/kuberneteshandler/wshijacker"
	"gateway/internal/metrics"
	"gateway/internal/sessionrecorder"
)

var errUpstreamTLSConfigFailed = errors.New("failed to create upstream TLS config")

// resolvedUpstream is one configured upstream ready to serve: its selection
// match (empty for the default entry) and the reverse proxy carrying its
// credentials, CA, dial override, and impersonation rewrite.
type resolvedUpstream struct {
	match string
	proxy http.Handler
}

type Handler struct {
	auditLog *config.AuditLogConfig
	logger   *zap.Logger

	// upstreams is ordered matched-entries-first (in configured order) then the
	// single matchless default (if any) last, so first-match-wins selection with
	// the default as fallback is a straight in-order scan.
	upstreams []resolvedUpstream
}

func NewHandler(cfg Config) (*Handler, error) {
	matched := make([]resolvedUpstream, 0, len(cfg.upstreams))

	var defaults []resolvedUpstream

	for _, spec := range cfg.upstreams {
		proxy, err := newUpstreamProxy(spec, cfg.roundTripperMetrics)
		if err != nil {
			return nil, fmt.Errorf("failed to create kubernetes transport: %w", err)
		}

		resolved := resolvedUpstream{match: spec.match, proxy: proxy}
		if spec.match == "" {
			defaults = append(defaults, resolved)

			continue
		}

		matched = append(matched, resolved)
	}

	handler := &Handler{
		auditLog:  cfg.auditLog,
		logger:    cfg.logger,
		upstreams: append(matched, defaults...),
	}

	return handler, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn := httpproxy.ProxyConnFromContext(r.Context())

	upstream := h.selectUpstream(conn.GetAddress())
	if upstream == nil {
		h.logger.Error(
			"no matching kubernetes upstream for resource address; rejecting connection",
			zap.String("resource_address", conn.GetAddress()),
			zap.Strings("configured_matches", h.configuredMatches()),
		)
		http.Error(w, "no matching kubernetes upstream for resource address", http.StatusBadGateway)

		return
	}

	switch {
	case wsstream.IsWebSocketRequest(r) && !shouldSkipWebSocketRequest(r):
		auditLogger := httpproxy.AuditLoggerFromContext(r.Context())

		// Audit Websocket streaming session
		recorderFactory := func() sessionrecorder.Recorder {
			return sessionrecorder.NewRecorder(
				auditLogger,
				sessionrecorder.WithFlushSizeThreshold(h.auditLog.FlushSizeThreshold),
				sessionrecorder.WithFlushInterval(h.auditLog.FlushInterval),
			)
		}
		wsHijacker := wshijacker.NewHijacker(r, w, conn.Claims.User.Username, recorderFactory, wshijacker.NewConn)
		upstream.proxy.ServeHTTP(wsHijacker, r)
	default:
		upstream.proxy.ServeHTTP(w, r)
	}
}

// selectUpstream resolves the upstream for a connection's resource address by a
// first-match-wins scan: matched entries (configured order) then the matchless
// default. Returns nil when nothing matches and no default is configured.
func (h *Handler) selectUpstream(address string) *resolvedUpstream {
	for i := range h.upstreams {
		up := &h.upstreams[i]
		if up.match == "" || glob.Glob(up.match, address) {
			return up
		}
	}

	return nil
}

func (h *Handler) configuredMatches() []string {
	matches := make([]string, 0, len(h.upstreams))
	for i := range h.upstreams {
		if h.upstreams[i].match == "" {
			matches = append(matches, "<default>")

			continue
		}

		matches = append(matches, h.upstreams[i].match)
	}

	return matches
}

// newUpstreamProxy builds the reverse proxy for one upstream: its own bearer/CA
// transport, an optional dial-address override, and the impersonation rewrite.
func newUpstreamProxy(spec upstreamSpec, rtMetrics *metrics.RoundTripperMetrics) (*httputil.ReverseProxy, error) {
	transport, err := createTransport(spec.bearerToken, spec.bearerTokenFile, spec.caFile, spec.dialAddress)
	if err != nil {
		return nil, err
	}

	// When the dial override names a DNS host we route (and thus verify TLS)
	// against that name; for an IP override — or no override — TLS ServerName
	// stays the resource address so verification remains consistent with the
	// SANs gwops mints from the resource address. See rewriteForUpstream.
	dialHostIsDNS := spec.dialAddress != "" && net.ParseIP(hostOnly(spec.dialAddress)) == nil

	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			conn := httpproxy.ProxyConnFromContext(r.In.Context())
			rewriteForUpstream(r, conn, spec.dialAddress, dialHostIsDNS)
		},
		Transport: metrics.InstrumentRoundTripper(rtMetrics, metrics.ResourceTypeKubernetes, transport),
	}

	return proxy, nil
}

// rewriteForUpstream applies the stock impersonation rewrite, then adjusts the
// TLS ServerName only when the dial override names a DNS host.
//
// SNI / verification decision:
//   - No override, or an IP override: the request URL host stays the resource
//     address, so Go verifies the upstream certificate against the resource
//     address. For an IP override the TCP connection is redirected to the
//     override by the transport's DialContext (createTransport), but SNI is
//     unchanged — the cert must still cover the resource address, which is the
//     SAN gwops mints (see gwops required_sans()).
//   - A DNS-host override: the operator is naming a real endpoint whose
//     certificate covers that DNS name, so we set the URL host (hence SNI and
//     verification) to the override host.
func rewriteForUpstream(r *httputil.ProxyRequest, conn *connect.ProxyConn, dialAddress string, dialHostIsDNS bool) {
	rewrite(r, conn)

	if dialAddress != "" && dialHostIsDNS {
		r.SetURL(&url.URL{Scheme: "https", Host: dialAddress})
	}
}

func rewrite(r *httputil.ProxyRequest, conn *connect.ProxyConn) {
	targetURL := &url.URL{
		Scheme: "https",
		Host:   conn.GetAddress(),
	}
	r.SetURL(targetURL)

	// As a precaution, remove existing k8s related headers from downstream.
	r.Out.Header.Del("Authorization")
	r.Out.Header.Del("Impersonate-User")
	r.Out.Header.Del("Impersonate-Group")
	r.Out.Header.Del("Impersonate-Uid")

	for k := range r.Out.Header {
		if strings.HasPrefix(k, "Impersonate-Extra-") {
			r.Out.Header.Del(k)
		}
	}

	// Set impersonation header to impersonate the user
	// identified from downstream.
	r.Out.Header.Set("Impersonate-User", conn.Claims.User.Username)

	for _, group := range conn.Claims.User.Groups {
		r.Out.Header.Add("Impersonate-Group", group)
	}
}

func createTransport(bearerToken, bearerTokenFile, caFile, dialAddress string) (http.RoundTripper, error) {
	// create TLS configuration for upstream
	caCert, err := os.ReadFile(caFile) //nolint:gosec // The CA file is provided by the user
	if err != nil {
		return nil, err
	}

	caCertPool := x509.NewCertPool()
	if ok := caCertPool.AppendCertsFromPEM(caCert); !ok {
		return nil, errUpstreamTLSConfigFailed
	}

	httpTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    caCertPool,
		},
	}

	// Dial-address override: connect to the configured host[:port] regardless of
	// the resource address in the request URL. TLS verification is unaffected —
	// it uses the ServerName derived from the request URL (see rewriteForUpstream).
	if dialAddress != "" {
		target := ensurePort(dialAddress, "443")
		dialer := &net.Dialer{}
		httpTransport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, target)
		}
	}

	transport, err := k8stransport.NewBearerAuthWithRefreshRoundTripper(
		bearerToken,
		bearerTokenFile,
		httpTransport,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create bearer auth round tripper: %w", err)
	}

	return transport, nil
}

// hostOnly strips a trailing :port from an address, leaving the host or IP.
// Returns the input unchanged when there is no port.
func hostOnly(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}

	return addr
}

// ensurePort returns addr unchanged if it already carries a port, otherwise it
// appends defaultPort.
func ensurePort(addr, defaultPort string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}

	return net.JoinHostPort(addr, defaultPort)
}

func shouldSkipWebSocketRequest(r *http.Request) bool {
	// Skip tunneling requests (e.g. `kubectl proxy`)
	return wsstream.IsWebSocketRequestWithTunnelingProtocol(r) ||
		// Skip file transferring from `kubectl cp`
		r.Header.Get("Kubectl-Command") == "kubectl cp" ||
		// Skip executing `tar` command
		r.URL.Query().Get("command") == "tar"
}
