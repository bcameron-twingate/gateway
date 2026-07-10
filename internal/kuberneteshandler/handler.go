// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package kuberneteshandler

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"

	"github.com/google/uuid"
	"k8s.io/streaming/pkg/httpstream/wsstream"

	k8stransport "k8s.io/client-go/transport"

	"gateway/internal/config"
	"gateway/internal/connect"
	"gateway/internal/httpproxy"
	"gateway/internal/kuberneteshandler/wshijacker"
	"gateway/internal/metrics"
	"gateway/internal/recording"
	"gateway/internal/sessionrecorder"
)

var errUpstreamTLSConfigFailed = errors.New("failed to create upstream TLS config")

type Handler struct {
	proxy      http.Handler
	auditLog   *config.AuditLogConfig
	recording  *config.RecordingConfig
	recordSink sessionrecorder.RecordSink
}

func NewHandler(cfg Config) (*Handler, error) {
	transport, err := createTransport(cfg.bearerToken, cfg.bearerTokenFile, cfg.caFile)
	if err != nil {
		return nil, fmt.Errorf("failed to create kubernetes transport: %w", err)
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			conn := httpproxy.ProxyConnFromContext(r.In.Context())
			rewrite(r, conn)
		},
		Transport: metrics.InstrumentRoundTripper(cfg.roundTripperMetrics, metrics.ResourceTypeKubernetes, transport),
	}

	handler := &Handler{
		proxy:      proxy,
		auditLog:   cfg.auditLog,
		recording:  cfg.recording,
		recordSink: cfg.recordSink,
	}

	return handler, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auditLogger := httpproxy.AuditLoggerFromContext(r.Context())

	conn := httpproxy.ProxyConnFromContext(r.Context())

	switch {
	case wsstream.IsWebSocketRequest(r) && !shouldSkipWebSocketRequest(r):
		// Audit Websocket streaming session
		recorderFactory := func() sessionrecorder.Recorder {
			opts := []sessionrecorder.RecorderOption{
				sessionrecorder.WithFlushSizeThreshold(h.auditLog.FlushSizeThreshold),
				sessionrecorder.WithFlushInterval(h.auditLog.FlushInterval),
			}

			if h.recording != nil && h.recording.Envelope {
				opts = append(opts, sessionrecorder.WithEnvelope(k8sSessionMeta(conn), h.recording.MaxChunkBytes))

				if h.recordSink != nil {
					opts = append(opts, sessionrecorder.WithSink(h.recordSink))
				}
			}

			return sessionrecorder.NewRecorder(auditLogger, opts...)
		}
		wsHijacker := wshijacker.NewHijacker(r, w, conn.Claims.User.Username, recorderFactory, wshijacker.NewConn)
		h.proxy.ServeHTTP(wsHijacker, r)
	default:
		h.proxy.ServeHTTP(w, r)
	}
}

// k8sSessionMeta builds the self-describing recording metadata from the GAT
// claims carried on the connection. Every field is optional, so a connection
// without claims still yields usable metadata.
//
// conn_id is a fresh gateway-generated per-session id, not the client-supplied
// X-Connection-Id (conn.GetID()): the sink keys its spool file and its
// (conn_id, seq) dedup contract on this value, so it must be unique per recorded
// session and safe to use as a filename. A client-controlled value would allow
// path traversal and cross-session spool collisions.
func k8sSessionMeta(conn *connect.ProxyConn) recording.SessionMeta {
	meta := recording.SessionMeta{ConnID: uuid.NewString()}

	claims := conn.GATClaims()
	if claims == nil {
		return meta
	}

	meta.SSOUser = claims.User.Username
	meta.Groups = claims.User.Groups
	meta.Resource = &recording.Resource{
		ID:      claims.Resource.ID,
		Address: claims.Resource.Address,
	}
	meta.Authz = &recording.Authz{DeviceID: claims.Device.ID}

	return meta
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

func createTransport(bearerToken, bearerTokenFile, caFile string) (http.RoundTripper, error) {
	// create TLS configuration for upstream
	caCert, err := os.ReadFile(caFile) //nolint:gosec // The CA file is provided by the user
	if err != nil {
		return nil, err
	}

	caCertPool := x509.NewCertPool()
	if ok := caCertPool.AppendCertsFromPEM(caCert); !ok {
		return nil, errUpstreamTLSConfigFailed
	}

	transport, err := k8stransport.NewBearerAuthWithRefreshRoundTripper(
		bearerToken,
		bearerTokenFile,
		&http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    caCertPool,
			},
		},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create bearer auth round tripper: %w", err)
	}

	return transport, nil
}

func shouldSkipWebSocketRequest(r *http.Request) bool {
	// Skip tunneling requests (e.g. `kubectl proxy`)
	return wsstream.IsWebSocketRequestWithTunnelingProtocol(r) ||
		// Skip file transferring from `kubectl cp`
		r.Header.Get("Kubectl-Command") == "kubectl cp" ||
		// Skip executing `tar` command
		r.URL.Query().Get("command") == "tar"
}
