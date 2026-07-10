// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package metrics

import "github.com/prometheus/client_golang/prometheus"

// GatewayMetricsOpts supplies the pull-based sources for gateway health
// metrics. Each function is evaluated at scrape time; leaving one nil omits its
// gauge entirely.
type GatewayMetricsOpts struct {
	// ControlPlaneConnected returns 1 when the control plane is reachable, 0
	// otherwise.
	ControlPlaneConnected func() float64
	// CertificateExpiryUnix returns the serving TLS certificate's NotAfter as
	// a Unix timestamp (seconds), or 0 when unknown.
	CertificateExpiryUnix func() float64
}

// GatewayMetrics holds the gateway-level health gauges: control-plane
// connectivity and TLS certificate expiry. These are additive to the existing
// connection metrics. (TLS handshake failures are counted in the connect
// package, where the handshake occurs.)
type GatewayMetrics struct {
	controlPlaneConnected prometheus.GaugeFunc
	certExpiry            prometheus.GaugeFunc
}

// RegisterGatewayMetrics registers the gateway health gauges on reg. Gauge
// functions whose source is nil are skipped.
func RegisterGatewayMetrics(reg prometheus.Registerer, opts GatewayMetricsOpts) *GatewayMetrics {
	m := &GatewayMetrics{}

	if opts.ControlPlaneConnected != nil {
		m.controlPlaneConnected = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "control_plane_connected",
			Help:      "Whether the Twingate control plane is reachable (1) or not (0)",
		}, opts.ControlPlaneConnected)
		reg.MustRegister(m.controlPlaneConnected)
	}

	if opts.CertificateExpiryUnix != nil {
		m.certExpiry = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "tls_certificate_expiry_seconds",
			Help:      "Expiry (NotAfter) of the serving TLS certificate as a Unix timestamp",
		}, opts.CertificateExpiryUnix)
		reg.MustRegister(m.certExpiry)
	}

	return m
}
