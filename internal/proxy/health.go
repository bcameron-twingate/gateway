// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"fmt"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	gatewayconfig "gateway/internal/config"
	"gateway/internal/health"
	"gateway/internal/metrics"
)

// controlPlaneProbeTTL bounds how often the readiness path and metric scrapes
// actually reach the control plane.
const controlPlaneProbeTTL = 10 * time.Second

// jwkURL builds the control-plane JWKS URL the gateway already uses to validate
// tokens; reachability of this endpoint is the control-plane readiness signal.
func jwkURL(cfg *gatewayconfig.Config) string {
	return fmt.Sprintf("https://%s.%s/api/v1/jwk/ec", cfg.Twingate.Network, cfg.Twingate.Host)
}

func newControlPlaneProbe(cfg *gatewayconfig.Config, logger *zap.Logger) *health.ControlPlaneProbe {
	return health.NewControlPlaneProbe(jwkURL(cfg), controlPlaneProbeTTL, logger)
}

// newHealthChecker assembles the readiness checks.
//
// The control-plane reachability check is included only when probe is non-nil;
// the probe performs outbound JWKS requests, so it is created only when the
// health section opts in to it (see HealthConfig.ControlPlaneEnabled).
//
// The serving TLS certificate check is included only when a static certificate
// file is configured. When TLS.CertificateFile is empty — for example when the
// serving leaf is managed in memory by the TLS leaf-lifecycle feature — the
// file-based check is not applicable and is skipped rather than failing
// readiness forever. (The CA, when configured, is validated at startup — the
// gateway fails to start otherwise — so it needs no runtime readiness probe.)
func newHealthChecker(cfg *gatewayconfig.Config, probe *health.ControlPlaneProbe) *health.Checker {
	var checks []health.Check

	if probe != nil {
		checks = append(checks, health.Check{Name: "control-plane", Func: probe.Check})
	}

	if cfg.TLS.CertificateFile != "" {
		checks = append(checks, health.NewCertificateCheck(cfg.TLS.CertificateFile))
	}

	return health.NewChecker(checks...)
}

func healthHandlers(checker *health.Checker) map[string]http.Handler {
	return map[string]http.Handler{
		"/healthz": checker.HealthzHandler(),
		"/readyz":  checker.ReadyzHandler(),
	}
}

// buildHealth wires the opt-in health surface: it registers the gateway health
// gauges on registry and returns the /healthz and /readyz handlers to mount on
// the metrics server. The control-plane probe (and its gauge) is created only
// when the health section opts in to it; the TLS certificate expiry gauge is
// registered only when a static certificate file is configured. It must be
// called only when cfg.Health is non-nil.
func buildHealth(cfg *gatewayconfig.Config, registry prometheus.Registerer, logger *zap.Logger) map[string]http.Handler {
	var (
		probe    *health.ControlPlaneProbe
		opts     metrics.GatewayMetricsOpts
		gaugeSet bool
	)

	if cfg.Health.ControlPlaneEnabled() {
		probe = newControlPlaneProbe(cfg, logger)
		opts.ControlPlaneConnected = func() float64 {
			if probe.Healthy() {
				return 1
			}

			return 0
		}
		gaugeSet = true
	}

	if cfg.TLS.CertificateFile != "" {
		opts.CertificateExpiryUnix = func() float64 {
			return health.CertificateExpiryUnix(cfg.TLS.CertificateFile)
		}
		gaugeSet = true
	}

	if gaugeSet {
		metrics.RegisterGatewayMetrics(registry, opts)
	}

	return healthHandlers(newHealthChecker(cfg, probe))
}
