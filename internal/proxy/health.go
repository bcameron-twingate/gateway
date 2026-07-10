// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"fmt"
	"net/http"
	"time"

	"go.uber.org/zap"

	gatewayconfig "gateway/internal/config"
	"gateway/internal/health"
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

// newHealthChecker assembles the readiness checks: control-plane reachability
// and a valid, unexpired serving TLS certificate. (The CA, when configured, is
// validated at startup — the gateway fails to start otherwise — so it needs no
// runtime readiness probe.)
func newHealthChecker(cfg *gatewayconfig.Config, probe *health.ControlPlaneProbe) *health.Checker {
	return health.NewChecker(
		health.Check{Name: "control-plane", Func: probe.Check},
		health.NewCertificateCheck(cfg.TLS.CertificateFile),
	)
}

func healthHandlers(checker *health.Checker) map[string]http.Handler {
	return map[string]http.Handler{
		"/healthz": checker.HealthzHandler(),
		"/readyz":  checker.ReadyzHandler(),
	}
}
