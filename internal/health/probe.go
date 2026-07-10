// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package health

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"
)

const defaultProbeTimeout = 3 * time.Second

// ErrControlPlaneStatus is returned when the control plane responds with a
// server-error status.
var ErrControlPlaneStatus = errors.New("control plane returned error status")

// ControlPlaneProbe reports whether the Twingate control plane is reachable by
// issuing a lightweight request to its JWKS endpoint (the same endpoint the
// gateway already uses to validate tokens). Results are cached for a TTL so
// that frequent readiness probes and metric scrapes do not hammer the control
// plane.
type ControlPlaneProbe struct {
	url    string
	client *http.Client
	ttl    time.Duration
	logger *zap.Logger

	now func() time.Time

	mu         sync.Mutex
	checkedAt  time.Time
	lastResult error
	primed     bool
}

// NewControlPlaneProbe creates a probe for the given JWKS URL. A ttl of zero
// disables caching (every call performs a request).
func NewControlPlaneProbe(url string, ttl time.Duration, logger *zap.Logger) *ControlPlaneProbe {
	return &ControlPlaneProbe{
		url:    url,
		client: &http.Client{Timeout: defaultProbeTimeout},
		ttl:    ttl,
		logger: logger,
		now:    time.Now,
	}
}

// Check returns nil when the control plane is reachable and an error otherwise.
// It is safe for concurrent use and satisfies the health.Check func signature.
func (p *ControlPlaneProbe) Check(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.primed && p.ttl > 0 && p.now().Sub(p.checkedAt) < p.ttl {
		return p.lastResult
	}

	p.lastResult = p.probe(ctx)
	p.checkedAt = p.now()
	p.primed = true

	return p.lastResult
}

// Healthy reports control-plane reachability as a bool, for metric collectors.
func (p *ControlPlaneProbe) Healthy() bool {
	return p.Check(context.Background()) == nil
}

func (p *ControlPlaneProbe) probe(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return fmt.Errorf("failed to build control-plane request: %w", err)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("control plane unreachable: %w", err)
	}

	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("%w: %d", ErrControlPlaneStatus, resp.StatusCode)
	}

	return nil
}
