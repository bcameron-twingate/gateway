// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package health provides liveness and readiness HTTP handlers for the gateway.
//
// /healthz answers "is the process up and serving" and always returns 200 once
// the server is listening. /readyz answers "is the gateway ready to serve
// traffic" by running a set of readiness checks (control-plane reachable, CA
// loaded, TLS certificate valid) and returns 200 only when every check passes,
// 503 otherwise, with a JSON body naming the failing checks.
package health

import (
	"context"
	"encoding/json"
	"net/http"
)

const (
	statusOK          = "ok"
	statusUnavailable = "unavailable"
)

// Check is a single named readiness probe.
type Check struct {
	Name string
	Func func(ctx context.Context) error
}

// Checker runs a fixed set of readiness checks behind HTTP handlers.
type Checker struct {
	checks []Check
}

// response is the JSON body returned by both handlers.
type response struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks,omitempty"`
}

// NewChecker builds a Checker from zero or more readiness checks.
func NewChecker(checks ...Check) *Checker {
	return &Checker{checks: checks}
}

// HealthzHandler reports process liveness. It always returns 200 — reaching the
// handler at all means the process is up and serving.
func (c *Checker) HealthzHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, response{Status: statusOK})
	}
}

// ReadyzHandler runs every readiness check and returns 200 when all pass, or
// 503 with the failing checks named in the body.
func (c *Checker) ReadyzHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		results := make(map[string]string, len(c.checks))
		ready := true

		for _, check := range c.checks {
			if err := check.Func(r.Context()); err != nil {
				results[check.Name] = err.Error()
				ready = false

				continue
			}

			results[check.Name] = statusOK
		}

		status := statusOK
		code := http.StatusOK

		if !ready {
			status = statusUnavailable
			code = http.StatusServiceUnavailable
		}

		writeJSON(w, code, response{Status: status, Checks: results})
	}
}

func writeJSON(w http.ResponseWriter, code int, body response) {
	data, err := json.Marshal(body)
	if err != nil {
		http.Error(w, `{"status":"error"}`, http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}
