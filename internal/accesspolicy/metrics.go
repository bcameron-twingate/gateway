// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import "github.com/prometheus/client_golang/prometheus"

// Interactive-interception counters (TECHNICAL_PLAN §4.4). They are package-level
// globals registered once at startup, mirroring the sessionrecorder metrics
// pattern. Increments are nil-guarded so the interactive monitor can run in unit
// tests without a registry.
var (
	interactiveCommandsReconstructed prometheus.Counter
	interactiveSessionsKilled        prometheus.Counter
)

// RegisterInteractiveMetrics registers the interactive-interception metrics on
// the given registry. It is called once at startup when the metrics server is
// built; the counters stay nil (and their increments become no-ops) when it is
// not called.
func RegisterInteractiveMetrics(namespace string, registry *prometheus.Registry) {
	interactiveCommandsReconstructed = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "ssh_interactive_commands_reconstructed_total",
		Help:      "Total number of interactive shell command lines reconstructed for audit (T2)",
	})
	interactiveSessionsKilled = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "ssh_interactive_sessions_killed_total",
		Help:      "Total number of SSH sessions terminated by detect-and-kill enforcement (T3)",
	})

	registry.MustRegister(interactiveCommandsReconstructed, interactiveSessionsKilled)
}

// incReconstructedCommand records one reconstructed interactive command line.
func incReconstructedCommand() {
	if interactiveCommandsReconstructed != nil {
		interactiveCommandsReconstructed.Inc()
	}
}

// incSessionKilled records one T3 session termination.
func incSessionKilled() {
	if interactiveSessionsKilled != nil {
		interactiveSessionsKilled.Inc()
	}
}
