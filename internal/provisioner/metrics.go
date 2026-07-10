// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import "github.com/prometheus/client_golang/prometheus"

// JIT provisioning counters (TECHNICAL_PLAN §5). They are package-level globals
// registered once at startup, mirroring the accesspolicy/sessionrecorder metrics
// pattern. Increments are nil-guarded so the provisioner runs in unit tests
// without a registry.
var (
	provisionedUsersTotal prometheus.Counter
	removedUsersTotal     prometheus.Counter
	sweepRemovedTotal     prometheus.Counter
	provisioningErrors    prometheus.Counter
)

// RegisterProvisioningMetrics registers the JIT provisioning metrics on the
// given registry. It is called once at startup when the metrics server is built;
// the counters stay nil (and their increments become no-ops) when it is not
// called.
func RegisterProvisioningMetrics(namespace string, registry *prometheus.Registry) {
	provisionedUsersTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "ssh_provisioned_users_total",
		Help:      "Total number of JIT host-user creations (or reuse of an existing managed user)",
	})
	removedUsersTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "ssh_provisioned_users_removed_total",
		Help:      "Total number of drop-mode host users removed at last-session end",
	})
	sweepRemovedTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "ssh_provisioning_sweep_removed_total",
		Help:      "Total number of orphaned managed users removed by the reconciliation sweep",
	})
	provisioningErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "ssh_provisioning_errors_total",
		Help:      "Total number of JIT provisioning operations that failed",
	})

	registry.MustRegister(provisionedUsersTotal, removedUsersTotal, sweepRemovedTotal, provisioningErrors)
}

func incProvisionedUsers() {
	if provisionedUsersTotal != nil {
		provisionedUsersTotal.Inc()
	}
}

func incRemovedUsers() {
	if removedUsersTotal != nil {
		removedUsersTotal.Inc()
	}
}

func incSweepRemoved() {
	if sweepRemovedTotal != nil {
		sweepRemovedTotal.Inc()
	}
}

func incProvisioningErrors() {
	if provisioningErrors != nil {
		provisioningErrors.Inc()
	}
}
