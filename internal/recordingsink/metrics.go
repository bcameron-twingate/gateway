// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import "github.com/prometheus/client_golang/prometheus"

// Metrics holds the Prometheus instruments for the recording sink. All methods
// are nil-safe: a nil *Metrics no-ops, so the sink runs without metrics in tests
// and wherever a registry is not supplied.
type Metrics struct {
	spooled   prometheus.Counter
	delivered prometheus.Counter
	failures  prometheus.Counter
	completed prometheus.Counter
	active    prometheus.Gauge
}

// RegisterMetrics registers and returns the recording-sink metrics under
// namespace on registry.
func RegisterMetrics(namespace string, registry *prometheus.Registry) *Metrics {
	m := &Metrics{
		spooled: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "recording_sink_records_spooled_total",
			Help:      "Recording envelope records durably written to the local spool.",
		}),
		delivered: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "recording_sink_records_delivered_total",
			Help:      "Recording envelope records acknowledged by the destination.",
		}),
		failures: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "recording_sink_delivery_failures_total",
			Help:      "Recording sink delivery attempts that failed and will be retried.",
		}),
		completed: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "recording_sink_sessions_completed_total",
			Help:      "Recording sessions fully delivered and removed from the spool.",
		}),
		active: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "recording_sink_active_sessions",
			Help:      "Recording sessions currently spooled and awaiting full delivery.",
		}),
	}

	registry.MustRegister(m.spooled, m.delivered, m.failures, m.completed, m.active)

	return m
}

func (m *Metrics) recordSpooled() {
	if m == nil {
		return
	}

	m.spooled.Inc()
}

func (m *Metrics) recordsDelivered(n int) {
	if m == nil {
		return
	}

	m.delivered.Add(float64(n))
}

func (m *Metrics) deliveryFailed() {
	if m == nil {
		return
	}

	m.failures.Inc()
}

func (m *Metrics) sessionOpened() {
	if m == nil {
		return
	}

	m.active.Inc()
}

func (m *Metrics) sessionCompleted() {
	if m == nil {
		return
	}

	m.completed.Inc()
	m.active.Dec()
}
