// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"strings"

	"go.uber.org/zap/zapcore"
)

// auditLoggerName is the fully-qualified name of the gateway audit/recording
// logger subtree. The root logger is named "gateway" and the audit logger is
// created via .Named("audit") off it, yielding "gateway.audit"; any deeper
// child is prefixed "gateway.audit.".
const auditLoggerName = "gateway.audit"

// isAuditLogger reports whether a zapcore.Entry.LoggerName belongs to the audit
// /recording subtree ("gateway.audit" or any child "gateway.audit.*").
func isAuditLogger(name string) bool {
	return name == auditLoggerName || strings.HasPrefix(name, auditLoggerName+".")
}

// auditFilterCore wraps a zapcore.Core and drops entries emitted under the
// gateway audit/recording logger subtree.
//
// Security tradeoff: generic log sinks (file/syslog/HTTP) intentionally EXCLUDE
// the audit/recording subtree. Recorded terminal I/O and audit command lines
// routinely contain secrets and have their own dedicated, at-least-once
// pipeline; mirroring them to best-effort generic sinks would leak that data to
// a second, weaker channel. Audit records still reach stderr (which is not
// wrapped) and their own pipeline — only the sink cores are filtered.
type auditFilterCore struct {
	zapcore.Core
}

// excludeAuditSubtree wraps core so that audit/recording entries never reach it.
func excludeAuditSubtree(core zapcore.Core) auditFilterCore {
	return auditFilterCore{Core: core}
}

// With returns a new filtered core preserving the audit exclusion.
//
//nolint:ireturn // implements the zapcore.Core interface
func (c auditFilterCore) With(fields []zapcore.Field) zapcore.Core {
	return auditFilterCore{Core: c.Core.With(fields)}
}

// Check drops audit-subtree entries; otherwise it enrols this (filtering) core
// so Write is routed through the filter as well.
func (c auditFilterCore) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if isAuditLogger(ent.LoggerName) {
		return ce
	}

	if c.Enabled(ent.Level) {
		return ce.AddCore(ent, c)
	}

	return ce
}

// Write drops audit-subtree entries as a defense-in-depth guard, then delegates.
func (c auditFilterCore) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	if isAuditLogger(ent.LoggerName) {
		return nil
	}

	return c.Core.Write(ent, fields)
}
