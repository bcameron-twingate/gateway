// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"strings"
	"sync/atomic"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"gateway/internal/accesspolicy/lineeditor"
)

// InteractiveEvent is the L14 per-action record for a command line reconstructed
// from an interactive shell (TECHNICAL_PLAN §4.5). It is emitted on the audit
// logger to which conn_id and the GAT user are already attached; it carries the
// resolved shell_user, matched policy, reconstructed command, and — for the T3
// tier — the deny decision.
type InteractiveEvent struct {
	// ShellUser is the resolved OS user the session runs as.
	ShellUser string
	// PolicyName is the matched policy's name.
	PolicyName string
	// Enforcement is the tier in effect: "audit" (T2) or "detect-and-kill" (T3).
	Enforcement string
	// Command is the reconstructed command line.
	Command string
	// Offset is the input-stream byte offset of the line terminator.
	Offset int64
	// Imperfect reports that the reconstruction may diverge from what the shell
	// executed (tab completion, history recall, paste, or an unmodeled sequence).
	Imperfect bool
	// Denied is true when a deny pattern matched under the T3 tier.
	Denied bool
	// Pattern is the deny pattern that matched, when Denied.
	Pattern string
	// Killed is true when this event triggered session termination.
	Killed bool
}

// MarshalLogObject renders the interactive_command event. Field names follow the
// recording-envelope schema so the event can be consumed there in a later
// session.
func (e InteractiveEvent) MarshalLogObject(enc zapcore.ObjectEncoder) error {
	enc.AddString("event", "interactive_command")
	enc.AddString("shell_user", e.ShellUser)
	enc.AddString("enforcement", e.Enforcement)
	enc.AddString("command", e.Command)
	enc.AddInt64("input_offset", e.Offset)
	enc.AddBool("imperfect", e.Imperfect)
	enc.AddBool("denied", e.Denied)
	enc.AddBool("killed", e.Killed)

	if e.PolicyName != "" {
		enc.AddString("policy_name", e.PolicyName)
	}

	if e.Pattern != "" {
		enc.AddString("matched_pattern", e.Pattern)
	}

	// replay_offset is a placeholder for the per-action replay position wired to
	// the recording envelope in a later session (TECHNICAL_PLAN §4.5, L14).
	enc.AddInt64("replay_offset", 0)

	return nil
}

// InteractiveMonitor reconstructs the command lines typed into an interactive
// shell and applies the T2/T3 tiers to them. It implements io.Writer so it can
// be attached as a tap on the downstream→upstream input copy; Write never
// returns an error, so it can never disrupt the proxied session.
//
// A nil *InteractiveMonitor is a valid no-op writer, so callers can attach it
// unconditionally when interactive interception is disabled.
type InteractiveMonitor struct {
	editor      *lineeditor.Editor
	rules       *CommandRules
	logger      *zap.Logger
	shellUser   string
	policyName  string
	enforcement string
	// kill terminates the session; it is invoked at most once, guarded by killed.
	kill   func(reason string)
	killed atomic.Bool
}

// NewInteractiveMonitor builds a monitor for one interactive shell session. When
// enforcement is detect-and-kill, a reconstructed line matching a deny pattern in
// rules invokes kill exactly once. cfg must be non-nil (the caller attaches the
// monitor only when the opt-in interactive block is present). rules may be nil (no
// deny patterns); kill may be nil (audit only).
func NewInteractiveMonitor(logger *zap.Logger, cfg *InteractiveConfig, rules *CommandRules, shellUser, policyName string, kill func(reason string)) *InteractiveMonitor {
	monitor := &InteractiveMonitor{
		rules:       rules,
		logger:      logger,
		shellUser:   shellUser,
		policyName:  policyName,
		enforcement: cfg.EnforcementOrDefault(),
		kill:        kill,
	}
	monitor.editor = lineeditor.New(monitor.onLine)

	return monitor
}

// Write feeds input bytes to the reconstructor. It always reports the full write
// consumed with no error so it never interferes with the proxied stream.
func (m *InteractiveMonitor) Write(p []byte) (int, error) {
	if m == nil {
		return len(p), nil
	}

	return m.editor.Write(p)
}

// onLine is invoked for every reconstructed command line. It emits the audit
// event and, under the T3 tier, terminates the session on a deny-pattern match.
func (m *InteractiveMonitor) onLine(line lineeditor.Line) {
	// An empty line (a bare Enter) carries no command; skip it so blank prompts
	// do not flood the audit stream.
	if strings.TrimSpace(line.Text) == "" {
		return
	}

	incReconstructedCommand()

	event := InteractiveEvent{
		ShellUser:   m.shellUser,
		PolicyName:  m.policyName,
		Enforcement: m.enforcement,
		Command:     line.Text,
		Offset:      line.Offset,
		Imperfect:   line.Imperfect,
	}

	if m.enforcement == EnforcementDetectAndKill && m.rules != nil {
		if check := m.rules.CheckInteractive(line.Text); !check.Allowed() {
			m.deny(event, check)

			return
		}
	}

	m.logger.Info("interactive command observed", zap.Object("authz", event))
}

// deny records and enforces a denied interactive command under the T3 tier. The
// session is terminated at most once; later denied lines still emit an event but
// do not re-trigger the kill (the command may already have executed — T3 is
// best-effort, as documented in TECHNICAL_PLAN §4.4).
func (m *InteractiveMonitor) deny(event InteractiveEvent, check CommandCheck) {
	event.Denied = true
	event.Pattern = check.Pattern

	firstKill := m.kill != nil && m.killed.CompareAndSwap(false, true)
	event.Killed = firstKill

	m.logger.Warn("interactive command denied by access policy", zap.Object("authz", event))

	if firstKill {
		incSessionKilled()
		m.kill(check.Pattern)
	}
}
