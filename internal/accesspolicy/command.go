// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"strings"

	"github.com/ryanuber/go-glob"
	"go.uber.org/zap/zapcore"
)

// Subsystem names that carry a dedicated gate. Only sftp is gated at T1; other
// subsystems are forwarded without command enforcement.
const subsystemSftp = "sftp"

// sudoDenyPatterns is the deny-pattern expansion of the allowSudo:false preset.
// It is a documented superset of the TECHNICAL_PLAN example ("sudo *", "su *",
// "sudo\t*"): it also denies the bare and tab-separated forms so a client cannot
// trivially side-step the guardrail with an interactive `sudo` or a tab. It is a
// guardrail, not a jail — sudo invoked from within a subshell or an interactive
// shell cannot be closed at the protocol layer (that is the T2/T3 tier's job).
var sudoDenyPatterns = []string{
	"sudo", "sudo *", "sudo\t*",
	"su", "su *", "su\t*",
}

// CommandOutcome categorizes a command-control decision for the L14 authz event
// stream (TECHNICAL_PLAN §4.5).
type CommandOutcome string

// Command-control outcomes. Every outcome except CommandAllowed denies the
// request before it is forwarded upstream.
const (
	// CommandAllowed permits the request.
	CommandAllowed CommandOutcome = "allowed"
	// CommandForced replaces the request's command with the persona's
	// forceCommand before forwarding.
	CommandForced CommandOutcome = "forced"
	// CommandDeniedExec denies an exec request because allowExec is false.
	CommandDeniedExec CommandOutcome = "exec_disabled"
	// CommandDeniedShell denies a shell request because allowShell is false.
	CommandDeniedShell CommandOutcome = "shell_disabled"
	// CommandDeniedSftp denies the sftp subsystem because allowSftp is false.
	CommandDeniedSftp CommandOutcome = "sftp_disabled"
	// CommandDeniedSubsystem denies a subsystem request because the persona pins
	// the session to a forceCommand, which a subsystem would bypass.
	CommandDeniedSubsystem CommandOutcome = "subsystem_disabled"
	// CommandDeniedPattern denies an exec command matched by a deny pattern.
	CommandDeniedPattern CommandOutcome = "denied_by_pattern"
	// CommandDeniedNotAllowed denies an exec command absent from a non-empty
	// allow list.
	CommandDeniedNotAllowed CommandOutcome = "not_in_allowlist"
)

// CommandRules is the resolved command-control ruleset for one osUser under a
// matched policy: the exec/shell/sftp gates, an optional forceCommand, and the
// allow/deny command patterns (including the allowSudo preset expansion). It is
// produced by the engine at resolve time and consumed at the channel-request
// enforcement seam. A nil *CommandRules means enforcement is disabled and the
// gateway forwards requests exactly as upstream.
type CommandRules struct {
	// AllowShell gates interactive shell sessions.
	AllowShell bool
	// AllowExec gates discrete exec requests.
	AllowExec bool
	// AllowSftp gates the sftp subsystem.
	AllowSftp bool
	// ForceCommand, when non-empty, pins the session: exec and shell requests are
	// rewritten to an upstream exec of this command.
	ForceCommand string
	// allow and deny are glob patterns (github.com/ryanuber/go-glob semantics: `*`
	// matches any run of characters). deny wins on conflict.
	allow []string
	deny  []string
}

// commandRules builds the resolved ruleset for a persona, layering the osUser
// gate overrides over the policy defaults over the built-in defaults, and
// expanding the allowSudo preset into deny patterns.
func (p *Policy) commandRules(user *OsUser) *CommandRules {
	rules := &CommandRules{
		AllowShell:   resolveGate(user.AllowShell, p.Defaults.AllowShell),
		AllowExec:    resolveGate(user.AllowExec, p.Defaults.AllowExec),
		AllowSftp:    resolveGate(user.AllowSftp, p.Defaults.AllowSftp),
		ForceCommand: user.ForceCommand,
		allow:        append([]string(nil), user.Commands.Allow...),
		deny:         append([]string(nil), user.Commands.Deny...),
	}

	if !user.AllowSudo {
		rules.deny = append(rules.deny, sudoDenyPatterns...)
	}

	return rules
}

// resolveGate resolves a gate from the osUser override, then the policy default,
// then the built-in default (open — the section is opt-in, so enabling access
// must not silently break normal shell/exec/sftp usage; operators tighten).
func resolveGate(override, policyDefault *bool) bool {
	if override != nil {
		return *override
	}

	if policyDefault != nil {
		return *policyDefault
	}

	return true
}

// CommandCheck is the outcome of evaluating a single channel request against a
// CommandRules. It feeds the L14 authz_command event.
type CommandCheck struct {
	// Outcome is the command-control decision.
	Outcome CommandOutcome
	// Pattern is the allow or deny pattern that matched, if any.
	Pattern string
	// ForcedCommand is the command substituted when Outcome is CommandForced.
	ForcedCommand string
}

// Allowed reports whether the request may be forwarded (possibly rewritten).
func (c CommandCheck) Allowed() bool {
	return c.Outcome == CommandAllowed || c.Outcome == CommandForced
}

// CheckShell evaluates an interactive shell request. A configured forceCommand
// pins the session, so the shell is rewritten rather than gated.
func (r *CommandRules) CheckShell() CommandCheck {
	if r.ForceCommand != "" {
		return CommandCheck{Outcome: CommandForced, ForcedCommand: r.ForceCommand}
	}

	if !r.AllowShell {
		return CommandCheck{Outcome: CommandDeniedShell}
	}

	return CommandCheck{Outcome: CommandAllowed}
}

// CheckExec evaluates a discrete exec command. A configured forceCommand pins
// the session, so the requested command is replaced rather than pattern-checked.
func (r *CommandRules) CheckExec(command string) CommandCheck {
	if r.ForceCommand != "" {
		return CommandCheck{Outcome: CommandForced, ForcedCommand: r.ForceCommand}
	}

	if !r.AllowExec {
		return CommandCheck{Outcome: CommandDeniedExec}
	}

	return r.evalPatterns(command)
}

// CheckInteractive evaluates a command line reconstructed from an interactive
// shell's input stream (the T2/T3 tier) against the deny patterns only. The
// allow list is deliberately not applied here: an allow list is meaningful for
// discrete exec requests, but on a live shell it would flag ordinary navigation
// (cd, ls, editors) as violations. deny wins, mirroring T1's CheckExec, so a
// pattern that blocks `sudo *` at exec also trips on a typed `sudo` line.
func (r *CommandRules) CheckInteractive(line string) CommandCheck {
	normalized := strings.TrimLeft(line, " \t")

	for _, pattern := range r.deny {
		if glob.Glob(pattern, normalized) {
			return CommandCheck{Outcome: CommandDeniedPattern, Pattern: pattern}
		}
	}

	return CommandCheck{Outcome: CommandAllowed}
}

// CheckSubsystem evaluates a subsystem request. A forceCommand pins the session
// to a single program, so any subsystem (sftp or otherwise) is denied — it would
// otherwise be an unrestricted escape hatch around the pin. Absent a
// forceCommand, only the sftp subsystem is gated at T1; all others are permitted.
func (r *CommandRules) CheckSubsystem(name string) CommandCheck {
	if r.ForceCommand != "" {
		return CommandCheck{Outcome: CommandDeniedSubsystem}
	}

	if name == subsystemSftp && !r.AllowSftp {
		return CommandCheck{Outcome: CommandDeniedSftp}
	}

	return CommandCheck{Outcome: CommandAllowed}
}

// evalPatterns applies the deny-wins allow/deny lists to a command. Leading
// whitespace is trimmed so a padded command cannot slip past a leading-token
// deny pattern.
func (r *CommandRules) evalPatterns(command string) CommandCheck {
	normalized := strings.TrimLeft(command, " \t")

	for _, pattern := range r.deny {
		if glob.Glob(pattern, normalized) {
			return CommandCheck{Outcome: CommandDeniedPattern, Pattern: pattern}
		}
	}

	// An empty allow list means "allow anything not denied"; a non-empty allow
	// list is an allowlist — the command must match one of its patterns.
	if len(r.allow) == 0 {
		return CommandCheck{Outcome: CommandAllowed}
	}

	for _, pattern := range r.allow {
		if glob.Glob(pattern, normalized) {
			return CommandCheck{Outcome: CommandAllowed, Pattern: pattern}
		}
	}

	return CommandCheck{Outcome: CommandDeniedNotAllowed}
}

// CommandEvent is the L14 per-action authz record (TECHNICAL_PLAN §4.5). It is
// emitted on the audit logger at the enforcement seam; conn_id and the GAT user
// are already attached to that logger, so this object carries the resolved
// shell_user, matched policy, request, and decision to make the record
// self-describing for the recording envelope (Session 7).
type CommandEvent struct {
	// ShellUser is the resolved OS user the session runs as.
	ShellUser string
	// PolicyName is the matched policy's name.
	PolicyName string
	// RequestType is the channel request type (exec, shell, subsystem).
	RequestType string
	// Command is the client's requested command or subsystem name, if any.
	Command string
	// Check is the command-control decision.
	Check CommandCheck
}

// MarshalLogObject renders the authz_command event. Field names follow the
// recording-envelope schema so the event can be consumed there in a later
// session.
func (e CommandEvent) MarshalLogObject(enc zapcore.ObjectEncoder) error {
	enc.AddString("event", "authz_command")
	enc.AddString("shell_user", e.ShellUser)
	enc.AddString("request_type", e.RequestType)
	enc.AddString("outcome", string(e.Check.Outcome))
	enc.AddBool("allowed", e.Check.Allowed())

	if e.PolicyName != "" {
		enc.AddString("policy_name", e.PolicyName)
	}

	if e.Command != "" {
		enc.AddString("command", e.Command)
	}

	if e.Check.Pattern != "" {
		enc.AddString("matched_pattern", e.Check.Pattern)
	}

	if e.Check.ForcedCommand != "" {
		enc.AddString("forced_command", e.Check.ForcedCommand)
	}

	// replay_offset is a placeholder for the per-action replay position wired to
	// the recording envelope in a later session (TECHNICAL_PLAN §4.5, L14).
	enc.AddInt64("replay_offset", 0)

	return nil
}
