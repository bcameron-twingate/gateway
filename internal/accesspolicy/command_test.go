// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

func TestPolicy_CommandRules_GatePrecedence(t *testing.T) {
	policy := Policy{
		Defaults: CommandDefaults{
			AllowShell: new(false),
			AllowExec:  new(true),
			// AllowSftp unset at the policy level.
		},
		OsUsers: []OsUser{
			{
				Name:       "override",
				AllowShell: new(true), // overrides the policy default (false)
			},
			{
				Name: "inherit", // inherits policy defaults; sftp falls to built-in
			},
		},
		DefaultOsUser: "inherit",
	}

	override := policy.commandRules(&policy.OsUsers[0])
	assert.True(t, override.AllowShell, "osUser override wins over policy default")
	assert.True(t, override.AllowExec, "policy default applies where osUser is silent")
	assert.True(t, override.AllowSftp, "built-in default is open where both are silent")

	inherit := policy.commandRules(&policy.OsUsers[1])
	assert.False(t, inherit.AllowShell, "policy default applies")
	assert.True(t, inherit.AllowExec, "policy default applies")
	assert.True(t, inherit.AllowSftp, "built-in default is open")
}

func TestPolicy_CommandRules_SudoPresetExpansion(t *testing.T) {
	policy := Policy{
		OsUsers: []OsUser{
			{Name: "locked", AllowSudo: false, Commands: CommandRuleSet{Deny: []string{"rm -rf /*"}}},
			{Name: "admin", AllowSudo: true},
		},
		DefaultOsUser: "locked",
	}

	locked := policy.commandRules(&policy.OsUsers[0])
	assert.Subset(t, locked.deny, sudoDenyPatterns, "allowSudo:false expands to the sudo deny preset")
	assert.Contains(t, locked.deny, "rm -rf /*", "explicit deny patterns are preserved alongside the preset")

	admin := policy.commandRules(&policy.OsUsers[1])
	assert.NotContains(t, admin.deny, "sudo *", "allowSudo:true does not add sudo denials")
}

func TestCommandRules_CheckExec(t *testing.T) {
	tests := []struct {
		name        string
		rules       *CommandRules
		command     string
		wantOutcome CommandOutcome
		wantPattern string
	}{
		{
			name:        "exec gate closed denies before pattern eval",
			rules:       &CommandRules{AllowExec: false},
			command:     "ls",
			wantOutcome: CommandDeniedExec,
		},
		{
			name:        "no rules allows anything",
			rules:       &CommandRules{AllowExec: true},
			command:     "rm -rf /tmp/foo",
			wantOutcome: CommandAllowed,
		},
		{
			name:        "deny pattern matches across spaces and slashes",
			rules:       &CommandRules{AllowExec: true, deny: []string{"rm -rf /*"}},
			command:     "rm -rf /var/lib",
			wantOutcome: CommandDeniedPattern,
			wantPattern: "rm -rf /*",
		},
		{
			name:        "sudo preset denies sudo command",
			rules:       &CommandRules{AllowExec: true, deny: sudoDenyPatterns},
			command:     "sudo systemctl restart nginx",
			wantOutcome: CommandDeniedPattern,
			wantPattern: "sudo *",
		},
		{
			name:        "sudo preset denies bare sudo",
			rules:       &CommandRules{AllowExec: true, deny: sudoDenyPatterns},
			command:     "sudo",
			wantOutcome: CommandDeniedPattern,
			wantPattern: "sudo",
		},
		{
			name:        "sudo preset does not deny sudoedit lookalike",
			rules:       &CommandRules{AllowExec: true, deny: sudoDenyPatterns},
			command:     "sudoedit /etc/hosts",
			wantOutcome: CommandAllowed,
		},
		{
			name:        "leading whitespace does not bypass a deny pattern",
			rules:       &CommandRules{AllowExec: true, deny: sudoDenyPatterns},
			command:     "  \tsudo reboot",
			wantOutcome: CommandDeniedPattern,
			wantPattern: "sudo *",
		},
		{
			name:        "allowlist permits a matching command",
			rules:       &CommandRules{AllowExec: true, allow: []string{"git *", "ls*"}},
			command:     "git status",
			wantOutcome: CommandAllowed,
			wantPattern: "git *",
		},
		{
			name:        "allowlist denies a command outside it",
			rules:       &CommandRules{AllowExec: true, allow: []string{"git *"}},
			command:     "cat /etc/passwd",
			wantOutcome: CommandDeniedNotAllowed,
		},
		{
			name:        "deny wins over allow",
			rules:       &CommandRules{AllowExec: true, allow: []string{"git *"}, deny: []string{"git push*"}},
			command:     "git push --force",
			wantOutcome: CommandDeniedPattern,
			wantPattern: "git push*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check := tt.rules.CheckExec(tt.command)
			assert.Equal(t, tt.wantOutcome, check.Outcome)
			assert.Equal(t, tt.wantPattern, check.Pattern)
			assert.Equal(t, tt.wantOutcome == CommandAllowed, check.Allowed())
		})
	}
}

func TestCommandRules_CheckShell(t *testing.T) {
	assert.Equal(t, CommandAllowed, (&CommandRules{AllowShell: true}).CheckShell().Outcome)
	assert.Equal(t, CommandDeniedShell, (&CommandRules{AllowShell: false}).CheckShell().Outcome)

	forced := (&CommandRules{AllowShell: false, ForceCommand: "/usr/bin/menu"}).CheckShell()
	assert.Equal(t, CommandForced, forced.Outcome, "forceCommand pins the shell rather than gating it")
	assert.Equal(t, "/usr/bin/menu", forced.ForcedCommand)
	assert.True(t, forced.Allowed())
}

func TestCommandRules_CheckExec_ForceCommand(t *testing.T) {
	forced := (&CommandRules{AllowExec: false, ForceCommand: "/usr/bin/menu"}).CheckExec("rm -rf /")
	assert.Equal(t, CommandForced, forced.Outcome, "forceCommand overrides the exec gate and patterns")
	assert.Equal(t, "/usr/bin/menu", forced.ForcedCommand)
}

func TestCommandRules_CheckSubsystem(t *testing.T) {
	assert.Equal(t, CommandDeniedSftp, (&CommandRules{AllowSftp: false}).CheckSubsystem("sftp").Outcome)
	assert.Equal(t, CommandAllowed, (&CommandRules{AllowSftp: true}).CheckSubsystem("sftp").Outcome)
	// Only sftp is gated; other subsystems pass regardless of the sftp gate.
	assert.Equal(t, CommandAllowed, (&CommandRules{AllowSftp: false}).CheckSubsystem("netconf").Outcome)

	// A forceCommand pins the session, so every subsystem is denied — sftp would
	// otherwise bypass the pin even though AllowSftp defaults open.
	forced := &CommandRules{AllowSftp: true, ForceCommand: "/usr/bin/menu"}
	assert.Equal(t, CommandDeniedSubsystem, forced.CheckSubsystem("sftp").Outcome, "forceCommand denies sftp")
	assert.Equal(t, CommandDeniedSubsystem, forced.CheckSubsystem("netconf").Outcome, "forceCommand denies any subsystem")
	assert.False(t, forced.CheckSubsystem("sftp").Allowed())
}

func TestCommandEvent_MarshalLogObject(t *testing.T) {
	event := CommandEvent{
		ShellUser:   "ubuntu",
		PolicyName:  "ben-personas",
		RequestType: "exec",
		Command:     "sudo reboot",
		Check:       CommandCheck{Outcome: CommandDeniedPattern, Pattern: "sudo *"},
	}

	enc := zapcore.NewMapObjectEncoder()
	require.NoError(t, event.MarshalLogObject(enc))

	assert.Equal(t, "authz_command", enc.Fields["event"])
	assert.Equal(t, "ubuntu", enc.Fields["shell_user"])
	assert.Equal(t, "ben-personas", enc.Fields["policy_name"])
	assert.Equal(t, "exec", enc.Fields["request_type"])
	assert.Equal(t, "sudo reboot", enc.Fields["command"])
	assert.Equal(t, "denied_by_pattern", enc.Fields["outcome"])
	assert.Equal(t, false, enc.Fields["allowed"])
	assert.Equal(t, "sudo *", enc.Fields["matched_pattern"])
	assert.Equal(t, int64(0), enc.Fields["replay_offset"])
}

func TestEngine_Resolve_AttachesCommandRules(t *testing.T) {
	engine := NewEngine(&AccessConfig{Policies: []Policy{{
		Name:  "personas",
		Match: MatchConfig{Users: []string{"ben@corp"}},
		OsUsers: []OsUser{
			{Name: "ubuntu", AllowSudo: false},
			{Name: "ben-admin", AllowSudo: true},
		},
		DefaultOsUser: "ubuntu",
	}}})

	matched := engine.Resolve(Request{SSOUser: "ben@corp", RequestedUser: "ben-admin"})
	require.NotNil(t, matched.CommandRules(), "a matched persona carries its command rules")
	assert.NotContains(t, matched.CommandRules().deny, "sudo *", "ben-admin permits sudo")

	fallback := engine.Resolve(Request{SSOUser: "ben@corp", RequestedUser: "unknown"})
	require.NotNil(t, fallback.CommandRules(), "a fallback carries the defaultOsUser rules")
	assert.Contains(t, fallback.CommandRules().deny, "sudo *", "ubuntu (default) denies sudo")

	noMatch := engine.Resolve(Request{SSOUser: "eve@corp", RequestedUser: "ubuntu"})
	assert.Nil(t, noMatch.CommandRules(), "no match carries no rules (stock behavior)")

	strict := NewEngine(&AccessConfig{StrictUserMatch: true, Policies: []Policy{{
		Name:          "personas",
		Match:         MatchConfig{Users: []string{"ben@corp"}},
		OsUsers:       []OsUser{{Name: "ubuntu"}},
		DefaultOsUser: "ubuntu",
	}}})
	rejected := strict.Resolve(Request{SSOUser: "ben@corp", RequestedUser: "unknown"})
	assert.Nil(t, rejected.CommandRules(), "a rejected connection carries no rules")
}

func TestCommandEvent_MarshalLogObject_Forced(t *testing.T) {
	event := CommandEvent{
		ShellUser:   "ubuntu",
		RequestType: "shell",
		Check:       CommandCheck{Outcome: CommandForced, ForcedCommand: "/usr/bin/menu"},
	}

	enc := zapcore.NewMapObjectEncoder()
	require.NoError(t, event.MarshalLogObject(enc))

	assert.Equal(t, "forced", enc.Fields["outcome"])
	assert.Equal(t, true, enc.Fields["allowed"])
	assert.Equal(t, "/usr/bin/menu", enc.Fields["forced_command"])
	assert.NotContains(t, enc.Fields, "command", "an empty requested command is omitted")
}
