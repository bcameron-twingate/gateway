// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// newTestMonitor builds a monitor over a log observer, returning the monitor,
// the captured logs, and a pointer to a kill counter incremented on termination.
func newTestMonitor(cfg *InteractiveConfig, rules *CommandRules) (*InteractiveMonitor, *observer.ObservedLogs, *int) {
	core, logs := observer.New(zap.DebugLevel)
	logger := zap.New(core)

	kills := 0
	monitor := NewInteractiveMonitor(logger, cfg, rules, "ubuntu", "personas", func(_ string) {
		kills++
	})

	return monitor, logs, &kills
}

func TestInteractiveMonitor_AuditEmitsObservedEvents(t *testing.T) {
	monitor, logs, kills := newTestMonitor(&InteractiveConfig{}, &CommandRules{deny: []string{"rm -rf *"}})

	_, err := monitor.Write([]byte("ls -la\rrm -rf /\r"))
	require.NoError(t, err)

	observed := logs.FilterMessage("interactive command observed").All()
	require.Len(t, observed, 2, "audit tier emits an observed event per command, even for a deny-matching line")

	first := observed[0].ContextMap()["authz"].(map[string]any)
	assert.Equal(t, "interactive_command", first["event"])
	assert.Equal(t, "ls -la", first["command"])
	assert.Equal(t, "ubuntu", first["shell_user"])
	assert.Equal(t, "personas", first["policy_name"])
	assert.Equal(t, "audit", first["enforcement"])
	assert.Equal(t, false, first["denied"])

	// Audit never terminates, even when a line matches a deny pattern.
	assert.Equal(t, 0, *kills)
	assert.Empty(t, logs.FilterMessage("interactive command denied by access policy").All())
}

func TestInteractiveMonitor_DetectAndKillTerminatesOnDeny(t *testing.T) {
	cfg := &InteractiveConfig{Experimental: true, Enforcement: EnforcementDetectAndKill}
	monitor, logs, kills := newTestMonitor(cfg, &CommandRules{deny: []string{"rm -rf *"}})

	_, err := monitor.Write([]byte("cat file\rrm -rf /\r"))
	require.NoError(t, err)

	// The allowed line is observed; the denied line is warned and kills.
	assert.Len(t, logs.FilterMessage("interactive command observed").All(), 1)

	denied := logs.FilterMessage("interactive command denied by access policy").All()
	require.Len(t, denied, 1)

	authz := denied[0].ContextMap()["authz"].(map[string]any)
	assert.Equal(t, true, authz["denied"])
	assert.Equal(t, "rm -rf *", authz["matched_pattern"])
	assert.Equal(t, true, authz["killed"])
	assert.Equal(t, "detect-and-kill", authz["enforcement"])

	assert.Equal(t, 1, *kills)
}

func TestInteractiveMonitor_KillsAtMostOnce(t *testing.T) {
	cfg := &InteractiveConfig{Experimental: true, Enforcement: EnforcementDetectAndKill}
	monitor, logs, kills := newTestMonitor(cfg, &CommandRules{deny: []string{"sudo *"}})

	_, err := monitor.Write([]byte("sudo one\rsudo two\r"))
	require.NoError(t, err)

	// Both denied lines are recorded, but the session is terminated only once.
	denied := logs.FilterMessage("interactive command denied by access policy").All()
	require.Len(t, denied, 2)
	assert.Equal(t, true, denied[0].ContextMap()["authz"].(map[string]any)["killed"])
	assert.Equal(t, false, denied[1].ContextMap()["authz"].(map[string]any)["killed"])
	assert.Equal(t, 1, *kills)
}

func TestInteractiveMonitor_EmptyLinesSkipped(t *testing.T) {
	monitor, logs, _ := newTestMonitor(&InteractiveConfig{}, nil)

	_, err := monitor.Write([]byte("\r   \r\r"))
	require.NoError(t, err)

	assert.Empty(t, logs.All(), "bare Enter and whitespace-only lines emit no events")
}

func TestInteractiveMonitor_ImperfectFlagPropagates(t *testing.T) {
	monitor, logs, _ := newTestMonitor(&InteractiveConfig{}, nil)

	// A tab (completion) marks the reconstruction imperfect.
	_, err := monitor.Write([]byte("ca\tfile\r"))
	require.NoError(t, err)

	observed := logs.FilterMessage("interactive command observed").All()
	require.Len(t, observed, 1)
	assert.Equal(t, true, observed[0].ContextMap()["authz"].(map[string]any)["imperfect"])
}

func TestInteractiveMonitor_DetectAndKillWithoutMatchDoesNotKill(t *testing.T) {
	cfg := &InteractiveConfig{Experimental: true, Enforcement: EnforcementDetectAndKill}
	monitor, logs, kills := newTestMonitor(cfg, &CommandRules{deny: []string{"rm -rf *"}})

	_, err := monitor.Write([]byte("ls -la\rwhoami\r"))
	require.NoError(t, err)

	assert.Len(t, logs.FilterMessage("interactive command observed").All(), 2)
	assert.Empty(t, logs.FilterMessage("interactive command denied by access policy").All())
	assert.Equal(t, 0, *kills)
}

func TestInteractiveMonitor_NilKillCallbackDoesNotPanic(t *testing.T) {
	cfg := &InteractiveConfig{Experimental: true, Enforcement: EnforcementDetectAndKill}
	core, logs := observer.New(zap.DebugLevel)
	monitor := NewInteractiveMonitor(zap.New(core), cfg, &CommandRules{deny: []string{"rm *"}}, "ubuntu", "personas", nil)

	_, err := monitor.Write([]byte("rm x\r"))
	require.NoError(t, err)

	denied := logs.FilterMessage("interactive command denied by access policy").All()
	require.Len(t, denied, 1)
	// With no kill callback, the deny is recorded but nothing is terminated.
	assert.Equal(t, false, denied[0].ContextMap()["authz"].(map[string]any)["killed"])
}

func TestInteractiveMonitor_NilReceiverWriteIsNoOp(t *testing.T) {
	var monitor *InteractiveMonitor

	n, err := monitor.Write([]byte("anything\r"))
	require.NoError(t, err)
	assert.Equal(t, len("anything\r"), n)
}

func TestCommandRules_CheckInteractive(t *testing.T) {
	rules := &CommandRules{
		// allow is deliberately populated to prove it is ignored for interactive.
		allow: []string{"ls *"},
		deny:  []string{"rm -rf *", "shred *"},
	}

	tests := []struct {
		name        string
		line        string
		wantAllowed bool
		wantPattern string
	}{
		{name: "deny pattern matches", line: "rm -rf /home", wantAllowed: false, wantPattern: "rm -rf *"},
		{name: "second deny pattern matches", line: "shred secret", wantAllowed: false, wantPattern: "shred *"},
		{name: "leading whitespace does not evade deny", line: "   rm -rf /", wantAllowed: false, wantPattern: "rm -rf *"},
		{name: "non-denied command is allowed", line: "cat file", wantAllowed: true},
		{name: "allow list is not applied to interactive input", line: "whoami", wantAllowed: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check := rules.CheckInteractive(tt.line)
			assert.Equal(t, tt.wantAllowed, check.Allowed())
			assert.Equal(t, tt.wantPattern, check.Pattern)
		})
	}
}

func TestInteractiveEvent_MarshalLogObject(t *testing.T) {
	event := InteractiveEvent{
		ShellUser:   "ubuntu",
		PolicyName:  "personas",
		Enforcement: "detect-and-kill",
		Command:     "rm -rf /",
		Offset:      42,
		Imperfect:   true,
		Denied:      true,
		Pattern:     "rm -rf *",
		Killed:      true,
	}

	enc := zapcore.NewMapObjectEncoder()
	require.NoError(t, event.MarshalLogObject(enc))

	assert.Equal(t, "interactive_command", enc.Fields["event"])
	assert.Equal(t, "ubuntu", enc.Fields["shell_user"])
	assert.Equal(t, "detect-and-kill", enc.Fields["enforcement"])
	assert.Equal(t, "rm -rf /", enc.Fields["command"])
	assert.Equal(t, int64(42), enc.Fields["input_offset"])
	assert.Equal(t, true, enc.Fields["imperfect"])
	assert.Equal(t, true, enc.Fields["denied"])
	assert.Equal(t, "personas", enc.Fields["policy_name"])
	assert.Equal(t, "rm -rf *", enc.Fields["matched_pattern"])
	assert.Equal(t, true, enc.Fields["killed"])
	assert.Equal(t, int64(0), enc.Fields["replay_offset"])
}
