// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

func personaPolicy() Policy {
	return Policy{
		Name:          "ben-personas",
		Match:         MatchConfig{Users: []string{"ben@corp"}, Resources: []string{"10.0.0.*"}},
		OsUsers:       []OsUser{{Name: "ubuntu"}, {Name: "ben-admin", AllowSudo: true}},
		DefaultOsUser: "ubuntu",
	}
}

func TestEngine_Resolve(t *testing.T) {
	tests := []struct {
		name         string
		strict       bool
		req          Request
		wantOutcome  Outcome
		wantResolved string
		wantPolicy   string
	}{
		{
			name:         "requested user maps to persona",
			req:          Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "ben-admin"},
			wantOutcome:  OutcomeMatched,
			wantResolved: "ben-admin",
			wantPolicy:   "ben-personas",
		},
		{
			name:         "unmapped user falls back to defaultOsUser",
			req:          Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "ben"},
			wantOutcome:  OutcomeFallback,
			wantResolved: "ubuntu",
			wantPolicy:   "ben-personas",
		},
		{
			name:         "no policy matches leaves resolution to caller",
			req:          Request{SSOUser: "eve@corp", Resource: "10.0.0.5", RequestedUser: "ubuntu"},
			wantOutcome:  OutcomeNoMatch,
			wantResolved: "",
			wantPolicy:   "",
		},
		{
			name:         "resource mismatch does not match policy",
			req:          Request{SSOUser: "ben@corp", Resource: "192.168.1.1", RequestedUser: "ben-admin"},
			wantOutcome:  OutcomeNoMatch,
			wantResolved: "",
			wantPolicy:   "",
		},
		{
			name:         "strict rejects unmapped user",
			strict:       true,
			req:          Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "ben"},
			wantOutcome:  OutcomeRejected,
			wantResolved: "",
			wantPolicy:   "ben-personas",
		},
		{
			name:         "strict still maps a valid persona",
			strict:       true,
			req:          Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "ubuntu"},
			wantOutcome:  OutcomeMatched,
			wantResolved: "ubuntu",
			wantPolicy:   "ben-personas",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := NewEngine(&AccessConfig{
				StrictUserMatch: tt.strict,
				Policies:        []Policy{personaPolicy()},
			})

			decision := engine.Resolve(tt.req)

			assert.Equal(t, tt.wantOutcome, decision.Outcome)
			assert.Equal(t, tt.wantResolved, decision.ResolvedUser)
			assert.Equal(t, tt.wantPolicy, decision.PolicyName)
		})
	}
}

func TestEngine_Resolve_FirstMatchWins(t *testing.T) {
	engine := NewEngine(&AccessConfig{Policies: []Policy{
		{
			Name:          "first",
			Match:         MatchConfig{Groups: []string{"SRE"}},
			OsUsers:       []OsUser{{Name: "sre"}},
			DefaultOsUser: "sre",
		},
		{
			Name:          "second",
			Match:         MatchConfig{Groups: []string{"SRE"}},
			OsUsers:       []OsUser{{Name: "other"}},
			DefaultOsUser: "other",
		},
	}})

	decision := engine.Resolve(Request{SSOUser: "ben@corp", Groups: []string{"SRE"}, RequestedUser: "x"})

	assert.Equal(t, "first", decision.PolicyName)
	assert.Equal(t, OutcomeFallback, decision.Outcome)
	assert.Equal(t, "sre", decision.ResolvedUser)
}

func TestEngine_Resolve_InteractiveConfig(t *testing.T) {
	interactive := &InteractiveConfig{Experimental: true, Enforcement: EnforcementDetectAndKill}

	policy := personaPolicy()
	policy.Interactive = interactive

	engine := NewEngine(&AccessConfig{Policies: []Policy{policy}})

	t.Run("matched carries the policy interactive config", func(t *testing.T) {
		decision := engine.Resolve(Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "ben-admin"})
		assert.Same(t, interactive, decision.Interactive())
	})

	t.Run("fallback carries the policy interactive config", func(t *testing.T) {
		decision := engine.Resolve(Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "unknown"})
		assert.Same(t, interactive, decision.Interactive())
	})

	t.Run("no match carries no interactive config", func(t *testing.T) {
		decision := engine.Resolve(Request{SSOUser: "eve@corp", Resource: "10.0.0.5", RequestedUser: "ubuntu"})
		assert.Nil(t, decision.Interactive())
	})

	t.Run("strict rejection carries no interactive config", func(t *testing.T) {
		strict := NewEngine(&AccessConfig{StrictUserMatch: true, Policies: []Policy{policy}})
		decision := strict.Resolve(Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "unknown"})
		assert.Equal(t, OutcomeRejected, decision.Outcome)
		assert.Nil(t, decision.Interactive())
	})
}

func TestEngine_Resolve_InteractiveNilWhenPolicyOmitsBlock(t *testing.T) {
	engine := NewEngine(&AccessConfig{Policies: []Policy{personaPolicy()}})
	decision := engine.Resolve(Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "ben-admin"})
	assert.Nil(t, decision.Interactive(), "a policy without an interactive block leaves T2/T3 off")
}

func TestEngine_Resolve_ProvisioningConfig(t *testing.T) {
	provisioning := &ProvisioningConfig{Mode: ProvisioningModeDrop, Groups: []string{"sudo"}}

	policy := personaPolicy()
	policy.Provisioning = provisioning

	engine := NewEngine(&AccessConfig{Policies: []Policy{policy}})

	t.Run("matched carries the policy provisioning config", func(t *testing.T) {
		decision := engine.Resolve(Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "ben-admin"})
		assert.Same(t, provisioning, decision.Provisioning())
	})

	t.Run("fallback carries the policy provisioning config", func(t *testing.T) {
		decision := engine.Resolve(Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "unknown"})
		assert.Same(t, provisioning, decision.Provisioning())
	})

	t.Run("no match carries no provisioning config", func(t *testing.T) {
		decision := engine.Resolve(Request{SSOUser: "eve@corp", Resource: "10.0.0.5", RequestedUser: "ubuntu"})
		assert.Nil(t, decision.Provisioning())
	})

	t.Run("strict rejection carries no provisioning config", func(t *testing.T) {
		strict := NewEngine(&AccessConfig{StrictUserMatch: true, Policies: []Policy{policy}})
		decision := strict.Resolve(Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "unknown"})
		assert.Equal(t, OutcomeRejected, decision.Outcome)
		assert.Nil(t, decision.Provisioning())
	})
}

func TestEngine_Resolve_ProvisioningNilWhenPolicyOmitsBlock(t *testing.T) {
	engine := NewEngine(&AccessConfig{Policies: []Policy{personaPolicy()}})
	decision := engine.Resolve(Request{SSOUser: "ben@corp", Resource: "10.0.0.5", RequestedUser: "ben-admin"})
	assert.Nil(t, decision.Provisioning(), "a policy without a provisioning block uses existing accounts")
}

func TestDecision_MatchedAndRejected(t *testing.T) {
	assert.True(t, Decision{Outcome: OutcomeMatched}.Matched())
	assert.True(t, Decision{Outcome: OutcomeFallback}.Matched())
	assert.False(t, Decision{Outcome: OutcomeNoMatch}.Matched())
	assert.False(t, Decision{Outcome: OutcomeRejected}.Matched())
	assert.True(t, Decision{Outcome: OutcomeRejected}.Rejected())
	assert.False(t, Decision{Outcome: OutcomeMatched}.Rejected())
}

func TestDecision_MarshalLogObject(t *testing.T) {
	decision := Decision{
		Outcome:       OutcomeFallback,
		PolicyName:    "ben-personas",
		SSOUser:       "ben@corp",
		RequestedUser: "ben",
		ResolvedUser:  "ubuntu",
		Resource:      "10.0.0.5",
	}

	enc := zapcore.NewMapObjectEncoder()
	require.NoError(t, decision.MarshalLogObject(enc))

	assert.Equal(t, "authz_decision", enc.Fields["event"])
	assert.Equal(t, "ben@corp", enc.Fields["sso_user"])
	assert.Equal(t, "ben", enc.Fields["requested_user"])
	assert.Equal(t, "ubuntu", enc.Fields["shell_user"])
	assert.Equal(t, "10.0.0.5", enc.Fields["resource_address"])
	assert.Equal(t, "fallback", enc.Fields["outcome"])
	assert.Equal(t, "ben-personas", enc.Fields["policy_name"])
	assert.Equal(t, true, enc.Fields["fallback"])
	assert.Equal(t, int64(0), enc.Fields["replay_offset"])
}
