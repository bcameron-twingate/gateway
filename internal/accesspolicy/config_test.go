// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validPolicy() Policy {
	return Policy{
		Name:          "personas",
		OsUsers:       []OsUser{{Name: "ubuntu"}, {Name: "admin"}},
		DefaultOsUser: "ubuntu",
	}
}

func TestAccessConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		config  AccessConfig
		wantErr error
	}{
		{
			name:    "no policies",
			config:  AccessConfig{},
			wantErr: ErrNoPolicies,
		},
		{
			name:    "valid single policy",
			config:  AccessConfig{Policies: []Policy{validPolicy()}},
			wantErr: nil,
		},
		{
			name: "policy error is wrapped",
			config: AccessConfig{Policies: []Policy{{
				Name:          "",
				OsUsers:       []OsUser{{Name: "ubuntu"}},
				DefaultOsUser: "ubuntu",
			}}},
			wantErr: ErrPolicyName,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.wantErr == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestPolicy_Validate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(p *Policy)
		wantErr error
	}{
		{
			name:    "valid",
			mutate:  func(_ *Policy) {},
			wantErr: nil,
		},
		{
			name:    "missing name",
			mutate:  func(p *Policy) { p.Name = "" },
			wantErr: ErrPolicyName,
		},
		{
			name:    "no osUsers",
			mutate:  func(p *Policy) { p.OsUsers = nil },
			wantErr: ErrNoOsUsers,
		},
		{
			name:    "empty osUser name",
			mutate:  func(p *Policy) { p.OsUsers = []OsUser{{Name: ""}} },
			wantErr: ErrOsUserName,
		},
		{
			name: "duplicate osUser",
			mutate: func(p *Policy) {
				p.OsUsers = []OsUser{{Name: "ubuntu"}, {Name: "ubuntu"}}
			},
			wantErr: ErrDuplicateOsUser,
		},
		{
			name:    "empty defaultOsUser",
			mutate:  func(p *Policy) { p.DefaultOsUser = "" },
			wantErr: ErrDefaultOsUser,
		},
		{
			name:    "defaultOsUser not defined",
			mutate:  func(p *Policy) { p.DefaultOsUser = "ghost" },
			wantErr: ErrDefaultOsUser,
		},
		{
			name:    "invalid CIDR resource",
			mutate:  func(p *Policy) { p.Match.Resources = []string{"10.0.0.0/99"} },
			wantErr: ErrInvalidResource,
		},
		{
			name:    "invalid glob resource",
			mutate:  func(p *Policy) { p.Match.Resources = []string{"web-[a"} },
			wantErr: ErrInvalidResource,
		},
		{
			name:    "invalid provisioning mode",
			mutate:  func(p *Policy) { p.Provisioning = &ProvisioningConfig{Mode: "wipe"} },
			wantErr: ErrProvisioningMode,
		},
		{
			name: "T3 without experimental",
			mutate: func(p *Policy) {
				p.Interactive = &InteractiveConfig{Enforcement: EnforcementDetectAndKill}
			},
			wantErr: ErrT3NeedsExperimental,
		},
		{
			name: "T3 with experimental is valid",
			mutate: func(p *Policy) {
				p.Interactive = &InteractiveConfig{Enforcement: EnforcementDetectAndKill, Experimental: true}
			},
			wantErr: nil,
		},
		{
			name: "invalid enforcement",
			mutate: func(p *Policy) {
				p.Interactive = &InteractiveConfig{Enforcement: "nuke"}
			},
			wantErr: ErrEnforcement,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := validPolicy()
			tt.mutate(&policy)

			err := policy.Validate()
			if tt.wantErr == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestProvisioningConfig_ModeOrDefault(t *testing.T) {
	assert.Equal(t, ProvisioningModeKeep, (&ProvisioningConfig{}).ModeOrDefault())
	assert.Equal(t, ProvisioningModeDrop, (&ProvisioningConfig{Mode: ProvisioningModeDrop}).ModeOrDefault())
}

func TestInteractiveConfig_EnforcementOrDefault(t *testing.T) {
	assert.Equal(t, EnforcementAudit, (&InteractiveConfig{}).EnforcementOrDefault())
	assert.Equal(t, EnforcementDetectAndKill,
		(&InteractiveConfig{Enforcement: EnforcementDetectAndKill}).EnforcementOrDefault())
}
