// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"testing"
	"time"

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
			name: "invalid provisioning group name",
			mutate: func(p *Policy) {
				p.Provisioning = &ProvisioningConfig{Groups: []string{"bad group"}}
			},
			wantErr: ErrProvisioningGroup,
		},
		{
			name: "valid provisioning block",
			mutate: func(p *Policy) {
				p.Provisioning = &ProvisioningConfig{
					Mode:                  ProvisioningModeDrop,
					Groups:                []string{"sudo", "docker"},
					AllowPrivilegedGroups: true,
				}
			},
			wantErr: nil,
		},
		{
			name: "privileged group without opt-in is rejected",
			mutate: func(p *Policy) {
				p.Provisioning = &ProvisioningConfig{Mode: ProvisioningModeDrop, Groups: []string{"sudo"}}
			},
			wantErr: ErrPrivilegedGroup,
		},
		{
			name: "non-privileged group needs no opt-in",
			mutate: func(p *Policy) {
				p.Provisioning = &ProvisioningConfig{Mode: ProvisioningModeKeep, Groups: []string{"developers"}}
			},
			wantErr: nil,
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

func TestProvisioningDefaults_Validate(t *testing.T) {
	tests := []struct {
		name     string
		defaults ProvisioningDefaults
		wantErr  error
	}{
		{name: "empty is valid", defaults: ProvisioningDefaults{}, wantErr: nil},
		{
			name:     "valid overrides",
			defaults: ProvisioningDefaults{AdminUser: "gw_admin", MarkerGroup: "tg-managed", UIDMin: 1000, UIDMax: 2000},
			wantErr:  nil,
		},
		{name: "bad admin user", defaults: ProvisioningDefaults{AdminUser: "gw admin"}, wantErr: ErrProvisioningAdmin},
		{name: "bad marker group", defaults: ProvisioningDefaults{MarkerGroup: "bad/group"}, wantErr: ErrProvisioningMarker},
		{name: "inverted uid range", defaults: ProvisioningDefaults{UIDMin: 2000, UIDMax: 1000}, wantErr: ErrProvisioningUIDRange},
		{name: "partial uid range", defaults: ProvisioningDefaults{UIDMax: 2000}, wantErr: ErrProvisioningUIDRange},
		{name: "valid shell", defaults: ProvisioningDefaults{Shell: "/usr/bin/zsh"}, wantErr: nil},
		{name: "shell with metacharacters", defaults: ProvisioningDefaults{Shell: "/bin/bash; rm -rf /"}, wantErr: ErrProvisioningShell},
		{name: "relative shell", defaults: ProvisioningDefaults{Shell: "bash"}, wantErr: ErrProvisioningShell},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.defaults.Validate()
			if tt.wantErr == nil {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestAccessConfig_Validate_Provisioning(t *testing.T) {
	cfg := AccessConfig{
		Policies:     []Policy{validPolicy()},
		Provisioning: &ProvisioningDefaults{AdminUser: "bad admin"},
	}
	require.ErrorIs(t, cfg.Validate(), ErrProvisioningAdmin)
}

func TestResolveProvisioningDefaults(t *testing.T) {
	t.Run("nil yields built-in defaults", func(t *testing.T) {
		got := ResolveProvisioningDefaults(nil)
		assert.Equal(t, DefaultProvisioningAdminUser, got.AdminUser)
		assert.Equal(t, DefaultProvisioningMarkerGroup, got.MarkerGroup)
		assert.Equal(t, DefaultProvisioningShell, got.Shell)
		assert.Equal(t, DefaultProvisioningUIDMin, got.UIDMin)
		assert.Equal(t, DefaultProvisioningUIDMax, got.UIDMax)
		assert.Equal(t, DefaultProvisioningSweepMinutes*time.Minute, got.SweepInterval)
	})

	t.Run("overrides applied, unset fields defaulted", func(t *testing.T) {
		got := ResolveProvisioningDefaults(&ProvisioningDefaults{
			AdminUser:     "gw_admin",
			SweepInterval: 5 * time.Minute,
		})
		assert.Equal(t, "gw_admin", got.AdminUser)
		assert.Equal(t, 5*time.Minute, got.SweepInterval)
		assert.Equal(t, DefaultProvisioningMarkerGroup, got.MarkerGroup, "unset fields keep defaults")
	})

	t.Run("negative sweep interval disables sweep", func(t *testing.T) {
		got := ResolveProvisioningDefaults(&ProvisioningDefaults{SweepInterval: -1})
		assert.Zero(t, got.SweepInterval)
	})
}
