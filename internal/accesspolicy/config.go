// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package accesspolicy implements the SSH access-policy engine: it maps a
// connection's GAT identity and target resource to an OS user (persona) and
// carries the command-control and provisioning configuration consumed by later
// stages. The engine is opt-in — a nil AccessConfig reproduces stock gateway
// behavior byte-for-byte.
package accesspolicy

import (
	"errors"
	"fmt"
	"strings"
)

// Provisioning modes and interactive enforcement tiers used in the config
// schema. The command-control, provisioning, and interactive fields are defined
// here (Session 2) so later sessions that enforce them need no schema rework.
const (
	ProvisioningModeKeep = "keep"
	ProvisioningModeDrop = "drop"

	EnforcementAudit         = "audit"
	EnforcementDetectAndKill = "detect-and-kill"
)

// Validation errors returned by the access-policy config Validate methods.
var (
	ErrNoPolicies          = errors.New("access config must define at least one policy")
	ErrPolicyName          = errors.New("policy name is required")
	ErrNoOsUsers           = errors.New("policy must define at least one osUser")
	ErrOsUserName          = errors.New("osUser name is required")
	ErrDuplicateOsUser     = errors.New("duplicate osUser name in policy")
	ErrDefaultOsUser       = errors.New("defaultOsUser must reference a defined osUser")
	ErrInvalidResource     = errors.New("invalid resource match pattern")
	ErrEmptyCommandPattern = errors.New("command pattern must not be empty")
	ErrProvisioningMode    = errors.New("provisioning mode must be 'keep' or 'drop'")
	ErrEnforcement         = errors.New("interactive enforcement must be 'audit' or 'detect-and-kill'")
	ErrT3NeedsExperimental = errors.New("interactive enforcement 'detect-and-kill' requires experimental: true")
)

// AccessConfig is the optional ssh.access section. A nil pointer means the
// access-policy engine is disabled and the gateway behaves exactly as upstream.
type AccessConfig struct {
	// StrictUserMatch rejects a connection whose requested SSH username does not
	// map to a persona in the matched policy, instead of falling back to
	// defaultOsUser.
	StrictUserMatch bool `yaml:"strictUserMatch"`
	// Policies are evaluated first-match-wins in file order.
	Policies []Policy `yaml:"policies"`
}

// Policy maps a set of identities and target resources to OS-user personas and
// the command controls that apply to them.
type Policy struct {
	// Name is a human-readable policy identifier used in audit events.
	Name string `yaml:"name"`
	// Match selects which connections this policy applies to.
	Match MatchConfig `yaml:"match"`
	// Defaults holds policy-level command gates that individual OsUsers override.
	Defaults CommandDefaults `yaml:"defaults"`
	// OsUsers are the personas the requested SSH username can resolve to.
	OsUsers []OsUser `yaml:"osUsers"`
	// DefaultOsUser is the persona used when the requested username maps to none.
	DefaultOsUser string `yaml:"defaultOsUser"`
	// Provisioning optionally enables JIT host-user provisioning (later session).
	Provisioning *ProvisioningConfig `yaml:"provisioning,omitempty"`
	// Interactive optionally configures interactive interception (later session).
	Interactive *InteractiveConfig `yaml:"interactive,omitempty"`
}

// MatchConfig selects connections by GAT identity and target resource. An empty
// Users and Groups matches any identity; an empty Resources matches any
// resource.
type MatchConfig struct {
	// Users lists GAT User.Username (SSO identity) values to match.
	Users []string `yaml:"users"`
	// Groups lists GAT User.Groups values to match (OR with Users).
	Groups []string `yaml:"groups"`
	// Resources lists glob and CIDR patterns matched against Resource.Address.
	Resources []string `yaml:"resources"`
}

// CommandDefaults holds policy-level command gates that individual OsUsers may
// override. Enforcement is implemented in a later session; the schema is defined
// here so it need not change.
type CommandDefaults struct {
	// AllowShell gates interactive shell sessions.
	AllowShell *bool `yaml:"allowShell,omitempty"`
	// AllowExec gates discrete exec requests.
	AllowExec *bool `yaml:"allowExec,omitempty"`
	// AllowSftp gates the sftp subsystem.
	AllowSftp *bool `yaml:"allowSftp,omitempty"`
}

// OsUser is a persona the requested SSH username can resolve to.
type OsUser struct {
	// Name is the OS username on the target host.
	Name string `yaml:"name"`
	// AllowSudo, when false, expands to deny patterns for sudo/su (later session).
	AllowSudo bool `yaml:"allowSudo"`
	// AllowShell overrides the policy default for this persona.
	AllowShell *bool `yaml:"allowShell,omitempty"`
	// AllowExec overrides the policy default for this persona.
	AllowExec *bool `yaml:"allowExec,omitempty"`
	// AllowSftp overrides the policy default for this persona.
	AllowSftp *bool `yaml:"allowSftp,omitempty"`
	// ForceCommand pins the session to a single program (later session).
	ForceCommand string `yaml:"forceCommand,omitempty"`
	// Commands are the per-persona allow/deny command patterns (later session).
	Commands CommandRuleSet `yaml:"commands"`
}

// CommandRuleSet lists allow and deny command patterns; deny wins on conflict.
type CommandRuleSet struct {
	// Allow lists command patterns that are permitted.
	Allow []string `yaml:"allow"`
	// Deny lists command patterns that are rejected.
	Deny []string `yaml:"deny"`
}

// ProvisioningConfig configures JIT host-user provisioning for a policy. It is
// consumed by the provisioner in a later session; defined here so the schema is
// stable.
type ProvisioningConfig struct {
	// Mode is "keep" (default) or "drop".
	Mode string `yaml:"mode"`
	// Groups are the OS groups granted to the provisioned user.
	Groups []string `yaml:"groups"`
}

// InteractiveConfig configures interactive command interception (T2/T3).
type InteractiveConfig struct {
	// Experimental must be true to enable the detect-and-kill (T3) tier.
	Experimental bool `yaml:"experimental"`
	// Enforcement is "audit" (T2, default) or "detect-and-kill" (T3).
	Enforcement string `yaml:"enforcement"`
}

// Validate checks the access config for structural errors. It is only invoked
// when the section is present (non-nil).
func (c *AccessConfig) Validate() error {
	if len(c.Policies) == 0 {
		return ErrNoPolicies
	}

	for i := range c.Policies {
		if err := c.Policies[i].Validate(); err != nil {
			return fmt.Errorf("policies[%d] (name: %q): %w", i, c.Policies[i].Name, err)
		}
	}

	return nil
}

// Validate checks a single policy for structural errors.
func (p *Policy) Validate() error {
	if p.Name == "" {
		return ErrPolicyName
	}

	if err := p.validateOsUsers(); err != nil {
		return err
	}

	if err := p.Match.validate(); err != nil {
		return err
	}

	if p.Provisioning != nil {
		if err := p.Provisioning.Validate(); err != nil {
			return fmt.Errorf("provisioning: %w", err)
		}
	}

	if p.Interactive != nil {
		if err := p.Interactive.Validate(); err != nil {
			return fmt.Errorf("interactive: %w", err)
		}
	}

	return nil
}

func (p *Policy) validateOsUsers() error {
	if len(p.OsUsers) == 0 {
		return ErrNoOsUsers
	}

	seen := make(map[string]struct{}, len(p.OsUsers))

	for i := range p.OsUsers {
		name := p.OsUsers[i].Name
		if name == "" {
			return ErrOsUserName
		}

		if _, dup := seen[name]; dup {
			return fmt.Errorf("%w: %q", ErrDuplicateOsUser, name)
		}

		if err := p.OsUsers[i].Commands.validate(); err != nil {
			return fmt.Errorf("osUser %q: %w", name, err)
		}

		seen[name] = struct{}{}
	}

	if p.DefaultOsUser == "" {
		return fmt.Errorf("%w: (empty)", ErrDefaultOsUser)
	}

	if _, ok := seen[p.DefaultOsUser]; !ok {
		return fmt.Errorf("%w: %q", ErrDefaultOsUser, p.DefaultOsUser)
	}

	return nil
}

// validate rejects empty command patterns, which are almost always a config
// typo (an empty allow pattern permits only the empty command; an empty deny
// pattern denies only it), so failing loudly at load beats silent surprise.
func (s CommandRuleSet) validate() error {
	for _, pattern := range s.Allow {
		if strings.TrimSpace(pattern) == "" {
			return fmt.Errorf("%w (allow)", ErrEmptyCommandPattern)
		}
	}

	for _, pattern := range s.Deny {
		if strings.TrimSpace(pattern) == "" {
			return fmt.Errorf("%w (deny)", ErrEmptyCommandPattern)
		}
	}

	return nil
}

func (m MatchConfig) validate() error {
	for _, pattern := range m.Resources {
		if err := validateResourcePattern(pattern); err != nil {
			return err
		}
	}

	return nil
}

// Validate checks the provisioning block.
func (p *ProvisioningConfig) Validate() error {
	switch p.Mode {
	case "", ProvisioningModeKeep, ProvisioningModeDrop:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrProvisioningMode, p.Mode)
	}
}

// ModeOrDefault returns the configured provisioning mode, defaulting to keep.
func (p *ProvisioningConfig) ModeOrDefault() string {
	if p.Mode == "" {
		return ProvisioningModeKeep
	}

	return p.Mode
}

// Validate checks the interactive-interception block.
func (i *InteractiveConfig) Validate() error {
	switch i.Enforcement {
	case "", EnforcementAudit:
		return nil
	case EnforcementDetectAndKill:
		if !i.Experimental {
			return ErrT3NeedsExperimental
		}

		return nil
	default:
		return fmt.Errorf("%w: %q", ErrEnforcement, i.Enforcement)
	}
}

// EnforcementOrDefault returns the configured enforcement tier, defaulting to
// audit.
func (i *InteractiveConfig) EnforcementOrDefault() string {
	if i.Enforcement == "" {
		return EnforcementAudit
	}

	return i.Enforcement
}
