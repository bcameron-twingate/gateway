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
	"regexp"
	"strings"
	"time"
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

// Built-in defaults for gateway-wide JIT provisioning (Session 6). They make the
// feature zero-config beyond the per-policy mode/groups: DefaultAdminUser matches
// the sudoers principal documented in TECHNICAL_PLAN §5.4, and DefaultMarkerGroup
// is the group that flags drop-mode users for the reconciliation sweep.
const (
	DefaultProvisioningAdminUser    = "gateway-admin"
	DefaultProvisioningMarkerGroup  = "twingate-managed"
	DefaultProvisioningShell        = "/bin/bash"
	DefaultProvisioningUIDMin       = 900000
	DefaultProvisioningUIDMax       = 999999
	DefaultProvisioningSweepMinutes = 15
)

// osNamePattern is the safe character set for OS user and group names fed to the
// provisioner's target commands. It bounds the values so nothing derived from
// identity or config can inject shell metacharacters into a useradd/usermod line.
var osNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)

// shellPattern bounds a provisioning login shell to an absolute path of safe
// characters, so the operator-supplied value cannot inject shell metacharacters
// into the useradd command it is interpolated into.
var shellPattern = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// privilegedGroups are OS groups that confer root-equivalent access. Granting
// one via provisioning requires an explicit allowPrivilegedGroups acknowledgement
// so a policy cannot silently hand out root through a group typo.
var privilegedGroups = map[string]struct{}{
	"root": {}, "sudo": {}, "wheel": {}, "docker": {},
	"lxd": {}, "adm": {}, "shadow": {}, "disk": {},
}

// Validation errors returned by the access-policy config Validate methods.
var (
	ErrNoPolicies           = errors.New("access config must define at least one policy")
	ErrPolicyName           = errors.New("policy name is required")
	ErrNoOsUsers            = errors.New("policy must define at least one osUser")
	ErrOsUserName           = errors.New("osUser name is required")
	ErrDuplicateOsUser      = errors.New("duplicate osUser name in policy")
	ErrDefaultOsUser        = errors.New("defaultOsUser must reference a defined osUser")
	ErrInvalidResource      = errors.New("invalid resource match pattern")
	ErrEmptyCommandPattern  = errors.New("command pattern must not be empty")
	ErrProvisioningMode     = errors.New("provisioning mode must be 'keep' or 'drop'")
	ErrEnforcement          = errors.New("interactive enforcement must be 'audit' or 'detect-and-kill'")
	ErrT3NeedsExperimental  = errors.New("interactive enforcement 'detect-and-kill' requires experimental: true")
	ErrProvisioningGroup    = errors.New("provisioning group name is invalid")
	ErrProvisioningAdmin    = errors.New("provisioning adminUser name is invalid")
	ErrProvisioningMarker   = errors.New("provisioning markerGroup name is invalid")
	ErrProvisioningUIDRange = errors.New("provisioning uidMin must be positive and less than uidMax")
	ErrProvisioningShell    = errors.New("provisioning shell must be an absolute path with safe characters")
	ErrPrivilegedGroup      = errors.New("provisioning group is privileged; set allowPrivilegedGroups: true to grant it")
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
	// Provisioning holds gateway-wide JIT host-user provisioning settings shared
	// across every policy that opts in (via the per-policy provisioning block). A
	// nil pointer leaves the built-in defaults in effect; provisioning is still
	// only performed for policies that define their own provisioning block.
	Provisioning *ProvisioningDefaults `yaml:"provisioning,omitempty"`
}

// ProvisioningDefaults holds the gateway-wide operational settings for JIT
// host-user provisioning: the admin principal the gateway dials as, the marker
// group that flags drop-mode users for the reconciliation sweep, the reserved
// UID range for deterministic drop-mode UIDs, and the sweep cadence. Every field
// defaults (see ResolveProvisioningDefaults) so operators normally set only the
// per-policy mode and groups.
type ProvisioningDefaults struct {
	// AdminUser is the sudoers-locked principal the gateway dials as to run
	// useradd/usermod/userdel on the target (TECHNICAL_PLAN §5.4).
	AdminUser string `yaml:"adminUser,omitempty"`
	// MarkerGroup flags drop-mode provisioned users so the reconciliation sweep
	// can identify and remove orphans without touching unmanaged accounts.
	MarkerGroup string `yaml:"markerGroup,omitempty"`
	// Shell is the login shell assigned to provisioned users.
	Shell string `yaml:"shell,omitempty"`
	// UIDMin and UIDMax bound the reserved range that drop-mode deterministic UIDs
	// are hashed into, avoiding the UID-reuse hazard across gateways.
	UIDMin int `yaml:"uidMin,omitempty"`
	UIDMax int `yaml:"uidMax,omitempty"`
	// SweepInterval is how often the reconciliation sweep runs across targets that
	// have seen drop-mode sessions. Zero disables the periodic sweep.
	SweepInterval time.Duration `yaml:"sweepInterval,omitempty"`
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
	// AllowPrivilegedGroups must be true to grant a root-equivalent group (sudo,
	// docker, wheel, …). It forces the operator to acknowledge that the policy
	// hands out root-equivalent access, so a typo cannot do so silently.
	AllowPrivilegedGroups bool `yaml:"allowPrivilegedGroups,omitempty"`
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

	if c.Provisioning != nil {
		if err := c.Provisioning.Validate(); err != nil {
			return fmt.Errorf("provisioning: %w", err)
		}
	}

	return nil
}

// HasDropProvisioning reports whether any policy provisions in drop mode. It
// lets the caller skip the reconciliation sweep entirely for keep-only (and
// stock) deployments, where there is never an orphan to reconcile.
func (c *AccessConfig) HasDropProvisioning() bool {
	for i := range c.Policies {
		prov := c.Policies[i].Provisioning
		if prov != nil && prov.ModeOrDefault() == ProvisioningModeDrop {
			return true
		}
	}

	return false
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
	default:
		return fmt.Errorf("%w: %q", ErrProvisioningMode, p.Mode)
	}

	for _, group := range p.Groups {
		if !osNamePattern.MatchString(group) {
			return fmt.Errorf("%w: %q", ErrProvisioningGroup, group)
		}

		if _, privileged := privilegedGroups[group]; privileged && !p.AllowPrivilegedGroups {
			return fmt.Errorf("%w: %q", ErrPrivilegedGroup, group)
		}
	}

	return nil
}

// ModeOrDefault returns the configured provisioning mode, defaulting to keep.
func (p *ProvisioningConfig) ModeOrDefault() string {
	if p.Mode == "" {
		return ProvisioningModeKeep
	}

	return p.Mode
}

// Validate checks the gateway-wide provisioning defaults. Empty fields are valid
// (they fall back to the built-in defaults); only explicitly-set values that
// would produce an unsafe or impossible configuration are rejected.
func (d *ProvisioningDefaults) Validate() error {
	if d.AdminUser != "" && !osNamePattern.MatchString(d.AdminUser) {
		return fmt.Errorf("%w: %q", ErrProvisioningAdmin, d.AdminUser)
	}

	if d.MarkerGroup != "" && !osNamePattern.MatchString(d.MarkerGroup) {
		return fmt.Errorf("%w: %q", ErrProvisioningMarker, d.MarkerGroup)
	}

	// Shell is interpolated into the useradd command, so validate it at load
	// (fail loud) rather than letting a bad value reach a target command.
	if d.Shell != "" && !shellPattern.MatchString(d.Shell) {
		return fmt.Errorf("%w: %q", ErrProvisioningShell, d.Shell)
	}

	// A partial or inverted UID range is a misconfiguration for drop mode; fail
	// loudly at load rather than deriving UIDs from a nonsensical range.
	if d.UIDMin != 0 || d.UIDMax != 0 {
		if d.UIDMin <= 0 || d.UIDMin >= d.UIDMax {
			return fmt.Errorf("%w: [%d, %d]", ErrProvisioningUIDRange, d.UIDMin, d.UIDMax)
		}
	}

	return nil
}

// ResolveProvisioningDefaults returns the effective provisioning defaults,
// filling any unset field on the (possibly nil) configured defaults with its
// built-in value. It is the single source of truth for provisioning operational
// settings consumed by the provisioner.
func ResolveProvisioningDefaults(cfg *ProvisioningDefaults) ProvisioningDefaults {
	resolved := ProvisioningDefaults{
		AdminUser:     DefaultProvisioningAdminUser,
		MarkerGroup:   DefaultProvisioningMarkerGroup,
		Shell:         DefaultProvisioningShell,
		UIDMin:        DefaultProvisioningUIDMin,
		UIDMax:        DefaultProvisioningUIDMax,
		SweepInterval: DefaultProvisioningSweepMinutes * time.Minute,
	}

	if cfg == nil {
		return resolved
	}

	if cfg.AdminUser != "" {
		resolved.AdminUser = cfg.AdminUser
	}

	if cfg.MarkerGroup != "" {
		resolved.MarkerGroup = cfg.MarkerGroup
	}

	if cfg.Shell != "" {
		resolved.Shell = cfg.Shell
	}

	if cfg.UIDMin != 0 {
		resolved.UIDMin = cfg.UIDMin
	}

	if cfg.UIDMax != 0 {
		resolved.UIDMax = cfg.UIDMax
	}

	// A negative sweep interval is treated as "disabled"; zero means "unset" and
	// keeps the default cadence.
	if cfg.SweepInterval < 0 {
		resolved.SweepInterval = 0
	} else if cfg.SweepInterval > 0 {
		resolved.SweepInterval = cfg.SweepInterval
	}

	return resolved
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
