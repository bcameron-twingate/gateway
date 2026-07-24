// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import "go.uber.org/zap/zapcore"

// Outcome describes how a connection's requested username was resolved.
type Outcome string

// Resolution outcomes emitted in the authz_decision audit event.
const (
	// OutcomeMatched means the requested username mapped to a policy persona.
	OutcomeMatched Outcome = "matched"
	// OutcomeFallback means the requested username was unmapped and the policy's
	// defaultOsUser was used instead.
	OutcomeFallback Outcome = "fallback"
	// OutcomeNoMatch means no policy matched; the caller retains the stock user.
	OutcomeNoMatch Outcome = "no_match"
	// OutcomeRejected means strict matching rejected the unmapped username.
	OutcomeRejected Outcome = "rejected"
)

// Request is the per-connection decision context built from GAT claims and the
// downstream SSH handshake.
type Request struct {
	// SSOUser is the GAT User.Username (SSO identity, e.g. an email).
	SSOUser string
	// Groups are the GAT User.Groups the identity belongs to.
	Groups []string
	// Resource is the GAT Resource.Address of the target.
	Resource string
	// RequestedUser is the username from the downstream SSH handshake.
	RequestedUser string
}

// Decision is the result of resolving a Request against the access policies. It
// doubles as the authz_decision audit record (see MarshalLogObject), shaped for
// later consumption by the recording envelope.
type Decision struct {
	// Outcome is the resolution outcome.
	Outcome Outcome
	// PolicyName is the name of the matched policy, empty when none matched.
	PolicyName string
	// SSOUser is the GAT identity from the request.
	SSOUser string
	// RequestedUser is the username the client requested.
	RequestedUser string
	// ResolvedUser is the OS user to connect as; empty for NoMatch and Rejected.
	ResolvedUser string
	// Resource is the target resource address from the request.
	Resource string

	// rules is the resolved command-control ruleset for ResolvedUser, populated
	// for matched and fallback outcomes and consumed at the enforcement seam. It
	// is nil for NoMatch and Rejected (no session is established).
	rules *CommandRules

	// interactive is the matched policy's interactive-interception config,
	// populated for matched and fallback outcomes and consumed by the input tap.
	// It is nil when the policy omits the interactive block (T2/T3 disabled).
	interactive *InteractiveConfig

	// provisioning is the matched policy's JIT host-user provisioning config,
	// populated for matched and fallback outcomes and consumed by the provisioner
	// seam. It is nil when the policy omits the provisioning block, in which case
	// the gateway connects as the resolved persona using existing accounts.
	provisioning *ProvisioningConfig
}

// CommandRules returns the resolved command-control ruleset for the connection,
// or nil when no policy matched (stock behavior) or the connection was rejected.
func (d Decision) CommandRules() *CommandRules {
	return d.rules
}

// Interactive returns the matched policy's interactive-interception config, or
// nil when no policy matched or the matched policy omits the interactive block
// (in which case interactive interception stays off).
func (d Decision) Interactive() *InteractiveConfig {
	return d.interactive
}

// Provisioning returns the matched policy's JIT host-user provisioning config,
// or nil when no policy matched or the matched policy omits the provisioning
// block (in which case the gateway uses existing accounts and no provisioning
// occurs).
func (d Decision) Provisioning() *ProvisioningConfig {
	return d.provisioning
}

// Matched reports whether a policy matched and produced a resolved OS user.
func (d Decision) Matched() bool {
	return d.Outcome == OutcomeMatched || d.Outcome == OutcomeFallback
}

// Rejected reports whether strict matching rejected the connection.
func (d Decision) Rejected() bool {
	return d.Outcome == OutcomeRejected
}

// MarshalLogObject renders the decision as the structured authz_decision event
// on the audit logger. Field names follow the recording-envelope schema so the
// event can be consumed there in a later session.
func (d Decision) MarshalLogObject(enc zapcore.ObjectEncoder) error {
	enc.AddString("event", "authz_decision")
	enc.AddString("sso_user", d.SSOUser)
	enc.AddString("requested_user", d.RequestedUser)
	enc.AddString("shell_user", d.ResolvedUser)
	enc.AddString("resource_address", d.Resource)
	enc.AddString("outcome", string(d.Outcome))
	enc.AddBool("fallback", d.Outcome == OutcomeFallback)

	if d.PolicyName != "" {
		enc.AddString("policy_name", d.PolicyName)
	}

	// replay_offset is a placeholder for the per-action replay position wired to
	// the recording envelope in a later session (TECHNICAL_PLAN §4.5, L13/L14).
	enc.AddInt64("replay_offset", 0)

	return nil
}

// Engine resolves connections against a set of access policies.
type Engine struct {
	config *AccessConfig
	// rules indexes the resolved command-control ruleset for every persona,
	// keyed by policy pointer then osUser name. It is built once at construction
	// so gate resolution and preset expansion happen off the connection path.
	rules map[*Policy]map[string]*CommandRules
}

// NewEngine constructs an Engine over the given non-nil access config,
// precompiling each persona's command-control ruleset.
func NewEngine(config *AccessConfig) *Engine {
	rules := make(map[*Policy]map[string]*CommandRules, len(config.Policies))

	for i := range config.Policies {
		policy := &config.Policies[i]
		personaRules := make(map[string]*CommandRules, len(policy.OsUsers))

		for j := range policy.OsUsers {
			personaRules[policy.OsUsers[j].Name] = policy.commandRules(&policy.OsUsers[j])
		}

		rules[policy] = personaRules
	}

	return &Engine{config: config, rules: rules}
}

// Resolve maps the request's identity and resource to an OS user via the first
// matching policy. When no policy matches, the caller should retain the
// gateway's stock global username (Decision.Matched reports false).
func (e *Engine) Resolve(req Request) Decision {
	decision := Decision{
		SSOUser:       req.SSOUser,
		RequestedUser: req.RequestedUser,
		Resource:      req.Resource,
	}

	policy := e.config.firstMatch(req)
	if policy == nil {
		decision.Outcome = OutcomeNoMatch

		return decision
	}

	decision.PolicyName = policy.Name
	decision.interactive = policy.Interactive
	decision.provisioning = policy.Provisioning

	if policy.hasOsUser(req.RequestedUser) {
		decision.Outcome = OutcomeMatched
		decision.ResolvedUser = req.RequestedUser
		decision.rules = e.rulesFor(policy, req.RequestedUser)

		return decision
	}

	if e.config.StrictUserMatch {
		decision.Outcome = OutcomeRejected
		decision.interactive = nil
		decision.provisioning = nil

		return decision
	}

	decision.Outcome = OutcomeFallback
	decision.ResolvedUser = policy.DefaultOsUser
	decision.rules = e.rulesFor(policy, policy.DefaultOsUser)

	return decision
}

// rulesFor returns the precompiled command-control ruleset for a persona under
// a policy, or nil when the persona has no entry (which cannot happen for a
// resolved decision, since resolution only yields defined personas).
func (e *Engine) rulesFor(policy *Policy, osUser string) *CommandRules {
	if personaRules, ok := e.rules[policy]; ok {
		return personaRules[osUser]
	}

	return nil
}
