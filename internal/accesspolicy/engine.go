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
}

// NewEngine constructs an Engine over the given non-nil access config.
func NewEngine(config *AccessConfig) *Engine {
	return &Engine{config: config}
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

	if policy.hasOsUser(req.RequestedUser) {
		decision.Outcome = OutcomeMatched
		decision.ResolvedUser = req.RequestedUser

		return decision
	}

	if e.config.StrictUserMatch {
		decision.Outcome = OutcomeRejected

		return decision
	}

	decision.Outcome = OutcomeFallback
	decision.ResolvedUser = policy.DefaultOsUser

	return decision
}
