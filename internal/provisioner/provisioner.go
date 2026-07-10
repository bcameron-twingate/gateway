// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package provisioner implements agentless JIT host-user provisioning for SSH
// sessions. Given a resolved identity and its policy's provisioning block, it
// ensures the corresponding OS user exists on the target by driving
// useradd/usermod over an admin SSH session (no agent on the target), and — in
// drop mode — removes the user when the last session ends and reconciles
// orphans left by a crashed gateway. The whole package is opt-in: it runs only
// for policies that define a provisioning block, and never for stock
// connections.
package provisioner

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"go.uber.org/zap"

	"gateway/internal/accesspolicy"
)

// useraddPath, usermodPath and userdelPath are the absolute binary paths the
// admin account is authorized to run via sudo (TECHNICAL_PLAN §5.4 sudoers
// pattern). Using the absolute paths keeps every command inside the documented
// sudoers rule.
const (
	useraddPath = "/usr/sbin/useradd"
	usermodPath = "/usr/sbin/usermod"
	userdelPath = "/usr/sbin/userdel"
)

// Executor runs a single command on a target host over an admin SSH session and
// returns the command's combined output. Implementations dial the target as the
// sudoers-locked admin principal; the interface is the seam that lets the
// provisioner be unit-tested with a mock. A non-nil error means the command
// could not be run or exited non-zero.
type Executor interface {
	Run(ctx context.Context, target, command string) (string, error)
}

// Grant is a single provisioning request for one SSH session.
type Grant struct {
	// SSOUser is the GAT identity (e.g. an email). It is the source of both the
	// derived OS username and the drop-mode deterministic UID.
	SSOUser string
	// Target is the address of the host to provision on.
	Target string
	// Mode is the resolved provisioning mode ("keep" or "drop").
	Mode string
	// Groups are the OS groups to grant the provisioned user (real privilege).
	Groups []string
}

// Options holds the resolved gateway-wide provisioning settings and the audit
// logger. Build it from accesspolicy.ResolveProvisioningDefaults.
type Options struct {
	AdminUser   string
	MarkerGroup string
	Shell       string
	UIDMin      int
	UIDMax      int
	Logger      *zap.Logger
}

// userState tracks the active-session refcount for one (osUser, target) pair.
// count is guarded by Provisioner.mu; opMu serializes the target-side
// useradd/usermod/userdel operations for that pair so concurrent sessions and
// the sweep cannot race on the same account.
type userState struct {
	opMu  sync.Mutex
	count int
}

type refKey struct {
	osUser string
	target string
}

// Provisioner ensures OS users exist on targets before a session dial and
// removes them (drop mode) when the last session ends.
type Provisioner struct {
	exec Executor
	opts Options

	mu           sync.Mutex
	users        map[refKey]*userState
	sweepTargets map[string]struct{}
}

// New constructs a Provisioner over the given executor and resolved options.
func New(exec Executor, opts Options) *Provisioner {
	if opts.Logger == nil {
		opts.Logger = zap.NewNop()
	}

	return &Provisioner{
		exec:         exec,
		opts:         opts,
		users:        make(map[refKey]*userState),
		sweepTargets: make(map[string]struct{}),
	}
}

// Provision ensures the OS user for a grant exists on the target and returns the
// OS username to connect as together with a release function to call at session
// end. The release function is always non-nil on success and is safe to call
// exactly once; it decrements the refcount and, in drop mode, removes the user
// when no sessions remain.
func (p *Provisioner) Provision(ctx context.Context, g Grant) (string, func(context.Context), error) {
	osUser, err := DeriveUsername(g.SSOUser)
	if err != nil {
		incProvisioningErrors()

		return "", nil, fmt.Errorf("derive username for %q: %w", g.SSOUser, err)
	}

	key := refKey{osUser: osUser, target: g.Target}
	state := p.acquire(key)

	state.opMu.Lock()
	err = p.ensureUser(ctx, g, osUser)
	state.opMu.Unlock()

	if err != nil {
		p.rollback(key)
		incProvisioningErrors()

		return "", nil, fmt.Errorf("ensure user %q on %q: %w", osUser, g.Target, err)
	}

	if g.Mode == accesspolicy.ProvisioningModeDrop {
		p.trackTarget(g.Target)
	}

	incProvisionedUsers()
	p.opts.Logger.Info("host user provisioned",
		zap.String("event", "user_provisioned"),
		zap.String("sso_user", g.SSOUser),
		zap.String("os_user", osUser),
		zap.String("target", g.Target),
		zap.String("mode", g.Mode),
	)

	release := func(rctx context.Context) {
		p.release(rctx, key, g)
	}

	return osUser, release, nil
}

// acquire increments the refcount for a key, creating its state if needed.
func (p *Provisioner) acquire(key refKey) *userState {
	p.mu.Lock()
	defer p.mu.Unlock()

	state, ok := p.users[key]
	if !ok {
		state = &userState{}
		p.users[key] = state
	}

	state.count++

	return state
}

// rollback undoes an acquire whose ensureUser failed.
func (p *Provisioner) rollback(key refKey) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if state, ok := p.users[key]; ok {
		state.count--
		if state.count <= 0 {
			delete(p.users, key)
		}
	}
}

func (p *Provisioner) trackTarget(target string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.sweepTargets[target] = struct{}{}
}

// release decrements the refcount for a key and, in drop mode when no sessions
// remain, removes the user from the target.
func (p *Provisioner) release(ctx context.Context, key refKey, g Grant) {
	p.mu.Lock()

	state, ok := p.users[key]
	if !ok {
		p.mu.Unlock()

		return
	}

	state.count--
	remaining := state.count
	p.mu.Unlock()

	if remaining > 0 || g.Mode != accesspolicy.ProvisioningModeDrop {
		// keep mode never deletes; drop mode waits for the last session.
		if remaining <= 0 {
			p.forget(key)
		}

		return
	}

	// Last drop-mode session: serialize with any concurrent create on the same
	// state, then re-check under the lock in case a new session arrived.
	state.opMu.Lock()
	defer state.opMu.Unlock()

	p.mu.Lock()
	if state.count > 0 {
		// A new session grabbed this user while we waited; keep it.
		p.mu.Unlock()

		return
	}

	delete(p.users, key)
	p.mu.Unlock()

	p.deleteUser(ctx, key.osUser, g.Target, reasonSessionEnd)
}

// forget drops a zero-refcount keep-mode state entry to bound map growth.
func (p *Provisioner) forget(key refKey) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if state, ok := p.users[key]; ok && state.count <= 0 {
		delete(p.users, key)
	}
}

// ensureUser creates the OS user when it is missing, otherwise reconciles its
// group membership. It is idempotent and safe to call for every session.
func (p *Provisioner) ensureUser(ctx context.Context, g Grant, osUser string) error {
	exists, err := p.userExists(ctx, g.Target, osUser)
	if err != nil {
		return err
	}

	groups := p.effectiveGroups(g)

	if exists {
		if len(groups) == 0 {
			return nil
		}

		cmd := fmt.Sprintf("sudo %s --append --groups %s %s",
			usermodPath, strings.Join(groups, ","), osUser)
		if _, err := p.exec.Run(ctx, g.Target, cmd); err != nil {
			return fmt.Errorf("usermod: %w", err)
		}

		return nil
	}

	cmd, err := p.useraddCommand(g, osUser, groups)
	if err != nil {
		return err
	}

	if _, err := p.exec.Run(ctx, g.Target, cmd); err != nil {
		return fmt.Errorf("useradd: %w", err)
	}

	return nil
}

// effectiveGroups returns the supplementary groups for a grant. Drop-mode users
// always carry the marker group so the reconciliation sweep can find them; keep
// mode uses only the policy groups (nothing to sweep).
func (p *Provisioner) effectiveGroups(g Grant) []string {
	if g.Mode != accesspolicy.ProvisioningModeDrop {
		return g.Groups
	}

	groups := make([]string, 0, len(g.Groups)+1)
	groups = append(groups, p.opts.MarkerGroup)
	groups = append(groups, g.Groups...)

	return groups
}

// useraddCommand builds the create command, adding a deterministic UID in drop
// mode.
func (p *Provisioner) useraddCommand(g Grant, osUser string, groups []string) (string, error) {
	var b strings.Builder

	fmt.Fprintf(&b, "sudo %s --create-home --shell %s", useraddPath, p.opts.Shell)

	if g.Mode == accesspolicy.ProvisioningModeDrop {
		uid, err := DeriveUID(g.SSOUser, p.opts.UIDMin, p.opts.UIDMax)
		if err != nil {
			return "", err
		}

		fmt.Fprintf(&b, " --uid %d", uid)
	}

	if len(groups) > 0 {
		fmt.Fprintf(&b, " --groups %s", strings.Join(groups, ","))
	}

	fmt.Fprintf(&b, " %s", osUser)

	return b.String(), nil
}

// existsToken and missingToken are the sentinels the existence probe echoes so
// the caller can distinguish "user absent" (an expected state) from a transport
// failure, which the plain exit code of `id` would conflate.
const (
	existsToken  = "exists"
	missingToken = "missing"
)

func (p *Provisioner) userExists(ctx context.Context, target, osUser string) (bool, error) {
	cmd := fmt.Sprintf("if id -u %s >/dev/null 2>&1; then echo %s; else echo %s; fi",
		osUser, existsToken, missingToken)

	out, err := p.exec.Run(ctx, target, cmd)
	if err != nil {
		return false, fmt.Errorf("probe user: %w", err)
	}

	return strings.TrimSpace(out) == existsToken, nil
}

// deleteUser removes an OS user and its home directory. Failures are logged and
// counted but not returned: the caller has already dropped the refcount, and the
// reconciliation sweep will retry any user left behind.
func (p *Provisioner) deleteUser(ctx context.Context, osUser, target, reason string) {
	cmd := fmt.Sprintf("sudo %s --remove %s", userdelPath, osUser)
	if _, err := p.exec.Run(ctx, target, cmd); err != nil {
		incProvisioningErrors()
		p.opts.Logger.Warn("failed to remove host user",
			zap.String("event", "user_remove_failed"),
			zap.String("os_user", osUser),
			zap.String("target", target),
			zap.String("reason", reason),
			zap.Error(err),
		)

		return
	}

	if reason == reasonSweep {
		incSweepRemoved()
	} else {
		incRemovedUsers()
	}

	p.opts.Logger.Info("host user removed",
		zap.String("event", "user_removed"),
		zap.String("os_user", osUser),
		zap.String("target", target),
		zap.String("reason", reason),
	)
}

// Removal reasons recorded on the user_removed audit event.
const (
	reasonSessionEnd = "session_end"
	reasonSweep      = "sweep"
)
