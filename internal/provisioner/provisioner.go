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
	"errors"
	"fmt"
	"regexp"
	"strconv"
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

const (
	// managedComment is written to the GECOS field of every gateway-provisioned
	// user so the provisioner can later tell an account it created from a
	// pre-existing account that merely shares a derived name. It must be a single
	// shell-safe token with no ':' (GECOS shares /etc/passwd's field delimiter).
	managedComment = "twingate-jit-provisioned"
	// managedMarker is the substring searched for in a GECOS field to recognize a
	// gateway-managed account.
	managedMarker = "twingate-jit"
)

// activeToken and idleToken are echoed by the active-process probe so a live
// user (possibly on a peer gateway) can be distinguished from an idle one.
const (
	activeToken = "active"
	idleToken   = "idle"
)

// safeOSName bounds the names the sweep will act on. Marker-group members are
// read back from the target, so they are re-validated before any userdel even
// though gateway-derived names always satisfy this.
var safeOSName = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)

// Sentinel errors.
var (
	// ErrUnmanagedAccount is returned when provisioning would have to modify a
	// pre-existing account the gateway did not create (a derived-name collision).
	ErrUnmanagedAccount = errors.New("provisioning: existing account is not gateway-managed")
	// ErrUIDRangeExhausted is returned when no free UID remains in the reserved
	// range for a drop-mode create.
	ErrUIDRangeExhausted = errors.New("provisioning: no free UID in reserved range")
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

// osUserInfo is the result of probing an account on a target.
type osUserInfo struct {
	exists  bool
	uid     int
	managed bool // GECOS carries the managed marker, i.e. the gateway created it
}

// Provisioner ensures OS users exist on targets before a session dial and
// removes them (drop mode) when the last session ends.
type Provisioner struct {
	exec Executor
	opts Options

	mu           sync.Mutex
	users        map[refKey]*userState
	sweepTargets map[string]struct{}
	//nolint:containedctx // sweep-lifetime context set by Run; used for first-use reconcile
	baseCtx context.Context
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

	// Track the target for the reconciliation sweep before provisioning (not
	// after success), so a partial failure that leaves a half-created account is
	// still swept. On the first drop-mode use of a target this process, kick a
	// one-shot reconcile to clean orphans left by a crashed predecessor; our own
	// user is protected from it by the refcount acquired above.
	if g.Mode == accesspolicy.ProvisioningModeDrop && p.trackTarget(g.Target) {
		// Uses the sweep-lifetime context, not this connection's ctx (which is
		// cancelled at session end), so the async reconcile can outlive the session.
		p.reconcileFirstUse(g.Target) //nolint:contextcheck // intentionally uses the long-lived sweep context
	}

	state.opMu.Lock()
	err = p.ensureUser(ctx, g, osUser)
	state.opMu.Unlock()

	if err != nil {
		p.rollback(key)
		incProvisioningErrors()

		return "", nil, fmt.Errorf("ensure user %q on %q: %w", osUser, g.Target, err)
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

// trackTarget records a target for the reconciliation sweep, reporting whether
// it was newly added (so the caller can trigger a one-time first-use reconcile).
func (p *Provisioner) trackTarget(target string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if _, ok := p.sweepTargets[target]; ok {
		return false
	}

	p.sweepTargets[target] = struct{}{}

	return true
}

// reconcileFirstUse asynchronously reconciles a target the first time it is used
// this process, cleaning drop-mode orphans left by a crashed predecessor without
// waiting for the periodic sweep tick. It is a no-op until Run has set the sweep
// context (i.e. when the periodic sweep is disabled).
func (p *Provisioner) reconcileFirstUse(target string) {
	p.mu.Lock()
	ctx := p.baseCtx
	p.mu.Unlock()

	if ctx == nil {
		return
	}

	go func() {
		if err := p.Reconcile(ctx, target); err != nil {
			p.opts.Logger.Warn("first-use provisioning reconcile failed",
				zap.String("event", "sweep_failed"),
				zap.String("target", target),
				zap.Error(err),
			)
		}
	}()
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

	if g.Mode != accesspolicy.ProvisioningModeDrop || remaining > 0 {
		// keep mode never deletes; drop mode waits for the last session.
		if remaining <= 0 {
			p.forget(key)
		}

		return
	}

	// Last drop-mode session. Hold opMu across the network delete and keep the
	// map entry in place: a concurrent Provision then contends on this same opMu
	// (rather than creating a fresh state that races the delete), and its
	// ensureUser re-creates the account cleanly once the delete completes.
	state.opMu.Lock()
	defer state.opMu.Unlock()

	p.mu.Lock()
	if state.count > 0 {
		// A new session grabbed this user while we waited; keep it.
		p.mu.Unlock()

		return
	}

	p.mu.Unlock()

	p.deleteUser(ctx, key.osUser, g.Target, reasonSessionEnd)

	// Drop the entry only if it is still unreferenced after the delete.
	p.mu.Lock()
	if state.count == 0 {
		delete(p.users, key)
	}

	p.mu.Unlock()
}

// forget drops a zero-refcount keep-mode state entry to bound map growth.
func (p *Provisioner) forget(key refKey) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if state, ok := p.users[key]; ok && state.count <= 0 {
		delete(p.users, key)
	}
}

// ensureUser creates the OS user when it is missing, otherwise appends any
// missing group membership. It never revokes groups (usermod --append only
// adds), and it refuses to touch an existing account the gateway did not create.
// It is idempotent and safe to call for every session.
func (p *Provisioner) ensureUser(ctx context.Context, g Grant, osUser string) error {
	info, err := p.userInfo(ctx, g.Target, osUser)
	if err != nil {
		return err
	}

	groups := p.effectiveGroups(g)

	if info.exists {
		// Never adopt or modify an account the gateway did not create: a derived
		// name can collide with a pre-existing system/service account, and
		// appending groups to it would be a silent privilege escalation.
		if !info.managed {
			return fmt.Errorf("%w: %q", ErrUnmanagedAccount, osUser)
		}

		if len(groups) == 0 {
			return nil
		}

		cmd := fmt.Sprintf("sudo %s --append --groups %s -- %s",
			usermodPath, strings.Join(groups, ","), osUser)
		if _, err := p.exec.Run(ctx, g.Target, cmd); err != nil {
			return fmt.Errorf("usermod: %w", err)
		}

		return nil
	}

	cmd, err := p.useraddCommand(ctx, g, osUser, groups)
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

// useraddCommand builds the create command. Every created user is stamped with
// the managed GECOS marker; drop-mode users additionally get a deterministic (or
// next-free, on collision) UID in the reserved range.
func (p *Provisioner) useraddCommand(ctx context.Context, g Grant, osUser string, groups []string) (string, error) {
	var b strings.Builder

	fmt.Fprintf(&b, "sudo %s --create-home --shell %s --comment %s",
		useraddPath, p.opts.Shell, managedComment)

	if g.Mode == accesspolicy.ProvisioningModeDrop {
		uid, err := DeriveUID(g.SSOUser, p.opts.UIDMin, p.opts.UIDMax)
		if err != nil {
			return "", err
		}

		uid, err = p.resolveFreeUID(ctx, g.Target, osUser, uid)
		if err != nil {
			return "", err
		}

		fmt.Fprintf(&b, " --uid %d", uid)
	}

	if len(groups) > 0 {
		fmt.Fprintf(&b, " --groups %s", strings.Join(groups, ","))
	}

	fmt.Fprintf(&b, " -- %s", osUser)

	return b.String(), nil
}

// resolveFreeUID returns the deterministic UID when it is free (or already owned
// by osUser), otherwise the next free UID in the reserved range. Deterministic
// UIDs collide within a finite range (birthday bound); probing for a free UID
// keeps provisioning available for the colliding identity at the cost of
// determinism for it, and never reuses a UID owned by a different account (which
// would expose one identity's files to another).
func (p *Provisioner) resolveFreeUID(ctx context.Context, target, osUser string, uid int) (int, error) {
	for candidate := uid; candidate <= p.opts.UIDMax; candidate++ {
		free, err := p.uidFreeFor(ctx, target, candidate, osUser)
		if err != nil {
			return 0, err
		}

		if free {
			return candidate, nil
		}
	}

	for candidate := p.opts.UIDMin; candidate < uid; candidate++ {
		free, err := p.uidFreeFor(ctx, target, candidate, osUser)
		if err != nil {
			return 0, err
		}

		if free {
			return candidate, nil
		}
	}

	return 0, fmt.Errorf("%w: [%d, %d]", ErrUIDRangeExhausted, p.opts.UIDMin, p.opts.UIDMax)
}

// uidFreeFor reports whether uid is unused on the target or already belongs to
// osUser (a re-provision).
func (p *Provisioner) uidFreeFor(ctx context.Context, target string, uid int, osUser string) (bool, error) {
	line, err := p.getentPasswd(ctx, target, strconv.Itoa(uid))
	if err != nil {
		return false, err
	}

	if line == "" {
		return true, nil
	}

	fields := strings.Split(line, ":")

	return len(fields) > 0 && fields[0] == osUser, nil
}

// userInfo probes an account by name, reporting existence, UID, and whether it
// carries the gateway-managed GECOS marker.
func (p *Provisioner) userInfo(ctx context.Context, target, osUser string) (osUserInfo, error) {
	line, err := p.getentPasswd(ctx, target, osUser)
	if err != nil {
		return osUserInfo{}, err
	}

	if line == "" {
		return osUserInfo{}, nil
	}

	// passwd format: name:passwd:uid:gid:gecos:home:shell
	fields := strings.Split(line, ":")
	if len(fields) < 5 {
		return osUserInfo{exists: true}, nil
	}

	uid, _ := strconv.Atoi(fields[2])

	return osUserInfo{
		exists:  true,
		uid:     uid,
		managed: strings.Contains(fields[4], managedMarker),
	}, nil
}

// getentPasswd runs `getent passwd <key>` and returns the (trimmed) entry line,
// or "" when the key is not found. A getent exit code of 2 means "not found"
// (mapped to ""); any other non-zero exit is a real error (e.g. an NSS/transport
// failure) and is surfaced rather than masked as "no such user".
func (p *Provisioner) getentPasswd(ctx context.Context, target, keyArg string) (string, error) {
	cmd := fmt.Sprintf(
		`e=$(getent passwd %s); rc=$?; if [ "$rc" -eq 0 ]; then printf '%%s' "$e"; elif [ "$rc" -eq 2 ]; then printf ''; else exit "$rc"; fi`,
		keyArg)

	out, err := p.exec.Run(ctx, target, cmd)
	if err != nil {
		return "", fmt.Errorf("getent passwd: %w", err)
	}

	return strings.TrimSpace(out), nil
}

// userHasActiveProcess reports whether the target has any running process owned
// by osUser. It is the cross-gateway liveness signal (the target is the only
// shared source of truth) used to avoid removing a user still in use on a peer.
func (p *Provisioner) userHasActiveProcess(ctx context.Context, target, osUser string) (bool, error) {
	cmd := fmt.Sprintf("if pgrep -u %s >/dev/null 2>&1; then echo %s; else echo %s; fi",
		osUser, activeToken, idleToken)

	out, err := p.exec.Run(ctx, target, cmd)
	if err != nil {
		return false, fmt.Errorf("probe active processes: %w", err)
	}

	return strings.TrimSpace(out) == activeToken, nil
}

// deleteUser removes an OS user and its home directory, but only after verifying
// the account is genuinely gateway-managed (GECOS marker) and inside the reserved
// UID range, and that it has no live processes. Those guards bound the blast
// radius: a misconfigured/shared marker group, a pre-existing account, or a user
// active on a peer gateway (HA) is never removed. userdel is run without --force,
// so the kernel's own refusal to remove a user with running processes is the
// backstop if the liveness probe races. Failures are logged and counted but not
// returned: the caller has already dropped the refcount and the sweep retries.
func (p *Provisioner) deleteUser(ctx context.Context, osUser, target, reason string) {
	info, err := p.userInfo(ctx, target, osUser)
	if err != nil {
		incProvisioningErrors()
		p.opts.Logger.Warn("failed to probe host user before removal",
			zap.String("event", "user_remove_failed"),
			zap.String("os_user", osUser), zap.String("target", target),
			zap.String("reason", reason), zap.Error(err))

		return
	}

	if !info.exists {
		return
	}

	if !info.managed || info.uid < p.opts.UIDMin || info.uid > p.opts.UIDMax {
		incProvisioningErrors()
		p.opts.Logger.Warn("refusing to remove host user: not a gateway-managed account in the reserved UID range",
			zap.String("event", "user_remove_refused"),
			zap.String("os_user", osUser), zap.String("target", target),
			zap.Int("uid", info.uid), zap.Bool("managed", info.managed),
			zap.String("reason", reason))

		return
	}

	active, err := p.userHasActiveProcess(ctx, target, osUser)
	if err != nil {
		p.opts.Logger.Warn("failed to probe active processes; deferring host-user removal",
			zap.String("os_user", osUser), zap.String("target", target),
			zap.String("reason", reason), zap.Error(err))

		return
	}

	if active {
		p.opts.Logger.Info("host user still active; deferring removal to a later sweep",
			zap.String("event", "user_remove_deferred"),
			zap.String("os_user", osUser), zap.String("target", target),
			zap.String("reason", reason))

		return
	}

	cmd := fmt.Sprintf("sudo %s --remove -- %s", userdelPath, osUser)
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
