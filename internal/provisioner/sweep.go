// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"
)

// Run starts the periodic reconciliation sweep and blocks until the context is
// cancelled. It records the context so first-use reconciles can run, does one
// immediate sweep pass, then reconciles on every interval tick: each pass
// removes managed users left orphaned by a crashed gateway on targets that have
// seen a drop-mode session. A non-positive interval disables the sweep and Run
// returns immediately.
//
// Crash-recovery note: the tracked-target set is in-memory, so after a restart a
// target's prior-crash orphans are reconciled the first time that target sees a
// new drop-mode session — synchronously kicked via reconcileFirstUse, and again
// on the next tick. Targets never reused after a crash are not swept, but they
// hold no active session and are low risk.
func (p *Provisioner) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}

	p.mu.Lock()
	p.baseCtx = ctx
	p.mu.Unlock()

	// Immediate pass so already-tracked targets are reconciled at startup rather
	// than only after the first full interval.
	p.sweep(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.sweep(ctx)
		}
	}
}

// sweep reconciles every currently-tracked target.
func (p *Provisioner) sweep(ctx context.Context) {
	for _, target := range p.trackedTargets() {
		if err := p.Reconcile(ctx, target); err != nil {
			p.opts.Logger.Warn("provisioning sweep failed for target",
				zap.String("event", "sweep_failed"),
				zap.String("target", target),
				zap.Error(err),
			)
		}
	}
}

// trackedTargets returns a snapshot of the targets that have had drop-mode
// sessions, so the sweep can iterate without holding the lock across network I/O.
func (p *Provisioner) trackedTargets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	targets := make([]string, 0, len(p.sweepTargets))
	for target := range p.sweepTargets {
		targets = append(targets, target)
	}

	return targets
}

// Reconcile removes managed users on a target that have no active session. It
// lists the members of the marker group and, for each with a zero refcount,
// removes the account. Users with active sessions are left untouched. Reconcile
// is safe to call concurrently with Provision: each candidate removal is
// serialized against creates for the same user via the per-user lock.
func (p *Provisioner) Reconcile(ctx context.Context, target string) error {
	members, err := p.markerGroupMembers(ctx, target)
	if err != nil {
		return err
	}

	for _, member := range members {
		// Members are read back from the target's group database; re-validate the
		// name before acting on it (defense in depth — gateway-derived names always
		// match, but a hand-edited /etc/group could smuggle something unexpected).
		if !safeOSName.MatchString(member) {
			p.opts.Logger.Warn("skipping marker-group member with an unexpected name",
				zap.String("event", "sweep_skip_member"),
				zap.String("member", member), zap.String("target", target))

			continue
		}

		p.removeOrphan(ctx, refKey{osUser: member, target: target})
	}

	return nil
}

// markerGroupMembers returns the members of the marker group on a target. A
// getent exit code of 2 ("no such group") yields no members; any other non-zero
// exit (e.g. an NSS/transport failure) is surfaced as an error rather than
// masked as an empty group, so a broken lookup never reads as "nothing to keep".
func (p *Provisioner) markerGroupMembers(ctx context.Context, target string) ([]string, error) {
	cmd := fmt.Sprintf(
		`e=$(getent group %s); rc=$?; if [ "$rc" -eq 0 ]; then printf '%%s' "$e"; elif [ "$rc" -eq 2 ]; then printf ''; else exit "$rc"; fi`,
		p.opts.MarkerGroup)

	out, err := p.exec.Run(ctx, target, cmd)
	if err != nil {
		return nil, fmt.Errorf("list marker group: %w", err)
	}

	return parseGroupMembers(out), nil
}

// parseGroupMembers extracts the member list from a getent group line of the
// form "name:x:gid:member1,member2". It returns nil for empty or malformed
// input.
func parseGroupMembers(getentLine string) []string {
	line := strings.TrimSpace(getentLine)
	if line == "" {
		return nil
	}

	fields := strings.Split(line, ":")
	if len(fields) < 4 {
		return nil
	}

	var members []string

	for member := range strings.SplitSeq(fields[3], ",") {
		member = strings.TrimSpace(member)
		if member != "" {
			members = append(members, member)
		}
	}

	return members
}

// removeOrphan removes a managed user only if it has no active session,
// serializing against concurrent creates for the same user.
func (p *Provisioner) removeOrphan(ctx context.Context, key refKey) {
	p.mu.Lock()

	state, ok := p.users[key]
	if !ok {
		state = &userState{}
		p.users[key] = state
	}

	if state.count > 0 {
		// Active session: not an orphan.
		p.mu.Unlock()

		return
	}

	p.mu.Unlock()

	state.opMu.Lock()
	defer state.opMu.Unlock()

	p.mu.Lock()
	if state.count > 0 {
		// A session started while we waited for the lock; leave the user in place.
		p.mu.Unlock()

		return
	}

	p.mu.Unlock()

	// Keep the map entry in place across the network delete so a concurrent
	// Provision contends on this same opMu rather than racing a fresh state.
	p.deleteUser(ctx, key.osUser, key.target, reasonSweep)

	p.mu.Lock()
	if state.count == 0 {
		delete(p.users, key)
	}

	p.mu.Unlock()
}
