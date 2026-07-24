// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// adminCommandTimeout bounds a single admin command end-to-end (dial through
// command completion). It guarantees a wedged target sshd cannot hang session
// teardown or stall the reconciliation sweep indefinitely.
const adminCommandTimeout = 30 * time.Second

// sshAdminExecutor implements provisioner.Executor by dialing a target as the
// sudoers-locked admin principal and running a single command. It reuses the
// gateway's CA cert-minting path (GetUpstreamConfig) so the admin session is
// authenticated exactly like a normal upstream session — a short-TTL user
// certificate whose only principal is the admin account.
//
// It holds a back-reference to the proxy (rather than copies of the dial and
// handshake factories) and reads proxy.netDialer / proxy.sshConnFactory at Run
// time, so tests that inject mocks after NewProxy — the established pattern in
// this package — reach provisioning too.
type sshAdminExecutor struct {
	proxy     *SSHProxy
	adminUser string
}

// Run dials the target as the admin principal, executes command in a single
// session, and returns its combined stdout+stderr. The whole operation is bounded
// by adminCommandTimeout (or an earlier caller deadline). A non-nil error means
// the dial/handshake failed, the command exited non-zero, or the deadline
// elapsed.
func (e *sshAdminExecutor) Run(ctx context.Context, target, command string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, adminCommandTimeout)
	defer cancel()

	clientConfig, err := e.proxy.config.GetUpstreamConfig(ctx, upstream{
		address:  target,
		username: e.adminUser,
	})
	if err != nil {
		return "", fmt.Errorf("admin upstream config: %w", err)
	}

	conn, err := e.proxy.netDialer.DialTimeout("tcp", target, upstreamConnTimeout)
	if err != nil {
		return "", fmt.Errorf("dial admin session to %q: %w", target, err)
	}

	sshConn, chans, reqs, err := e.proxy.sshConnFactory.NewClientConn(conn, target, clientConfig)
	if err != nil {
		_ = conn.Close()

		return "", fmt.Errorf("admin handshake to %q: %w", target, err)
	}

	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("open admin session: %w", err)
	}
	defer session.Close()

	// CombinedOutput does not observe ctx, so run it in a goroutine and race the
	// context: on deadline/cancel we close the session and client to unblock it.
	type result struct {
		out []byte
		err error
	}

	done := make(chan result, 1)

	go func() {
		out, runErr := session.CombinedOutput(command)
		done <- result{out: out, err: runErr}
	}()

	select {
	case <-ctx.Done():
		_ = session.Close()
		_ = client.Close()

		return "", fmt.Errorf("admin command to %q cancelled: %w", target, ctx.Err())
	case r := <-done:
		if r.err != nil {
			return string(r.out), fmt.Errorf("run admin command: %w", r.err)
		}

		return string(r.out), nil
	}
}
