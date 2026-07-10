// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"context"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// sshAdminExecutor implements provisioner.Executor by dialing a target as the
// sudoers-locked admin principal and running a single command. It reuses the
// gateway's CA cert-minting path (GetUpstreamConfig) so the admin session is
// authenticated exactly like a normal upstream session — a short-TTL user
// certificate whose only principal is the admin account — and the same
// injectable dial/handshake factories the proxy uses, so provisioning is
// testable without a live target.
type sshAdminExecutor struct {
	config    *Config
	dialer    netDialerFactory
	factory   sshConnFactory
	adminUser string
}

// Run dials the target as the admin principal, executes command in a single
// session, and returns its combined stdout+stderr. A non-nil error means the
// dial/handshake failed or the command exited non-zero.
func (e *sshAdminExecutor) Run(ctx context.Context, target, command string) (string, error) {
	clientConfig, err := e.config.GetUpstreamConfig(ctx, upstream{
		address:  target,
		username: e.adminUser,
	})
	if err != nil {
		return "", fmt.Errorf("admin upstream config: %w", err)
	}

	conn, err := e.dialer.DialTimeout("tcp", target, upstreamConnTimeout)
	if err != nil {
		return "", fmt.Errorf("dial admin session to %q: %w", target, err)
	}

	sshConn, chans, reqs, err := e.factory.NewClientConn(conn, target, clientConfig)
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

	out, err := session.CombinedOutput(command)
	if err != nil {
		return string(out), fmt.Errorf("run admin command: %w", err)
	}

	return string(out), nil
}
