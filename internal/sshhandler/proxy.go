// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/accesspolicy"
	"gateway/internal/connect"
	"gateway/internal/provisioner"
)

// Factory for creating SSH Client and Server Connections (downstream and upstream).
type sshConnFactory interface {
	NewServerConn(c net.Conn, config *ssh.ServerConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error)
	NewClientConn(c net.Conn, addr string, config *ssh.ClientConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error)
}

// NetDialer creates network connections.
type netDialerFactory interface {
	DialTimeout(network, address string, timeout time.Duration) (net.Conn, error)
}

// DefaultSSHConnFactory implements SSHConnFactory using the standard ssh package.
type defaultSSHConnFactory struct{}

//revive:disable-next-line:function-result-limit
//nolint:ireturn
func (f *defaultSSHConnFactory) NewServerConn(c net.Conn, config *ssh.ServerConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	return ssh.NewServerConn(c, config)
}

//revive:disable-next-line:function-result-limit
//nolint:ireturn
func (f *defaultSSHConnFactory) NewClientConn(c net.Conn, addr string, config *ssh.ClientConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	return ssh.NewClientConn(c, addr, config)
}

// DefaultNetDialer implements NetDialer using the standard net package.
type defaultNetDialer struct{}

func (d *defaultNetDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, address, timeout)
}

// ConnPairFactory creates an SSH connection pair (downstream and upstream).
type connPairFactory interface {
	NewConnPair(logger *zap.Logger, sshCtx *sshContext,
		downstreamConn ssh.Conn, downstreamChannels <-chan ssh.NewChannel, downstreamRequests <-chan *ssh.Request,
		upstreamConn ssh.Conn, upstreamChannels <-chan ssh.NewChannel, upstreamRequests <-chan *ssh.Request) ConnPair
}

// DefaultConnPairFactory implements connPairFactory using SSHConnPair.
type defaultConnPairFactory struct{}

//nolint:ireturn
func (f *defaultConnPairFactory) NewConnPair(logger *zap.Logger, sshCtx *sshContext,
	downstreamConn ssh.Conn, downstreamChannels <-chan ssh.NewChannel, downstreamRequests <-chan *ssh.Request,
	upstreamConn ssh.Conn, upstreamChannels <-chan ssh.NewChannel, upstreamRequests <-chan *ssh.Request,
) ConnPair {
	return NewSSHConnPair(logger, sshCtx, downstreamConn, downstreamChannels, downstreamRequests, upstreamConn, upstreamChannels, upstreamRequests)
}

var (
	errShuttingDown   = errors.New("shutting down")
	errAccessRejected = errors.New("access rejected by policy")
)

// Timeout for connecting to the upstream SSH server.
const upstreamConnTimeout = 10 * time.Second

type SSHProxy struct {
	mu sync.Mutex

	// Map of all active SSH connections
	connsMap map[ConnPair]struct{}

	// Wait group for active SSH connections
	wg sync.WaitGroup

	// Configuration for the proxy
	config           Config
	downstreamConfig *ssh.ServerConfig

	// Whether the proxy is shutting down
	shuttingDown bool

	// Dependencies for creating connections (injectable for testing)
	sshConnFactory  sshConnFactory
	netDialer       netDialerFactory
	connPairFactory connPairFactory

	// provisioner performs JIT host-user provisioning. It is nil unless the
	// opt-in access-policy section is configured; even then it acts only for
	// connections whose matched policy defines a provisioning block.
	provisioner *provisioner.Provisioner
}

func NewProxy(config Config) *SSHProxy {
	proxy := &SSHProxy{
		connsMap:        map[ConnPair]struct{}{},
		config:          config,
		sshConnFactory:  &defaultSSHConnFactory{},
		netDialer:       &defaultNetDialer{},
		connPairFactory: &defaultConnPairFactory{},
	}

	// Build the provisioner only when the access-policy engine is present. Its
	// executor reuses the proxy's dial/handshake factories and the config's
	// cert-minting path to reach targets as the sudoers-locked admin principal.
	if config.accessEngine != nil {
		executor := &sshAdminExecutor{
			proxy:     proxy,
			adminUser: config.provDefaults.AdminUser,
		}
		proxy.provisioner = provisioner.New(executor, provisioner.Options{
			MarkerGroup: config.provDefaults.MarkerGroup,
			Shell:       config.provDefaults.Shell,
			UIDMin:      config.provDefaults.UIDMin,
			UIDMax:      config.provDefaults.UIDMax,
			Logger:      config.logger,
		})
	}

	return proxy
}

func (p *SSHProxy) Start(ctx context.Context, listener net.Listener) error {
	if err := p.config.caConfig.Start(ctx); err != nil {
		return err
	}

	downstreamConfig, err := p.config.GetDownstreamConfig(ctx)
	if err != nil {
		return err
	}

	p.downstreamConfig = downstreamConfig

	// Start the drop-mode reconciliation sweep only when at least one policy uses
	// drop mode: keep-only (and stock) deployments never spool an orphan, so there
	// is nothing to reconcile and no idle sweep goroutine is started. It is also a
	// no-op when the sweep interval is disabled.
	if p.provisioner != nil && p.config.provHasDrop {
		go p.provisioner.Run(ctx, p.config.provDefaults.SweepInterval)
	}

	// Start handling incoming SSH connections
	for {
		// Block until a connection is accepted
		conn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.config.logger.Error("Failed to accept incoming connection", zap.Error(err))
			}

			break
		}

		// No longer serving
		if conn == nil {
			break
		}

		// Serve SSH connection in a separate goroutine
		go func() {
			err := p.serveConn(ctx, conn.(connect.Conn))
			// A policy rejection is an expected authz outcome, already recorded at
			// Warn plus a structured authz_decision event inside serveConn; do not
			// re-log it here as a proxy failure.
			if err != nil && !errors.Is(err, errAccessRejected) {
				p.config.logger.Error("Failed to serve SSH connection", zap.Error(err))
			}
		}()
	}

	return nil
}

func (p *SSHProxy) Shutdown(_ctx context.Context) {
	// Try to close all the connections to cleanup
	p.mu.Lock()

	p.shuttingDown = true
	for conn := range p.connsMap {
		conn.close()
	}

	p.mu.Unlock()

	// Wait for all the goroutines handling the SSH connections to finish
	p.wg.Wait()
}

// provisionHostUser performs JIT host-user provisioning for a matched decision.
// It returns the OS username to connect as and a release function to call at
// session end. When provisioning is not configured or the matched policy omits
// the provisioning block, it returns a nil release func and no error, leaving
// the caller to connect as the resolved persona (stock Sessions 2–3 behavior).
func (p *SSHProxy) provisionHostUser(ctx context.Context, decision accesspolicy.Decision, ssoUser, target string) (string, func(context.Context), error) {
	if p.provisioner == nil || decision.Provisioning() == nil {
		return "", nil, nil
	}

	prov := decision.Provisioning()

	return p.provisioner.Provision(ctx, provisioner.Grant{
		SSOUser: ssoUser,
		Target:  target,
		Mode:    prov.ModeOrDefault(),
		Groups:  prov.Groups,
	})
}

func (p *SSHProxy) serveConn(ctx context.Context, conn connect.Conn) error {
	p.mu.Lock()

	if p.shuttingDown {
		p.mu.Unlock()
		// reject the connection and return error
		_ = conn.Close()

		return errShuttingDown
	}

	p.mu.Unlock()

	// Setup audit logger for this connection
	logger := p.config.logger.Named("audit").With(
		zap.Object("user", conn.GATClaims().User),
		zap.String("conn_id", conn.GetID()),
	)

	upstream := upstream{
		address:  conn.GetAddress(),
		username: p.config.gatewayUsername,
	}

	// Give the proxyconn.ProxyConn TCP connection to the SSH server to start the SSH handshake
	downstreamSSHConn, downstreamSSHChannelsChan, downstreamSSHRequestsChan, err := p.sshConnFactory.NewServerConn(conn, p.downstreamConfig)
	if err != nil {
		logger.Error("Handshake failed", zap.Error(err))

		_ = conn.Close()

		return err
	}

	sshCtx := &sshContext{
		id:            hex.EncodeToString(downstreamSSHConn.SessionID()),
		username:      upstream.username,
		clientVersion: string(downstreamSSHConn.ClientVersion()),
	}

	// Seam A: resolve the client's requested OS user against the access policy
	// and feed the result into the cert-minting path below. A nil engine means
	// the ssh.access section was omitted, so behavior is stock upstream.
	if p.config.accessEngine != nil {
		claims := conn.GATClaims()
		decision := p.config.accessEngine.Resolve(accesspolicy.Request{
			SSOUser:       claims.User.Username,
			Groups:        claims.User.Groups,
			Resource:      claims.Resource.Address,
			RequestedUser: downstreamSSHConn.User(),
		})

		logger.Info("SSH access decision", zap.Object("authz", decision))

		if decision.Rejected() {
			logger.Warn("SSH connection rejected by access policy", zap.Any("ssh", sshCtx.baseFields()))

			rejectDownstreamSSH(downstreamSSHConn, downstreamSSHChannelsChan, logger, sshCtx)

			return fmt.Errorf("%w: user %q on %q", errAccessRejected, downstreamSSHConn.User(), upstream.address)
		}

		if decision.Matched() {
			upstream.username = decision.ResolvedUser
			sshCtx.username = decision.ResolvedUser
			// Carry the resolved command-control ruleset to the channel-request
			// enforcement seam (Seam B). Nil for no-match, so stock connections
			// forward requests unchanged.
			sshCtx.commandRules = decision.CommandRules()
			sshCtx.policyName = decision.PolicyName
			sshCtx.ssoUser = claims.User.Username
			// Carry the interactive-interception config to the input tap (Seam B,
			// T2/T3). Nil when the policy omits the interactive block, so the input
			// stream is left untapped.
			sshCtx.interactive = decision.Interactive()

			// Seam A2: JIT host-user provisioning. When the matched policy opts in,
			// ensure an identity-derived OS user exists on the target and connect as
			// it, so the session is attributed to the real identity. A nil
			// provisioner or provisioning block leaves the resolved persona in place.
			provisionedUser, release, provErr := p.provisionHostUser(ctx, decision, claims.User.Username, upstream.address)
			if provErr != nil {
				logger.Error("SSH host-user provisioning failed", zap.Error(provErr))

				closeDownstreamSSH(downstreamSSHConn, downstreamSSHChannelsChan, logger, sshCtx)

				return provErr
			}

			if release != nil {
				// Release at session end (or on any later failure). Use a detached
				// context so drop-mode cleanup still runs during shutdown.
				defer release(context.WithoutCancel(ctx))

				upstream.username = provisionedUser
				sshCtx.username = provisionedUser
			}
		}
	}

	upstreamConfig, err := p.config.GetUpstreamConfig(ctx, upstream)
	if err != nil {
		closeDownstreamSSH(downstreamSSHConn, downstreamSSHChannelsChan, logger, sshCtx)

		return err
	}

	// Start connection to upstream SSH server
	upstreamConn, err := p.netDialer.DialTimeout("tcp", upstream.address, upstreamConnTimeout)
	if err != nil {
		logger.Error("Failed to connect to upstream SSH server", zap.Error(err))

		closeDownstreamSSH(downstreamSSHConn, downstreamSSHChannelsChan, logger, sshCtx)

		return err
	}

	// Open the SSH connection to the upstream server
	upstreamSSHConn, upstreamSSHChannelsChan, upstreamSSHRequestsChan, err := p.sshConnFactory.NewClientConn(upstreamConn, upstream.address, upstreamConfig)
	if err != nil {
		logger.Error("Failed to connect to upstream SSH server", zap.Error(err))

		closeDownstreamSSH(downstreamSSHConn, downstreamSSHChannelsChan, logger, sshCtx)

		_ = upstreamConn.Close()

		return err
	}

	sshCtx.serverVersion = string(upstreamSSHConn.ServerVersion())

	logger.Info("SSH connection established", zap.Any("ssh", sshCtx.baseFields()))

	sshConnPair := p.connPairFactory.NewConnPair(logger, sshCtx,
		downstreamSSHConn, downstreamSSHChannelsChan, downstreamSSHRequestsChan,
		upstreamSSHConn, upstreamSSHChannelsChan, upstreamSSHRequestsChan)

	// Serve the SSH connection pair
	p.wg.Add(1)

	// Add the open SSH connection pair to the map
	p.mu.Lock()
	p.connsMap[sshConnPair] = struct{}{}
	p.mu.Unlock()

	sshConnPair.serve()

	logger.Info("SSH connection closed", zap.Any("ssh", sshCtx.withConnectionClose(sshConnPair.ChannelsOpened())))

	// Remove the closed SSH connection pair from the map
	p.mu.Lock()
	delete(p.connsMap, sshConnPair)
	p.mu.Unlock()

	p.wg.Done()

	return nil
}

// closeDownstreamSSH closes the connection and rejects any queued channels.
func closeDownstreamSSH(conn ssh.Conn, channels <-chan ssh.NewChannel, logger *zap.Logger, sshCtx *sshContext) {
	_ = conn.Close()

	for newChannel := range channels {
		chCtx := newSSHChannelContext(sshCtx, newChannel.ChannelType(), labelDownstream, labelUpstream)
		chLogger := logger.With(zap.Any("ssh", chCtx.baseFields()))
		chLogger.Debug("Rejecting channel")

		if err := newChannel.Reject(ssh.ConnectionFailed, "upstream connection failed"); err != nil {
			chLogger.Error("Failed to reject channel", zap.Error(err))
		}
	}
}

// rejectDownstreamSSH closes the connection and rejects any queued channels with
// an access-policy reason. It mirrors closeDownstreamSSH but surfaces a
// policy-specific message to the client rather than an upstream-failure one.
func rejectDownstreamSSH(conn ssh.Conn, channels <-chan ssh.NewChannel, logger *zap.Logger, sshCtx *sshContext) {
	_ = conn.Close()

	for newChannel := range channels {
		chCtx := newSSHChannelContext(sshCtx, newChannel.ChannelType(), labelDownstream, labelUpstream)
		chLogger := logger.With(zap.Any("ssh", chCtx.baseFields()))
		chLogger.Debug("Rejecting channel")

		if err := newChannel.Reject(ssh.Prohibited, "access denied by gateway policy"); err != nil {
			chLogger.Error("Failed to reject channel", zap.Error(err))
		}
	}
}
