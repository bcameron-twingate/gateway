// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/accesspolicy"
	gatewayconfig "gateway/internal/config"
	"gateway/internal/token"
)

// accessSSHConfig returns an ssh config with the opt-in access section enabled,
// mapping ben@corp on 10.0.0.* to the ubuntu/ben-admin personas.
func accessSSHConfig(strict bool) *gatewayconfig.SSHConfig {
	return &gatewayconfig.SSHConfig{
		Gateway: gatewayconfig.SSHGatewayConfig{Username: "test-user"},
		Access: &accesspolicy.AccessConfig{
			StrictUserMatch: strict,
			Policies: []accesspolicy.Policy{{
				Name: "personas",
				Match: accesspolicy.MatchConfig{
					Users:     []string{"ben@corp"},
					Resources: []string{"10.0.0.*"},
				},
				OsUsers:       []accesspolicy.OsUser{{Name: "ubuntu"}, {Name: "ben-admin", AllowSudo: true}},
				DefaultOsUser: "ubuntu",
			}},
		},
	}
}

func accessTestClaims() *token.GATClaims {
	return &token.GATClaims{
		User:     token.User{Username: "ben@corp", Groups: []string{"SRE"}},
		Resource: token.Resource{Address: "10.0.0.5"},
	}
}

func TestNewConfig_AccessEngine(t *testing.T) {
	disabled, err := NewConfig(nil, sshConfig, zap.NewNop())
	require.NoError(t, err)
	assert.Nil(t, disabled.accessEngine, "nil access section must leave the engine unset (stock behavior)")

	enabled, err := NewConfig(nil, accessSSHConfig(false), zap.NewNop())
	require.NoError(t, err)
	assert.NotNil(t, enabled.accessEngine, "access section must build an engine")
}

// runServeConnCapturingUpstream drives a full successful serveConn and returns
// the upstream ssh.ClientConfig handed to NewClientConn, whose User is the
// principal fed into the minted user certificate.
func runServeConnCapturingUpstream(t *testing.T, sshCfg *gatewayconfig.SSHConfig, requestedUser string) *ssh.ClientConfig {
	t.Helper()

	mockProxySSHFactory := &mockProxySSHConnFactory{}
	mockProxyDialer := &mockProxyNetDialer{}
	mockProxyConnPairFactory := &mockProxySSHConnPairFactory{}

	config, err := NewConfig(nil, sshCfg, zap.NewNop())
	require.NoError(t, err)

	downstreamConfig, err := config.GetDownstreamConfig(t.Context())
	require.NoError(t, err)

	sshProxy := NewProxy(*config)
	sshProxy.downstreamConfig = downstreamConfig
	sshProxy.sshConnFactory = mockProxySSHFactory
	sshProxy.netDialer = mockProxyDialer
	sshProxy.connPairFactory = mockProxyConnPairFactory

	testConn := newTestProxyConn(accessTestClaims())

	downstreamSSHConn := &mockSSHConn{user: requestedUser}
	downstreamSSHConn.On("SessionID").Return([]byte("test-session-id"))
	downstreamSSHConn.On("ClientVersion").Return([]byte("SSH-2.0-test"))

	downstreamChannels := make(chan ssh.NewChannel, 1)
	downstreamRequests := make(chan *ssh.Request, 1)
	mockProxySSHFactory.On("NewServerConn", testConn, downstreamConfig).Return(
		downstreamSSHConn,
		(<-chan ssh.NewChannel)(downstreamChannels),
		(<-chan *ssh.Request)(downstreamRequests),
		nil,
	)

	upstreamConn := &mockProxyNetConn{}
	mockProxyDialer.On("DialTimeout", "tcp", upstreamAddress, upstreamConnTimeout).Return(upstreamConn, nil)

	var capturedClientConfig *ssh.ClientConfig

	upstreamSSHConn := &mockSSHConn{}
	upstreamSSHConn.On("ServerVersion").Return([]byte("SSH-2.0-OpenSSH_9.6"))

	upstreamChannels := make(chan ssh.NewChannel, 1)
	upstreamRequests := make(chan *ssh.Request, 1)
	mockProxySSHFactory.On("NewClientConn", upstreamConn, upstreamAddress, mock.AnythingOfType("*ssh.ClientConfig")).Run(func(args mock.Arguments) {
		//revive:disable-next-line:unchecked-type-assertion
		capturedClientConfig = args.Get(2).(*ssh.ClientConfig)
	}).Return(
		upstreamSSHConn,
		(<-chan ssh.NewChannel)(upstreamChannels),
		(<-chan *ssh.Request)(upstreamRequests),
		nil,
	)

	mockProxyConnPair := &mockSSHConnPair{}
	mockProxyConnPairFactory.On("NewConnPair",
		mock.AnythingOfType("*zap.Logger"),
		mock.AnythingOfType("*sshhandler.sshContext"),
		downstreamSSHConn,
		(<-chan ssh.NewChannel)(downstreamChannels),
		(<-chan *ssh.Request)(downstreamRequests),
		upstreamSSHConn,
		(<-chan ssh.NewChannel)(upstreamChannels),
		(<-chan *ssh.Request)(upstreamRequests),
	).Return(mockProxyConnPair)

	mockProxyConnPair.On("serve").Return()
	mockProxyConnPair.On("ChannelsOpened").Return(0)

	err = sshProxy.serveConn(t.Context(), testConn)
	require.NoError(t, err)

	mockProxySSHFactory.AssertExpectations(t)
	mockProxyDialer.AssertExpectations(t)

	require.NotNil(t, capturedClientConfig)

	return capturedClientConfig
}

func TestSSHProxy_ServeConn_AccessDisabledUsesGatewayUsername(t *testing.T) {
	// With no access section the requested username is discarded and the stock
	// gateway username is used as the upstream principal, exactly as upstream.
	clientConfig := runServeConnCapturingUpstream(t, sshConfig, "ben-admin")
	assert.Equal(t, "test-user", clientConfig.User)
}

func TestSSHProxy_ServeConn_AccessResolvesRequestedPersona(t *testing.T) {
	clientConfig := runServeConnCapturingUpstream(t, accessSSHConfig(false), "ben-admin")
	assert.Equal(t, "ben-admin", clientConfig.User)
}

func TestSSHProxy_ServeConn_AccessFallsBackToDefaultOsUser(t *testing.T) {
	// A requested username with no matching persona falls back to defaultOsUser.
	clientConfig := runServeConnCapturingUpstream(t, accessSSHConfig(false), "unknown-login")
	assert.Equal(t, "ubuntu", clientConfig.User)
}

func TestSSHProxy_ServeConn_AccessStrictRejects(t *testing.T) {
	mockProxySSHFactory := &mockProxySSHConnFactory{}
	mockProxyDialer := &mockProxyNetDialer{}
	mockProxyConnPairFactory := &mockProxySSHConnPairFactory{}

	config, err := NewConfig(nil, accessSSHConfig(true), zap.NewNop())
	require.NoError(t, err)

	downstreamConfig, err := config.GetDownstreamConfig(t.Context())
	require.NoError(t, err)

	sshProxy := NewProxy(*config)
	sshProxy.downstreamConfig = downstreamConfig
	sshProxy.sshConnFactory = mockProxySSHFactory
	sshProxy.netDialer = mockProxyDialer
	sshProxy.connPairFactory = mockProxyConnPairFactory

	testConn := newTestProxyConn(accessTestClaims())

	downstreamSSHConn := &mockSSHConn{user: "unknown-login"}
	downstreamSSHConn.On("SessionID").Return([]byte("test-session-id"))
	downstreamSSHConn.On("ClientVersion").Return([]byte("SSH-2.0-test"))

	downstreamChannels := make(chan ssh.NewChannel)
	downstreamRequests := make(chan *ssh.Request)
	mockProxySSHFactory.On("NewServerConn", testConn, downstreamConfig).Return(
		downstreamSSHConn,
		(<-chan ssh.NewChannel)(downstreamChannels),
		(<-chan *ssh.Request)(downstreamRequests),
		nil,
	)

	// Rejecting the connection closes it, which closes the channel stream.
	downstreamSSHConn.On("Close").Run(func(_ mock.Arguments) {
		close(downstreamChannels)
	}).Return(nil)

	errCh := make(chan error, 1)

	go func() {
		errCh <- sshProxy.serveConn(t.Context(), testConn)
	}()

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, errAccessRejected)
	case <-time.After(time.Second):
		t.Fatal("serveConn did not return after strict rejection")
	}

	mockProxySSHFactory.AssertExpectations(t)
	downstreamSSHConn.AssertExpectations(t)
	// Strict rejection must happen before any upstream dial.
	mockProxyDialer.AssertNotCalled(t, "DialTimeout")
	mockProxyConnPairFactory.AssertNotCalled(t, "NewConnPair")
	assert.Empty(t, sshProxy.connsMap)
}
