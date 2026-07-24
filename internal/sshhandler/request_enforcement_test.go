// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/accesspolicy"
)

// newEnforcingHandler builds a source (downstream→upstream) request handler with
// the given resolved command rules, mirroring how channel_pair.serve wires Seam B.
func newEnforcingHandler(rules *accesspolicy.CommandRules, target, client ssh.Channel, src <-chan Request) *SSHRequestHandler {
	return &SSHRequestHandler{
		logger: zap.NewNop(),
		sshChannelCtx: &sshChannelContext{
			sshContext:  &sshContext{id: "conn-1", username: "ubuntu", policyName: "personas"},
			channelID:   "chan-1",
			channelType: "session",
			sourceLabel: labelDownstream,
			targetLabel: labelUpstream,
		},
		flushTrigger:      make(chan SSHRequestHandlerFlushTrigger),
		sourceRequestChan: src,
		targetChannel:     target,
		onPtyRequest:      func(_ ptyReq) {},
		commandRules:      rules,
		clientChannel:     client,
	}
}

// runOneRequest drives a single request through an enforcing handler and blocks
// until processing finishes.
func runOneRequest(handler *SSHRequestHandler, src chan Request, req Request) {
	signals := handler.handleRequests()

	src <- req

	close(src)

	<-signals.finished
}

func sudoDeniedRules(t *testing.T) *accesspolicy.CommandRules {
	t.Helper()

	engine := accesspolicy.NewEngine(&accesspolicy.AccessConfig{Policies: []accesspolicy.Policy{{
		Name:          "personas",
		OsUsers:       []accesspolicy.OsUser{{Name: "ubuntu", AllowSudo: false}},
		DefaultOsUser: "ubuntu",
	}}})

	rules := engine.Resolve(accesspolicy.Request{SSOUser: "x", RequestedUser: "ubuntu"}).CommandRules()
	require.NotNil(t, rules)

	return rules
}

func TestEnforce_ExecDeniedByPattern(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	handler := newEnforcingHandler(sudoDeniedRules(t), target, client, src)

	req := &mockSSHRequest{Type: requestTypeExec, WantReply: true, Payload: createExecRequestPayload("sudo reboot")}
	req.On("Reply", false, []byte(nil)).Return(nil)

	runOneRequest(handler, src, req)

	assert.Empty(t, target.GetSendRequests(), "a denied exec must not be forwarded upstream")
	req.AssertExpectations(t)
	assert.Contains(t, string(client.GetWrittenData()), "denied by access policy",
		"the client receives a policy-denial message")
}

func TestEnforce_ExecDisabledGate(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	handler := newEnforcingHandler(&accesspolicy.CommandRules{AllowExec: false}, target, client, src)

	req := &mockSSHRequest{Type: requestTypeExec, WantReply: true, Payload: createExecRequestPayload("ls")}
	req.On("Reply", false, []byte(nil)).Return(nil)

	runOneRequest(handler, src, req)

	assert.Empty(t, target.GetSendRequests(), "allowExec:false blocks all exec requests")
	req.AssertExpectations(t)
}

func TestEnforce_ExecAllowedIsForwarded(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	rules := &accesspolicy.CommandRules{AllowExec: true, AllowShell: true, AllowSftp: true}
	handler := newEnforcingHandler(rules, target, client, src)

	target.On("SendRequest", requestTypeExec, true, mock.AnythingOfType("[]uint8")).Return(true, nil)

	req := &mockSSHRequest{Type: requestTypeExec, WantReply: true, Payload: createExecRequestPayload("ls -la")}
	req.On("Reply", true, []byte(nil)).Return(nil)

	runOneRequest(handler, src, req)

	sent := target.GetSendRequests()
	require.Len(t, sent, 1, "an allowed exec is forwarded verbatim")

	var forwarded execReq
	require.NoError(t, ssh.Unmarshal(sent[0].Payload, &forwarded))
	assert.Equal(t, "ls -la", forwarded.Command)
	assert.Empty(t, client.GetWrittenData(), "an allowed request produces no denial message")
}

func TestEnforce_ShellDenied(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	rules := &accesspolicy.CommandRules{AllowShell: false, AllowExec: true, AllowSftp: true}
	handler := newEnforcingHandler(rules, target, client, src)

	req := &mockSSHRequest{Type: requestTypeShell, WantReply: true, Payload: nil}
	req.On("Reply", false, []byte(nil)).Return(nil)

	runOneRequest(handler, src, req)

	assert.Empty(t, target.GetSendRequests(), "a denied shell must not be forwarded")
	req.AssertExpectations(t)
}

func TestEnforce_SftpSubsystemDenied(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	rules := &accesspolicy.CommandRules{AllowSftp: false, AllowShell: true, AllowExec: true}
	handler := newEnforcingHandler(rules, target, client, src)

	// Subsystem requests set want_reply false in practice; deny still stops it.
	req := &mockSSHRequest{Type: requestTypeSubsystem, WantReply: false, Payload: createSubsystemRequestPayload("sftp")}

	runOneRequest(handler, src, req)

	assert.Empty(t, target.GetSendRequests(), "a denied sftp subsystem must not be forwarded")
	assert.Contains(t, string(client.GetWrittenData()), "denied by access policy")
}

func TestEnforce_NonSftpSubsystemAllowed(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	rules := &accesspolicy.CommandRules{AllowSftp: false, AllowShell: true, AllowExec: true}
	handler := newEnforcingHandler(rules, target, client, src)

	target.On("SendRequest", requestTypeSubsystem, false, mock.AnythingOfType("[]uint8")).Return(true, nil)

	req := &mockSSHRequest{Type: requestTypeSubsystem, WantReply: false, Payload: createSubsystemRequestPayload("netconf")}

	runOneRequest(handler, src, req)

	assert.Len(t, target.GetSendRequests(), 1, "only sftp is gated; other subsystems pass")
}

func TestEnforce_ForceCommandRewritesExec(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	rules := &accesspolicy.CommandRules{AllowExec: true, ForceCommand: "/usr/bin/report"}
	handler := newEnforcingHandler(rules, target, client, src)

	target.On("SendRequest", requestTypeExec, true, mock.AnythingOfType("[]uint8")).Return(true, nil)

	req := &mockSSHRequest{Type: requestTypeExec, WantReply: true, Payload: createExecRequestPayload("rm -rf /")}
	req.On("Reply", true, []byte(nil)).Return(nil)

	runOneRequest(handler, src, req)

	sent := target.GetSendRequests()
	require.Len(t, sent, 1)

	var forwarded execReq
	require.NoError(t, ssh.Unmarshal(sent[0].Payload, &forwarded))
	assert.Equal(t, "/usr/bin/report", forwarded.Command,
		"forceCommand replaces the client's command with the forced one")
}

func TestEnforce_ForceCommandRewritesShellToExec(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	rules := &accesspolicy.CommandRules{ForceCommand: "/usr/bin/menu"}
	handler := newEnforcingHandler(rules, target, client, src)

	// A shell request is forwarded as an exec of the forced command.
	target.On("SendRequest", requestTypeExec, true, mock.AnythingOfType("[]uint8")).Return(true, nil)

	req := &mockSSHRequest{Type: requestTypeShell, WantReply: true, Payload: nil}
	req.On("Reply", true, []byte(nil)).Return(nil)

	signals := handler.handleRequests()

	src <- req

	// A forced shell still signals session start (for recording).
	command := <-signals.started

	close(src)

	<-signals.finished

	assert.Equal(t, requestTypeShell, command)

	sent := target.GetSendRequests()
	require.Len(t, sent, 1)
	assert.Equal(t, requestTypeExec, sent[0].Type, "a forced shell is rewritten to an exec upstream")

	var forwarded execReq
	require.NoError(t, ssh.Unmarshal(sent[0].Payload, &forwarded))
	assert.Equal(t, "/usr/bin/menu", forwarded.Command)
}

func TestEnforce_DisabledForwardsVerbatim(t *testing.T) {
	target := NewMockChannel()
	client := NewMockChannel()
	src := make(chan Request, 1)

	// Nil commandRules => stock behavior: the source handler forwards everything.
	handler := newEnforcingHandler(nil, target, client, src)

	target.On("SendRequest", requestTypeExec, true, mock.AnythingOfType("[]uint8")).Return(true, nil)

	req := &mockSSHRequest{Type: requestTypeExec, WantReply: true, Payload: createExecRequestPayload("sudo anything")}
	req.On("Reply", true, []byte(nil)).Return(nil)

	runOneRequest(handler, src, req)

	require.Len(t, target.GetSendRequests(), 1, "with no rules, even sudo is forwarded unchanged")
	assert.NotContains(t, string(client.GetWrittenData()), "denied")
}
