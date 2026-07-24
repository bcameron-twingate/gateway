// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"fmt"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/accesspolicy"
)

const (
	requestTypePty          = "pty-req"
	requestTypeShell        = "shell"
	requestTypeExec         = "exec"
	requestTypeSubsystem    = "subsystem"
	requestTypeWindowChange = "window-change"
)

// Request interface abstracts ssh.Request.
type Request interface {
	GetType() string
	GetWantReply() bool
	GetPayload() []byte
	Reply(ok bool, message []byte) error
}

// sshRequest wraps ssh.Request to implement Request interface.
type sshRequest struct {
	*ssh.Request
}

func (w *sshRequest) GetType() string {
	return w.Type
}

func (w *sshRequest) GetWantReply() bool {
	return w.WantReply
}

func (w *sshRequest) GetPayload() []byte {
	return w.Payload
}

func (w *sshRequest) Reply(ok bool, message []byte) error {
	return w.Request.Reply(ok, message)
}

// wrapSSHRequestChannel wraps a channel of *ssh.Request into a channel of Request.
func wrapSSHRequestChannel(sshChan <-chan *ssh.Request) <-chan Request {
	wrappedChan := make(chan Request)

	go func() {
		defer close(wrappedChan)

		for req := range sshChan {
			wrappedChan <- &sshRequest{Request: req}
		}
	}()

	return wrappedChan
}

type SSHSessionSignals struct {
	started  chan string // The command that started the session
	finished chan struct{}
}

type SSHRequestHandlerFlushTrigger struct {
	cb func()
}

// SSH pty request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.2
type ptyReq struct {
	Term         string
	WidthColumns uint32
	HeightRows   uint32
	WidthPixels  uint32
	HeightPixels uint32
	Modelist     string
}

// SSH exec request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.5
type execReq struct {
	Command string
}

// SSH subsystem request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.5
type subsystemReq struct {
	Name string
}

// SSH window-change request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.7
type windowChangeReq struct {
	WidthColumns uint32
	HeightRows   uint32
	WidthPixels  uint32
	HeightPixels uint32
}

// RequestHandler defines the interface for handling SSH channel requests.
type RequestHandler interface {
	// handleRequests processes SSH channel requests and returns session signals
	handleRequests() SSHSessionSignals
}

// parseRequestPayload unmarshals request payload and logs error if parsing fails.
func (h *SSHRequestHandler) parseRequestPayload(req Request, target any) {
	if err := ssh.Unmarshal(req.GetPayload(), target); err != nil {
		h.logger.Error("Failed to parse "+req.GetType()+" request",
			zap.Any("ssh", h.sshChannelCtx.withRequest(req.GetType(), nil)),
			zap.Error(err))
	}
}

// handleRequest processes and forwards a single SSH request, returning session info if applicable.
func (h *SSHRequestHandler) handleRequest(req Request, sessionSignals SSHSessionSignals) {
	h.logger.Debug("Channel request", zap.Any("ssh", h.sshChannelCtx.withRequest(req.GetType(), nil)))

	// Sessions are started when a shell, exec, or subsystem request is received
	// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.5
	sessionStarted := false
	command := ""

	shouldLog := false
	extra := map[string]any{}

	// forcedCommand, when set by policy, is forwarded upstream as an exec in
	// place of the client's shell or exec request (forceCommand pinning).
	forcedCommand := ""

	switch req.GetType() {
	case requestTypePty:
		var ptyReq ptyReq
		h.parseRequestPayload(req, &ptyReq)

		h.onPtyRequest(ptyReq)

		shouldLog = true
	case requestTypeShell:
		sessionStarted = true
		command = req.GetType()

		shouldLog = true

		check, denied := h.enforce(req, requestTypeShell, "", h.checkShell)
		if denied {
			return
		}

		forcedCommand = check.ForcedCommand
	case requestTypeExec:
		sessionStarted = true

		var execReq execReq
		h.parseRequestPayload(req, &execReq)

		command = req.GetType() + " " + execReq.Command

		shouldLog = true
		extra["command"] = execReq.Command

		check, denied := h.enforce(req, requestTypeExec, execReq.Command, func() accesspolicy.CommandCheck {
			return h.commandRules.CheckExec(execReq.Command)
		})
		if denied {
			return
		}

		forcedCommand = check.ForcedCommand
	case requestTypeSubsystem:
		sessionStarted = true

		var subsystemReq subsystemReq
		h.parseRequestPayload(req, &subsystemReq)

		command = req.GetType() + " " + subsystemReq.Name

		shouldLog = true
		extra["name"] = subsystemReq.Name

		if _, denied := h.enforce(req, requestTypeSubsystem, subsystemReq.Name, func() accesspolicy.CommandCheck {
			return h.commandRules.CheckSubsystem(subsystemReq.Name)
		}); denied {
			return
		}
	case requestTypeWindowChange:
		var windowChangeReq windowChangeReq
		h.parseRequestPayload(req, &windowChangeReq)

		h.onWindowChange(windowChangeReq)
	default:
		// No special handling
	}

	if shouldLog {
		h.logger.Info("SSH channel request",
			zap.Any("ssh", h.sshChannelCtx.withRequest(req.GetType(), extra)))
	}

	if err := h.forward(req, forcedCommand); err != nil {
		h.logger.Error("Failed to forward request",
			zap.Any("ssh", h.sshChannelCtx.withRequest(req.GetType(), nil)),
			zap.Error(err))

		return
	}

	// Close the session started channel to signal that the session has started
	if sessionStarted {
		sessionSignals.started <- command

		close(sessionSignals.started)
	}
}

// enforce applies the access-policy command controls to a session-start request.
// It is a no-op (returns an allowed check) when enforcement is disabled. It emits
// the L14 authz_command event for every decision, and on denial writes a
// client-facing message and replies failure without forwarding. The bool return
// reports whether the request was denied and the caller must stop.
func (h *SSHRequestHandler) enforce(req Request, reqType, command string, check func() accesspolicy.CommandCheck) (accesspolicy.CommandCheck, bool) {
	if h.commandRules == nil {
		return accesspolicy.CommandCheck{Outcome: accesspolicy.CommandAllowed}, false
	}

	result := check()
	h.emitCommandEvent(reqType, command, result)

	if result.Allowed() {
		return result, false
	}

	h.denyRequest(req, reqType)

	return result, true
}

// checkShell adapts CommandRules.CheckShell to the enforce callback signature.
func (h *SSHRequestHandler) checkShell() accesspolicy.CommandCheck {
	return h.commandRules.CheckShell()
}

// emitCommandEvent logs the L14 authz_command event: Info when authorized or
// forced, Warn when denied. conn_id and the GAT user are already attached to the
// logger; the event carries the resolved shell_user, policy, and decision.
func (h *SSHRequestHandler) emitCommandEvent(reqType, command string, check accesspolicy.CommandCheck) {
	event := accesspolicy.CommandEvent{
		ShellUser:   h.sshChannelCtx.username,
		PolicyName:  h.sshChannelCtx.policyName,
		RequestType: reqType,
		Command:     command,
		Check:       check,
	}

	if check.Allowed() {
		h.logger.Info("SSH command authorized by access policy", zap.Object("authz", event))

		return
	}

	h.logger.Warn("SSH command denied by access policy", zap.Object("authz", event))
}

// denyRequest rejects a request denied by policy: it writes a human-readable
// message to the client's stderr (best-effort) and replies failure. The client
// then tears down the session; not forwarding is what actually prevents the
// command from reaching the upstream.
func (h *SSHRequestHandler) denyRequest(req Request, reqType string) {
	if h.clientChannel != nil {
		msg := fmt.Sprintf("\r\nTwingate gateway: %s request denied by access policy.\r\n", reqType)
		if _, err := h.clientChannel.Stderr().Write([]byte(msg)); err != nil {
			h.logger.Debug("Failed to write policy denial message", zap.Error(err))
		}
	}

	if req.GetWantReply() {
		if err := req.Reply(false, nil); err != nil {
			h.logger.Error("Failed to reply to denied request", zap.Error(err))
		}
	}
}

// forward sends the request upstream. When forcedCommand is set, the request is
// rewritten to an exec of that command (forceCommand pinning); otherwise it is
// forwarded verbatim.
func (h *SSHRequestHandler) forward(req Request, forcedCommand string) error {
	if forcedCommand == "" {
		return forwardRequest(h.targetChannel, req)
	}

	payload := ssh.Marshal(execReq{Command: forcedCommand})

	reply, err := h.targetChannel.SendRequest(requestTypeExec, req.GetWantReply(), payload)
	if err != nil {
		if req.GetWantReply() {
			_ = req.Reply(false, nil)
		}

		return err
	}

	if req.GetWantReply() {
		return req.Reply(reply, nil)
	}

	return nil
}

type SSHRequestHandler struct {
	logger *zap.Logger

	// SSH channel-level audit context for structured logging
	sshChannelCtx *sshChannelContext

	// Trigger used to flush any pending requests
	flushTrigger <-chan SSHRequestHandlerFlushTrigger

	// Go Channel to process incoming SSH channel requests from
	sourceRequestChan <-chan Request

	// Target SSH channel to forward SSH channel requests to
	targetChannel ssh.Channel

	// Callback for when a pty request is received providing the width and height of the terminal
	onPtyRequest func(req ptyReq)

	// Callback for when a window-change request is received
	onWindowChange func(req windowChangeReq)

	// commandRules is the resolved access-policy command controls (Seam B). It is
	// set only on the downstream→upstream (source) handler and only when the
	// opt-in ssh.access section matched the connection; nil means requests are
	// forwarded exactly as upstream.
	commandRules *accesspolicy.CommandRules

	// clientChannel is the downstream (client) channel, used to write a
	// human-readable message when a request is denied by policy. It is set only
	// on the source handler.
	clientChannel ssh.Channel
}

// Processes SSH channel requests from the source go channel and forwards them to the target SSH channel
// on a separate goroutine.
func (h *SSHRequestHandler) handleRequests() SSHSessionSignals {
	sessionSignals := SSHSessionSignals{
		started:  make(chan string, 1),
		finished: make(chan struct{}),
	}

	go func() {
		defer close(sessionSignals.finished)

		for {
			select {
			case req, ok := <-h.sourceRequestChan:
				if !ok {
					// Request channel closed, we are finished
					return
				}
				// Forward the request
				h.handleRequest(req, sessionSignals)

			case trigger, ok := <-h.flushTrigger:
				if !ok {
					h.logger.Error("Flush trigger channel closed prematurely",
						zap.Any("ssh", h.sshChannelCtx.baseFields()))

					return
				}

				// Drain any immediately available requests
				draining := true
				for draining {
					select {
					case req, ok := <-h.sourceRequestChan:
						if !ok {
							// Request channel closed, we are finished
							draining = false
						} else {
							// Forward the request
							h.handleRequest(req, sessionSignals)
						}
					// Make select non-blocking, will enter here when there are no more requests to drain
					default:
						draining = false
					}
				}
				// Call the callback to signal that we have drained any pending requests
				trigger.cb()
			}
		}
	}()

	return sessionSignals
}

func forwardRequest(channel ssh.Channel, request Request) error {
	// Forward the request to the target channel
	reply, requestErr := channel.SendRequest(request.GetType(), request.GetWantReply(), request.GetPayload())
	if requestErr != nil {
		// Reply with failure
		if request.GetWantReply() {
			_ = request.Reply(false, nil)
		}

		return requestErr
	}

	// Reply to the original request with the reply from forwarded request
	if request.GetWantReply() {
		if replyErr := request.Reply(reply, nil); replyErr != nil {
			return replyErr
		}
	}

	return nil
}
