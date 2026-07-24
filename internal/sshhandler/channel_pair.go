// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"fmt"
	"io"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/accesspolicy"
	"gateway/internal/sessionrecorder"
)

var sessionStartTimeout = 10 * time.Second

// SessionRecorderFactory creates session recorders.
type SessionRecorderFactory interface {
	NewRecorder(logger *zap.Logger) sessionrecorder.Recorder
}

// DefaultSessionRecorderFactory implements SessionRecorderFactory.
type DefaultSessionRecorderFactory struct{}

func (f *DefaultSessionRecorderFactory) NewRecorder(logger *zap.Logger) sessionrecorder.Recorder {
	return sessionrecorder.NewRecorder(logger)
}

// TerminalOutputRecorder is used for tapping into the raw output of a channel.
type TerminalOutputRecorder struct {
	recorder sessionrecorder.Recorder
}

func (c *TerminalOutputRecorder) Write(p []byte) (n int, err error) {
	err = c.recorder.WriteOutputEvent(p)

	return len(p), err
}

type ChannelPair interface {
	serve()
}

type SSHChannelPair struct {
	logger *zap.Logger

	// sshChannelCtx carries channel-level context
	sshChannelCtx *sshChannelContext

	// Source SSH channel
	sourceChannel ssh.Channel
	// Source SSH channel requests channel
	sourceChannelRequests <-chan Request

	// Target SSH channel
	targetChannel ssh.Channel
	// Target SSH channel requests channel
	targetChannelRequests <-chan Request

	// SSH username (for session recording)
	sshUsername string

	// Factory for creating session recorders
	recorderFactory SessionRecorderFactory

	ptyRequestOnce sync.Once
}

// NewSSHChannelPair creates a new SSHChannelPair with the default factories.
func NewSSHChannelPair(logger *zap.Logger, sshChannelCtx *sshChannelContext, sshUsername string, sourceChannel ssh.Channel, sourceRequests <-chan Request, targetChannel ssh.Channel, targetRequests <-chan Request) *SSHChannelPair {
	return &SSHChannelPair{
		logger:                logger,
		sshChannelCtx:         sshChannelCtx,
		sshUsername:           sshUsername,
		sourceChannel:         sourceChannel,
		sourceChannelRequests: sourceRequests,
		targetChannel:         targetChannel,
		targetChannelRequests: targetRequests,
		recorderFactory:       &DefaultSessionRecorderFactory{},
	}
}

func (c *SSHChannelPair) serve() {
	logger := c.logger.With(zap.Any("ssh", c.sshChannelCtx.baseFields()))

	var (
		rec   sessionrecorder.Recorder
		recMu sync.RWMutex
	)

	// Create default asciinema header
	asciinemaHeader := sessionrecorder.AsciicastHeader{
		Version:   2,
		Timestamp: time.Now().Unix(),
		User:      c.sshUsername,
	}

	// Handle the source channel's requests
	sourceEOFTrigger := make(chan SSHRequestHandlerFlushTrigger, 1)
	sourceRequestHandler := &SSHRequestHandler{
		logger:            c.logger,
		sshChannelCtx:     c.sshChannelCtx,
		flushTrigger:      sourceEOFTrigger,
		sourceRequestChan: c.sourceChannelRequests,
		targetChannel:     c.targetChannel,
		onPtyRequest: func(req ptyReq) {
			// Set the asciinema header with the pty request details only once
			c.ptyRequestOnce.Do(func() {
				asciinemaHeader.Width = int(req.WidthColumns)
				asciinemaHeader.Height = int(req.HeightRows)
			})
		},
		onWindowChange: func(req windowChangeReq) {
			recMu.RLock()

			r := rec

			recMu.RUnlock()

			if r == nil {
				return
			}

			if err := r.WriteResizeEvent(int(req.WidthColumns), int(req.HeightRows)); err != nil {
				logger.Error("failed to write resize event", zap.Error(err))
			}
		},
		// Seam B: the source (downstream→upstream) handler enforces the resolved
		// access-policy command controls. Both are nil for stock connections, so
		// requests forward exactly as upstream.
		commandRules:  c.sshChannelCtx.commandRules,
		clientChannel: c.sourceChannel,
	}
	sourceSessionSignals := sourceRequestHandler.handleRequests()

	// Handle the target channel's requests
	targetEOFTrigger := make(chan SSHRequestHandlerFlushTrigger, 1)
	targetChannelCtx := &sshChannelContext{
		sshContext:  c.sshChannelCtx.sshContext,
		channelID:   c.sshChannelCtx.channelID,
		channelType: c.sshChannelCtx.channelType,
		sourceLabel: c.sshChannelCtx.targetLabel,
		targetLabel: c.sshChannelCtx.sourceLabel,
	}
	targetRequestHandler := &SSHRequestHandler{
		logger:            c.logger,
		sshChannelCtx:     targetChannelCtx,
		flushTrigger:      targetEOFTrigger,
		sourceRequestChan: c.targetChannelRequests,
		targetChannel:     c.sourceChannel,
		onPtyRequest:      nil,
		onWindowChange:    nil,
	}
	targetSessionSignals := targetRequestHandler.handleRequests()

	var command string

	if c.sshChannelCtx.channelType == "session" {
		// Wait for session to start from source prior to starting the data copying.
		// A buffered started signal is preferred over finished so a fast
		// exec-then-close does not race the finished signal and drop a valid
		// session.
		select {
		case command = <-sourceSessionSignals.started:
		default:
			select {
			case command = <-sourceSessionSignals.started:
			case <-sourceSessionSignals.finished:
				// The source request stream closed before any session started.
				// This happens on a clean client disconnect and after an
				// access-policy denial (the client tears down once its request is
				// refused), so unwind promptly instead of waiting out the timeout.
				logger.Debug("Source requests finished before session start")
				c.closeChannels(logger)

				return
			case <-time.After(sessionStartTimeout):
				logger.Error("Timeout waiting for source session to start")
				c.closeChannels(logger)

				return
			}
		}

		logger.Debug("Source session started", zap.String("command", command))
		asciinemaHeader.Command = command
	}

	var processor io.Writer

	var inputProcessor io.Writer

	if command == requestTypeShell {
		recMu.Lock()

		rec = c.recorderFactory.NewRecorder(logger)

		recMu.Unlock()

		defer rec.Stop()

		// Write the asciinema header to the recorder
		// Note: We are relying on the convention that 'pty-req' will be sent prior to 'shell' requests,
		// so we should have already set the asciinema header with the pty request details
		// in the onPtyRequest() callback on the sourceRequestHandler
		err := rec.WriteHeader(asciinemaHeader)
		if err != nil {
			logger.Error("failed to write asciinema header", zap.Error(err))
		}

		processor = &TerminalOutputRecorder{recorder: rec}

		// Seam B, T2/T3: tap the downstream→upstream input stream to reconstruct
		// typed commands for audit and, when detect-and-kill is configured,
		// termination. Nil interactive config leaves the input stream untapped
		// (default off), preserving stock behavior. A forceCommand-pinned session
		// is rewritten upstream to a single exec, so its keystrokes are not a shell
		// command line — tapping it would emit misleading interactive_command
		// events (and spuriously kill under T3), so skip the tap in that case.
		forced := c.sshChannelCtx.commandRules != nil && c.sshChannelCtx.commandRules.ForceCommand != ""
		if c.sshChannelCtx.interactive != nil && !forced {
			inputProcessor = accesspolicy.NewInteractiveMonitor(
				logger,
				c.sshChannelCtx.interactive,
				c.sshChannelCtx.commandRules,
				c.sshChannelCtx.username,
				c.sshChannelCtx.policyName,
				c.killSession(logger),
			)
		}
	}

	copier := &BidirectionalCopier{
		logger: logger,
		SourceToTarget: ChannelCopyPair{
			logger:          logger,
			Src:             c.sourceChannel,
			Dst:             c.targetChannel,
			EOFTriggerCh:    sourceEOFTrigger,
			ChannelClosedCh: sourceSessionSignals.finished,
			Tap:             inputProcessor,
		},

		TargetToSource: ChannelCopyPair{
			logger:          logger,
			Src:             c.targetChannel,
			Dst:             c.sourceChannel,
			EOFTriggerCh:    targetEOFTrigger,
			ChannelClosedCh: targetSessionSignals.finished,
			Tap:             processor,
		},
	}

	copier.start()
}

// closeChannels tears down both ends of the pair. It is used on the early-return
// paths — a client disconnect before any session started, or the session-start
// timeout — where the bidirectional copier (the normal owner of channel teardown)
// never runs. Without this, the upstream channel opened by forwardChannels and its
// request-handler goroutine would linger until the whole SSH connection closes;
// the T1 command-control denial exercises this path on every refused session.
// Double-closes are expected (the peer may already have closed) and logged at
// debug.
func (c *SSHChannelPair) closeChannels(logger *zap.Logger) {
	if err := c.targetChannel.Close(); err != nil {
		logger.Debug("Failed to close target channel on teardown", zap.Error(err))
	}

	if err := c.sourceChannel.Close(); err != nil {
		logger.Debug("Failed to close source channel on teardown", zap.Error(err))
	}
}

// killSession returns the T3 termination callback for the interactive monitor.
// It writes a human-readable reason to the client's stderr (best-effort) and
// closes both channels, which unwinds the bidirectional copier and tears the
// session down. It is best-effort: the denied command may already have executed
// upstream before the close propagates (TECHNICAL_PLAN §4.4).
func (c *SSHChannelPair) killSession(logger *zap.Logger) func(reason string) {
	return func(reason string) {
		logger.Warn("Terminating SSH session by access policy", zap.String("matched_pattern", reason))

		msg := fmt.Sprintf("\r\nTwingate gateway: session terminated by access policy (matched %q).\r\n", reason)
		if _, err := c.sourceChannel.Stderr().Write([]byte(msg)); err != nil {
			logger.Debug("Failed to write session-termination message", zap.Error(err))
		}

		if err := c.targetChannel.Close(); err != nil {
			logger.Debug("Failed to close target channel on termination", zap.Error(err))
		}

		if err := c.sourceChannel.Close(); err != nil {
			logger.Debug("Failed to close source channel on termination", zap.Error(err))
		}
	}
}
