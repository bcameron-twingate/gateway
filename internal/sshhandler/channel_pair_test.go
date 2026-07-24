// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/accesspolicy"
	"gateway/internal/sessionrecorder"
)

// Mock implementations

type mockRecorder struct {
	mock.Mock

	headers      []sessionrecorder.AsciicastHeader
	outputEvents [][]byte
	resizeEvents []sessionrecorder.ResizeMsg
}

func (m *mockRecorder) WriteHeader(h sessionrecorder.AsciicastHeader) error {
	m.headers = append(m.headers, h)
	args := m.Called(h)

	return args.Error(0)
}

func (m *mockRecorder) WriteOutputEvent(data []byte) error {
	m.outputEvents = append(m.outputEvents, data)
	args := m.Called(data)

	return args.Error(0)
}

func (m *mockRecorder) WriteResizeEvent(width int, height int) error {
	m.resizeEvents = append(m.resizeEvents, sessionrecorder.ResizeMsg{Width: width, Height: height})
	args := m.Called(width, height)

	return args.Error(0)
}

func (m *mockRecorder) Stop() {
	m.Called()
}

func (m *mockRecorder) IsHeaderWritten() bool {
	return len(m.headers) > 0
}

type mockSessionRecorderFactory struct {
	mock.Mock
}

func (m *mockSessionRecorderFactory) NewRecorder(logger *zap.Logger) sessionrecorder.Recorder {
	args := m.Called(logger)

	return args.Get(0).(sessionrecorder.Recorder)
}

func TestSSHChannelPair_serve_Success(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Create mock channels
		sourceChannel := NewMockChannel()
		targetChannel := NewMockChannel()

		// Create mock request channels
		sourceRequests := make(chan Request)
		targetRequests := make(chan Request)

		mockRecorderFactory := &mockSessionRecorderFactory{}
		mockRec := &mockRecorder{}

		mockRecorderFactory.On("NewRecorder", mock.Anything).Return(mockRec)
		mockRec.On("WriteHeader", mock.MatchedBy(func(header sessionrecorder.AsciicastHeader) bool {
			return header.Version == 2 &&
				header.User == "testuser" &&
				header.Width == 80 &&
				header.Height == 24 &&
				header.Command == "shell"
		})).Return(nil)
		mockRec.On("WriteOutputEvent", mock.MatchedBy(func(data []byte) bool {
			return bytes.Equal(data, []byte("filename.txt"))
		})).Return(nil)
		mockRec.On("WriteResizeEvent",
			mock.MatchedBy(func(width int) bool { return width == 100 }),
			mock.MatchedBy(func(height int) bool { return height == 44 }),
		).Return(nil)
		mockRec.On("Stop").Return()

		channelPair := NewSSHChannelPair(
			zap.NewNop(),
			&sshChannelContext{
				sshContext:  testSSHContext,
				channelID:   "test-channel-id",
				channelType: "session",
				sourceLabel: "downstream",
				targetLabel: "upstream",
			},
			"testuser",
			sourceChannel,
			sourceRequests,
			targetChannel,
			targetRequests,
		)
		channelPair.recorderFactory = mockRecorderFactory

		// Run serve in a goroutine
		done := make(chan struct{})

		go func() {
			defer close(done)

			channelPair.serve()
		}()

		// Send pty-req request
		ptyRequest := &mockSSHRequest{
			Type:      "pty-req",
			Payload:   ssh.Marshal(ptyReq{WidthColumns: 80, HeightRows: 24}),
			WantReply: true,
		}
		ptyRequest.On("Reply", true, []byte(nil)).Return(nil)

		sourceRequests <- ptyRequest

		// Assert that the pty request was sent to target
		synctest.Wait()

		requests := targetChannel.GetSendRequests()

		assert.Len(t, requests, 1)
		assert.Equal(t, ptyRequest.Type, requests[0].Type)
		assert.Equal(t, ptyRequest.Payload, requests[0].Payload)
		assert.True(t, requests[0].WantReply)

		// Send shell request to start the session
		shellRequest := &mockSSHRequest{
			Type:      "shell",
			Payload:   []byte{},
			WantReply: true,
		}
		shellRequest.On("Reply", true, []byte(nil)).Return(nil)

		sourceRequests <- shellRequest

		// Assert that the shell request was sent to target
		synctest.Wait()

		requests = targetChannel.GetSendRequests()

		assert.Len(t, requests, 2)
		assert.Equal(t, shellRequest.Type, requests[1].Type)
		assert.Equal(t, shellRequest.Payload, requests[1].Payload)
		assert.True(t, requests[1].WantReply)

		// Send window-change request
		windowChangeRequest := &mockSSHRequest{
			Type:      "window-change",
			Payload:   ssh.Marshal(windowChangeReq{WidthColumns: 100, HeightRows: 44}),
			WantReply: false,
		}
		windowChangeRequest.On("Reply", false, []byte(nil)).Return(nil)

		sourceRequests <- windowChangeRequest

		// Assert that the window-change request was sent to target
		synctest.Wait()

		requests = targetChannel.GetSendRequests()

		assert.Len(t, requests, 3)
		assert.Equal(t, windowChangeRequest.Type, requests[2].Type)
		assert.Equal(t, windowChangeRequest.Payload, requests[2].Payload)
		assert.False(t, requests[2].WantReply)

		// Write data to the target channel
		targetChannel.SetData([]byte("filename.txt"))
		// Assert that the data was copied to the source channel
		synctest.Wait()
		assert.Equal(t, []byte("filename.txt"), sourceChannel.GetWrittenData())

		// Send exit-status back
		exitStatus := &mockSSHRequest{
			Type:      "exit-status",
			Payload:   []byte{},
			WantReply: false,
		}
		targetRequests <- exitStatus

		// Assert that the exit-status request was sent to source
		synctest.Wait()

		requests = sourceChannel.GetSendRequests()

		assert.Len(t, requests, 1)
		assert.Equal(t, exitStatus.Type, requests[0].Type)
		assert.Equal(t, exitStatus.Payload, requests[0].Payload)
		assert.False(t, requests[0].WantReply)

		// Close all the channels now
		_ = targetChannel.Close()

		close(targetRequests)

		_ = sourceChannel.Close()

		close(sourceRequests)

		// Wait for serve to complete
		<-done

		// Check for proper recording
		mockRecorderFactory.AssertExpectations(t)
		mockRec.AssertExpectations(t)
	})
}

func TestSSHChannelPair_serve_NonShellCommand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Create mock channels
		sourceChannel := NewMockChannel()
		targetChannel := NewMockChannel()

		// Create mock request channels
		sourceRequests := make(chan Request)
		targetRequests := make(chan Request)

		mockRecorderFactory := &mockSessionRecorderFactory{}

		channelPair := NewSSHChannelPair(
			zap.NewNop(),
			&sshChannelContext{
				sshContext:  testSSHContext,
				channelID:   "test-channel-id",
				channelType: "session",
				sourceLabel: "downstream",
				targetLabel: "upstream",
			},
			"testuser",
			sourceChannel,
			sourceRequests,
			targetChannel,
			targetRequests,
		)
		channelPair.recorderFactory = mockRecorderFactory

		// Run serve in a goroutine
		done := make(chan struct{})

		go func() {
			defer close(done)

			channelPair.serve()
		}()

		// Send subsystem request to start the session
		subsystemRequest := &mockSSHRequest{
			Type:      "subsystem",
			Payload:   ssh.Marshal(subsystemReq{Name: "sftp"}),
			WantReply: true,
		}
		subsystemRequest.On("Reply", true, []byte(nil)).Return(nil)

		sourceRequests <- subsystemRequest

		// Assert that the subsystem request was sent to target
		synctest.Wait()

		requests := targetChannel.GetSendRequests()

		assert.Len(t, requests, 1)
		assert.Equal(t, subsystemRequest.Type, requests[0].Type)
		assert.Equal(t, subsystemRequest.Payload, requests[0].Payload)
		assert.Equal(t, subsystemRequest.WantReply, requests[0].WantReply)

		// Close all the channels now
		_ = targetChannel.Close()

		close(targetRequests)

		_ = sourceChannel.Close()

		close(sourceRequests)

		// Wait for serve to complete
		<-done

		// Check that recorder was not called for non-shell command
		mockRecorderFactory.AssertNotCalled(t, "NewRecorder")
	})
}

func TestSSHChannelPair_serve_SessionStartTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Create mock channels
		sourceChannel := NewMockChannel()
		targetChannel := NewMockChannel()

		// Create mock request channels
		sourceRequests := make(chan Request)
		targetRequests := make(chan Request)

		mockRecorderFactory := &mockSessionRecorderFactory{}

		// Recorder factory should NOT be called since we timeout before creating recorder
		mockRecorderFactory.AssertNotCalled(t, "NewRecorder")

		channelPair := NewSSHChannelPair(
			zap.NewNop(),
			&sshChannelContext{
				sshContext:  testSSHContext,
				channelID:   "test-channel-id",
				channelType: "session",
				sourceLabel: "downstream",
				targetLabel: "upstream",
			},
			"testuser",
			sourceChannel,
			sourceRequests,
			targetChannel,
			targetRequests,
		)
		channelPair.recorderFactory = mockRecorderFactory

		// Run serve in a goroutine
		done := make(chan struct{})

		go func() {
			defer close(done)

			channelPair.serve()
		}()

		time.Sleep(sessionStartTimeout)
		synctest.Wait()

		// Don't send any session start requests - this should cause a timeout
		// The serve() method waits for a session to start but we never send one

		// Wait for serve to complete (should timeout and return early)
		select {
		case <-done:
			// Success - serve should complete due to timeout prior to the timer below
		default:
			t.Fatal("serve() did not complete within timeout")
		}

		// serve must tear down both channels on the timeout path; otherwise the
		// upstream channel and its request-handler goroutine leak for the life of
		// the connection.
		assert.True(t, sourceChannel.IsClosed(), "serve closes the source channel on timeout")
		assert.True(t, targetChannel.IsClosed(), "serve closes the target channel on timeout")

		// Close request channels for cleanup (channels themselves already closed).
		close(targetRequests)
		close(sourceRequests)

		// Verify expectations - recorder should never have been created
		mockRecorderFactory.AssertExpectations(t)
	})
}

// TestSSHChannelPair_serve_ClosesChannelsOnEarlyTeardown covers the path a T1
// command denial reaches: the client's session-start request is refused, so it
// tears down before any session starts. serve must close both channels rather
// than leaving the upstream channel (and its request-handler goroutine) dangling.
func TestSSHChannelPair_serve_ClosesChannelsOnEarlyTeardown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sourceChannel := NewMockChannel()
		targetChannel := NewMockChannel()

		sourceRequests := make(chan Request)
		targetRequests := make(chan Request)

		channelPair := NewSSHChannelPair(
			zap.NewNop(),
			&sshChannelContext{
				sshContext:  testSSHContext,
				channelID:   "test-channel-id",
				channelType: "session",
				sourceLabel: "downstream",
				targetLabel: "upstream",
			},
			"testuser",
			sourceChannel,
			sourceRequests,
			targetChannel,
			targetRequests,
		)

		done := make(chan struct{})

		go func() {
			defer close(done)

			channelPair.serve()
		}()

		// The client's request stream closes before any shell/exec/subsystem
		// started (the state after a denial + client teardown).
		close(sourceRequests)

		synctest.Wait()

		select {
		case <-done:
		default:
			t.Fatal("serve() did not unwind after the source stream closed")
		}

		assert.True(t, sourceChannel.IsClosed(), "serve closes the source channel on early teardown")
		assert.True(t, targetChannel.IsClosed(), "serve closes the target channel on early teardown")

		// Release the target request-handler goroutine.
		close(targetRequests)

		synctest.Wait()
	})
}

// interactiveDecision resolves a policy that denies "rm -rf *" for the ubuntu
// persona under the given interactive config, returning the resolved command
// rules and interactive config for wiring into an sshChannelContext.
func interactiveDecision(t *testing.T, interactive *accesspolicy.InteractiveConfig) (*accesspolicy.CommandRules, *accesspolicy.InteractiveConfig) {
	t.Helper()

	engine := accesspolicy.NewEngine(&accesspolicy.AccessConfig{Policies: []accesspolicy.Policy{{
		Name:  "personas",
		Match: accesspolicy.MatchConfig{Users: []string{"ben@corp"}},
		OsUsers: []accesspolicy.OsUser{{
			Name:     "ubuntu",
			Commands: accesspolicy.CommandRuleSet{Deny: []string{"rm -rf *"}},
		}},
		DefaultOsUser: "ubuntu",
		Interactive:   interactive,
	}}})

	decision := engine.Resolve(accesspolicy.Request{SSOUser: "ben@corp", RequestedUser: "ubuntu"})

	return decision.CommandRules(), decision.Interactive()
}

// startShellSession drives a channel pair through pty-req + shell so the input
// tap and recorder are active, returning once the shell session has started.
func startShellSession(t *testing.T, ctx *sshContext, sourceChannel, targetChannel *MockChannel) (done chan struct{}, sourceRequests, targetRequests chan Request) {
	t.Helper()

	sourceRequests = make(chan Request)
	targetRequests = make(chan Request)

	mockRecorderFactory := &mockSessionRecorderFactory{}
	mockRec := &mockRecorder{}
	mockRecorderFactory.On("NewRecorder", mock.Anything).Return(mockRec)
	mockRec.On("WriteHeader", mock.Anything).Return(nil)
	mockRec.On("Stop").Return()

	channelPair := NewSSHChannelPair(
		zap.NewNop(),
		&sshChannelContext{
			sshContext:  ctx,
			channelID:   "test-channel-id",
			channelType: "session",
			sourceLabel: "downstream",
			targetLabel: "upstream",
		},
		"ubuntu",
		sourceChannel,
		sourceRequests,
		targetChannel,
		targetRequests,
	)
	channelPair.recorderFactory = mockRecorderFactory

	doneCh := make(chan struct{})
	done = doneCh

	go func() {
		defer close(doneCh)

		channelPair.serve()
	}()

	ptyRequest := &mockSSHRequest{Type: "pty-req", Payload: ssh.Marshal(ptyReq{WidthColumns: 80, HeightRows: 24}), WantReply: true}
	ptyRequest.On("Reply", true, []byte(nil)).Return(nil)

	sourceRequests <- ptyRequest

	shellRequest := &mockSSHRequest{Type: "shell", Payload: []byte{}, WantReply: true}
	shellRequest.On("Reply", true, []byte(nil)).Return(nil)

	sourceRequests <- shellRequest

	synctest.Wait()

	return done, sourceRequests, targetRequests
}

func TestSSHChannelPair_serve_InteractiveDetectAndKillTerminates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rules, interactive := interactiveDecision(t, &accesspolicy.InteractiveConfig{
			Experimental: true,
			Enforcement:  accesspolicy.EnforcementDetectAndKill,
		})

		ctx := &sshContext{
			id: "test-session-id", username: "ubuntu", clientVersion: "SSH-2.0-test",
			commandRules: rules, interactive: interactive, policyName: "personas", ssoUser: "ben@corp",
		}

		sourceChannel := NewMockChannel()
		targetChannel := NewMockChannel()

		done, sourceRequests, targetRequests := startShellSession(t, ctx, sourceChannel, targetChannel)

		// The client types a denied command. The input tap reconstructs it,
		// matches the deny pattern, and terminates the session.
		sourceChannel.SetData([]byte("rm -rf /\r"))
		synctest.Wait()

		assert.Contains(t, string(sourceChannel.GetWrittenData()), "terminated by access policy",
			"T3 writes a termination notice to the client")
		// Best-effort: the input is still forwarded upstream before the kill lands.
		assert.Contains(t, string(targetChannel.GetWrittenData()), "rm -rf /")

		// The kill closed both channels, so serve unwinds on its own.
		close(sourceRequests)
		close(targetRequests)

		synctest.Wait()

		select {
		case <-done:
		default:
			t.Fatal("serve() did not complete after T3 termination")
		}
	})
}

func TestSSHChannelPair_serve_InteractiveDisabledDoesNotKill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A matched policy with deny rules but no interactive block: the input
		// stream is not tapped, so a denied command is not interactively killed
		// (T2/T3 default off).
		rules, interactive := interactiveDecision(t, nil)
		assert.Nil(t, interactive)

		ctx := &sshContext{
			id: "test-session-id", username: "ubuntu", clientVersion: "SSH-2.0-test",
			commandRules: rules, interactive: nil, policyName: "personas", ssoUser: "ben@corp",
		}

		sourceChannel := NewMockChannel()
		targetChannel := NewMockChannel()

		done, sourceRequests, targetRequests := startShellSession(t, ctx, sourceChannel, targetChannel)

		sourceChannel.SetData([]byte("rm -rf /\r"))
		synctest.Wait()

		assert.NotContains(t, string(sourceChannel.GetWrittenData()), "terminated by access policy",
			"with interactive disabled, no interactive kill occurs")

		select {
		case <-done:
			t.Fatal("serve() terminated the session with interactive interception disabled")
		default:
		}

		// Clean up: close the channels ourselves since nothing terminated them.
		_ = targetChannel.Close()
		_ = sourceChannel.Close()

		close(sourceRequests)
		close(targetRequests)

		synctest.Wait()
		<-done
	})
}

func TestSSHChannelPair_serve_ForceCommandSkipsInteractiveTap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A persona pinned to a forceCommand runs as a single upstream exec, so its
		// keystrokes are not a shell command line. The input tap must be skipped —
		// otherwise it would emit misleading interactive_command events and, under
		// detect-and-kill, spuriously terminate the session.
		engine := accesspolicy.NewEngine(&accesspolicy.AccessConfig{Policies: []accesspolicy.Policy{{
			Name:  "personas",
			Match: accesspolicy.MatchConfig{Users: []string{"ben@corp"}},
			OsUsers: []accesspolicy.OsUser{{
				Name:         "ubuntu",
				ForceCommand: "/usr/bin/menu",
				Commands:     accesspolicy.CommandRuleSet{Deny: []string{"rm -rf *"}},
			}},
			DefaultOsUser: "ubuntu",
			Interactive: &accesspolicy.InteractiveConfig{
				Experimental: true,
				Enforcement:  accesspolicy.EnforcementDetectAndKill,
			},
		}}})
		decision := engine.Resolve(accesspolicy.Request{SSOUser: "ben@corp", RequestedUser: "ubuntu"})

		ctx := &sshContext{
			id: "test-session-id", username: "ubuntu", clientVersion: "SSH-2.0-test",
			commandRules: decision.CommandRules(), interactive: decision.Interactive(),
			policyName: "personas", ssoUser: "ben@corp",
		}

		sourceChannel := NewMockChannel()
		targetChannel := NewMockChannel()

		done, sourceRequests, targetRequests := startShellSession(t, ctx, sourceChannel, targetChannel)

		// A command that would be denied under T3 is typed, but the pinned session
		// is not tapped, so nothing is reconstructed or killed.
		sourceChannel.SetData([]byte("rm -rf /\r"))
		synctest.Wait()

		assert.NotContains(t, string(sourceChannel.GetWrittenData()), "terminated by access policy",
			"a forceCommand-pinned session is not interactively tapped, so no T3 kill occurs")

		select {
		case <-done:
			t.Fatal("serve() terminated a forceCommand session that should not be tapped")
		default:
		}

		_ = targetChannel.Close()
		_ = sourceChannel.Close()

		close(sourceRequests)
		close(targetRequests)

		synctest.Wait()
		<-done
	})
}
