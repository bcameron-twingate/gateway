// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sshhandler

import (
	"maps"

	"github.com/google/uuid"

	"gateway/internal/accesspolicy"
)

// sshContext carries connection-level SSH metadata for audit logging.
type sshContext struct {
	id            string
	username      string
	clientVersion string
	serverVersion string

	// Access-policy enforcement state, populated in serveConn only when the
	// opt-in ssh.access section matched this connection. commandRules is nil for
	// stock (no-access) connections, in which case the request handler forwards
	// channel requests exactly as upstream. policyName and ssoUser enrich the L14
	// authz_command events emitted at the enforcement seam. These fields are
	// deliberately absent from baseFields() so they never leak into audit logs.
	commandRules *accesspolicy.CommandRules
	policyName   string
	ssoUser      string

	// interactive is the matched policy's interactive-interception config,
	// consumed by the input tap on an interactive shell channel. It is nil for
	// stock connections and for policies without an interactive block, in which
	// case the input stream is not tapped (T2/T3 default off).
	interactive *accesspolicy.InteractiveConfig
}

func (s *sshContext) baseFields() map[string]any {
	return map[string]any{
		"id":             s.id,
		"username":       s.username,
		"client_version": s.clientVersion,
		"server_version": s.serverVersion,
	}
}

func (s *sshContext) withGlobalRequest(reqType, source, target string) map[string]any {
	m := s.baseFields()
	m["global_request"] = map[string]any{
		"type":   reqType,
		"source": source,
		"target": target,
	}

	return m
}

func (s *sshContext) withConnectionClose(channelsOpened int) map[string]any {
	m := s.baseFields()
	m["channels_opened"] = channelsOpened

	return m
}

// sshChannelContext carries channel-level SSH metadata for audit logging.
type sshChannelContext struct {
	*sshContext

	channelID   string
	channelType string
	sourceLabel string
	targetLabel string
}

func newSSHChannelContext(sshCtx *sshContext, channelType, sourceLabel, targetLabel string) *sshChannelContext {
	return &sshChannelContext{
		sshContext:  sshCtx,
		channelID:   uuid.New().String(),
		channelType: channelType,
		sourceLabel: sourceLabel,
		targetLabel: targetLabel,
	}
}

func (c *sshChannelContext) baseFields() map[string]any {
	m := c.sshContext.baseFields()
	m["channel"] = map[string]any{
		"id":     c.channelID,
		"type":   c.channelType,
		"source": c.sourceLabel,
		"target": c.targetLabel,
	}

	return m
}

func (c *sshChannelContext) withRequest(reqType string, reqExtra map[string]any) map[string]any {
	m := c.baseFields()

	req := map[string]any{
		"type":   reqType,
		"source": c.sourceLabel,
		"target": c.targetLabel,
	}

	maps.Copy(req, reqExtra)

	m["request"] = req

	return m
}
