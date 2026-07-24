// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"fmt"
	"net"
	"path"
	"slices"
	"strings"
)

// firstMatch returns the first policy (file order) whose match block applies to
// the request, or nil when no policy matches.
func (c *AccessConfig) firstMatch(req Request) *Policy {
	for i := range c.Policies {
		if c.Policies[i].matches(req) {
			return &c.Policies[i]
		}
	}

	return nil
}

// matches reports whether the policy applies to the request: any identity
// criterion AND any resource criterion (each empty criterion matches all).
func (p *Policy) matches(req Request) bool {
	return p.Match.identityMatches(req.SSOUser, req.Groups) && p.Match.resourceMatches(req.Resource)
}

// hasOsUser reports whether name is one of the policy's defined personas.
func (p *Policy) hasOsUser(name string) bool {
	for i := range p.OsUsers {
		if p.OsUsers[i].Name == name {
			return true
		}
	}

	return false
}

func (m MatchConfig) identityMatches(ssoUser string, groups []string) bool {
	if len(m.Users) == 0 && len(m.Groups) == 0 {
		return true
	}

	if slices.Contains(m.Users, ssoUser) {
		return true
	}

	for _, group := range m.Groups {
		if slices.Contains(groups, group) {
			return true
		}
	}

	return false
}

func (m MatchConfig) resourceMatches(addr string) bool {
	if len(m.Resources) == 0 {
		return true
	}

	host := hostOnly(addr)

	for _, pattern := range m.Resources {
		if matchResource(pattern, addr, host) {
			return true
		}
	}

	return false
}

// matchResource matches a single pattern against a resource address. A pattern
// containing "/" is treated as a CIDR block; otherwise it is a shell glob
// matched against both the host-only form and the raw address.
func matchResource(pattern, addr, host string) bool {
	if strings.Contains(pattern, "/") {
		return cidrContains(pattern, host)
	}

	return globMatch(pattern, host) || globMatch(pattern, addr)
}

func globMatch(pattern, value string) bool {
	ok, err := path.Match(pattern, value)

	return err == nil && ok
}

func cidrContains(cidr, host string) bool {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}

	return network.Contains(ip)
}

// hostOnly strips a trailing :port from an address, leaving the host or IP. It
// returns the input unchanged when there is no port.
func hostOnly(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}

	return addr
}

// validateResourcePattern rejects malformed CIDR blocks and glob patterns at
// config-load time so misconfiguration fails loudly before serving traffic.
func validateResourcePattern(pattern string) error {
	if strings.Contains(pattern, "/") {
		if _, _, err := net.ParseCIDR(pattern); err != nil {
			return fmt.Errorf("%w: %q: %w", ErrInvalidResource, pattern, err)
		}

		return nil
	}

	if _, err := path.Match(pattern, ""); err != nil {
		return fmt.Errorf("%w: %q: %w", ErrInvalidResource, pattern, err)
	}

	return nil
}
