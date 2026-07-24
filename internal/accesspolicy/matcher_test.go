// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package accesspolicy

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMatchConfig_IdentityMatches(t *testing.T) {
	tests := []struct {
		name    string
		match   MatchConfig
		ssoUser string
		groups  []string
		want    bool
	}{
		{
			name:    "empty match applies to any identity",
			match:   MatchConfig{},
			ssoUser: "anyone@corp",
			want:    true,
		},
		{
			name:    "user match",
			match:   MatchConfig{Users: []string{"ben@corp"}},
			ssoUser: "ben@corp",
			want:    true,
		},
		{
			name:    "user mismatch",
			match:   MatchConfig{Users: []string{"ben@corp"}},
			ssoUser: "eve@corp",
			want:    false,
		},
		{
			name:    "group match",
			match:   MatchConfig{Groups: []string{"SRE"}},
			ssoUser: "ben@corp",
			groups:  []string{"eng", "SRE"},
			want:    true,
		},
		{
			name:    "group mismatch",
			match:   MatchConfig{Groups: []string{"SRE"}},
			ssoUser: "ben@corp",
			groups:  []string{"eng"},
			want:    false,
		},
		{
			name:    "user OR group - group hits when user misses",
			match:   MatchConfig{Users: []string{"other@corp"}, Groups: []string{"SRE"}},
			ssoUser: "ben@corp",
			groups:  []string{"SRE"},
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.match.identityMatches(tt.ssoUser, tt.groups))
		})
	}
}

func TestMatchConfig_ResourceMatches(t *testing.T) {
	tests := []struct {
		name      string
		resources []string
		addr      string
		want      bool
	}{
		{
			name:      "empty resources apply to any address",
			resources: nil,
			addr:      "10.0.0.5",
			want:      true,
		},
		{
			name:      "glob match on IP",
			resources: []string{"10.0.0.*"},
			addr:      "10.0.0.5",
			want:      true,
		},
		{
			name:      "glob match ignores port",
			resources: []string{"10.0.0.*"},
			addr:      "10.0.0.5:22",
			want:      true,
		},
		{
			name:      "glob match on hostname",
			resources: []string{"web-*"},
			addr:      "web-01",
			want:      true,
		},
		{
			name:      "glob mismatch",
			resources: []string{"web-*"},
			addr:      "db-01",
			want:      false,
		},
		{
			name:      "CIDR match",
			resources: []string{"10.0.1.0/24"},
			addr:      "10.0.1.42",
			want:      true,
		},
		{
			name:      "CIDR match with port",
			resources: []string{"10.0.1.0/24"},
			addr:      "10.0.1.42:2222",
			want:      true,
		},
		{
			name:      "CIDR mismatch",
			resources: []string{"10.0.1.0/24"},
			addr:      "10.0.2.42",
			want:      false,
		},
		{
			name:      "first of several patterns matches",
			resources: []string{"nope-*", "10.0.1.0/24", "web-*"},
			addr:      "web-7",
			want:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match := MatchConfig{Resources: tt.resources}
			assert.Equal(t, tt.want, match.resourceMatches(tt.addr))
		})
	}
}

func TestHostOnly(t *testing.T) {
	assert.Equal(t, "10.0.0.5", hostOnly("10.0.0.5:22"))
	assert.Equal(t, "10.0.0.5", hostOnly("10.0.0.5"))
	assert.Equal(t, "web-01", hostOnly("web-01"))
}
