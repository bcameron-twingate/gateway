// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeriveUsername(t *testing.T) {
	tests := []struct {
		name     string
		identity string
		want     string
		wantErr  error
	}{
		{name: "email", identity: "bcameron@twingate.com", want: "bcameron-twingate-com"},
		{name: "uppercase folded", identity: "BCameron@Twingate.COM", want: "bcameron-twingate-com"},
		{name: "surrounding whitespace", identity: "  alice@corp.io  ", want: "alice-corp-io"},
		{name: "collapses repeated separators", identity: "a..b@@c", want: "a-b-c"},
		{name: "trims edge separators", identity: ".alice.", want: "alice"},
		{name: "strips exotic characters", identity: "ali/ce@corp", want: "ali-ce-corp"},
		{name: "leading digit gets prefix", identity: "1user@corp", want: "u-1user-corp"},
		{name: "already safe", identity: "svc_bot", want: "svc_bot"},
		{name: "empty identity", identity: "", wantErr: ErrEmptyIdentity},
		{name: "all separators", identity: "@.@", wantErr: ErrEmptyIdentity},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DeriveUsername(tt.identity)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			assert.True(t, osNameSafe(got), "derived name %q must be shell-safe", got)
		})
	}
}

func TestDeriveUsername_Truncates(t *testing.T) {
	long := "a-very-long-identity-that-exceeds-the-thirty-two-character-limit@corp.example.com"

	got, err := DeriveUsername(long)
	require.NoError(t, err)

	assert.LessOrEqual(t, len(got), maxUsernameLength)
	assert.True(t, osNameSafe(got))
}

func TestDeriveUsername_TruncationDisambiguatesCollisions(t *testing.T) {
	// Two distinct identities that share the same 32-char derived prefix must not
	// collapse onto one OS username (which would share an account and home dir).
	a := "this-is-a-very-long-shared-prefix-aaaaaaaa@corp.example.com"
	b := "this-is-a-very-long-shared-prefix-bbbbbbbb@corp.example.com"

	ua, err := DeriveUsername(a)
	require.NoError(t, err)

	ub, err := DeriveUsername(b)
	require.NoError(t, err)

	assert.NotEqual(t, ua, ub, "distinct identities must derive distinct usernames")
	assert.LessOrEqual(t, len(ua), maxUsernameLength)
	assert.LessOrEqual(t, len(ub), maxUsernameLength)
	assert.True(t, osNameSafe(ua))
	assert.True(t, osNameSafe(ub))
}

func TestDeriveUsername_Deterministic(t *testing.T) {
	first, err := DeriveUsername("bcameron@twingate.com")
	require.NoError(t, err)

	second, err := DeriveUsername("bcameron@twingate.com")
	require.NoError(t, err)

	assert.Equal(t, first, second)
}

// osNameSafe mirrors the accesspolicy safe-name check without importing it, so
// the test asserts the derivation output is injection-safe by construction.
func osNameSafe(name string) bool {
	if name == "" {
		return false
	}

	if name[0] != '_' && (name[0] < 'a' || name[0] > 'z') {
		return false
	}

	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}

	return true
}
