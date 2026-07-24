// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeriveUID_WithinRange(t *testing.T) {
	const (
		minUID = 900000
		maxUID = 999999
	)

	for _, identity := range []string{"a@corp", "bcameron@twingate.com", "svc_bot", "z"} {
		uid, err := DeriveUID(identity, minUID, maxUID)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, uid, minUID)
		assert.LessOrEqual(t, uid, maxUID)
	}
}

func TestDeriveUID_Deterministic(t *testing.T) {
	first, err := DeriveUID("bcameron@twingate.com", 900000, 999999)
	require.NoError(t, err)

	second, err := DeriveUID("bcameron@twingate.com", 900000, 999999)
	require.NoError(t, err)

	assert.Equal(t, first, second, "same identity must map to the same UID across calls")
}

func TestDeriveUID_DistinctIdentities(t *testing.T) {
	a, err := DeriveUID("alice@corp", 900000, 999999)
	require.NoError(t, err)

	b, err := DeriveUID("bob@corp", 900000, 999999)
	require.NoError(t, err)

	assert.NotEqual(t, a, b)
}

func TestDeriveUID_InvalidRange(t *testing.T) {
	tests := []struct {
		name           string
		minUID, maxUID int
	}{
		{name: "zero min", minUID: 0, maxUID: 1000},
		{name: "negative min", minUID: -1, maxUID: 1000},
		{name: "min equals max", minUID: 1000, maxUID: 1000},
		{name: "min above max", minUID: 2000, maxUID: 1000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DeriveUID("x@corp", tt.minUID, tt.maxUID)
			require.ErrorIs(t, err, ErrInvalidUIDRange)
		})
	}
}
