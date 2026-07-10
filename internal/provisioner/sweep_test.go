// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gateway/internal/accesspolicy"
)

func TestParseGroupMembers(t *testing.T) {
	tests := []struct {
		name string
		line string
		want []string
	}{
		{name: "two members", line: "twingate-managed:x:900:alice,bob", want: []string{"alice", "bob"}},
		{name: "trailing newline", line: "twingate-managed:x:900:alice\n", want: []string{"alice"}},
		{name: "empty membership", line: "twingate-managed:x:900:", want: nil},
		{name: "blank line", line: "", want: nil},
		{name: "malformed", line: "twingate-managed:x", want: nil},
		{name: "whitespace members", line: "g:x:900: alice , bob ", want: []string{"alice", "bob"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, parseGroupMembers(tt.line))
		})
	}
}

func TestReconcile_RemovesOrphan(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	// Simulate a user left behind by a crashed gateway: it exists and is in the
	// marker group, but the provisioner holds no refcount for it.
	fake.exists[key(target, "orphan-user")] = true
	fake.marker[key(target, "orphan-user")] = true

	require.NoError(t, prov.Reconcile(context.Background(), target))

	assert.False(t, fake.userExists(target, "orphan-user"), "orphaned managed user must be swept")
	assert.Equal(t, 1, countMatching(fake.commands(), userdelPath))
}

func TestReconcile_KeepsActiveUser(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	osUser, release, err := prov.Provision(context.Background(), Grant{
		SSOUser: "a@corp.io",
		Target:  target,
		Mode:    accesspolicy.ProvisioningModeDrop,
	})
	require.NoError(t, err)

	defer release(context.Background())

	// The active user is in the marker group, but has a live session.
	require.NoError(t, prov.Reconcile(context.Background(), target))

	assert.True(t, fake.userExists(target, osUser), "a user with an active session must not be swept")
	assert.Zero(t, countMatching(fake.commands(), userdelPath))
}

func TestReconcile_MissingMarkerGroupIsClean(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	// No marker group members on this target: reconcile is a clean no-op.
	require.NoError(t, prov.Reconcile(context.Background(), "prod-02"))
	assert.Zero(t, countMatching(fake.commands(), userdelPath))
}

func TestRun_DisabledInterval(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	// A non-positive interval must return immediately without sweeping.
	prov.Run(context.Background(), 0)
	assert.Empty(t, fake.commands())
}
