// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gateway/internal/accesspolicy"
)

const testMarkerGroup = "twingate-managed"

// fakeExecutor is a mock target-exec that simulates a Linux host's user database
// well enough to exercise the provisioner: it tracks which users exist, which are
// in the marker group, and records every command run for assertions.
type fakeExecutor struct {
	mu       sync.Mutex
	exists   map[string]bool // key(target,user) -> exists
	marker   map[string]bool // key(target,user) -> member of marker group
	calls    []string        // commands run, in order
	failCmd  string          // if a command contains this substring, Run fails
	failWith error
}

func newFakeExecutor() *fakeExecutor {
	return &fakeExecutor{
		exists: make(map[string]bool),
		marker: make(map[string]bool),
	}
}

func key(target, user string) string { return target + "|" + user }

func (f *fakeExecutor) Run(_ context.Context, target, cmd string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, cmd)

	if f.failCmd != "" && strings.Contains(cmd, f.failCmd) {
		return "", f.failWith
	}

	switch {
	case strings.Contains(cmd, "id -u "):
		user := fieldAfter(cmd, "id -u ")
		if f.exists[key(target, user)] {
			return existsToken + "\n", nil
		}

		return missingToken + "\n", nil

	case strings.Contains(cmd, useraddPath):
		user := lastField(cmd)
		f.exists[key(target, user)] = true

		if strings.Contains(cmd, testMarkerGroup) {
			f.marker[key(target, user)] = true
		}

		return "", nil

	case strings.Contains(cmd, usermodPath):
		user := lastField(cmd)
		if strings.Contains(cmd, testMarkerGroup) {
			f.marker[key(target, user)] = true
		}

		return "", nil

	case strings.Contains(cmd, userdelPath):
		user := lastField(cmd)
		delete(f.exists, key(target, user))
		delete(f.marker, key(target, user))

		return "", nil

	case strings.Contains(cmd, "getent group"):
		return f.markerLine(target), nil
	}

	return "", nil
}

// markerLine renders a getent group line listing the target's marker-group
// members, matching the format the sweep parses.
func (f *fakeExecutor) markerLine(target string) string {
	var members []string

	prefix := target + "|"
	for k, ok := range f.marker {
		if ok && strings.HasPrefix(k, prefix) {
			members = append(members, strings.TrimPrefix(k, prefix))
		}
	}

	return fmt.Sprintf("%s:x:900:%s\n", testMarkerGroup, strings.Join(members, ","))
}

// userExists reports whether the fake host has the user. target is a parameter
// (not hardcoded) so the helper works for multi-target sweep tests, even though
// the current tests all use a single host.
//
//nolint:unparam // target is intentionally general for multi-target callers
func (f *fakeExecutor) userExists(target, user string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.exists[key(target, user)]
}

func (f *fakeExecutor) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.calls...)
}

func fieldAfter(cmd, marker string) string {
	rest := cmd[strings.Index(cmd, marker)+len(marker):]

	return strings.Fields(rest)[0]
}

func lastField(cmd string) string {
	fields := strings.Fields(cmd)

	return fields[len(fields)-1]
}

func testProvisioner(exec Executor) *Provisioner {
	return New(exec, Options{
		AdminUser:   "gateway-admin",
		MarkerGroup: testMarkerGroup,
		Shell:       "/bin/bash",
		UIDMin:      900000,
		UIDMax:      999999,
	})
}

func countMatching(cmds []string, substr string) int {
	n := 0

	for _, c := range cmds {
		if strings.Contains(c, substr) {
			n++
		}
	}

	return n
}

func TestProvision_KeepCreatesIfMissing(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	osUser, release, err := prov.Provision(context.Background(), Grant{
		SSOUser: "bcameron@twingate.com",
		Target:  target,
		Mode:    accesspolicy.ProvisioningModeKeep,
		Groups:  []string{"sudo"},
	})
	require.NoError(t, err)
	assert.Equal(t, "bcameron-twingate-com", osUser)
	assert.True(t, fake.userExists(target, osUser), "keep mode must create the user")

	cmds := fake.commands()
	require.Equal(t, 1, countMatching(cmds, useraddPath), "expected exactly one useradd")

	var useradd string

	for _, c := range cmds {
		if strings.Contains(c, useraddPath) {
			useradd = c
		}
	}

	assert.Contains(t, useradd, "--create-home")
	assert.Contains(t, useradd, "--shell /bin/bash")
	assert.Contains(t, useradd, "--groups sudo")
	assert.NotContains(t, useradd, "--uid", "keep mode must not pin a UID")
	assert.NotContains(t, useradd, testMarkerGroup, "keep-mode users are not swept, so no marker group")

	// keep mode never deletes on release.
	release(context.Background())
	assert.True(t, fake.userExists(target, osUser), "keep mode must retain the user after release")
	assert.Zero(t, countMatching(fake.commands(), userdelPath))
}

func TestProvision_ExistingUserReconcilesGroups(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	fake.exists[key(target, "bcameron-twingate-com")] = true

	_, release, err := prov.Provision(context.Background(), Grant{
		SSOUser: "bcameron@twingate.com",
		Target:  target,
		Mode:    accesspolicy.ProvisioningModeKeep,
		Groups:  []string{"docker"},
	})
	require.NoError(t, err)

	defer release(context.Background())

	cmds := fake.commands()
	assert.Zero(t, countMatching(cmds, useraddPath), "existing user must not be re-created")
	require.Equal(t, 1, countMatching(cmds, usermodPath))

	var usermod string

	for _, c := range cmds {
		if strings.Contains(c, usermodPath) {
			usermod = c
		}
	}

	assert.Contains(t, usermod, "--append --groups docker")
}

func TestProvision_DropDeterministicUID(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	wantUID, err := DeriveUID("bcameron@twingate.com", 900000, 999999)
	require.NoError(t, err)

	_, release, err := prov.Provision(context.Background(), Grant{
		SSOUser: "bcameron@twingate.com",
		Target:  target,
		Mode:    accesspolicy.ProvisioningModeDrop,
		Groups:  []string{"sudo"},
	})
	require.NoError(t, err)

	var useradd string

	for _, c := range fake.commands() {
		if strings.Contains(c, useraddPath) {
			useradd = c
		}
	}

	require.NotEmpty(t, useradd)
	assert.Contains(t, useradd, fmt.Sprintf("--uid %d", wantUID))
	assert.Contains(t, useradd, "--groups "+testMarkerGroup+",sudo",
		"drop-mode users must carry the marker group first")

	// Release removes the user; re-provisioning must derive the same UID.
	release(context.Background())
	assert.False(t, fake.userExists(target, "bcameron-twingate-com"))

	_, release2, err := prov.Provision(context.Background(), Grant{
		SSOUser: "bcameron@twingate.com",
		Target:  target,
		Mode:    accesspolicy.ProvisioningModeDrop,
	})
	require.NoError(t, err)

	defer release2(context.Background())

	useradds := 0

	for _, c := range fake.commands() {
		if strings.Contains(c, useraddPath) {
			assert.Contains(t, c, fmt.Sprintf("--uid %d", wantUID))

			useradds++
		}
	}

	assert.Equal(t, 2, useradds, "each create derives the same deterministic UID")
}

func TestProvision_DropRefcountDelaysDelete(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	grant := Grant{SSOUser: "a@corp.io", Target: target, Mode: accesspolicy.ProvisioningModeDrop}

	osUser, release1, err := prov.Provision(context.Background(), grant)
	require.NoError(t, err)

	_, release2, err := prov.Provision(context.Background(), grant)
	require.NoError(t, err)

	assert.True(t, fake.userExists(target, osUser))

	// First release: another session is still active, so no delete.
	release1(context.Background())
	assert.True(t, fake.userExists(target, osUser), "user must survive while a session remains")
	assert.Zero(t, countMatching(fake.commands(), userdelPath))

	// Last release: user is removed.
	release2(context.Background())
	assert.False(t, fake.userExists(target, osUser), "last session end must remove the drop-mode user")
	assert.Equal(t, 1, countMatching(fake.commands(), userdelPath))
}

func TestProvision_EnsureUserErrorRollsBack(t *testing.T) {
	fake := newFakeExecutor()
	fake.failCmd = useraddPath
	fake.failWith = errors.New("useradd boom")
	prov := testProvisioner(fake)

	_, release, err := prov.Provision(context.Background(), Grant{
		SSOUser: "a@corp.io",
		Target:  "prod-01",
		Mode:    accesspolicy.ProvisioningModeDrop,
	})
	require.Error(t, err)
	assert.Nil(t, release, "no release func on failure")

	// Refcount rolled back: the (user,target) entry is gone.
	prov.mu.Lock()
	assert.Empty(t, prov.users)
	prov.mu.Unlock()
}

func TestProvision_InvalidIdentity(t *testing.T) {
	prov := testProvisioner(newFakeExecutor())

	_, _, err := prov.Provision(context.Background(), Grant{
		SSOUser: "@.@",
		Target:  "prod-01",
		Mode:    accesspolicy.ProvisioningModeKeep,
	})
	require.ErrorIs(t, err, ErrEmptyIdentity)
}
