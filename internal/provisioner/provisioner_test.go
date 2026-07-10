// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gateway/internal/accesspolicy"
)

const testMarkerGroup = "twingate-managed"

// fakeUser models one account in the fake host's user database.
type fakeUser struct {
	uid     int
	managed bool // GECOS carries the managed marker (gateway-created)
	marker  bool // member of the marker group
	active  bool // has a live process (pgrep hit)
}

// fakeExecutor is a mock target-exec that simulates a Linux host's user database
// well enough to exercise the provisioner: it tracks accounts (UID, managed
// marker, marker-group membership, liveness) and records every command run.
type fakeExecutor struct {
	mu       sync.Mutex
	users    map[string]*fakeUser // key(target,user) -> account
	keepUID  int                  // auto-assigned UID for keep-mode creates
	calls    []string             // commands run, in order
	failCmd  string               // if a command contains this substring, Run fails
	failWith error
}

func newFakeExecutor() *fakeExecutor {
	return &fakeExecutor{users: make(map[string]*fakeUser), keepUID: 1000}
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
	case strings.Contains(cmd, "getent passwd"):
		return f.passwdLine(target, argAfter(cmd, "getent passwd ")), nil

	case strings.Contains(cmd, "getent group"):
		return f.markerLine(target), nil

	case strings.Contains(cmd, "pgrep -u "):
		if u := f.users[key(target, argAfter(cmd, "pgrep -u "))]; u != nil && u.active {
			return activeToken + "\n", nil
		}

		return idleToken + "\n", nil

	case strings.Contains(cmd, useraddPath):
		f.applyUseradd(target, cmd)

		return "", nil

	case strings.Contains(cmd, usermodPath):
		if u := f.users[key(target, lastField(cmd))]; u != nil && strings.Contains(cmd, testMarkerGroup) {
			u.marker = true
		}

		return "", nil

	case strings.Contains(cmd, userdelPath):
		delete(f.users, key(target, lastField(cmd)))

		return "", nil
	}

	return "", nil
}

// applyUseradd mutates the fake database to reflect a useradd command.
func (f *fakeExecutor) applyUseradd(target, cmd string) {
	u := &fakeUser{managed: strings.Contains(cmd, managedComment)}

	if strings.Contains(cmd, "--uid ") {
		u.uid, _ = strconv.Atoi(argAfter(cmd, "--uid "))
	} else {
		f.keepUID++
		u.uid = f.keepUID
	}

	if strings.Contains(cmd, testMarkerGroup) {
		u.marker = true
	}

	f.users[key(target, lastField(cmd))] = u
}

// passwdLine renders a getent passwd line for a name or numeric-UID lookup, or
// "" when no account matches.
func (f *fakeExecutor) passwdLine(target, arg string) string {
	if uid, err := strconv.Atoi(arg); err == nil {
		for k, u := range f.users {
			if strings.HasPrefix(k, target+"|") && u.uid == uid {
				return f.formatPasswd(strings.TrimPrefix(k, target+"|"), u)
			}
		}

		return ""
	}

	u := f.users[key(target, arg)]
	if u == nil {
		return ""
	}

	return f.formatPasswd(arg, u)
}

func (f *fakeExecutor) formatPasswd(name string, u *fakeUser) string {
	gecos := ""
	if u.managed {
		gecos = managedComment
	}

	return fmt.Sprintf("%s:x:%d:%d:%s:/home/%s:/bin/bash\n", name, u.uid, u.uid, gecos, name)
}

// markerLine renders a getent group line listing the target's marker-group
// members, matching the format the sweep parses.
func (f *fakeExecutor) markerLine(target string) string {
	var members []string

	prefix := target + "|"
	for k, u := range f.users {
		if u.marker && strings.HasPrefix(k, prefix) {
			members = append(members, strings.TrimPrefix(k, prefix))
		}
	}

	return fmt.Sprintf("%s:x:900:%s\n", testMarkerGroup, strings.Join(members, ","))
}

// userExists reports whether the fake host has the user.
//
//nolint:unparam // target is intentionally general for multi-target callers
func (f *fakeExecutor) userExists(target, user string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, ok := f.users[key(target, user)]

	return ok
}

func (f *fakeExecutor) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.calls...)
}

// seedManaged adds a gateway-managed account, as if a prior session created it.
func (f *fakeExecutor) seedManaged(target, user string, uid int, marker bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.users[key(target, user)] = &fakeUser{uid: uid, managed: true, marker: marker}
}

// seedUnmanaged adds a pre-existing account the gateway did not create.
func (f *fakeExecutor) seedUnmanaged(target, user string, uid int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.users[key(target, user)] = &fakeUser{uid: uid}
}

// setActive marks a seeded user as having live processes.
func (f *fakeExecutor) setActive(target, user string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if u := f.users[key(target, user)]; u != nil {
		u.active = true
	}
}

// argAfter returns the run of name/number characters immediately following
// marker in cmd (skipping a single leading space), so it works for both bare
// arguments and ones wrapped in $(...).
func argAfter(cmd, marker string) string {
	rest := cmd[strings.Index(cmd, marker)+len(marker):]

	var b strings.Builder

	for _, r := range rest {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			b.WriteRune(r)
		case r == ' ' && b.Len() == 0:
			// skip a single leading space
		default:
			return b.String()
		}
	}

	return b.String()
}

func lastField(cmd string) string {
	fields := strings.Fields(cmd)

	return fields[len(fields)-1]
}

func testProvisioner(exec Executor) *Provisioner {
	return New(exec, Options{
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

	// A gateway-managed account already exists (created by a prior session).
	fake.seedManaged(target, "bcameron-twingate-com", 1000, false)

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
	assert.Contains(t, usermod, "-- bcameron-twingate-com", "the user must follow an end-of-options terminator")
}

func TestProvision_ExistingUnmanagedAccountRejected(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	// A pre-existing, non-gateway account collides with the derived name.
	fake.seedUnmanaged(target, "bcameron-twingate-com", 1000)

	_, release, err := prov.Provision(context.Background(), Grant{
		SSOUser: "bcameron@twingate.com",
		Target:  target,
		Mode:    accesspolicy.ProvisioningModeKeep,
		Groups:  []string{"docker"},
	})
	require.ErrorIs(t, err, ErrUnmanagedAccount, "must not adopt or escalate an unmanaged account")
	assert.Nil(t, release)

	// The unmanaged account must be left completely untouched.
	assert.Zero(t, countMatching(fake.commands(), usermodPath))
	assert.Zero(t, countMatching(fake.commands(), userdelPath))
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

func TestProvision_DropUIDCollisionPicksNextFree(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	derived, err := DeriveUID("collide@corp.io", 900000, 999999)
	require.NoError(t, err)

	// A different account already occupies the deterministic UID.
	fake.seedUnmanaged(target, "someone-else", derived)

	_, release, err := prov.Provision(context.Background(), Grant{
		SSOUser: "collide@corp.io",
		Target:  target,
		Mode:    accesspolicy.ProvisioningModeDrop,
	})
	require.NoError(t, err)

	defer release(context.Background())

	fake.mu.Lock()
	created := fake.users[key(target, "collide-corp-io")]
	fake.mu.Unlock()

	require.NotNil(t, created, "the colliding identity must still be provisioned")
	assert.NotEqual(t, derived, created.uid, "must not reuse a UID owned by another account")
	assert.GreaterOrEqual(t, created.uid, 900000)
	assert.LessOrEqual(t, created.uid, 999999)
}

func TestProvision_DropDefersRemovalWhileActive(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	osUser, release, err := prov.Provision(context.Background(), Grant{
		SSOUser: "a@corp.io",
		Target:  target,
		Mode:    accesspolicy.ProvisioningModeDrop,
	})
	require.NoError(t, err)

	// The user has a live process (e.g. an active session on a peer gateway).
	fake.setActive(target, osUser)

	release(context.Background())

	assert.True(t, fake.userExists(target, osUser), "a user with live processes must not be removed")
	assert.Zero(t, countMatching(fake.commands(), userdelPath))
}

// TestProvision_ConcurrentDropNoRace exercises the delete/re-create race
// directly: many goroutines provision and release the same drop-mode key while a
// sweeper reconciles the target. Run under -race, it asserts the locking holds
// (no panic/deadlock) and every account and refcount entry is cleaned up.
func TestProvision_ConcurrentDropNoRace(t *testing.T) {
	fake := newFakeExecutor()
	prov := testProvisioner(fake)

	const target = "prod-01"

	grant := Grant{SSOUser: "race@corp.io", Target: target, Mode: accesspolicy.ProvisioningModeDrop}

	var provWg sync.WaitGroup

	for range 8 {
		provWg.Go(func() {
			for range 25 {
				_, release, err := prov.Provision(context.Background(), grant)
				if err == nil {
					release(context.Background())
				}
			}
		})
	}

	sweepStop := make(chan struct{})

	var sweepWg sync.WaitGroup

	sweepWg.Go(func() {
		for {
			select {
			case <-sweepStop:
				return
			default:
				_ = prov.Reconcile(context.Background(), target)
			}
		}
	})

	provWg.Wait()
	close(sweepStop)
	sweepWg.Wait()

	// With no sessions left, a final reconcile removes any lingering account.
	require.NoError(t, prov.Reconcile(context.Background(), target))

	prov.mu.Lock()
	assert.Empty(t, prov.users, "no refcount entries must leak after all sessions end")
	prov.mu.Unlock()

	assert.False(t, fake.userExists(target, "race-corp-io"))
}
