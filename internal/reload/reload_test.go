// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package reload

import (
	"errors"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"gateway/internal/config"
)

func validConfig(network string) *config.Config {
	return &config.Config{
		Twingate:    config.TwingateConfig{Network: network},
		Port:        8443,
		MetricsPort: 9090,
		TLS:         config.TLSConfig{CertificateFile: "/tmp/cert", PrivateKeyFile: "/tmp/key"},
		WebApp:      &config.WebAppConfig{},
	}
}

func TestReload_ValidConfigSwapsAndNotifies(t *testing.T) {
	initial := validConfig("initial")
	next := validConfig("next")

	r := New(func() (*config.Config, error) { return next, nil }, initial, zap.NewNop())

	var notified *config.Config

	r.Subscribe(func(c *config.Config) error {
		notified = c

		return nil
	})

	require.NoError(t, r.Reload())

	assert.Same(t, next, r.Current())
	assert.Same(t, next, notified)
}

func TestReload_LoadErrorKeepsOldConfigAndSkipsSubscribers(t *testing.T) {
	initial := validConfig("initial")

	r := New(func() (*config.Config, error) { return nil, errors.New("boom") }, initial, zap.NewNop())

	called := false

	r.Subscribe(func(_ *config.Config) error {
		called = true

		return nil
	})

	require.Error(t, r.Reload())

	assert.Same(t, initial, r.Current())
	assert.False(t, called, "subscribers must not be notified when load fails")
}

func TestReload_InvalidConfigKeepsOldConfigAndSkipsSubscribers(t *testing.T) {
	initial := validConfig("initial")
	invalid := &config.Config{} // missing twingate.network etc.

	r := New(func() (*config.Config, error) { return invalid, nil }, initial, zap.NewNop())

	called := false

	r.Subscribe(func(_ *config.Config) error {
		called = true

		return nil
	})

	require.Error(t, r.Reload())

	assert.Same(t, initial, r.Current())
	assert.False(t, called, "subscribers must not be notified when config is invalid")
}

func TestReload_NotifiesAllSubscribers(t *testing.T) {
	initial := validConfig("initial")
	next := validConfig("next")

	r := New(func() (*config.Config, error) { return next, nil }, initial, zap.NewNop())

	var count int

	increment := func(_ *config.Config) error {
		count++

		return nil
	}

	r.Subscribe(increment)
	r.Subscribe(increment)

	require.NoError(t, r.Reload())

	assert.Equal(t, 2, count)
}

func TestReload_SubscriberErrorStillSwapsConfig(t *testing.T) {
	initial := validConfig("initial")
	next := validConfig("next")

	r := New(func() (*config.Config, error) { return next, nil }, initial, zap.NewNop())

	r.Subscribe(func(_ *config.Config) error { return errors.New("apply failed") })

	// A subscriber failing to apply is an operational warning, not a reload
	// failure: the new config is valid, so it becomes current.
	require.NoError(t, r.Reload())
	assert.Same(t, next, r.Current())
}

func TestRun_SIGHUPTriggersReload(t *testing.T) {
	initial := validConfig("initial")
	next := validConfig("next")

	r := New(func() (*config.Config, error) { return next, nil }, initial, zap.NewNop())

	var (
		mu       sync.Mutex
		notified bool
	)

	done := make(chan struct{})

	r.Subscribe(func(_ *config.Config) error {
		mu.Lock()
		notified = true
		mu.Unlock()
		close(done)

		return nil
	})

	go r.Run(t.Context())

	// Give Run a moment to install the signal handler before raising SIGHUP.
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SIGHUP did not trigger a reload within 2s")
	}

	mu.Lock()
	defer mu.Unlock()

	assert.True(t, notified)
}
