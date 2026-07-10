// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package reload provides a small, reusable configuration hot-reload primitive.
//
// A Reloader re-reads the gateway configuration on demand (SIGHUP or a
// filesystem change), re-validates it, and — only if it is valid — swaps it in
// as the current config and notifies subscribers. An invalid or unreadable
// configuration is rejected loudly and the previous configuration is kept, so a
// bad edit never takes the running gateway down or drops active sessions.
//
// The primitive is deliberately generic: features that hold reloadable state
// (for example a policy table) register a Subscriber and receive the new config
// when a reload succeeds.
package reload

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"

	"gateway/internal/config"
)

// LoadFunc re-reads and returns the configuration from its source. It is called
// on every reload attempt.
type LoadFunc func() (*config.Config, error)

// Subscriber is notified with the new configuration after a successful reload.
// A returned error is logged as an operational warning but does not roll back
// the reload — the configuration has already been validated.
type Subscriber func(*config.Config) error

// debounce coalesces bursts of filesystem events (editors often emit several
// per save) into a single reload.
const debounce = 200 * time.Millisecond

// Reloader holds the current configuration and re-derives it on demand.
type Reloader struct {
	load   LoadFunc
	logger *zap.Logger

	mu          sync.RWMutex
	current     *config.Config
	subscribers []Subscriber
}

// New creates a Reloader seeded with an already-loaded, validated config.
func New(load LoadFunc, initial *config.Config, logger *zap.Logger) *Reloader {
	return &Reloader{
		load:    load,
		logger:  logger,
		current: initial,
	}
}

// Subscribe registers fn to be called with the new config after a successful
// reload. Subscribers are invoked in registration order.
func (r *Reloader) Subscribe(fn Subscriber) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.subscribers = append(r.subscribers, fn)
}

// Current returns the configuration currently in effect.
func (r *Reloader) Current() *config.Config {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.current
}

// Reload re-reads and validates the configuration. On success it becomes the
// current config and subscribers are notified. On failure the previous config
// is kept and the error is returned.
func (r *Reloader) Reload() error {
	cfg, err := r.load()
	if err != nil {
		return fmt.Errorf("failed to reload config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("reloaded config is invalid: %w", err)
	}

	r.mu.Lock()
	r.current = cfg
	subscribers := make([]Subscriber, len(r.subscribers))
	copy(subscribers, r.subscribers)
	r.mu.Unlock()

	for _, fn := range subscribers {
		if err := fn(cfg); err != nil {
			r.logger.Error("config reload subscriber failed to apply new config", zap.Error(err))
		}
	}

	return nil
}

// Run blocks until ctx is cancelled, triggering a reload on SIGHUP or whenever
// one of the watched paths changes. Watch paths may be individual files or
// directories (a drop-in directory, for example); unreadable paths are skipped
// with a warning rather than aborting the watch.
func (r *Reloader) Run(ctx context.Context, watchPaths ...string) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)

	defer signal.Stop(sigCh)

	events := r.startWatcher(ctx, watchPaths)

	var timer *time.Timer

	var timerCh <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-sigCh:
			r.logger.Info("received SIGHUP, reloading configuration")
			r.reloadLogged()
		case <-events:
			// Debounce filesystem event bursts.
			if timer == nil {
				timer = time.NewTimer(debounce)
				timerCh = timer.C
			} else {
				timer.Reset(debounce)
			}
		case <-timerCh:
			r.logger.Info("configuration file change detected, reloading")
			r.reloadLogged()
		}
	}
}

func (r *Reloader) reloadLogged() {
	if err := r.Reload(); err != nil {
		r.logger.Error("configuration reload failed, keeping previous configuration", zap.Error(err))

		return
	}

	r.logger.Info("configuration reloaded successfully")
}

// startWatcher sets up an fsnotify watcher on the given paths and returns a
// channel that receives a signal on each relevant change. It returns a nil
// channel when there is nothing to watch or the watcher cannot be created.
func (r *Reloader) startWatcher(ctx context.Context, watchPaths []string) <-chan struct{} {
	paths := dedupeWatchTargets(watchPaths)
	if len(paths) == 0 {
		return nil
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		r.logger.Error("failed to create config file watcher; SIGHUP reload still available", zap.Error(err))

		return nil
	}

	for _, path := range paths {
		if err := watcher.Add(path); err != nil {
			r.logger.Warn("failed to watch config path", zap.String("path", path), zap.Error(err))
		}
	}

	out := make(chan struct{}, 1)

	go func() {
		defer watcher.Close()

		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-watcher.Events:
				if !ok {
					return
				}

				select {
				case out <- struct{}{}:
				default:
				}
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}

				r.logger.Warn("config file watcher error", zap.Error(err))
			}
		}
	}()

	return out
}

// dedupeWatchTargets normalises watch paths: it watches the parent directory of
// each file (so atomic rename-based saves are caught) plus any directories
// given directly, with duplicates removed.
func dedupeWatchTargets(watchPaths []string) []string {
	seen := make(map[string]struct{})

	var targets []string

	add := func(p string) {
		if p == "" {
			return
		}

		if _, ok := seen[p]; ok {
			return
		}

		seen[p] = struct{}{}
		targets = append(targets, p)
	}

	for _, p := range watchPaths {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}

		if info.IsDir() {
			add(p)

			continue
		}

		add(filepath.Dir(p))
	}

	return targets
}
