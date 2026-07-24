// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package reload provides a small, reusable configuration hot-reload primitive.
//
// A Reloader re-reads the gateway configuration on demand (SIGHUP or a
// filesystem change), re-validates it, applies it to every registered
// subscriber, and — only if load, validation, and every subscriber all
// succeed — swaps it in as the current config. An unreadable, invalid, or
// unappliable configuration is rejected loudly and the previous configuration
// is kept, so a bad edit never takes the running gateway down or drops active
// sessions.
//
// # Scope of what a reload actually re-applies
//
// The reloader does not magically reconfigure every running subsystem. A
// successful reload re-validates and swaps the in-memory configuration and
// notifies subscribers, but a subsystem only picks up a change if it either
// (a) has its own watcher, or (b) registers a Subscriber that applies the
// change to its live state. In particular: the serving TLS certificate and key
// are hot-reloaded by the connect package's own cert watcher, independent of
// this reloader; most other settings (listener ports, protocol handlers, SSH
// CA, audit-log sinks) are read once at startup and require a gateway restart
// to take effect. Callers must not assume a "reload succeeded" log means an
// arbitrary setting is now live — only the subscribers that were registered
// have re-applied. This scoping is deliberate: reporting success for a change
// that was not actually applied is a security hazard (an operator may believe a
// tightened policy took effect when it did not).
package reload

import (
	"context"
	"errors"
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

// Subscriber applies the newly loaded, validated configuration to a subsystem's
// live state. A non-nil error fails the whole reload: the previous
// configuration is retained and Reload reports the failure, rather than
// swapping in a config that a subscriber could not fully apply. Subscribers
// should therefore be atomic — apply the change or return an error without
// leaving partial state.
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

// ErrSubscriberApply is returned when a subscriber fails to apply the reloaded
// configuration; the previous configuration is retained.
var ErrSubscriberApply = errors.New("subscriber failed to apply reloaded config")

// Reload re-reads and validates the configuration, then applies it to every
// subscriber. The new config becomes current only if load, validation, and all
// subscribers succeed. On any failure the previous config is kept and the error
// is returned — the reload is transactional, so a subscriber that cannot apply
// the change never leaves the gateway advertising a config it did not adopt.
func (r *Reloader) Reload() error {
	cfg, err := r.load()
	if err != nil {
		return fmt.Errorf("failed to reload config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("reloaded config is invalid: %w", err)
	}

	r.mu.RLock()
	subscribers := make([]Subscriber, len(r.subscribers))
	copy(subscribers, r.subscribers)
	r.mu.RUnlock()

	// Apply to subscribers before swapping so a failed apply keeps the previous
	// config current rather than exposing a half-applied one.
	for _, fn := range subscribers {
		if err := fn(cfg); err != nil {
			return fmt.Errorf("%w: %w", ErrSubscriberApply, err)
		}
	}

	r.mu.Lock()
	r.current = cfg
	r.mu.Unlock()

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

	// Be explicit about what a reload does and does not re-apply, so operators
	// do not read this as "every setting is now live". See the package doc.
	r.logger.Info("configuration re-validated and reload subscribers applied; " +
		"TLS certificates reload via their own watcher, all other configuration changes require a gateway restart to take effect")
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
