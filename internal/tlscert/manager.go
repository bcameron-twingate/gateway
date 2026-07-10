// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package tlscert

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
	"k8s.io/apimachinery/pkg/util/wait"
)

// minRefreshInterval bounds how frequently the manager re-mints, so a very short
// configured TTL cannot spin the refresh loop.
const minRefreshInterval = time.Minute

// LeafManager mints and serves the gateway's TLS leaf when tls.autoManage.autoLeaf
// is enabled. It refreshes the leaf before expiry and, when signing from an
// operator CA, re-mints when the CA files change on disk. It implements the same
// GetCertificate/Run shape as connect.CertReloader so it can be dropped into the
// listener's certificate source.
type LeafManager struct {
	sans       []string
	ttl        time.Duration
	caCertFile string
	caKeyFile  string
	logger     *zap.Logger

	// clock supplies the reference time for CA validity checks and leaf minting.
	// It defaults to time.Now and is overridden only in tests; it is never a
	// global mutable value.
	clock func() time.Time

	mu   sync.RWMutex
	ca   *caSigner
	cert *tls.Certificate
}

// NewLeafManager loads any configured CA, mints the initial leaf synchronously,
// and validates it. A returned error is fatal at startup — the gateway must not
// serve a leaf it could not produce or that failed validation. When caCertFile
// and caKeyFile are empty the leaf is self-signed.
func NewLeafManager(sans []string, ttl time.Duration, caCertFile, caKeyFile string, logger *zap.Logger) (*LeafManager, error) {
	m := &LeafManager{
		sans:       sans,
		ttl:        ttl,
		caCertFile: caCertFile,
		caKeyFile:  caKeyFile,
		logger:     logger,
		clock:      time.Now,
	}

	if caCertFile != "" {
		ca, err := loadCASigner(caCertFile, caKeyFile, m.clock())
		if err != nil {
			return nil, err
		}

		m.ca = ca
	}

	if err := m.refresh(); err != nil {
		return nil, err
	}

	return m, nil
}

// GetCertificate returns the current leaf for the TLS handshake.
func (m *LeafManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.cert, nil
}

// Run refreshes the leaf before it expires and, when a CA is configured, re-mints
// on CA file changes. It returns when ctx is canceled.
func (m *LeafManager) Run(ctx context.Context) {
	go m.runRefreshLoop(ctx)

	if m.caCertFile != "" {
		go wait.Until(func() {
			if err := m.watchCA(ctx); err != nil {
				m.logger.Error("failed to watch autoLeaf CA files, will retry later", zap.Error(err))
			}
		}, time.Minute, ctx.Done())
	}
}

// refresh mints a new leaf from the current signing material, validates it as a
// sanity check, and swaps it in atomically.
func (m *LeafManager) refresh() error {
	m.mu.RLock()
	ca := m.ca
	m.mu.RUnlock()

	now := m.clock()

	cert, err := mintLeaf(m.sans, m.ttl, ca, now)
	if err != nil {
		return fmt.Errorf("failed to mint TLS leaf: %w", err)
	}

	if _, err := ValidateLeaf(cert.Leaf, m.sans, now); err != nil {
		return fmt.Errorf("minted TLS leaf failed validation: %w", err)
	}

	m.mu.Lock()
	m.cert = cert
	m.mu.Unlock()

	m.logger.Info("minted TLS leaf certificate",
		zap.Strings("sans", leafSANs(cert.Leaf)),
		zap.Bool("self_signed", ca == nil),
		zap.Time("expires", cert.Leaf.NotAfter))

	return nil
}

func (m *LeafManager) runRefreshLoop(ctx context.Context) {
	interval := max(m.ttl/2, minRefreshInterval)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.refresh(); err != nil {
				m.logger.Error("failed to refresh TLS leaf", zap.Error(err))
			}
		}
	}
}

// reloadCA re-reads the CA key pair from disk, so leaves minted after a CA
// rotation chain to the new CA.
func (m *LeafManager) reloadCA() error {
	ca, err := loadCASigner(m.caCertFile, m.caKeyFile, m.clock())
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.ca = ca
	m.mu.Unlock()

	return nil
}

func (m *LeafManager) watchCA(ctx context.Context) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("error creating fsnotify watcher: %w", err)
	}
	defer watcher.Close()

	for _, f := range []string{m.caCertFile, m.caKeyFile} {
		if err := watcher.Add(f); err != nil {
			return fmt.Errorf("error adding watch for file %s: %w", f, err)
		}
	}

	m.logger.Info("watching autoLeaf CA files for changes")

	for {
		select {
		case event := <-watcher.Events:
			if err := m.handleCAEvent(event, watcher); err != nil {
				return err
			}
		case err := <-watcher.Errors:
			return fmt.Errorf("received error from watcher: %w", err)
		case <-ctx.Done():
			return nil
		}
	}
}

func (m *LeafManager) handleCAEvent(event fsnotify.Event, watcher *fsnotify.Watcher) error {
	if !event.Has(fsnotify.Remove) && !event.Has(fsnotify.Rename) {
		if err := m.reloadCA(); err != nil {
			m.logger.Error("failed to reload autoLeaf CA files", zap.Error(err))

			return nil
		}

		if err := m.refresh(); err != nil {
			m.logger.Error("failed to re-mint TLS leaf after CA change", zap.Error(err))
		}

		return nil
	}

	if err := watcher.Remove(event.Name); err != nil {
		m.logger.Info("failed to remove file watch, it may have been deleted", zap.Error(err))
	}

	return watcher.Add(event.Name)
}
