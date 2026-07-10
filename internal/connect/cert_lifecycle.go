// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package connect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"go.uber.org/zap"

	"gateway/internal/config"
	"gateway/internal/tlscert"
)

// certSource supplies the TLS leaf for the client-facing listener and runs any
// background maintenance (fsnotify hot-reload, or auto-leaf refresh). Both
// CertReloader and tlscert.LeafManager satisfy it, so the listener treats the
// stock and opt-in paths uniformly.
type certSource interface {
	GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	Run(ctx context.Context)
}

// newCertSource builds the certificate source for the listener. With
// tls.autoManage unset it returns the stock hot-reloading CertReloader unchanged
// (byte-for-byte upstream behavior). Otherwise it performs loud startup
// validation of the served leaf and, when autoLeaf is enabled, mints and manages
// the leaf in place of a static certificate file.
//
//nolint:ireturn // deliberately returns the certSource abstraction so the listener treats the stock reloader and the auto-leaf manager uniformly.
func newCertSource(tlsCfg config.TLSConfig, logger *zap.Logger) (certSource, error) {
	if tlsCfg.AutoManage == nil {
		return NewCertReloader(tlsCfg.CertificateFile, tlsCfg.PrivateKeyFile, logger), nil
	}

	if tlsCfg.AutoManage.AutoLeaf != nil && tlsCfg.AutoManage.AutoLeaf.Enabled {
		leaf := tlsCfg.AutoManage.AutoLeaf

		return tlscert.NewLeafManager(
			tlsCfg.AutoManage.SANs,
			leaf.GetTTL(),
			leaf.CACertFile,
			leaf.CAKeyFile,
			logger,
		)
	}

	// Static certificate served with loud startup validation. The returned
	// reloader re-runs the same validation on every hot-reload, so a later swap
	// to a CA/non-serverAuth/expired certificate is rejected in place of the
	// currently served good leaf rather than served unvalidated (reload TOCTOU).
	reloader := newValidatingCertReloader(tlsCfg, logger)

	if err := validateStaticLeaf(tlsCfg, logger); err != nil {
		return nil, err
	}

	return reloader, nil
}

// newValidatingCertReloader builds a CertReloader whose reload path re-validates
// the freshly loaded leaf before adopting it. On validation failure load returns
// an error, the reloader keeps the previously served leaf, and the watch loop
// logs loudly — mirroring tlscert.LeafManager's last-good-cert behavior.
func newValidatingCertReloader(tlsCfg config.TLSConfig, logger *zap.Logger) *CertReloader {
	reloader := NewCertReloader(tlsCfg.CertificateFile, tlsCfg.PrivateKeyFile, logger)

	sans := tlsCfg.AutoManage.SANs
	reloader.validate = func(cert *tls.Certificate) error {
		res, err := validateLeafCertificate(cert, sans, time.Now())
		if err != nil {
			return err
		}

		for _, warning := range res.Warnings {
			logger.Warn("TLS certificate SAN coverage gap", zap.String("detail", warning))
		}

		return nil
	}

	return reloader
}

// validateStaticLeaf loads the configured certificate synchronously at startup
// and runs loud validation, so a misprovisioned certificate fails immediately
// with actionable text rather than surfacing later as an opaque handshake error.
func validateStaticLeaf(tlsCfg config.TLSConfig, logger *zap.Logger) error {
	pair, err := tls.LoadX509KeyPair(tlsCfg.CertificateFile, tlsCfg.PrivateKeyFile)
	if err != nil {
		return fmt.Errorf("failed to load TLS certificate: %w", err)
	}

	res, err := validateLeafCertificate(&pair, tlsCfg.AutoManage.SANs, time.Now())
	if err != nil {
		return err
	}

	logger.Info("validated served TLS certificate", zap.Strings("sans", res.SANs))

	for _, warning := range res.Warnings {
		logger.Warn("TLS certificate SAN coverage gap", zap.String("detail", warning))
	}

	return nil
}

// validateLeafCertificate parses the served leaf from a loaded key pair (falling
// back to the raw chain when Leaf is unpopulated) and runs tlscert.ValidateLeaf
// against it at the given reference time.
func validateLeafCertificate(
	cert *tls.Certificate, sans []string, now time.Time,
) (tlscert.ValidationResult, error) {
	leaf := cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tlscert.ValidationResult{}, fmt.Errorf("failed to parse TLS certificate: %w", err)
		}

		leaf = parsed
	}

	return tlscert.ValidateLeaf(leaf, sans, now)
}
