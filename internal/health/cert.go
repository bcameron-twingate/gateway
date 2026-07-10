// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package health

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

var (
	// ErrNoCertificate is returned when a PEM file contains no certificate block.
	ErrNoCertificate = errors.New("no certificate found in file")
	// ErrCertificateExpired is returned when the serving certificate's NotAfter is in the past.
	ErrCertificateExpired = errors.New("certificate expired")
)

// CertificateExpiry parses the first certificate in the PEM file at path and
// returns its NotAfter time.
func CertificateExpiry(path string) (time.Time, error) {
	// #nosec G304 -- certificate path is from trusted operator configuration
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to read certificate %s: %w", path, err)
	}

	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}

		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return time.Time{}, fmt.Errorf("failed to parse certificate %s: %w", path, err)
			}

			return cert.NotAfter, nil
		}

		data = rest
	}

	return time.Time{}, fmt.Errorf("%w: %s", ErrNoCertificate, path)
}

// NewCertificateCheck returns a readiness check that passes when the serving
// certificate at path is loadable and not expired.
func NewCertificateCheck(path string) Check {
	return Check{
		Name: "tls-certificate",
		Func: func(_ context.Context) error {
			notAfter, err := CertificateExpiry(path)
			if err != nil {
				return err
			}

			if time.Now().After(notAfter) {
				return fmt.Errorf("%w at %s", ErrCertificateExpired, notAfter.Format(time.RFC3339))
			}

			return nil
		},
	}
}

// CertificateExpiryUnix returns the certificate's NotAfter as a Unix timestamp,
// or 0 when the certificate cannot be read. It is intended as a metric source.
func CertificateExpiryUnix(path string) float64 {
	notAfter, err := CertificateExpiry(path)
	if err != nil {
		return 0
	}

	return float64(notAfter.Unix())
}
