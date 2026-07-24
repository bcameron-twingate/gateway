// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package health

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTestCert(t *testing.T, notAfter time.Time) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    notAfter.Add(-time.Hour),
		NotAfter:     notAfter,
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "cert.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(path, pemBytes, 0o600))

	return path
}

func TestCertificateExpiry_ReadsNotAfter(t *testing.T) {
	notAfter := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	path := writeTestCert(t, notAfter)

	got, err := CertificateExpiry(path)
	require.NoError(t, err)

	assert.WithinDuration(t, notAfter, got, time.Second)
}

func TestCertificateExpiry_MissingFileErrors(t *testing.T) {
	_, err := CertificateExpiry(filepath.Join(t.TempDir(), "nope.pem"))
	require.Error(t, err)
}

func TestCertificateCheck_ValidCertPasses(t *testing.T) {
	path := writeTestCert(t, time.Now().Add(24*time.Hour))

	check := NewCertificateCheck(path)
	require.Equal(t, "tls-certificate", check.Name)
	assert.NoError(t, check.Func(context.Background()))
}

func TestCertificateCheck_ExpiredCertFails(t *testing.T) {
	path := writeTestCert(t, time.Now().Add(-time.Minute))

	check := NewCertificateCheck(path)
	assert.Error(t, check.Func(context.Background()))
}

func TestCertificateCheck_MissingCertFails(t *testing.T) {
	check := NewCertificateCheck(filepath.Join(t.TempDir(), "missing.pem"))
	assert.Error(t, check.Func(context.Background()))
}

func TestCertificateExpiryUnix_ReturnsNotAfter(t *testing.T) {
	notAfter := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	path := writeTestCert(t, notAfter)

	assert.InDelta(t, float64(notAfter.Unix()), CertificateExpiryUnix(path), 0.5)
}

func TestCertificateExpiryUnix_ZeroOnError(t *testing.T) {
	assert.InDelta(t, 0.0, CertificateExpiryUnix(filepath.Join(t.TempDir(), "missing.pem")), 0.0001)
}
