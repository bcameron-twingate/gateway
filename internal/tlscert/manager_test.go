// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package tlscert

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func requireServesSANs(t *testing.T, cert *tls.Certificate, sans []string) {
	t.Helper()

	require.NotNil(t, cert)
	require.NotNil(t, cert.Leaf)
	assert.False(t, cert.Leaf.IsCA, "minted leaf must not be a CA")

	for _, san := range sans {
		require.NoErrorf(t, cert.Leaf.VerifyHostname(san), "leaf should cover SAN %q", san)
	}

	res, err := ValidateLeaf(cert.Leaf, sans, time.Now())
	require.NoError(t, err)
	assert.Empty(t, res.Warnings)
}

func TestNewLeafManager_SelfSigned(t *testing.T) {
	sans := []string{"10.0.0.11", "ssh1.internal"}

	mgr, err := NewLeafManager(sans, 90*24*time.Hour, "", "", zap.NewNop())
	require.NoError(t, err)

	cert, err := mgr.GetCertificate(nil)
	require.NoError(t, err)

	requireServesSANs(t, cert, sans)
	assert.Len(t, cert.Certificate, 1, "self-signed leaf serves only its own certificate")
}

func TestNewLeafManager_CASigned(t *testing.T) {
	sans := []string{"10.0.0.12", "ssh2.internal"}
	certFile, keyFile, caCert := writeCAFiles(t, t.TempDir())

	mgr, err := NewLeafManager(sans, 90*24*time.Hour, certFile, keyFile, zap.NewNop())
	require.NoError(t, err)

	cert, err := mgr.GetCertificate(nil)
	require.NoError(t, err)

	requireServesSANs(t, cert, sans)
	require.Len(t, cert.Certificate, 2, "CA-signed leaf serves the leaf and the CA")

	// The minted leaf must chain to the configured CA.
	require.NoError(t, cert.Leaf.CheckSignatureFrom(caCert))
	assert.Equal(t, caCert.Raw, cert.Certificate[1])
}

func TestNewLeafManager_CANotCARejected(t *testing.T) {
	// A non-CA certificate supplied as the signing CA must fail loudly at startup.
	certFile, keyFile := writeNonCAPairFiles(t, t.TempDir())

	_, err := NewLeafManager([]string{"10.0.0.1"}, time.Hour, certFile, keyFile, zap.NewNop())
	require.ErrorIs(t, err, ErrAutoLeafCANotCA)
}

func TestNewLeafManager_ExpiredCARejected(t *testing.T) {
	// A CA whose validity window has already ended must fail loudly at startup
	// rather than silently signing leaves that break every handshake.
	now := time.Now()
	certFile, keyFile, _ := writeCAFilesWindow(t, t.TempDir(), now.Add(-48*time.Hour), now.Add(-time.Hour))

	_, err := NewLeafManager([]string{"10.0.0.1"}, time.Hour, certFile, keyFile, zap.NewNop())
	require.ErrorIs(t, err, ErrAutoLeafCAExpired)
}

func TestNewLeafManager_NotYetValidCARejected(t *testing.T) {
	now := time.Now()
	certFile, keyFile, _ := writeCAFilesWindow(t, t.TempDir(), now.Add(time.Hour), now.Add(48*time.Hour))

	_, err := NewLeafManager([]string{"10.0.0.1"}, time.Hour, certFile, keyFile, zap.NewNop())
	require.ErrorIs(t, err, ErrAutoLeafCANotYetValid)
}

func TestMintLeaf_NotAfterClampedToCA(t *testing.T) {
	// A leaf must never outlive its signing CA: with a TTL longer than the CA's
	// remaining validity, the minted leaf's NotAfter is clamped to the CA's.
	now := time.Now()
	caNotAfter := now.Add(time.Hour)
	certFile, keyFile, _ := writeCAFilesWindow(t, t.TempDir(), now.Add(-time.Hour), caNotAfter)

	ca, err := loadCASigner(certFile, keyFile, now)
	require.NoError(t, err)

	cert, err := mintLeaf([]string{"10.0.0.1"}, 24*time.Hour, ca, now)
	require.NoError(t, err)
	assert.WithinDuration(t, caNotAfter, cert.Leaf.NotAfter, time.Second,
		"leaf NotAfter should be clamped to the CA NotAfter")
}

func TestMintLeaf_NotAfterUsesTTLWhenWithinCA(t *testing.T) {
	// When the TTL fits inside the CA's remaining validity, the leaf uses the TTL.
	now := time.Now()
	certFile, keyFile, _ := writeCAFilesWindow(t, t.TempDir(), now.Add(-time.Hour), now.Add(30*24*time.Hour))

	ca, err := loadCASigner(certFile, keyFile, now)
	require.NoError(t, err)

	cert, err := mintLeaf([]string{"10.0.0.1"}, time.Hour, ca, now)
	require.NoError(t, err)
	assert.WithinDuration(t, now.Add(time.Hour), cert.Leaf.NotAfter, time.Second,
		"leaf NotAfter should follow the TTL when it fits within the CA window")
}

func TestNewLeafManager_MissingCAFile(t *testing.T) {
	_, err := NewLeafManager([]string{"10.0.0.1"}, time.Hour, "/nonexistent/ca.crt", "/nonexistent/ca.key", zap.NewNop())
	require.Error(t, err)
}

func TestLeafManager_RefreshProducesNewCert(t *testing.T) {
	sans := []string{"10.0.0.11"}

	mgr, err := NewLeafManager(sans, 90*24*time.Hour, "", "", zap.NewNop())
	require.NoError(t, err)

	first, err := mgr.GetCertificate(nil)
	require.NoError(t, err)

	require.NoError(t, mgr.refresh())

	second, err := mgr.GetCertificate(nil)
	require.NoError(t, err)

	assert.NotEqual(t, first.Leaf.SerialNumber, second.Leaf.SerialNumber,
		"refresh should mint a fresh leaf with a new serial number")
	requireServesSANs(t, second, sans)
}
