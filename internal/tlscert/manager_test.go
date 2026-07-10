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

	res, err := ValidateLeaf(cert.Leaf, sans)
	require.NoError(t, err)
	assert.Empty(t, res.Warnings)
}

func TestNewLeafManager_SelfSigned(t *testing.T) {
	sans := []string{"10.0.0.11", "ssh1.internal"}

	mgr, err := NewLeafManager(sans, time.Hour, "", "", zap.NewNop())
	require.NoError(t, err)

	cert, err := mgr.GetCertificate(nil)
	require.NoError(t, err)

	requireServesSANs(t, cert, sans)
	assert.Len(t, cert.Certificate, 1, "self-signed leaf serves only its own certificate")
}

func TestNewLeafManager_CASigned(t *testing.T) {
	sans := []string{"10.0.0.12", "ssh2.internal"}
	certFile, keyFile, caCert := writeCAFiles(t, t.TempDir())

	mgr, err := NewLeafManager(sans, time.Hour, certFile, keyFile, zap.NewNop())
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

func TestNewLeafManager_MissingCAFile(t *testing.T) {
	_, err := NewLeafManager([]string{"10.0.0.1"}, time.Hour, "/nonexistent/ca.crt", "/nonexistent/ca.key", zap.NewNop())
	require.Error(t, err)
}

func TestLeafManager_RefreshProducesNewCert(t *testing.T) {
	sans := []string{"10.0.0.11"}

	mgr, err := NewLeafManager(sans, time.Hour, "", "", zap.NewNop())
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
