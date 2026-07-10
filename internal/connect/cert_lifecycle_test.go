// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package connect

import (
	"crypto/ed25519"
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
	"go.uber.org/zap"

	"gateway/internal/config"
	"gateway/internal/tlscert"
)

// writeGoodLeaf writes a valid ed25519 server leaf (serverAuth, not a CA) and its
// key into dir, returning their paths.
func writeGoodLeaf(t *testing.T, dir string, sans []string) (certFile, keyFile string) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gateway"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              sans,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)

	certFile = filepath.Join(dir, "tls.crt")
	keyFile = filepath.Join(dir, "tls.key")

	require.NoError(t, os.WriteFile(certFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))

	return certFile, keyFile
}

func TestNewCertSource_StockWhenAutoManageNil(t *testing.T) {
	src, err := newCertSource(config.TLSConfig{
		CertificateFile: "../../test/data/proxy/tls.crt",
		PrivateKeyFile:  "../../test/data/proxy/tls.key",
	}, zap.NewNop())
	require.NoError(t, err)

	_, ok := src.(*CertReloader)
	assert.True(t, ok, "stock path should use the hot-reloading CertReloader")
}

func TestNewCertSource_StaticValidationRejectsCACert(t *testing.T) {
	// The shared test fixture is a CA:TRUE certificate; opting into autoManage
	// must reject serving it as a leaf.
	_, err := newCertSource(config.TLSConfig{
		CertificateFile: "../../test/data/proxy/tls.crt",
		PrivateKeyFile:  "../../test/data/proxy/tls.key",
		AutoManage:      &config.TLSAutoManageConfig{},
	}, zap.NewNop())

	require.ErrorIs(t, err, tlscert.ErrCertIsCA)
}

func TestNewCertSource_StaticValidationPassesGoodLeaf(t *testing.T) {
	certFile, keyFile := writeGoodLeaf(t, t.TempDir(), []string{"ssh1.internal"})

	src, err := newCertSource(config.TLSConfig{
		CertificateFile: certFile,
		PrivateKeyFile:  keyFile,
		AutoManage:      &config.TLSAutoManageConfig{SANs: []string{"ssh1.internal"}},
	}, zap.NewNop())
	require.NoError(t, err)

	_, ok := src.(*CertReloader)
	assert.True(t, ok, "validated static path still hot-reloads via CertReloader")
}

func TestNewCertSource_AutoLeafServesMintedCert(t *testing.T) {
	sans := []string{"10.0.0.11", "ssh1.internal"}

	src, err := newCertSource(config.TLSConfig{
		AutoManage: &config.TLSAutoManageConfig{
			SANs:     sans,
			AutoLeaf: &config.TLSAutoLeafConfig{Enabled: true, TTL: time.Hour},
		},
	}, zap.NewNop())
	require.NoError(t, err)

	cert, err := src.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)

	for _, san := range sans {
		require.NoErrorf(t, cert.Leaf.VerifyHostname(san), "minted leaf should cover %q", san)
	}
}
