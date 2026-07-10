// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package tlscert

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// selfSigned builds a self-signed certificate from tmpl for use in tests. When
// tmpl leaves NotBefore/NotAfter unset it defaults to a wide validity window
// (one hour ago to one year out) so far-future-expiry is the norm; tests that
// exercise the validity-window checks pre-set the window explicitly.
func selfSigned(t *testing.T, tmpl *x509.Certificate) *x509.Certificate {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = big.NewInt(1)
	}

	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}

	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(365 * 24 * time.Hour)
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return cert
}

// writeCAFiles generates an ed25519 CA and writes its cert and key PEM files into
// dir, returning their paths and the parsed CA certificate.
func writeCAFiles(t *testing.T, dir string) (certFile, keyFile string, caCert *x509.Certificate) {
	t.Helper()

	return writeCAFilesWindow(t, dir, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour))
}

// writeCAFilesWindow is writeCAFiles with an explicit validity window, for
// exercising expired / not-yet-valid CA rejection.
func writeCAFilesWindow(
	t *testing.T, dir string, notBefore, notAfter time.Time,
) (certFile, keyFile string, caCert *x509.Certificate) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)

	caCert, err = x509.ParseCertificate(der)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)

	certFile = filepath.Join(dir, "ca.crt")
	keyFile = filepath.Join(dir, "ca.key")

	require.NoError(t, os.WriteFile(certFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))

	return certFile, keyFile, caCert
}

// writeNonCAPairFiles writes a self-signed non-CA leaf and its matching key to
// dir, for exercising the "CA file is not actually a CA" rejection path.
func writeNonCAPairFiles(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "not-a-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)

	certFile = filepath.Join(dir, "leaf.crt")
	keyFile = filepath.Join(dir, "leaf.key")

	require.NoError(t, os.WriteFile(certFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))

	return certFile, keyFile
}

func TestValidateLeaf(t *testing.T) {
	goodLeaf := selfSigned(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "gateway"},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"ssh1.internal"},
		IPAddresses:           []net.IP{net.ParseIP("10.0.0.11")},
	})

	now := time.Now()

	tests := []struct {
		name         string
		cert         *x509.Certificate
		expectedSANs []string
		now          time.Time
		wantErr      error
		wantSANs     []string
		wantWarnings int
	}{
		{
			name:         "good leaf with covered SANs",
			cert:         goodLeaf,
			expectedSANs: []string{"ssh1.internal", "10.0.0.11"},
			wantSANs:     []string{"ssh1.internal", "10.0.0.11"},
			wantWarnings: 0,
		},
		{
			name: "expired leaf is rejected",
			cert: selfSigned(t, &x509.Certificate{
				Subject:               pkix.Name{CommonName: "expired"},
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true,
				DNSNames:              []string{"host.internal"},
				NotBefore:             now.Add(-2 * time.Hour),
				NotAfter:              now.Add(-time.Hour),
			}),
			wantErr: ErrLeafExpired,
		},
		{
			name: "not-yet-valid leaf is rejected",
			cert: selfSigned(t, &x509.Certificate{
				Subject:               pkix.Name{CommonName: "future"},
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true,
				DNSNames:              []string{"host.internal"},
				NotBefore:             now.Add(time.Hour),
				NotAfter:              now.Add(2 * time.Hour),
			}),
			wantErr: ErrLeafNotYetValid,
		},
		{
			name: "leaf near expiry is accepted with a warning",
			cert: selfSigned(t, &x509.Certificate{
				Subject:               pkix.Name{CommonName: "near-expiry"},
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true,
				DNSNames:              []string{"host.internal"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(7 * 24 * time.Hour),
			}),
			expectedSANs: []string{"host.internal"},
			wantSANs:     []string{"host.internal"},
			wantWarnings: 1,
		},
		{
			name: "CA certificate served as leaf is rejected",
			cert: selfSigned(t, &x509.Certificate{
				Subject:               pkix.Name{CommonName: "ca"},
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              x509.KeyUsageCertSign,
			}),
			wantErr: ErrCertIsCA,
		},
		{
			name: "leaf without serverAuth EKU is rejected",
			cert: selfSigned(t, &x509.Certificate{
				Subject:               pkix.Name{CommonName: "client-only"},
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				BasicConstraintsValid: true,
			}),
			wantErr: ErrMissingServerAuth,
		},
		{
			name: "leaf with no EKU is accepted as unrestricted",
			cert: selfSigned(t, &x509.Certificate{
				Subject:               pkix.Name{CommonName: "no-eku"},
				BasicConstraintsValid: true,
				DNSNames:              []string{"host.internal"},
			}),
			wantSANs:     []string{"host.internal"},
			wantWarnings: 0,
		},
		{
			name:         "uncovered expected SAN produces a warning",
			cert:         goodLeaf,
			expectedSANs: []string{"ssh1.internal", "10.0.0.99", "ssh2.internal"},
			wantSANs:     []string{"ssh1.internal", "10.0.0.11"},
			wantWarnings: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			at := tt.now
			if at.IsZero() {
				at = now
			}

			res, err := ValidateLeaf(tt.cert, tt.expectedSANs, at)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
			assert.ElementsMatch(t, tt.wantSANs, res.SANs)
			assert.Len(t, res.Warnings, tt.wantWarnings)
		})
	}
}
