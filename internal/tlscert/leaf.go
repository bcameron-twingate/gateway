// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package tlscert

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

const clockSkewAllowance = 5 * time.Minute

var (
	// ErrAutoLeafCANotCA is returned when the configured signing certificate is
	// not a CA (CA:TRUE=false) and therefore cannot sign leaves that clients
	// would accept.
	ErrAutoLeafCANotCA = errors.New(
		"configured autoLeaf CA certificate is not a CA (CA:TRUE=false); it cannot sign leaves")

	// ErrAutoLeafCAKeyType is returned when the CA private key does not implement
	// crypto.Signer.
	ErrAutoLeafCAKeyType = errors.New("configured autoLeaf CA private key is not a signing key")

	// ErrAutoLeafCANotYetValid is returned when the configured signing CA's
	// validity window has not started yet. Signing leaves with it would produce
	// certificates that fail every handshake, so we fail loudly at startup.
	ErrAutoLeafCANotYetValid = errors.New(
		"configured autoLeaf CA certificate is not yet valid; it cannot sign leaves")

	// ErrAutoLeafCAExpired is returned when the configured signing CA has expired.
	// Leaves it signs would fail every handshake, so we fail loudly at startup.
	ErrAutoLeafCAExpired = errors.New(
		"configured autoLeaf CA certificate has expired; it cannot sign leaves")
)

// caSigner holds a loaded X.509 CA used to sign minted leaves.
type caSigner struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// loadCASigner loads and validates an operator-supplied X.509 CA key pair. The
// now reference time is used to reject a CA whose validity window does not
// currently contain it, so an expired or not-yet-valid CA fails loudly at
// startup rather than silently signing leaves that break every handshake.
func loadCASigner(certFile, keyFile string, now time.Time) (*caSigner, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load autoLeaf CA key pair: %w", err)
	}

	caCert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("failed to parse autoLeaf CA certificate: %w", err)
	}

	if !caCert.IsCA {
		return nil, ErrAutoLeafCANotCA
	}

	if now.Before(caCert.NotBefore) {
		return nil, fmt.Errorf("%w (valid from %s)", ErrAutoLeafCANotYetValid,
			caCert.NotBefore.Format(time.RFC3339))
	}

	if now.After(caCert.NotAfter) {
		return nil, fmt.Errorf("%w (expired at %s)", ErrAutoLeafCAExpired,
			caCert.NotAfter.Format(time.RFC3339))
	}

	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, ErrAutoLeafCAKeyType
	}

	return &caSigner{cert: caCert, key: signer}, nil
}

// mintLeaf creates a fresh ed25519 server leaf covering sans and valid for ttl,
// measured from the now reference time. When ca is non-nil the leaf is signed by
// it, the CA certificate is appended to the served chain, and the leaf's NotAfter
// is capped at the CA's NotAfter so a leaf never outlives its signer; otherwise
// the leaf is self-signed (waterfall behavior).
func mintLeaf(sans []string, ttl time.Duration, ca *caSigner, now time.Time) (*tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate leaf key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)

	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	dnsNames, ipAddrs := splitSANs(sans)

	notAfter := now.Add(ttl)

	var (
		parent    *x509.Certificate
		signerKey crypto.Signer = priv
	)

	if ca != nil {
		parent = ca.cert
		signerKey = ca.key

		// Never mint a leaf that outlives its signer: an operator monitoring the
		// leaf's expiry would otherwise miss the CA expiring underneath it.
		if ca.cert.NotAfter.Before(notAfter) {
			notAfter = ca.cert.NotAfter
		}
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName(sans)},
		NotBefore:             now.Add(-clockSkewAllowance),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	if parent == nil {
		parent = template
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signerKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create leaf certificate: %w", err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("failed to parse minted leaf: %w", err)
	}

	chain := [][]byte{der}
	if ca != nil {
		chain = append(chain, ca.cert.Raw)
	}

	return &tls.Certificate{
		Certificate: chain,
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

// splitSANs partitions SAN entries into DNS names and parsed IP addresses.
func splitSANs(sans []string) (dnsNames []string, ipAddrs []net.IP) {
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, s)
		}
	}

	return dnsNames, ipAddrs
}

// commonName returns a subject CN for the minted leaf. The CN is cosmetic in a
// SAN-verified world; the first SAN is used when available.
func commonName(sans []string) string {
	if len(sans) > 0 {
		return sans[0]
	}

	return "twingate-gateway"
}
