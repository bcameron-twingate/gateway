// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package tlscert provides opt-in TLS leaf-certificate validation and automatic
// leaf minting for the gateway's client-facing listener. It is only exercised
// when the tls.autoManage config section is present; with that section nil the
// gateway serves the operator's static certificate unchanged.
package tlscert

import (
	"crypto/x509"
	"errors"
	"fmt"
)

var (
	// ErrCertIsCA is returned when a CA certificate is configured as the served
	// leaf. This is the single most common misprovisioning: swapping the CA
	// certificate in for the server certificate, which surfaces downstream as an
	// opaque "TLS handshake EOF" / "connection reset".
	ErrCertIsCA = errors.New(
		"configured TLS certificate is a CA certificate (CA:TRUE), not a server leaf — " +
			"you may have swapped the CA certificate in for the server certificate")

	// ErrMissingServerAuth is returned when the leaf carries extended key usages
	// but none of them permit TLS server authentication.
	ErrMissingServerAuth = errors.New(
		"configured TLS certificate is missing the serverAuth extended key usage; " +
			"it cannot be used as a TLS server certificate")
)

// ValidationResult reports what a served leaf covers and any non-fatal concerns.
type ValidationResult struct {
	// SANs lists every subject alternative name on the leaf (DNS names followed
	// by textual IP addresses), for logging at startup.
	SANs []string

	// Warnings holds one entry per configured address not covered by the leaf.
	// These are non-fatal: the certificate is served, but connections to those
	// resources will fail hostname verification on the client.
	Warnings []string
}

// ValidateLeaf performs loud validation of a certificate intended to be served
// as a TLS server leaf. It returns a hard error for misprovisioning that breaks
// TLS outright (a CA certificate served as a leaf, or extended key usages that
// exclude serverAuth), and populates Warnings with each expectedSAN the leaf
// does not cover. A certificate with no extended key usages is treated as valid
// for any usage, matching the Go TLS stack.
func ValidateLeaf(cert *x509.Certificate, expectedSANs []string) (ValidationResult, error) {
	var res ValidationResult

	if cert.IsCA {
		return res, ErrCertIsCA
	}

	if !hasServerAuth(cert) {
		return res, ErrMissingServerAuth
	}

	res.SANs = leafSANs(cert)

	for _, want := range expectedSANs {
		if cert.VerifyHostname(want) != nil {
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("configured address %q is not covered by any certificate SAN", want))
		}
	}

	return res, nil
}

// hasServerAuth reports whether cert may be used for TLS server authentication.
// An empty extended-key-usage list means the certificate is unrestricted.
func hasServerAuth(cert *x509.Certificate) bool {
	if len(cert.ExtKeyUsage) == 0 {
		return true
	}

	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageAny {
			return true
		}
	}

	return false
}

// leafSANs returns the DNS and IP subject alternative names on cert as strings.
func leafSANs(cert *x509.Certificate) []string {
	sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	sans = append(sans, cert.DNSNames...)

	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}

	return sans
}
