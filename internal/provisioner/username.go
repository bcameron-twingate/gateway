// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
)

// maxUsernameLength bounds the derived OS username. Traditional Linux useradd
// rejects names longer than 32 characters, so the derivation truncates to
// exactly that length (appending a short identity hash so two long identities
// that share a prefix do not collapse onto the same account).
const maxUsernameLength = 32

// hashSuffixLen is the number of hex characters of the identity hash appended
// when a derived name is truncated, to disambiguate prefix collisions.
const hashSuffixLen = 6

// ErrEmptyIdentity is returned when an identity cannot yield any valid OS
// username characters (e.g. an empty or all-punctuation SSO identity).
var ErrEmptyIdentity = errors.New("identity yields no valid OS username")

// DeriveUsername maps an SSO identity to a deterministic, injection-safe OS
// username. The mapping lowercases the identity, replaces "@" and "." with "-",
// drops any remaining character outside [a-z0-9_-], collapses repeated and
// edge separators, and truncates to maxUsernameLength. The result always
// matches the shell-safe pattern the provisioner relies on, so it can be
// interpolated into a useradd/usermod command without further quoting.
//
// Example: "bcameron@twingate.com" -> "bcameron-twingate-com".
func DeriveUsername(identity string) (string, error) {
	lowered := strings.ToLower(strings.TrimSpace(identity))

	var b strings.Builder

	b.Grow(len(lowered))

	for _, r := range lowered {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			// Already valid Unix login-name characters, kept as-is.
			b.WriteRune(r)
		default:
			// Separators (@ . -) and any unsafe or exotic character become '-',
			// with runs collapsed below.
			b.WriteRune('-')
		}
	}

	name := collapseSeparators(b.String())
	if name == "" {
		return "", ErrEmptyIdentity
	}

	// A leading digit is not a portable first character for a Unix login name;
	// prefix "u-" so the result stays useradd-compatible.
	if name[0] >= '0' && name[0] <= '9' {
		name = "u-" + name
	}

	return truncateWithHash(name, identity), nil
}

// truncateWithHash returns name unchanged when it fits, otherwise truncates it
// and appends a short hash of the full identity. Without the hash, two distinct
// identities sharing a 32-char prefix would derive the same OS username and
// share one account, home directory, and audit attribution.
func truncateWithHash(name, identity string) string {
	if len(name) <= maxUsernameLength {
		return name
	}

	h := fnv.New32a()
	// Write never returns an error for the fnv hash.
	_, _ = h.Write([]byte(identity))
	suffix := fmt.Sprintf("%08x", h.Sum32())[:hashSuffixLen]

	base := strings.Trim(name[:maxUsernameLength-hashSuffixLen-1], "-")

	return base + "-" + suffix
}

// collapseSeparators reduces runs of '-' to a single '-' and trims leading and
// trailing separators.
func collapseSeparators(s string) string {
	var b strings.Builder

	b.Grow(len(s))

	prevSep := false

	for _, r := range s {
		if r == '-' {
			if !prevSep {
				b.WriteRune(r)
			}

			prevSep = true

			continue
		}

		b.WriteRune(r)

		prevSep = false
	}

	return strings.Trim(b.String(), "-")
}
