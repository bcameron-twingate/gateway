// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"errors"
	"strings"
)

// maxUsernameLength bounds the derived OS username. Traditional Linux useradd
// rejects names longer than 32 characters, so the derivation truncates to keep
// well within that limit.
const maxUsernameLength = 32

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
	if len(name) > maxUsernameLength {
		name = strings.Trim(name[:maxUsernameLength], "-")
	}

	if name == "" {
		return "", ErrEmptyIdentity
	}

	// A leading digit is not a portable first character for a Unix login name;
	// prefix an underscore so the result stays useradd-compatible.
	if name[0] >= '0' && name[0] <= '9' {
		name = "u-" + name
		if len(name) > maxUsernameLength {
			name = strings.Trim(name[:maxUsernameLength], "-")
		}
	}

	return name, nil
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
