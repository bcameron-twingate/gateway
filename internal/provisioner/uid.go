// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"errors"
	"hash/fnv"
)

// ErrInvalidUIDRange is returned when the configured UID range cannot hold a
// deterministic UID (min not positive, or min not below max).
var ErrInvalidUIDRange = errors.New("invalid UID range")

// DeriveUID maps an SSO identity to a deterministic UID within [minUID, maxUID].
// The same identity always hashes to the same UID on every gateway, which is
// what makes drop mode safe under HA and across restarts: two gateways
// provisioning the same identity pick the same account, and a re-provisioned
// user reclaims its prior UID rather than adopting orphaned files owned by a
// recycled UID.
//
// The hash is FNV-1a over the identity, reduced into the range. FNV is not a
// security primitive, but UID derivation needs only stability and even spread,
// not collision resistance. Collisions are real (birthday bound within a finite
// range) and are NOT harmless: two identities sharing a UID would let one read
// the other's files. The provisioner therefore treats this value as a preferred
// starting point and probes for the next free UID on collision
// (see resolveFreeUID), so a collision costs determinism for the colliding
// identity rather than cross-identity file exposure.
func DeriveUID(identity string, minUID, maxUID int) (int, error) {
	if minUID <= 0 || minUID >= maxUID {
		return 0, ErrInvalidUIDRange
	}

	h := fnv.New32a()
	// Write never returns an error for the fnv hash.
	_, _ = h.Write([]byte(identity))

	// All arithmetic is in int64 so the reduction cannot overflow: the sum is a
	// widened uint32 and the span is a validated positive int range, so the
	// result is bounded within [minUID, maxUID] and fits an int.
	sum := int64(h.Sum32())
	span := int64(maxUID) - int64(minUID) + 1

	return minUID + int(sum%span), nil
}
