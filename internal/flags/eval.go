package flags

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"
	"time"

	"golang.org/x/mod/semver"
)

const (
	ReasonOn              = "on"
	ReasonOff             = "off"
	ReasonNotStarted      = "not_started"
	ReasonExpired         = "expired"
	ReasonRuleMismatch    = "rule_mismatch"
	ReasonRolloutExcluded = "rollout_excluded"
	ReasonRollout         = "rollout"
)

// FullRollout is 100% in basis points.
const FullRollout = 10000

// Result is the evaluated state of one feature for one caller.
type Result struct {
	Enabled bool    `json:"enabled"`
	Variant *string `json:"variant"`
	Reason  string  `json:"reason"`
}

// Evaluate decides the feature for a caller. An empty subject means none.
func (f *Feature) Evaluate(salt, subject string, attrs map[string]string, now time.Time) Result {
	off := func(reason string) Result { return Result{Reason: reason} }
	switch {
	case !f.Enabled:
		return off(ReasonOff)
	case now.Before(f.Rolledout):
		return off(ReasonNotStarted)
	case f.Expired(now):
		return off(ReasonExpired)
	}
	for _, r := range f.Rules {
		if !r.Match(attrs) {
			return off(ReasonRuleMismatch)
		}
	}
	reason := ReasonOn
	if f.Rollout != nil {
		reason = ReasonRollout
		if bp := f.Rollout.BasisPoints(now); bp < FullRollout {
			if subject == "" || RolloutBucket(salt, f.ID, subject) >= bp {
				return off(ReasonRolloutExcluded)
			}
		}
	}
	res := Result{Enabled: true, Reason: reason}
	if len(f.Variants) > 0 {
		v := f.pickVariant(salt, subject)
		res.Variant = &v
	}
	return res
}

// Expired reports whether the feature is past its expiry date.
func (f *Feature) Expired(now time.Time) bool {
	return !f.Expires.IsZero() && !now.Before(f.Expires)
}

// Active reports whether the feature is enabled, started and not expired.
func (f *Feature) Active(now time.Time) bool {
	return f.Enabled && !now.Before(f.Rolledout) && !f.Expired(now)
}

// RolloutBasisPoints is the current rollout in basis points, FullRollout
// when the feature has no rollout block.
func (f *Feature) RolloutBasisPoints(now time.Time) int {
	if f.Rollout == nil {
		return FullRollout
	}
	return f.Rollout.BasisPoints(now)
}

// BasisPoints is the rollout at now. Ramps are linear between start and end,
// clamped outside them, and floored to whole basis points.
func (r *Rollout) BasisPoints(now time.Time) int {
	if r.Ramp == nil {
		return r.Static
	}
	rp := r.Ramp
	switch {
	case !now.After(rp.Start):
		return rp.From
	case !now.Before(rp.End):
		return rp.To
	}
	frac := float64(now.Sub(rp.Start)) / float64(rp.End.Sub(rp.Start))
	return int(math.Floor(float64(rp.From) + float64(rp.To-rp.From)*frac))
}

func (f *Feature) pickVariant(salt, subject string) string {
	if subject == "" {
		return f.Variants[0].Name
	}
	b := VariantBucket(salt, f.ID, subject)
	cum := 0
	for _, v := range f.Variants {
		cum += v.Weight * 100
		if b < cum {
			return v.Name
		}
	}
	// unreachable while weights sum to 100
	return f.Variants[len(f.Variants)-1].Name
}

// RolloutBucket is uint64_be(sha256(salt 0x00 flag 0x00 subject)[0:8]) % 10000.
// It is a stable contract: changing it reshuffles every rollout.
func RolloutBucket(salt, flag, subject string) int {
	return bucket(salt, flag, subject)
}

// VariantBucket is uint64_be(sha256(salt 0x00 flag 0x00 "variant" 0x00 subject)[0:8]) % 10000.
func VariantBucket(salt, flag, subject string) int {
	return bucket(salt, flag, "variant", subject)
}

func bucket(parts ...string) int {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	sum := h.Sum(nil)
	return int(binary.BigEndian.Uint64(sum[:8]) % FullRollout)
}

// Match reports whether attrs satisfy the rule. A missing attribute never
// matches, not even for not_in.
func (r Rule) Match(attrs map[string]string) bool {
	v, ok := attrs[r.Attr]
	if !ok {
		return false
	}
	switch r.Op {
	case OpEq:
		return v == r.Value
	case OpIn:
		return slices.Contains(r.Values, v)
	case OpNotIn:
		return !slices.Contains(r.Values, v)
	case OpSemverGTE, OpSemverLT:
		sv, ok := normSemver(v)
		if !ok {
			return false
		}
		c := semver.Compare(sv, r.Value)
		if r.Op == OpSemverGTE {
			return c >= 0
		}
		return c < 0
	}
	return false
}

// Evaluate evaluates the given ids, or every feature when ids is empty.
// Unknown ids are left out.
func (c *Config) Evaluate(ids []string, subject string, attrs map[string]string, now time.Time) map[string]Result {
	if len(ids) == 0 {
		ids = c.IDs
	}
	out := make(map[string]Result, len(ids))
	for _, id := range ids {
		if f, ok := c.Features[id]; ok {
			out[id] = f.Evaluate(c.Salt, subject, attrs, now)
		}
	}
	return out
}
