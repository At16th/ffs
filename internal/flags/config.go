// Package flags parses ffs config files and evaluates feature flags.
package flags

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

// DefaultCacheMaxAge applies when ffs.cache_max_age is not set.
const DefaultCacheMaxAge = 30 * time.Second

// Config is a validated, immutable ffs config.
type Config struct {
	// Version is the first 16 hex chars of sha256 over the raw file bytes.
	Version     string
	Salt        string
	CacheMaxAge time.Duration
	CORSOrigins []string
	Features    map[string]*Feature
	// IDs holds the feature ids in sorted order.
	IDs []string
}

// Feature is one configured flag.
type Feature struct {
	ID          string
	Enabled     bool
	Rolledout   time.Time
	Expires     time.Time // zero means no expiry
	Description string
	Owner       string
	Rules       []Rule
	Rollout     *Rollout
	Variants    []Variant
}

// Rule is one targeting condition on a request attribute.
type Rule struct {
	Attr   string
	Op     string // one of OpEq, OpIn, OpNotIn, OpSemverGTE, OpSemverLT
	Value  string // eq, semver_gte, semver_lt; semver values are normalised with a "v" prefix
	Values []string
}

const (
	OpEq        = "eq"
	OpIn        = "in"
	OpNotIn     = "not_in"
	OpSemverGTE = "semver_gte"
	OpSemverLT  = "semver_lt"
)

// Rollout is either a static percentage or a linear ramp, in basis points
// (1/100 of a percent).
type Rollout struct {
	Static int // used when Ramp is nil
	Ramp   *Ramp
}

// Ramp moves linearly from From to To (basis points) between Start and End.
type Ramp struct {
	From, To   int
	Start, End time.Time
}

// Variant is one A/B arm. Weight is a percentage; all weights sum to 100.
type Variant struct {
	Name   string
	Weight int
}

type rawConfig struct {
	FFS      *rawSettings           `yaml:"ffs"`
	Features map[string]*rawFeature `yaml:"features"`
}

type rawSettings struct {
	Version     *int      `yaml:"version"`
	Salt        *string   `yaml:"salt"`
	CacheMaxAge *duration `yaml:"cache_max_age"`
	CORSOrigins []string  `yaml:"cors_origins"`
}

type rawFeature struct {
	Enabled     *bool       `yaml:"enabled"`
	Rolledout   *timestamp  `yaml:"rolledout"`
	Description string      `yaml:"description"`
	Owner       string      `yaml:"owner"`
	Expires     *timestamp  `yaml:"expires"`
	Rules       []rawRule   `yaml:"rules"`
	Rollout     *rawRollout `yaml:"rollout"`
	Variants    *variants   `yaml:"variants"`
}

type rawRule struct {
	Attr      *string   `yaml:"attr"`
	Eq        *string   `yaml:"eq"`
	In        *[]string `yaml:"in"`
	NotIn     *[]string `yaml:"not_in"`
	SemverGTE *string   `yaml:"semver_gte"`
	SemverLT  *string   `yaml:"semver_lt"`
}

type rawRollout struct {
	Percentage *float64 `yaml:"percentage"`
	Ramp       *rawRamp `yaml:"ramp"`
}

type rawRamp struct {
	From  *float64   `yaml:"from"`
	To    *float64   `yaml:"to"`
	Start *timestamp `yaml:"start"`
	End   *timestamp `yaml:"end"`
}

// timestamp accepts RFC 3339 or a bare date (00:00:00 UTC).
type timestamp struct{ time.Time }

func (t *timestamp) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: expected a timestamp", n.Line)
	}
	for _, layout := range []string{time.RFC3339Nano, time.DateOnly} {
		if v, err := time.Parse(layout, n.Value); err == nil {
			t.Time = v.UTC()
			return nil
		}
	}
	return fmt.Errorf("line %d: %q is not an RFC 3339 timestamp or a YYYY-MM-DD date", n.Line, n.Value)
}

type duration struct{ time.Duration }

func (d *duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if n.Kind != yaml.ScalarNode || err != nil {
		return fmt.Errorf("line %d: %q is not a duration such as 30s", n.Line, n.Value)
	}
	d.Duration = v
	return nil
}

// variants keeps the order of the YAML mapping, which decides bucket ranges.
type variants []Variant

func (vs *variants) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: variants must be a mapping of name to weight", n.Line)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		var w int
		if v.ShortTag() != "!!int" || v.Decode(&w) != nil {
			return fmt.Errorf("line %d: weight of variant %q must be an integer", v.Line, k.Value)
		}
		if seen[k.Value] {
			return fmt.Errorf("line %d: duplicate variant %q", k.Line, k.Value)
		}
		seen[k.Value] = true
		*vs = append(*vs, Variant{Name: k.Value, Weight: w})
	}
	return nil
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse validates raw YAML bytes and returns the config. The error lists
// every problem found, one per line.
func Parse(b []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var raw rawConfig
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config is empty")
		}
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("config must be a single YAML document")
	}

	var errs []string
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	sum := sha256.Sum256(b)
	cfg := &Config{
		Version:  hex.EncodeToString(sum[:])[:16],
		Features: map[string]*Feature{},
	}

	if raw.FFS == nil {
		add("ffs: missing")
	} else {
		s := raw.FFS
		switch {
		case s.Version == nil:
			add("ffs.version: missing")
		case *s.Version != 0:
			add("ffs.version: %d is not supported, use 0", *s.Version)
		}
		if s.Salt == nil || *s.Salt == "" {
			add("ffs.salt: missing")
		} else {
			cfg.Salt = *s.Salt
		}
		cfg.CacheMaxAge = DefaultCacheMaxAge
		if s.CacheMaxAge != nil {
			// signatures expire after cache_max_age, so it needs whole seconds
			if s.CacheMaxAge.Duration < time.Second {
				add("ffs.cache_max_age: must be at least 1s")
			}
			cfg.CacheMaxAge = s.CacheMaxAge.Duration
		}
		cfg.CORSOrigins = s.CORSOrigins
	}

	for id, rf := range raw.Features {
		p := "features." + id
		if rf == nil {
			add("%s: missing enabled and rolledout", p)
			continue
		}
		f := &Feature{ID: id, Description: rf.Description, Owner: rf.Owner}
		if rf.Enabled == nil {
			add("%s.enabled: missing", p)
		} else {
			f.Enabled = *rf.Enabled
		}
		if rf.Rolledout == nil {
			add("%s.rolledout: missing", p)
		} else {
			f.Rolledout = rf.Rolledout.Time
		}
		if rf.Expires != nil {
			f.Expires = rf.Expires.Time
			if rf.Rolledout != nil && !f.Expires.After(f.Rolledout) {
				add("%s.expires: must be after rolledout", p)
			}
		}
		for i, rr := range rf.Rules {
			r, err := parseRule(rr)
			if err != nil {
				add("%s.rules[%d]: %v", p, i, err)
				continue
			}
			f.Rules = append(f.Rules, r)
		}
		if rf.Rollout != nil {
			ro, rerrs := parseRollout(p+".rollout", rf.Rollout)
			errs = append(errs, rerrs...)
			f.Rollout = ro
		}
		if rf.Variants != nil {
			f.Variants = []Variant(*rf.Variants)
			if len(f.Variants) == 0 {
				add("%s.variants: must list at least one variant", p)
			}
			total := 0
			for _, v := range f.Variants {
				if v.Weight < 0 {
					add("%s.variants.%s: weight must not be negative", p, v.Name)
				}
				total += v.Weight
			}
			if len(f.Variants) > 0 && total != 100 {
				add("%s.variants: weights sum to %d, must be 100", p, total)
			}
		}
		cfg.Features[id] = f
		cfg.IDs = append(cfg.IDs, id)
	}
	sort.Strings(cfg.IDs)

	if len(errs) > 0 {
		sort.Strings(errs)
		return nil, errors.New(strings.Join(errs, "\n"))
	}
	return cfg, nil
}

func parseRule(rr rawRule) (Rule, error) {
	if rr.Attr == nil || *rr.Attr == "" {
		return Rule{}, errors.New("attr: missing")
	}
	r := Rule{Attr: *rr.Attr}
	n := 0
	if rr.Eq != nil {
		n++
		r.Op, r.Value = OpEq, *rr.Eq
	}
	if rr.In != nil {
		n++
		r.Op, r.Values = OpIn, *rr.In
	}
	if rr.NotIn != nil {
		n++
		r.Op, r.Values = OpNotIn, *rr.NotIn
	}
	if rr.SemverGTE != nil {
		n++
		r.Op, r.Value = OpSemverGTE, *rr.SemverGTE
	}
	if rr.SemverLT != nil {
		n++
		r.Op, r.Value = OpSemverLT, *rr.SemverLT
	}
	if n != 1 {
		return Rule{}, fmt.Errorf("needs exactly one operator (eq, in, not_in, semver_gte, semver_lt), has %d", n)
	}
	if r.Op == OpSemverGTE || r.Op == OpSemverLT {
		v, ok := normSemver(r.Value)
		if !ok {
			return Rule{}, fmt.Errorf("%s: %q is not a valid semantic version", r.Op, r.Value)
		}
		r.Value = v
	}
	return r, nil
}

func parseRollout(p string, rr *rawRollout) (*Rollout, []string) {
	var errs []string
	ro := &Rollout{}
	switch {
	case rr.Percentage != nil && rr.Ramp != nil:
		return nil, []string{p + ": set either percentage or ramp, not both"}
	case rr.Percentage != nil:
		bp, err := basisPoints(*rr.Percentage)
		if err != nil {
			return nil, []string{fmt.Sprintf("%s.percentage: %v", p, err)}
		}
		ro.Static = bp
	case rr.Ramp != nil:
		r := rr.Ramp
		ramp := &Ramp{}
		for _, x := range []struct {
			name string
			v    *float64
			dst  *int
		}{{"from", r.From, &ramp.From}, {"to", r.To, &ramp.To}} {
			if x.v == nil {
				errs = append(errs, fmt.Sprintf("%s.ramp.%s: missing", p, x.name))
				continue
			}
			bp, err := basisPoints(*x.v)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s.ramp.%s: %v", p, x.name, err))
			}
			*x.dst = bp
		}
		if r.Start == nil {
			errs = append(errs, p+".ramp.start: missing")
		}
		if r.End == nil {
			errs = append(errs, p+".ramp.end: missing")
		}
		if r.Start != nil && r.End != nil {
			ramp.Start, ramp.End = r.Start.Time, r.End.Time
			if !ramp.End.After(ramp.Start) {
				errs = append(errs, p+".ramp.end: must be after ramp.start")
			}
		}
		ro.Ramp = ramp
	default:
		return nil, []string{p + ": set percentage or ramp"}
	}
	return ro, errs
}

// basisPoints converts a percentage with at most two decimals to 1/100 of a percent.
func basisPoints(pct float64) (int, error) {
	if math.IsNaN(pct) || pct < 0 || pct > 100 {
		return 0, fmt.Errorf("%v is outside 0-100", pct)
	}
	bp := math.Round(pct * 100)
	if math.Abs(pct*100-bp) > 1e-6 {
		return 0, fmt.Errorf("%v has more than two decimals", pct)
	}
	return int(bp), nil
}

// normSemver adds the "v" prefix golang.org/x/mod/semver expects.
func normSemver(s string) (string, bool) {
	if !strings.HasPrefix(s, "v") {
		s = "v" + s
	}
	return s, semver.IsValid(s)
}
