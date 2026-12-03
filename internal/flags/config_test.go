package flags

import (
	"strings"
	"testing"
	"time"
)

const header = `
ffs:
  version: 0
  salt: s
`

func TestParseExample(t *testing.T) {
	cfg, err := Load("../../examples/ffs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Version) != 16 {
		t.Errorf("version %q, want 16 hex chars", cfg.Version)
	}
	if cfg.CacheMaxAge != 30*time.Second {
		t.Errorf("cache_max_age %v", cfg.CacheMaxAge)
	}
	want := []string{"new_checkout", "use_palm_reader", "use_v2_layout"}
	if strings.Join(cfg.IDs, ",") != strings.Join(want, ",") {
		t.Errorf("ids %v, want %v", cfg.IDs, want)
	}
	f := cfg.Features["use_palm_reader"]
	if len(f.Rules) != 2 || f.Rules[0].Op != OpIn || f.Rules[1].Op != OpSemverGTE || f.Rules[1].Value != "v4.2.0" {
		t.Errorf("rules %+v", f.Rules)
	}
	if f.Rollout == nil || f.Rollout.Ramp == nil || f.Rollout.Ramp.To != 10000 {
		t.Errorf("rollout %+v", f.Rollout)
	}
	if !cfg.Features["use_v2_layout"].Expires.Equal(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("bare date expires parsed as %v", cfg.Features["use_v2_layout"].Expires)
	}
	if cfg.Features["new_checkout"].Rollout.Static != 2500 {
		t.Errorf("static rollout %d", cfg.Features["new_checkout"].Rollout.Static)
	}
}

func TestVersionChangesWithContent(t *testing.T) {
	a, err := Parse([]byte(header))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(header + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.CacheMaxAge != DefaultCacheMaxAge {
		t.Errorf("default cache_max_age %v", a.CacheMaxAge)
	}
	if a.Version == b.Version {
		t.Error("different bytes gave the same version")
	}
}

func TestVariantOrderKept(t *testing.T) {
	cfg, err := Parse([]byte(header + `
features:
  f:
    enabled: true
    rolledout: 2026-01-01
    variants: { zeta: 10, alpha: 60, mid: 30 }
`))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range cfg.Features["f"].Variants {
		names = append(names, v.Name)
	}
	if got := strings.Join(names, ","); got != "zeta,alpha,mid" {
		t.Errorf("variant order %s", got)
	}
}

func TestFractionalPercentage(t *testing.T) {
	cfg, err := Parse([]byte(header + `
features:
  f: { enabled: true, rolledout: 2026-01-01, rollout: { percentage: 12.34 } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Features["f"].Rollout.Static; got != 1234 {
		t.Errorf("basis points %d, want 1234", got)
	}
}

func TestValidationFailures(t *testing.T) {
	cases := []struct {
		name, yaml, want string
	}{
		{"empty", ``, "config is empty"},
		{"unknown top field", header + "extra: 1\n", "field extra not found"},
		{"unknown settings field", "ffs: { version: 0, salt: s, nope: 1 }\n", "field nope not found"},
		{"unknown feature field", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, colour: red }\n", "field colour not found"},
		{"missing ffs", "features: {}\n", "ffs: missing"},
		{"missing version", "ffs: { salt: s }\n", "ffs.version: missing"},
		{"bad version", "ffs: { version: 1, salt: s }\n", "ffs.version: 1 is not supported"},
		{"missing salt", "ffs: { version: 0 }\n", "ffs.salt: missing"},
		{"cache_max_age under 1s", "ffs: { version: 0, salt: s, cache_max_age: 500ms }\n", "at least 1s"},
		{"bad duration", "ffs: { version: 0, salt: s, cache_max_age: soon }\n", "not a duration"},
		{"missing enabled", header + "features:\n  f: { rolledout: 2026-01-01 }\n", "features.f.enabled: missing"},
		{"missing rolledout", header + "features:\n  f: { enabled: true }\n", "features.f.rolledout: missing"},
		{"empty feature", header + "features:\n  f:\n", "features.f: missing enabled and rolledout"},
		{"bad timestamp", header + "features:\n  f: { enabled: true, rolledout: tomorrow }\n", "not an RFC 3339 timestamp"},
		{"expires before rolledout", header + "features:\n  f: { enabled: true, rolledout: 2026-02-01, expires: 2026-01-01 }\n", "features.f.expires: must be after rolledout"},
		{"percentage over 100", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rollout: { percentage: 140 } }\n", "features.f.rollout.percentage: 140 is outside 0-100"},
		{"percentage negative", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rollout: { percentage: -1 } }\n", "is outside 0-100"},
		{"percentage three decimals", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rollout: { percentage: 1.234 } }\n", "more than two decimals"},
		{"both percentage and ramp", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rollout: { percentage: 5, ramp: { from: 0, to: 10, start: 2026-01-01, end: 2026-01-02 } } }\n", "either percentage or ramp"},
		{"empty rollout", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rollout: {} }\n", "set percentage or ramp"},
		{"ramp end before start", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rollout: { ramp: { from: 0, to: 10, start: 2026-01-02, end: 2026-01-02 } } }\n", "ramp.end: must be after ramp.start"},
		{"ramp missing to", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rollout: { ramp: { from: 0, start: 2026-01-01, end: 2026-01-02 } } }\n", "ramp.to: missing"},
		{"ramp out of range", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rollout: { ramp: { from: 0, to: 101, start: 2026-01-01, end: 2026-01-02 } } }\n", "ramp.to: 101 is outside 0-100"},
		{"weights not 100", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, variants: { a: 50, b: 40 } }\n", "weights sum to 90"},
		{"negative weight", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, variants: { a: 110, b: -10 } }\n", "weight must not be negative"},
		{"fractional weight", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, variants: { a: 50.5, b: 49.5 } }\n", "must be an integer"},
		{"duplicate variant", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, variants: { a: 50, a: 50 } }\n", "duplicate variant"},
		{"no variants", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, variants: {} }\n", "at least one variant"},
		{"rule without attr", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rules: [ { eq: x } ] }\n", "rules[0]: attr: missing"},
		{"rule without operator", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rules: [ { attr: a } ] }\n", "exactly one operator"},
		{"rule with two operators", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rules: [ { attr: a, eq: x, in: [y] } ] }\n", "has 2"},
		{"unknown operator", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rules: [ { attr: a, regex: x } ] }\n", "field regex not found"},
		{"bad semver operand", header + "features:\n  f: { enabled: true, rolledout: 2026-01-01, rules: [ { attr: v, semver_gte: four } ] }\n", "not a valid semantic version"},
		{"two documents", header + "---\nffs: {}\n", "single YAML document"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.yaml))
			if err == nil {
				t.Fatalf("no error, want %q", c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q, want it to contain %q", err, c.want)
			}
		})
	}
}

func TestAllErrorsReported(t *testing.T) {
	_, err := Parse([]byte("ffs: { version: 2 }\nfeatures:\n  f: { enabled: true }\n"))
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"ffs.version", "ffs.salt", "features.f.rolledout"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q is missing %q", err, want)
		}
	}
}
