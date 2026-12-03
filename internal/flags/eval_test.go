package flags

import (
	"fmt"
	"math"
	"testing"
	"time"
)

var (
	t0  = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	day = 24 * time.Hour
)

func TestGoldenBuckets(t *testing.T) {
	// values computed independently with python hashlib from the documented formula
	cases := []struct {
		salt, flag, subject string
		rollout, variant    int
	}{
		{"salt", "flag", "user-1", 1197, 7161},
		{"salt", "flag", "user-2", 1106, 6435},
		{"app-specific-random-string", "use_palm_reader", "42", 7866, 416},
	}
	for _, c := range cases {
		if got := RolloutBucket(c.salt, c.flag, c.subject); got != c.rollout {
			t.Errorf("RolloutBucket(%q,%q,%q) = %d, want %d", c.salt, c.flag, c.subject, got, c.rollout)
		}
		if got := VariantBucket(c.salt, c.flag, c.subject); got != c.variant {
			t.Errorf("VariantBucket(%q,%q,%q) = %d, want %d", c.salt, c.flag, c.subject, got, c.variant)
		}
	}
}

func TestBucketSeparatorAvoidsCollisions(t *testing.T) {
	if RolloutBucket("s", "ab", "c") == RolloutBucket("s", "a", "bc") &&
		RolloutBucket("s", "ab", "cd") == RolloutBucket("s", "a", "bcd") {
		t.Error("flag/subject boundary does not affect the bucket")
	}
}

func TestEvaluationOrder(t *testing.T) {
	all := func() *Feature {
		return &Feature{
			ID:        "f",
			Enabled:   true,
			Rolledout: t0,
			Expires:   t0.Add(10 * day),
			Rules:     []Rule{{Attr: "country", Op: OpEq, Value: "IN"}},
			Rollout:   &Rollout{Static: 0},
		}
	}
	in := map[string]string{"country": "IN"}
	now := t0.Add(day)
	cases := []struct {
		name   string
		mod    func(f *Feature)
		now    time.Time
		attrs  map[string]string
		reason string
	}{
		// each earlier check wins over every later failing one
		{"disabled beats everything", func(f *Feature) { f.Enabled = false }, t0.Add(-day), nil, ReasonOff},
		{"not started beats expiry and rules", func(f *Feature) { f.Expires = t0 }, t0.Add(-day), nil, ReasonNotStarted},
		{"expired beats rules", nil, t0.Add(10 * day), nil, ReasonExpired},
		{"expiry instant is expired", nil, t0.Add(10 * day), in, ReasonExpired},
		{"rules beat rollout", nil, now, map[string]string{"country": "US"}, ReasonRuleMismatch},
		{"rollout excluded", nil, now, in, ReasonRolloutExcluded},
		{"rollout included", func(f *Feature) { f.Rollout.Static = FullRollout }, now, in, ReasonRollout},
		{"plain on", func(f *Feature) { f.Rules, f.Rollout = nil, nil }, now, nil, ReasonOn},
		{"rolledout instant is started", func(f *Feature) { f.Rules, f.Rollout = nil, nil }, t0, nil, ReasonOn},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := all()
			if c.mod != nil {
				c.mod(f)
			}
			got := f.Evaluate("salt", "user", c.attrs, c.now)
			if got.Reason != c.reason {
				t.Fatalf("reason %q, want %q", got.Reason, c.reason)
			}
			wantOn := c.reason == ReasonOn || c.reason == ReasonRollout
			if got.Enabled != wantOn {
				t.Fatalf("enabled %v, want %v", got.Enabled, wantOn)
			}
		})
	}
}

func TestNoSubject(t *testing.T) {
	f := &Feature{ID: "f", Enabled: true, Rolledout: t0, Rollout: &Rollout{Static: 9999}}
	if r := f.Evaluate("s", "", nil, t0); r.Enabled || r.Reason != ReasonRolloutExcluded {
		t.Errorf("partial rollout without subject: %+v", r)
	}
	f.Rollout.Static = FullRollout
	if r := f.Evaluate("s", "", nil, t0); !r.Enabled {
		t.Errorf("full rollout without subject: %+v", r)
	}
	f.Variants = []Variant{{"b", 0}, {"a", 100}}
	if r := f.Evaluate("s", "", nil, t0); r.Variant == nil || *r.Variant != "b" {
		t.Errorf("no subject should get the first listed variant, got %+v", r)
	}
}

func TestVariantNullWhenOffOrAbsent(t *testing.T) {
	f := &Feature{ID: "f", Enabled: false, Rolledout: t0, Variants: []Variant{{"a", 100}}}
	if r := f.Evaluate("s", "u", nil, t0); r.Variant != nil {
		t.Errorf("off flag has variant %q", *r.Variant)
	}
	f = &Feature{ID: "f", Enabled: true, Rolledout: t0}
	if r := f.Evaluate("s", "u", nil, t0); r.Variant != nil {
		t.Errorf("flag without variants has variant %q", *r.Variant)
	}
}

func TestRules(t *testing.T) {
	cases := []struct {
		rule  Rule
		attrs map[string]string
		want  bool
	}{
		{Rule{Attr: "c", Op: OpEq, Value: "IN"}, map[string]string{"c": "IN"}, true},
		{Rule{Attr: "c", Op: OpEq, Value: "IN"}, map[string]string{"c": "in"}, false},
		{Rule{Attr: "c", Op: OpEq, Value: "IN"}, nil, false},
		{Rule{Attr: "c", Op: OpIn, Values: []string{"IN", "US"}}, map[string]string{"c": "US"}, true},
		{Rule{Attr: "c", Op: OpIn, Values: []string{"IN", "US"}}, map[string]string{"c": "DE"}, false},
		{Rule{Attr: "c", Op: OpNotIn, Values: []string{"IN"}}, map[string]string{"c": "DE"}, true},
		{Rule{Attr: "c", Op: OpNotIn, Values: []string{"IN"}}, map[string]string{"c": "IN"}, false},
		{Rule{Attr: "c", Op: OpNotIn, Values: []string{"IN"}}, nil, false},
		{Rule{Attr: "v", Op: OpSemverGTE, Value: "v4.2.0"}, map[string]string{"v": "4.2.0"}, true},
		{Rule{Attr: "v", Op: OpSemverGTE, Value: "v4.2.0"}, map[string]string{"v": "v4.10.0"}, true},
		{Rule{Attr: "v", Op: OpSemverGTE, Value: "v4.2.0"}, map[string]string{"v": "4.1.9"}, false},
		{Rule{Attr: "v", Op: OpSemverGTE, Value: "v4.2.0"}, map[string]string{"v": "4.2.0-beta.1"}, false},
		{Rule{Attr: "v", Op: OpSemverGTE, Value: "v4.2.0"}, map[string]string{"v": "latest"}, false},
		{Rule{Attr: "v", Op: OpSemverGTE, Value: "v4.2.0"}, nil, false},
		{Rule{Attr: "v", Op: OpSemverLT, Value: "v5.0.0"}, map[string]string{"v": "4.9.9"}, true},
		{Rule{Attr: "v", Op: OpSemverLT, Value: "v5.0.0"}, map[string]string{"v": "5.0.0"}, false},
		{Rule{Attr: "v", Op: OpSemverLT, Value: "v5.0.0"}, map[string]string{"v": "garbage"}, false},
	}
	for _, c := range cases {
		if got := c.rule.Match(c.attrs); got != c.want {
			t.Errorf("%+v.Match(%v) = %v, want %v", c.rule, c.attrs, got, c.want)
		}
	}
}

func TestRulesAreANDed(t *testing.T) {
	f := &Feature{ID: "f", Enabled: true, Rolledout: t0, Rules: []Rule{
		{Attr: "c", Op: OpEq, Value: "IN"},
		{Attr: "p", Op: OpEq, Value: "pro"},
	}}
	if f.Evaluate("s", "u", map[string]string{"c": "IN"}, t0).Enabled {
		t.Error("one of two rules matching turned the flag on")
	}
	if !f.Evaluate("s", "u", map[string]string{"c": "IN", "p": "pro"}, t0).Enabled {
		t.Error("both rules matching left the flag off")
	}
}

func TestRolloutDistribution(t *testing.T) {
	const n = 100_000
	for _, pct := range []int{1, 25, 50, 90} {
		f := &Feature{ID: "dist", Enabled: true, Rolledout: t0, Rollout: &Rollout{Static: pct * 100}}
		on := 0
		for i := range n {
			if f.Evaluate("salt", fmt.Sprintf("subject-%d", i), nil, t0).Enabled {
				on++
			}
		}
		got := float64(on) / n * 100
		if math.Abs(got-float64(pct)) > 1 {
			t.Errorf("%d%% rollout enabled %.2f%% of subjects", pct, got)
		}
	}
}

func TestVariantDistribution(t *testing.T) {
	const n = 100_000
	f := &Feature{ID: "ab", Enabled: true, Rolledout: t0, Variants: []Variant{{"control", 50}, {"treatment", 30}, {"other", 20}}}
	counts := map[string]int{}
	for i := range n {
		counts[*f.Evaluate("salt", fmt.Sprintf("subject-%d", i), nil, t0).Variant]++
	}
	for _, v := range f.Variants {
		got := float64(counts[v.Name]) / n * 100
		if math.Abs(got-float64(v.Weight)) > 1 {
			t.Errorf("variant %s got %.2f%%, want %d%%", v.Name, got, v.Weight)
		}
	}
}

func TestVariantIndependentOfRollout(t *testing.T) {
	// a separate hash means variant split stays even inside a small rollout
	const n = 100_000
	f := &Feature{ID: "ab", Enabled: true, Rolledout: t0, Rollout: &Rollout{Static: 2000}, Variants: []Variant{{"a", 50}, {"b", 50}}}
	counts := map[string]int{}
	total := 0
	for i := range n {
		r := f.Evaluate("salt", fmt.Sprintf("subject-%d", i), nil, t0)
		if r.Enabled {
			counts[*r.Variant]++
			total++
		}
	}
	if got := float64(counts["a"]) / float64(total) * 100; math.Abs(got-50) > 2 {
		t.Errorf("variant a got %.2f%% inside the rollout", got)
	}
}

func TestRaisingRolloutOnlyAdds(t *testing.T) {
	const n = 20_000
	prev := map[int]bool{}
	for _, bp := range []int{0, 100, 1000, 2500, 2501, 5000, 9999, 10000} {
		f := &Feature{ID: "grow", Enabled: true, Rolledout: t0, Rollout: &Rollout{Static: bp}}
		cur := map[int]bool{}
		for i := range n {
			if f.Evaluate("salt", fmt.Sprintf("s%d", i), nil, t0).Enabled {
				cur[i] = true
			}
		}
		for i := range prev {
			if !cur[i] {
				t.Fatalf("subject %d dropped out when rollout rose to %d bp", i, bp)
			}
		}
		prev = cur
	}
	if len(prev) != n {
		t.Errorf("100%% rollout enabled %d of %d", len(prev), n)
	}
}

func TestRampMath(t *testing.T) {
	r := &Rollout{Ramp: &Ramp{From: 0, To: 10000, Start: t0, End: t0.Add(10 * day)}}
	cases := []struct {
		at   time.Time
		want int
	}{
		{t0.Add(-day), 0},
		{t0, 0},
		{t0.Add(day), 1000},
		{t0.Add(5 * day), 5000},
		{t0.Add(time.Second), 0},             // 0.0116 bp floors to 0
		{t0.Add(day + time.Minute), 1000},    // 1000.69 floors to 1000
		{t0.Add(10*day - time.Second), 9999}, // never rounds up to 100% early
		{t0.Add(10 * day), 10000},
		{t0.Add(20 * day), 10000},
	}
	for _, c := range cases {
		if got := r.BasisPoints(c.at); got != c.want {
			t.Errorf("at %v: %d bp, want %d", c.at.Sub(t0), got, c.want)
		}
	}
	down := &Rollout{Ramp: &Ramp{From: 8000, To: 2000, Start: t0, End: t0.Add(6 * day)}}
	if got := down.BasisPoints(t0.Add(3 * day)); got != 5000 {
		t.Errorf("down ramp midpoint %d, want 5000", got)
	}
	partial := &Rollout{Ramp: &Ramp{From: 1050, To: 2050, Start: t0, End: t0.Add(4 * day)}}
	if got := partial.BasisPoints(t0.Add(day)); got != 1300 {
		t.Errorf("partial ramp %d, want 1300", got)
	}
}

func TestActiveAndExpired(t *testing.T) {
	f := &Feature{Enabled: true, Rolledout: t0, Expires: t0.Add(day)}
	if f.Active(t0.Add(-time.Second)) || !f.Active(t0) || f.Active(t0.Add(day)) {
		t.Error("active window wrong")
	}
	if f.Expired(t0) || !f.Expired(t0.Add(day)) {
		t.Error("expired wrong")
	}
	f.Enabled = false
	if f.Active(t0) {
		t.Error("disabled flag is active")
	}
	if (&Feature{Rolledout: t0}).Expired(t0.Add(1000 * day)) {
		t.Error("flag without expiry expired")
	}
}

func TestConfigEvaluate(t *testing.T) {
	cfg, err := Load("../../examples/ffs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	all := cfg.Evaluate(nil, "42", map[string]string{"country": "IN", "app_version": "4.2.0"}, now)
	if len(all) != 3 {
		t.Fatalf("got %d features, want 3", len(all))
	}
	if r := all["use_palm_reader"]; !r.Enabled || r.Reason != ReasonRollout || r.Variant == nil {
		t.Errorf("use_palm_reader after ramp: %+v", r)
	}
	if r := all["new_checkout"]; r.Reason != ReasonNotStarted {
		t.Errorf("new_checkout: %+v", r)
	}
	some := cfg.Evaluate([]string{"use_v2_layout", "nope"}, "", nil, now)
	if len(some) != 1 || !some["use_v2_layout"].Enabled {
		t.Errorf("filtered evaluation: %+v", some)
	}
}
