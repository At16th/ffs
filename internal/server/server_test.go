package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/At16th/ffs/internal/flags"
)

const testYAML = `
ffs:
  version: 0
  salt: test-salt
  cache_max_age: 45s
  cors_origins: ["https://app.example.com"]
features:
  on_flag: { enabled: true, rolledout: 2026-01-01 }
  off_flag: { enabled: false, rolledout: 2026-01-01 }
  ab:
    enabled: true
    rolledout: 2026-01-01
    rules: [ { attr: country, in: [IN, US] } ]
    rollout: { percentage: 100 }
    variants: { control: 50, treatment: 50 }
  ramped:
    enabled: true
    rolledout: 2026-01-01
    expires: 2027-01-01
    rollout: { ramp: { from: 0, to: 100, start: 2026-12-01, end: 2026-12-11 } }
`

var fixedNow = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

func testKey(seed string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(seed))
	return ed25519.NewKeyFromSeed(s[:])
}

func newTestServer(t *testing.T, yaml string, extra ...ed25519.PublicKey) (*Server, *httptest.Server) {
	t.Helper()
	cfg, err := flags.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, Options{
		Signer:     NewSigner(testKey("server test key")),
		PublicKeys: extra,
		Now:        func() time.Time { return fixedNow },
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

type fetched struct {
	res  *http.Response
	req  *http.Request
	body []byte
}

func fetch(t *testing.T, ts *httptest.Server, method, target string, hdr map[string]string) fetched {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return fetched{res, req, body}
}

func jwks(t *testing.T, ts *httptest.Server) map[string]ed25519.PublicKey {
	t.Helper()
	f := fetch(t, ts, "GET", "/.well-known/ffs-keys", nil)
	keys, err := ParseJWKSet(f.body)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestFeaturesResponse(t *testing.T) {
	_, ts := newTestServer(t, testYAML)
	f := fetch(t, ts, "GET", "/v0/features?subject=u1&attr.country=IN", nil)
	if f.res.StatusCode != 200 {
		t.Fatalf("status %d: %s", f.res.StatusCode, f.body)
	}
	if got := f.res.Header.Get("Cache-Control"); got != "private, max-age=45" {
		t.Errorf("Cache-Control %q", got)
	}
	if got := f.res.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type %q", got)
	}
	var body struct {
		Version     string                  `json:"version"`
		EvaluatedAt string                  `json:"evaluated_at"`
		Features    map[string]flags.Result `json:"features"`
	}
	if err := json.Unmarshal(f.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.EvaluatedAt != "2026-12-03T10:00:00Z" || len(body.Version) != 16 {
		t.Errorf("envelope %+v", body)
	}
	if len(body.Features) != 4 {
		t.Errorf("features %+v", body.Features)
	}
	if r := body.Features["ab"]; !r.Enabled || r.Variant == nil || r.Reason != "rollout" {
		t.Errorf("ab %+v", r)
	}
	if r := body.Features["ramped"]; r.Reason != "rollout" && r.Reason != "rollout_excluded" {
		t.Errorf("ramped %+v", r)
	}
	if !bytes.Contains(f.body, []byte(`"off_flag":{"enabled":false,"variant":null,"reason":"off"}`)) {
		t.Errorf("off flag should have a null variant: %s", f.body)
	}
	// features are emitted in sorted order
	if i, j := bytes.Index(f.body, []byte(`"ab"`)), bytes.Index(f.body, []byte(`"ramped"`)); i > j {
		t.Errorf("features not sorted: %s", f.body)
	}
}

func TestFeaturesIDFilter(t *testing.T) {
	_, ts := newTestServer(t, testYAML)
	for _, q := range []string{"?id=on_flag,ab,nope", "?id=on_flag&id=ab&id=nope", "?id=on_flag,,ab&id=ab"} {
		f := fetch(t, ts, "GET", "/v0/features"+q, nil)
		var body struct{ Features map[string]any }
		json.Unmarshal(f.body, &body)
		if len(body.Features) != 2 || body.Features["on_flag"] == nil || body.Features["ab"] == nil {
			t.Errorf("%s: %s", q, f.body)
		}
	}
}

func TestSignatureVerifies(t *testing.T) {
	_, ts := newTestServer(t, testYAML)
	keys := jwks(t, ts)
	for _, target := range []string{
		"/v0/features?subject=u1&attr.country=IN&id=ab,on_flag",
		"/v0/features",
		"/v0/features?",
		"/v0/features?subject=" + strings.Repeat("x", 300), // signed 400
	} {
		f := fetch(t, ts, "GET", target, nil)
		if err := Verify(f.res, f.req, f.body, keys, VerifyOptions{}); err != nil {
			t.Errorf("%s: %v\nSignature-Input: %s", target, err, f.res.Header.Get("Signature-Input"))
		}
	}
}

func TestSignatureInput(t *testing.T) {
	s, ts := newTestServer(t, testYAML)
	f := fetch(t, ts, "GET", "/v0/features", nil)
	si := f.res.Header.Get("Signature-Input")
	want := `ffs=("@status" "content-type" "content-digest" "@method";req "@path";req "@query";req);created=`
	if !strings.HasPrefix(si, want) {
		t.Fatalf("Signature-Input %q", si)
	}
	if !strings.Contains(si, `alg="ed25519"`) || !strings.Contains(si, `keyid="`+s.signer.KeyID()+`"`) {
		t.Errorf("Signature-Input %q", si)
	}
	d := sha256.Sum256(f.body)
	if got, want := f.res.Header.Get("Content-Digest"), "sha-256=:"+base64.StdEncoding.EncodeToString(d[:])+":"; got != want {
		t.Errorf("Content-Digest %q, want %q", got, want)
	}
	// expires = created + cache_max_age
	var created, expires int64
	for p := range strings.SplitSeq(si, ";") {
		if v, ok := strings.CutPrefix(p, "created="); ok {
			created = mustInt(t, v)
		}
		if v, ok := strings.CutPrefix(p, "expires="); ok {
			expires = mustInt(t, v)
		}
	}
	if expires-created != 45 {
		t.Errorf("expires - created = %d, want 45", expires-created)
	}
}

func mustInt(t *testing.T, s string) int64 {
	var n int64
	if err := json.Unmarshal([]byte(s), &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTamperingDetected(t *testing.T) {
	_, ts := newTestServer(t, testYAML)
	keys := jwks(t, ts)
	target := "/v0/features?subject=u1&attr.country=IN"
	cases := map[string]func(f *fetched){
		"body": func(f *fetched) {
			f.body = bytes.Replace(f.body, []byte(`"enabled":true`), []byte(`"enabled":false`), 1)
		},
		"body and digest": func(f *fetched) {
			f.body = bytes.Replace(f.body, []byte(`"enabled":true`), []byte(`"enabled":false`), 1)
			d := sha256.Sum256(f.body)
			f.res.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(d[:])+":")
		},
		"status": func(f *fetched) { f.res.StatusCode = 203 },
		"content-type": func(f *fetched) {
			f.res.Header.Set("Content-Type", "text/plain")
		},
		"query": func(f *fetched) {
			f.req.URL.RawQuery = "subject=u2&attr.country=IN"
		},
		"path":   func(f *fetched) { f.req.URL.Path = "/v1/features" },
		"method": func(f *fetched) { f.req.Method = "POST" },
		"unknown key": func(f *fetched) {
			delete(keys, strings.Split(strings.Split(f.res.Header.Get("Signature-Input"), `keyid="`)[1], `"`)[0])
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			keys = jwks(t, ts)
			f := fetch(t, ts, "GET", target, nil)
			tamper(&f)
			if err := Verify(f.res, f.req, f.body, keys, VerifyOptions{}); err == nil {
				t.Fatal("tampered response verified")
			}
		})
	}
}

func TestSignatureWindow(t *testing.T) {
	_, ts := newTestServer(t, testYAML)
	keys := jwks(t, ts)
	f := fetch(t, ts, "GET", "/v0/features", nil)
	at := func(d time.Duration) error {
		return Verify(f.res, f.req, f.body, keys, VerifyOptions{Now: func() time.Time { return time.Now().Add(d) }})
	}
	// cache_max_age is 45s and the allowed clock skew 60s
	if err := at(100 * time.Second); err != nil {
		t.Errorf("inside expires+skew: %v", err)
	}
	if err := at(110 * time.Second); err == nil {
		t.Error("expired signature verified")
	}
	if err := at(-2 * time.Minute); err == nil {
		t.Error("signature from the future verified")
	}
}

func TestBadRequests(t *testing.T) {
	_, ts := newTestServer(t, testYAML)
	var attrs []string
	for i := range MaxAttrs + 1 {
		attrs = append(attrs, "attr.a"+string(rune('a'+i%26))+string(rune('a'+i/26))+"=x")
	}
	for name, target := range map[string]string{
		"long subject": "/v0/features?subject=" + strings.Repeat("x", MaxSubjectBytes+1),
		"long query":   "/v0/features?id=" + strings.Repeat("x", MaxQueryBytes),
		"many attrs":   "/v0/features?" + strings.Join(attrs, "&"),
		"bad escape":   "/v0/features?subject=%zz",
	} {
		f := fetch(t, ts, "GET", target, nil)
		if f.res.StatusCode != 400 || !bytes.Contains(f.body, []byte(`"error"`)) {
			t.Errorf("%s: status %d body %s", name, f.res.StatusCode, f.body)
		}
		if f.res.Header.Get("Signature") == "" && name != "bad escape" {
			t.Errorf("%s: error response not signed", name)
		}
	}
	f := fetch(t, ts, "POST", "/v0/features", nil)
	if f.res.StatusCode != 405 || f.res.Header.Get("Allow") != "GET, OPTIONS" {
		t.Errorf("POST: %d %v", f.res.StatusCode, f.res.Header)
	}
}

func TestCORS(t *testing.T) {
	_, ts := newTestServer(t, testYAML)
	f := fetch(t, ts, "GET", "/v0/features", map[string]string{"Origin": "https://app.example.com"})
	if f.res.Header.Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("allowed origin: %v", f.res.Header)
	}
	if got := f.res.Header.Get("Access-Control-Expose-Headers"); got != "Signature, Signature-Input, Content-Digest" {
		t.Errorf("expose headers %q", got)
	}
	if f.res.Header.Get("Vary") != "Origin" {
		t.Errorf("Vary %q", f.res.Header.Get("Vary"))
	}
	f = fetch(t, ts, "GET", "/v0/features", map[string]string{"Origin": "https://evil.example"})
	if f.res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("disallowed origin got CORS headers")
	}
	f = fetch(t, ts, "OPTIONS", "/v0/features", map[string]string{"Origin": "https://app.example.com", "Access-Control-Request-Method": "GET"})
	if f.res.StatusCode != 204 || f.res.Header.Get("Access-Control-Allow-Methods") != "GET" {
		t.Errorf("preflight %d %v", f.res.StatusCode, f.res.Header)
	}
	f = fetch(t, ts, "GET", "/.well-known/ffs-keys", map[string]string{"Origin": "https://app.example.com"})
	if f.res.Header.Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Error("JWKS not readable cross-origin")
	}

	_, star := newTestServer(t, strings.Replace(testYAML, `["https://app.example.com"]`, `["*"]`, 1))
	f = fetch(t, star, "GET", "/v0/features", map[string]string{"Origin": "https://any.example"})
	if f.res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("wildcard: %v", f.res.Header)
	}
}

func TestJWKS(t *testing.T) {
	other := testKey("old key").Public().(ed25519.PublicKey)
	s, ts := newTestServer(t, testYAML, other)
	keys := jwks(t, ts)
	if len(keys) != 2 || keys[s.signer.KeyID()] == nil || keys[KeyID(other)] == nil {
		t.Errorf("JWKS keys %v", keys)
	}
}

func TestKeyIDThumbprint(t *testing.T) {
	// RFC 8037 appendix A.3
	x, _ := base64.RawURLEncoding.DecodeString("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
	if got := KeyID(ed25519.PublicKey(x)); got != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Errorf("thumbprint %s", got)
	}
}

func TestLoadKeys(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "k.pem")
	pub := filepath.Join(dir, "k.pub")
	writeKeyPair(t, testKey("load"), priv, pub)
	k, err := LoadSigningKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Equal(k.Public()) {
		t.Error("public key does not match private key")
	}
	if _, err := LoadSigningKey(pub); err == nil {
		t.Error("public key accepted as signing key")
	}
	os.WriteFile(priv, []byte("not pem"), 0o600)
	if _, err := LoadSigningKey(priv); err == nil {
		t.Error("garbage accepted")
	}
}

func TestMetrics(t *testing.T) {
	_, ts := newTestServer(t, testYAML)
	fetch(t, ts, "GET", "/v0/features", nil)
	fetch(t, ts, "GET", "/nope", nil)
	f := fetch(t, ts, "GET", "/metrics", nil)
	for _, want := range []string{
		`ffs_feature_enabled{feature="off_flag"} 0`,
		`ffs_feature_enabled{feature="on_flag"} 1`,
		`ffs_feature_active{feature="ramped"} 1`,
		`ffs_feature_rollout_percentage{feature="ramped"} 24.16`, // 2d10h into a 10-day ramp
		`ffs_feature_rollout_percentage{feature="on_flag"} 100`,
		`ffs_feature_expired{feature="ramped"} 0`,
		`ffs_http_requests_total{code="200",path="/v0/features"} 1`,
		`ffs_http_requests_total{code="404",path="other"} 1`,
		`ffs_config_reloads_total{result="failure"} 0`,
		`ffs_config_info{version="`,
	} {
		if !bytes.Contains(f.body, []byte(want)) {
			t.Errorf("metrics missing %s", want)
		}
	}
	if bytes.Contains(f.body, []byte("u1")) {
		t.Error("subject leaked into metrics")
	}
}

func TestReload(t *testing.T) {
	s, ts := newTestServer(t, testYAML)
	dir := t.TempDir()
	path := filepath.Join(dir, "ffs.yaml")
	before := s.Config().Version

	os.WriteFile(path, []byte("ffs: { version: 0 }\n"), 0o600)
	if _, err := s.Reload(path); err == nil {
		t.Fatal("invalid config accepted")
	}
	if s.Config().Version != before {
		t.Fatal("invalid config replaced the good one")
	}

	os.WriteFile(path, []byte(testYAML+"  extra: { enabled: true, rolledout: 2026-01-01 }\n"), 0o600)
	cfg, err := s.Reload(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version == before || s.Config().Features["extra"] == nil {
		t.Fatal("valid config not swapped in")
	}
	f := fetch(t, ts, "GET", "/metrics", nil)
	for _, want := range []string{`ffs_config_reloads_total{result="failure"} 1`, `ffs_config_reloads_total{result="success"} 1`, `ffs_feature_enabled{feature="extra"} 1`} {
		if !bytes.Contains(f.body, []byte(want)) {
			t.Errorf("metrics missing %s", want)
		}
	}
}

func writeKeyPair(t *testing.T, k ed25519.PrivateKey, privPath, pubPath string) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	der, err = x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}
