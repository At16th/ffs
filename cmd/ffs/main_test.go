package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const configV1 = `
ffs:
  version: 0
  salt: integration
  cache_max_age: 30s
features:
  always_on: { enabled: true, rolledout: 2020-01-01, owner: test }
  ab:
    enabled: true
    rolledout: 2020-01-01
    rules: [ { attr: app_version, semver_gte: 2.0.0 } ]
    variants: { control: 50, treatment: 50 }
`

const configV2 = configV1 + `  added_later: { enabled: true, rolledout: 2020-01-01 }
`

type env struct {
	dir, config, key, pid string
}

func newEnv(t *testing.T) env {
	t.Helper()
	dir := t.TempDir()
	e := env{dir: dir, config: filepath.Join(dir, "ffs.yaml"), key: filepath.Join(dir, "key.pem"), pid: filepath.Join(dir, "ffs.pid")}
	writeFile(t, e.config, configV1)
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

func writeFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// start runs `ffs serve` in-process and returns its base URL and a stop
// function that returns the exit code.
func start(t *testing.T, e env) (string, func() int) {
	t.Helper()
	addrCh := make(chan string, 1)
	listening = func(a string) { addrCh <- a }
	t.Cleanup(func() { listening = func(string) {} })
	ctx, cancel := context.WithCancel(context.Background())
	var logs bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"--config", e.config, "--listen", "127.0.0.1:0", "--signing-key", e.key, "--pid-file", e.pid}, io.Discard, &logs)
	}()
	select {
	case a := <-addrCh:
		return "http://" + a, func() int { cancel(); return <-done }
	case code := <-done:
		t.Fatalf("serve exited with %d:\n%s", code, logs.String())
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not start")
	}
	return "", nil
}

func get(t *testing.T, url string) (*http.Response, *http.Request, []byte) {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, req, body
}

func features(t *testing.T, base string) (map[string]json.RawMessage, string) {
	t.Helper()
	_, _, body := get(t, base+"/v0/features")
	var out struct {
		Version  string
		Features map[string]json.RawMessage
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out.Features, out.Version
}

func reloadCmd(e env) (int, string) {
	var out bytes.Buffer
	code := run(context.Background(), []string{"reload", "--pid-file", e.pid, "--timeout", "3s"}, &out, &out)
	return code, out.String()
}

// run executes the command line in-process, as main does with os.Args.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := newRootCmd(stdout, stderr)
	root.SetArgs(args)
	return exitCode(root.ExecuteContextC(ctx))
}

func TestIntegration(t *testing.T) {
	e := newEnv(t)
	base, stop := start(t, e)

	// the PID file names this process, which runs the server
	if b, err := os.ReadFile(e.pid); err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("PID file: %q %v", b, err)
	}

	_, _, jwksBody := get(t, base+"/.well-known/ffs-keys")
	keys, err := parseJWKS(jwksBody)
	if err != nil {
		t.Fatal(err)
	}

	res, req, body := get(t, base+"/v0/features?id=ab,always_on&subject=user-7&attr.app_version=2.1.0")
	if res.StatusCode != 200 {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	if err := verify(res, req, body, keys); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var got struct {
		Features map[string]struct {
			Enabled bool
			Variant *string
			Reason  string
		}
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if ab := got.Features["ab"]; !ab.Enabled || ab.Variant == nil || ab.Reason != "on" {
		t.Errorf("ab: %+v", ab)
	}
	if !got.Features["always_on"].Enabled {
		t.Error("always_on is off")
	}

	// valid reload
	_, v1 := features(t, base)
	writeFile(t, e.config, configV2)
	if code, out := reloadCmd(e); code != 0 || !strings.Contains(out, "reloaded: config version") {
		t.Fatalf("reload exit %d: %s", code, out)
	}
	fs, v2 := features(t, base)
	if v2 == v1 || fs["added_later"] == nil {
		t.Fatalf("reload not applied: version %s, features %v", v2, fs)
	}

	// invalid reload keeps the last good config
	writeFile(t, e.config, "ffs: { version: 0, salt: x }\nfeatures:\n  bad: { enabled: true, rolledout: 2020-01-01, rollout: { percentage: 140 } }\n")
	code, out := reloadCmd(e)
	if code != 1 || !strings.Contains(out, "140 is outside 0-100") || !strings.Contains(out, v2) {
		t.Fatalf("invalid reload exit %d: %s", code, out)
	}
	if _, v := features(t, base); v != v2 {
		t.Fatalf("invalid config was applied: %s", v)
	}

	_, _, metrics := get(t, base+"/metrics")
	for _, want := range []string{
		`ffs_feature_enabled{feature="added_later"} 1`,
		`ffs_feature_active{feature="ab"} 1`,
		`ffs_feature_rollout_percentage{feature="always_on"} 100`,
		`ffs_feature_expired{feature="always_on"} 0`,
		`ffs_config_reloads_total{result="success"} 1`,
		`ffs_config_reloads_total{result="failure"} 1`,
		`ffs_config_info{version="` + v2 + `"} 1`,
		`ffs_http_requests_total{code="200",path="/v0/features"}`,
	} {
		if !bytes.Contains(metrics, []byte(want)) {
			t.Errorf("metrics missing %s", want)
		}
	}
	if bytes.Contains(metrics, []byte("user-7")) || bytes.Contains(metrics, []byte("2.1.0")) {
		t.Error("subject or attribute value in metrics")
	}

	if code := stop(); code != 0 {
		t.Errorf("serve exit %d", code)
	}
	for _, p := range []string{e.pid, e.pid + ".status"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s left behind after shutdown", p)
		}
	}
}

func TestStartupFailures(t *testing.T) {
	e := newEnv(t)
	serveArgs := []string{"--config", e.config, "--listen", "127.0.0.1:0", "--signing-key", e.key, "--pid-file", e.pid}
	runServe := func() (int, string) {
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return run(ctx, serveArgs, &out, &out), out.String()
	}

	writeFile(t, e.config, "ffs: { version: 0 }\n")
	if code, out := runServe(); code != 1 || !strings.Contains(out, "ffs.salt: missing") {
		t.Errorf("invalid config: exit %d: %s", code, out)
	}

	writeFile(t, e.config, configV1)
	writeFile(t, e.key, "not a key")
	if code, out := runServe(); code != 1 || !strings.Contains(out, "signing key") {
		t.Errorf("bad key: exit %d: %s", code, out)
	}

	// a live process owning the PID file blocks startup
	e = newEnv(t)
	serveArgs = []string{"--config", e.config, "--listen", "127.0.0.1:0", "--signing-key", e.key, "--pid-file", e.pid}
	writeFile(t, e.pid, strconv.Itoa(os.Getppid()))
	if code, out := runServe(); code != 1 || !strings.Contains(out, "already running") {
		t.Errorf("live PID file: exit %d: %s", code, out)
	}

	var out bytes.Buffer
	if code := run(context.Background(), []string{"--config", e.config}, &out, &out); code != 1 {
		t.Errorf("missing --signing-key: exit %d", code)
	}
}

func TestReloadWithoutServer(t *testing.T) {
	e := newEnv(t)
	if code, out := reloadCmd(e); code != 1 || !strings.Contains(out, "is ffs running") {
		t.Errorf("no PID file: exit %d: %s", code, out)
	}
	// a PID that is not running; PIDs above pid_max never exist
	writeFile(t, e.pid, "2147483646")
	if code, out := reloadCmd(e); code != 1 || !strings.Contains(out, "not running") {
		t.Errorf("dead PID: exit %d: %s", code, out)
	}
}

func TestUsage(t *testing.T) {
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"frobnicate"}, 2, `unknown command or argument "frobnicate"`},
		{[]string{"--nope"}, 2, "unknown flag: --nope"},
		{[]string{"reload", "--timeout", "soon"}, 2, "invalid argument"},
		{[]string{"serve", "--config", "x.yaml"}, 1, `required flag(s) "signing-key" not set`},
		{[]string{"--help"}, 0, "reload"},
		{[]string{"help", "reload"}, 0, "--timeout"},
	}
	for _, c := range cases {
		var out bytes.Buffer
		if code := run(context.Background(), c.args, &out, &out); code != c.code || !strings.Contains(out.String(), c.want) {
			t.Errorf("%v: exit %d (want %d), output:\n%s", c.args, code, c.code, out.String())
		}
	}
}

func TestServeSubcommand(t *testing.T) {
	e := newEnv(t)
	addrCh := make(chan string, 1)
	listening = func(a string) { addrCh <- a }
	t.Cleanup(func() { listening = func(string) {} })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve", "--config", e.config, "--listen", "127.0.0.1:0", "--signing-key", e.key, "--pid-file", e.pid}, io.Discard, io.Discard)
	}()
	select {
	case a := <-addrCh:
		if res, _, _ := get(t, "http://"+a+"/healthz"); res.StatusCode != 200 {
			t.Errorf("healthz %d", res.StatusCode)
		}
	case code := <-done:
		t.Fatalf("serve exited with %d", code)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("exit %d", code)
	}
}
