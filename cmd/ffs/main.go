// Command ffs serves feature flags from a YAML file with signed responses.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/At16th/ffs/internal/flags"
	"github.com/At16th/ffs/internal/server"
)

const defaultPIDFile = "/tmp/ffs.pid"

const usage = `usage:
  ffs [serve] --config ffs.yaml --signing-key key.pem [--listen :8080]
              [--public-key old.pub ...] [--pid-file /tmp/ffs.pid]
  ffs reload [--pid-file /tmp/ffs.pid] [--timeout 5s]
`

// listening is called with the bound address once the server accepts
// connections; tests use it to find a :0 port.
var listening = func(addr string) {}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(ctx, args, stderr)
	case "reload":
		err = reload(args, stdout, stderr)
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "ffs: unknown command %q\n%s", cmd, usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "ffs %s: %v\n", cmd, err)
		return 1
	}
	return 0
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func serve(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the YAML config (required)")
	listen := fs.String("listen", ":8080", "address to listen on")
	keyPath := fs.String("signing-key", "", "PEM PKCS#8 ed25519 private key (required)")
	pidPath := fs.String("pid-file", defaultPIDFile, "where to write the PID for `ffs reload`")
	var pubPaths multiFlag
	fs.Var(&pubPaths, "public-key", "extra PEM public key to publish in the JWKS (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments %v", fs.Args())
	}
	if *configPath == "" || *keyPath == "" {
		return errors.New("--config and --signing-key are required")
	}

	log := slog.New(slog.NewTextHandler(stderr, nil))

	srv, err := newServer(*configPath, *keyPath, pubPaths, log)
	if err != nil {
		return err
	}

	// install signal handlers before the PID file tells anyone where to send them
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	defer signal.Stop(usr1)
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := claimPIDFile(*pidPath); err != nil {
		return err
	}
	defer releasePIDFile(*pidPath)
	statusPath := *pidPath + ".status"
	seq := 0
	if err := writeStatus(statusPath, reloadStatus{Seq: seq, Result: "success", Version: srv.Config().Version}); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	served := make(chan error, 1)
	go func() { served <- hs.Serve(ln) }()
	log.Info("ffs listening", "addr", ln.Addr().String(), "version", srv.Config().Version, "pid", os.Getpid())
	listening(ln.Addr().String())

	for {
		select {
		case err := <-served:
			return err
		case <-usr1:
			seq++
			st := reloadStatus{Seq: seq, Result: "success"}
			cfg, err := srv.Reload(*configPath)
			st.Version = cfg.Version
			if err != nil {
				st.Result, st.Error = "failure", err.Error()
			}
			if err := writeStatus(statusPath, st); err != nil {
				log.Error("writing reload status", "error", err)
			}
		case <-ctx.Done():
			log.Info("shutting down")
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return hs.Shutdown(sctx)
		}
	}
}

func newServer(configPath, keyPath string, pubPaths []string, log *slog.Logger) (*server.Server, error) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return nil, err
	}
	key, err := server.LoadSigningKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	if fi, err := os.Stat(keyPath); err == nil && fi.Mode().Perm()&0o077 != 0 {
		log.Warn("signing key file is readable by group or others", "path", keyPath, "mode", fi.Mode().Perm().String())
	}
	var pubs []ed25519.PublicKey
	for _, p := range pubPaths {
		pub, err := server.LoadPublicKey(p)
		if err != nil {
			return nil, fmt.Errorf("public key: %w", err)
		}
		pubs = append(pubs, pub)
	}
	return server.New(cfg, server.Options{Signer: server.NewSigner(key), PublicKeys: pubs, Logger: log})
}

type reloadStatus struct {
	Seq     int    `json:"seq"`
	Result  string `json:"result"`
	Version string `json:"version"`
	Error   string `json:"error,omitempty"`
}

func writeStatus(path string, st reloadStatus) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'))
}

func readStatus(path string) (reloadStatus, error) {
	var st reloadStatus
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, &st)
}

func writeFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readPID(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("%s: not a PID", path)
	}
	return pid, nil
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// claimPIDFile refuses to start while another live ffs owns the PID file.
func claimPIDFile(path string) error {
	if pid, err := readPID(path); err == nil && pid != os.Getpid() && alive(pid) {
		return fmt.Errorf("%s: ffs already running as PID %d", path, pid)
	}
	return writeFileAtomic(path, []byte(strconv.Itoa(os.Getpid())+"\n"))
}

func releasePIDFile(path string) {
	if pid, err := readPID(path); err == nil && pid == os.Getpid() {
		os.Remove(path)
		os.Remove(path + ".status")
	}
}

func reload(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("reload", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pidPath := fs.String("pid-file", defaultPIDFile, "PID file written by `ffs serve`")
	timeout := fs.Duration("timeout", 5*time.Second, "how long to wait for the reload result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pid, err := readPID(*pidPath)
	if err != nil {
		return fmt.Errorf("is ffs running? %w", err)
	}
	if !alive(pid) {
		return fmt.Errorf("PID %d from %s is not running", pid, *pidPath)
	}
	statusPath := *pidPath + ".status"
	before := -1
	if st, err := readStatus(statusPath); err == nil {
		before = st.Seq
	}
	if err := syscall.Kill(pid, syscall.SIGUSR1); err != nil {
		return fmt.Errorf("signalling PID %d: %w", pid, err)
	}
	deadline := time.Now().Add(*timeout)
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		st, err := readStatus(statusPath)
		if err != nil || st.Seq == before {
			continue
		}
		if st.Result != "success" {
			return fmt.Errorf("config rejected, still serving version %s:\n%s", st.Version, st.Error)
		}
		fmt.Fprintf(stdout, "reloaded: config version %s\n", st.Version)
		return nil
	}
	return fmt.Errorf("no reload result from PID %d within %s", pid, *timeout)
}

func loadConfig(path string) (*flags.Config, error) {
	cfg, err := flags.Load(path)
	if err != nil {
		return nil, fmt.Errorf("config %s:\n%w", path, err)
	}
	return cfg, nil
}
