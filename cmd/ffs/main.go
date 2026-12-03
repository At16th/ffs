// Command ffs serves feature flags from a YAML file with signed responses.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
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
	"github.com/gin-gonic/gin"
	"github.com/spf13/cobra"
)

const defaultPIDFile = "/tmp/ffs.pid"

// listening is called with the bound address once the server accepts
// connections; tests use it to find a :0 port.
var listening = func(addr string) {}

func main() {
	gin.SetMode(gin.ReleaseMode)
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// usageError marks bad flags or arguments; ffs exits 2 for these.
type usageError struct{ error }

func noArgs(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError{fmt.Errorf("unknown command or argument %q", args[0])}
	}
	return nil
}

type serveOptions struct {
	config, listen, signingKey, pidFile string
	publicKeys                          []string
}

func (o *serveOptions) bind(c *cobra.Command) {
	f := c.Flags()
	f.StringVar(&o.config, "config", "", "path to the YAML config (required)")
	f.StringVar(&o.signingKey, "signing-key", "", "PEM PKCS#8 ed25519 private key (required)")
	f.StringVar(&o.listen, "listen", ":8080", "address to listen on")
	f.StringVar(&o.pidFile, "pid-file", defaultPIDFile, "where to write the PID for ffs reload")
	f.StringArrayVar(&o.publicKeys, "public-key", nil, "extra PEM public key to publish in the JWKS (repeatable)")
	c.MarkFlagRequired("config")
	c.MarkFlagRequired("signing-key")
}

type reloadOptions struct {
	pidFile string
	timeout time.Duration
}

func newRootCmd(stdout, stderr io.Writer) *cobra.Command {
	// the root command serves too, so `ffs --config ... --listen ...` works
	var rootServe, subServe serveOptions
	root := &cobra.Command{
		Use:           "ffs",
		Short:         "Serve feature flags from a YAML file with signed responses",
		Args:          noArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(c *cobra.Command, _ []string) error {
			return serve(c.Context(), rootServe, stderr)
		},
	}
	rootServe.bind(root)

	serveCmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve /v0/features (the default command)",
		Args:  noArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return serve(c.Context(), subServe, stderr)
		},
	}
	subServe.bind(serveCmd)

	var ro reloadOptions
	reloadCmd := &cobra.Command{
		Use:   "reload",
		Short: "Make the running ffs reload its config and wait for the result",
		Args:  noArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return reload(ro, stdout)
		},
	}
	reloadCmd.Flags().StringVar(&ro.pidFile, "pid-file", defaultPIDFile, "PID file written by ffs serve")
	reloadCmd.Flags().DurationVar(&ro.timeout, "timeout", 5*time.Second, "how long to wait for the reload result")

	root.AddCommand(serveCmd, reloadCmd)
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })
	root.SetOut(stdout)
	root.SetErr(stderr)
	return root
}

// run executes the command line and returns the exit code: 0 on success,
// 1 on failure, 2 on bad usage.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := newRootCmd(stdout, stderr)
	root.SetArgs(args)
	c, err := root.ExecuteContextC(ctx)
	if err == nil {
		return 0
	}
	fmt.Fprintf(stderr, "%s: %v\n", c.CommandPath(), err)
	var ue usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(stderr, "\n%s", c.UsageString())
		return 2
	}
	return 1
}

func serve(ctx context.Context, o serveOptions, stderr io.Writer) error {
	log := slog.New(slog.NewTextHandler(stderr, nil))

	srv, err := newServer(o.config, o.signingKey, o.publicKeys, log)
	if err != nil {
		return err
	}

	// install signal handlers before the PID file tells anyone where to send them
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	defer signal.Stop(usr1)
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := claimPIDFile(o.pidFile); err != nil {
		return err
	}
	defer releasePIDFile(o.pidFile)
	statusPath := o.pidFile + ".status"
	seq := 0
	if err := writeStatus(statusPath, reloadStatus{Seq: seq, Result: "success", Version: srv.Config().Version}); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", o.listen)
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
			cfg, err := srv.Reload(o.config)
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

func reload(o reloadOptions, stdout io.Writer) error {
	pid, err := readPID(o.pidFile)
	if err != nil {
		return fmt.Errorf("is ffs running? %w", err)
	}
	if !alive(pid) {
		return fmt.Errorf("PID %d from %s is not running", pid, o.pidFile)
	}
	statusPath := o.pidFile + ".status"
	before := -1
	if st, err := readStatus(statusPath); err == nil {
		before = st.Seq
	}
	if err := syscall.Kill(pid, syscall.SIGUSR1); err != nil {
		return fmt.Errorf("signalling PID %d: %w", pid, err)
	}
	deadline := time.Now().Add(o.timeout)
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
	return fmt.Errorf("no reload result from PID %d within %s", pid, o.timeout)
}

func loadConfig(path string) (*flags.Config, error) {
	cfg, err := flags.Load(path)
	if err != nil {
		return nil, fmt.Errorf("config %s:\n%w", path, err)
	}
	return cfg, nil
}
