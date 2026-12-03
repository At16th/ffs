// Package server serves evaluated feature flags over HTTP with signed responses.
package server

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/At16th/ffs/internal/flags"
)

// Request limits for untrusted input.
const (
	MaxQueryBytes   = 4096
	MaxSubjectBytes = 256
	MaxAttrs        = 32
)

// Options configure a Server.
type Options struct {
	Signer *Signer
	// PublicKeys are published in the JWKS besides the signing key, for rotation.
	PublicKeys []ed25519.PublicKey
	// Now defaults to time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

// Server holds the current config and serves the ffs HTTP API.
type Server struct {
	cfg     atomic.Pointer[flags.Config]
	signer  *Signer
	jwks    []byte
	now     func() time.Time
	log     *slog.Logger
	metrics *metrics
}

// New returns a server serving cfg.
func New(cfg *flags.Config, o Options) (*Server, error) {
	if o.Signer == nil {
		return nil, fmt.Errorf("signer is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	pubs := append([]ed25519.PublicKey{o.Signer.key.Public().(ed25519.PublicKey)}, o.PublicKeys...)
	jwks, err := json.Marshal(NewJWKSet(pubs...))
	if err != nil {
		return nil, err
	}
	s := &Server{signer: o.Signer, jwks: jwks, now: o.Now, log: o.Logger}
	s.cfg.Store(cfg)
	s.metrics = newMetrics(s)
	return s, nil
}

// Config returns the config in use.
func (s *Server) Config() *flags.Config { return s.cfg.Load() }

// Reload loads and validates path and swaps it in. On error the current
// config stays. Either way the result is logged and counted.
func (s *Server) Reload(path string) (*flags.Config, error) {
	cfg, err := flags.Load(path)
	if err != nil {
		s.metrics.reloads.WithLabelValues("failure").Inc()
		s.log.Error("config reload failed, keeping current config", "version", s.Config().Version, "error", err)
		return s.Config(), err
	}
	s.cfg.Store(cfg)
	s.metrics.reloads.WithLabelValues("success").Inc()
	s.log.Info("config reloaded", "version", cfg.Version, "features", len(cfg.IDs))
	return cfg, nil
}

// Handler returns the HTTP handler for all ffs endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v0/features", s.cors(s.features))
	mux.HandleFunc("/.well-known/ffs-keys", s.cors(s.keys))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})
	mux.Handle("/metrics", s.metrics.handler())
	return s.instrument(mux)
}

type featuresResponse struct {
	Version     string                  `json:"version"`
	EvaluatedAt string                  `json:"evaluated_at"`
	Features    map[string]flags.Result `json:"features"`
}

func (s *Server) features(w http.ResponseWriter, r *http.Request) {
	cfg := s.Config()
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, OPTIONS")
		s.writeSigned(w, r, cfg, http.StatusMethodNotAllowed, errorBody("method not allowed"))
		return
	}
	ids, subject, attrs, err := parseQuery(r.URL.RawQuery)
	if errors.Is(err, errMalformedQuery) {
		// httpsign cannot build @query from a query it cannot parse, so this
		// one error goes out unsigned and clients fail verification closed
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		w.Write(errorBody(err.Error()))
		return
	}
	if err != nil {
		s.writeSigned(w, r, cfg, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	now := s.now().UTC()
	body, err := json.Marshal(featuresResponse{
		Version:     cfg.Version,
		EvaluatedAt: now.Truncate(time.Second).Format(time.RFC3339),
		Features:    cfg.Evaluate(ids, subject, attrs, now),
	})
	if err != nil {
		s.log.Error("encoding response", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "private, max-age="+strconv.Itoa(int(cfg.CacheMaxAge/time.Second)))
	s.writeSigned(w, r, cfg, http.StatusOK, body)
}

func errorBody(msg string) []byte {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return b
}

// writeSigned writes a JSON body with Content-Digest and an RFC 9421 signature.
func (s *Server) writeSigned(w http.ResponseWriter, r *http.Request, cfg *flags.Config, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	if status != http.StatusOK {
		h.Set("Cache-Control", "no-store")
	}
	if err := s.signer.Sign(r, status, h, body, cfg.CacheMaxAge); err != nil {
		s.log.Error("signing response", "error", err)
		h.Del("Content-Digest")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	w.Write(body)
}

var errMalformedQuery = errors.New("malformed query")

func parseQuery(raw string) (ids []string, subject string, attrs map[string]string, err error) {
	if len(raw) > MaxQueryBytes {
		return nil, "", nil, fmt.Errorf("query longer than %d bytes", MaxQueryBytes)
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, "", nil, errMalformedQuery
	}
	for _, v := range q["id"] {
		for id := range strings.SplitSeq(v, ",") {
			if id = strings.TrimSpace(id); id != "" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	subject = q.Get("subject")
	if len(subject) > MaxSubjectBytes {
		return nil, "", nil, fmt.Errorf("subject longer than %d bytes", MaxSubjectBytes)
	}
	attrs = map[string]string{}
	for k, vs := range q {
		name, ok := strings.CutPrefix(k, "attr.")
		if !ok || name == "" {
			continue
		}
		attrs[name] = vs[0]
	}
	if len(attrs) > MaxAttrs {
		return nil, "", nil, fmt.Errorf("more than %d attributes", MaxAttrs)
	}
	return ids, subject, attrs, nil
}

func (s *Server) keys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Write(s.jwks)
}

// cors adds CORS headers for allowed origins and answers preflight requests.
func (s *Server) cors(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origins := s.Config().CORSOrigins
		origin := r.Header.Get("Origin")
		h := w.Header()
		if len(origins) > 0 {
			h.Add("Vary", "Origin")
		}
		allowed := origin != "" && (slices.Contains(origins, "*") || slices.Contains(origins, origin))
		if allowed {
			if slices.Contains(origins, "*") {
				h.Set("Access-Control-Allow-Origin", "*")
			} else {
				h.Set("Access-Control-Allow-Origin", origin)
			}
			h.Set("Access-Control-Expose-Headers", "Signature, Signature-Input, Content-Digest")
		}
		if r.Method == http.MethodOptions {
			if allowed {
				h.Set("Access-Control-Allow-Methods", "GET")
				h.Set("Access-Control-Max-Age", "600")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}
