package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type metrics struct {
	reg      *prometheus.Registry
	requests *prometheus.CounterVec
	reloads  *prometheus.CounterVec
}

func newMetrics(s *Server) *metrics {
	m := &metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ffs_http_requests_total",
			Help: "HTTP requests by route and status code.",
		}, []string{"path", "code"}),
		reloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ffs_config_reloads_total",
			Help: "Config reload attempts by result.",
		}, []string{"result"}),
	}
	m.reloads.WithLabelValues("success")
	m.reloads.WithLabelValues("failure")
	m.reg.MustRegister(
		m.requests, m.reloads, &featureCollector{s: s},
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return m
}

func (m *metrics) handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

var (
	descEnabled = prometheus.NewDesc("ffs_feature_enabled",
		"1 if the feature's kill switch (enabled) is on.", []string{"feature"}, nil)
	descActive = prometheus.NewDesc("ffs_feature_active",
		"1 if the feature is enabled, started and not expired.", []string{"feature"}, nil)
	descRollout = prometheus.NewDesc("ffs_feature_rollout_percentage",
		"Current rollout percentage, including ramps; 100 without a rollout.", []string{"feature"}, nil)
	descExpired = prometheus.NewDesc("ffs_feature_expired",
		"1 if the feature is past its expires date.", []string{"feature"}, nil)
	descInfo = prometheus.NewDesc("ffs_config_info",
		"Always 1; the version label is the config in use.", []string{"version"}, nil)
)

// featureCollector reads the current config at scrape time, so ramps and
// expiry are current and removed features disappear.
type featureCollector struct{ s *Server }

func (c *featureCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descEnabled, descActive, descRollout, descExpired, descInfo} {
		ch <- d
	}
}

func (c *featureCollector) Collect(ch chan<- prometheus.Metric) {
	cfg := c.s.Config()
	now := c.s.now()
	b := func(v bool) float64 {
		if v {
			return 1
		}
		return 0
	}
	for _, id := range cfg.IDs {
		f := cfg.Features[id]
		ch <- prometheus.MustNewConstMetric(descEnabled, prometheus.GaugeValue, b(f.Enabled), id)
		ch <- prometheus.MustNewConstMetric(descActive, prometheus.GaugeValue, b(f.Active(now)), id)
		ch <- prometheus.MustNewConstMetric(descRollout, prometheus.GaugeValue, float64(f.RolloutBasisPoints(now))/100, id)
		ch <- prometheus.MustNewConstMetric(descExpired, prometheus.GaugeValue, b(f.Expired(now)), id)
	}
	ch <- prometheus.MustNewConstMetric(descInfo, prometheus.GaugeValue, 1, cfg.Version)
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.code = code
	r.ResponseWriter.WriteHeader(code)
}

var routes = map[string]bool{"/v0/features": true, "/.well-known/ffs-keys": true, "/healthz": true, "/metrics": true}

// instrument counts requests and writes an access log. The query string is
// never logged, as it may carry subject and attribute values.
func (s *Server) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		path := r.URL.Path
		if !routes[path] {
			path = "other"
		}
		s.metrics.requests.WithLabelValues(path, strconv.Itoa(rec.code)).Inc()
		if path != "/metrics" && path != "/healthz" {
			s.log.LogAttrs(r.Context(), slog.LevelInfo, "request",
				slog.String("method", r.Method), slog.String("path", path),
				slog.Int("code", rec.code), slog.Duration("duration", time.Since(start)))
		}
	})
}
