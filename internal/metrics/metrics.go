package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Collector holds all Prometheus metrics in an isolated registry.
type Collector struct {
	Registry            *prometheus.Registry
	HTTPRequestsTotal   *prometheus.CounterVec
	HTTPRequestDuration *prometheus.HistogramVec
	LDAPOpsTotal        *prometheus.CounterVec
	LDAPOpDuration      *prometheus.HistogramVec
	AuthAttemptsTotal   *prometheus.CounterVec
	RateLimitRejections *prometheus.CounterVec
}

func New() *Collector {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	c := &Collector{
		Registry: reg,
		HTTPRequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ldapforge_http_requests_total",
			Help: "Total HTTP requests processed by LDAPForge.",
		}, []string{"method", "route", "status"}),
		HTTPRequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "ldapforge_http_request_duration_seconds",
			Help:    "HTTP request latency in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"method", "route"}),
		LDAPOpsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ldapforge_ldap_operations_total",
			Help: "Total directory operations executed against LDAP/Samba AD.",
		}, []string{"driver", "operation", "result"}),
		LDAPOpDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "ldapforge_ldap_operation_duration_seconds",
			Help:    "Directory operation latency in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"driver", "operation"}),
		AuthAttemptsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ldapforge_auth_attempts_total",
			Help: "Authentication attempts by method and outcome.",
		}, []string{"method", "result"}),
		RateLimitRejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ldapforge_rate_limit_rejections_total",
			Help: "Login requests rejected by the rate limiter.",
		}, []string{"scope"}),
	}

	reg.MustRegister(
		c.HTTPRequestsTotal,
		c.HTTPRequestDuration,
		c.LDAPOpsTotal,
		c.LDAPOpDuration,
		c.AuthAttemptsTotal,
		c.RateLimitRejections,
	)
	return c
}

func (c *Collector) Handler() http.Handler {
	return promhttp.HandlerFor(c.Registry, promhttp.HandlerOpts{})
}

func (c *Collector) ObserveHTTP(method, route string, status int, d time.Duration) {
	if c == nil {
		return
	}
	c.HTTPRequestsTotal.WithLabelValues(method, route, strconv.Itoa(status)).Inc()
	c.HTTPRequestDuration.WithLabelValues(method, route).Observe(d.Seconds())
}

func (c *Collector) ObserveLDAP(driver, op string, err error, d time.Duration) {
	if c == nil {
		return
	}
	res := "success"
	if err != nil {
		res = "error"
	}
	c.LDAPOpsTotal.WithLabelValues(driver, op, res).Inc()
	c.LDAPOpDuration.WithLabelValues(driver, op).Observe(d.Seconds())
}

func (c *Collector) ObserveAuth(method, result string) {
	if c == nil {
		return
	}
	c.AuthAttemptsTotal.WithLabelValues(method, result).Inc()
}

func (c *Collector) ObserveRateLimit(scope string) {
	if c == nil {
		return
	}
	c.RateLimitRejections.WithLabelValues(scope).Inc()
}
