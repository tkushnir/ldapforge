package metrics

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCollectorObservesAndExposesMetrics(t *testing.T) {
	c := New()
	c.ObserveHTTP(http.MethodGet, "/api/v1/users", http.StatusOK, 12*time.Millisecond)
	c.ObserveLDAP("samba-ad", "list_users", nil, 8*time.Millisecond)
	c.ObserveLDAP("samba-ad", "create_group", errors.New("conflict"), 5*time.Millisecond)
	c.ObserveAuth("ldap", "success")
	c.ObserveRateLimit("ip")

	// Nil collector methods must be safe no-ops.
	var nilCol *Collector
	nilCol.ObserveHTTP(http.MethodGet, "/", http.StatusOK, time.Millisecond)
	nilCol.ObserveLDAP("samba-ad", "ping", nil, time.Millisecond)
	nilCol.ObserveAuth("oidc", "failure")
	nilCol.ObserveRateLimit("username")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	c.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from metrics handler, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, metric := range []string{
		`ldapforge_http_requests_total{method="GET",route="/api/v1/users",status="200"} 1`,
		`ldapforge_http_request_duration_seconds_count{method="GET",route="/api/v1/users"} 1`,
		`ldapforge_ldap_operations_total{driver="samba-ad",operation="list_users",result="success"} 1`,
		`ldapforge_ldap_operations_total{driver="samba-ad",operation="create_group",result="error"} 1`,
		`ldapforge_ldap_operation_duration_seconds_count{driver="samba-ad",operation="list_users"} 1`,
		`ldapforge_auth_attempts_total{method="ldap",result="success"} 1`,
		`ldapforge_rate_limit_rejections_total{scope="ip"} 1`,
	} {
		if !strings.Contains(body, metric) {
			t.Errorf("expected metric %q in /metrics output:\n%s", metric, body)
		}
	}
}
