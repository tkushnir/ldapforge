package auth

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestSessionRoundTripAndTamperRejection(t *testing.T) {
	sm, err := NewSessionManager("0123456789abcdef0123456789abcdef", "ldapforge_session", true, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := sm.Encode(Session{
		Username:   "alice",
		AuthMethod: "ldap",
		Groups:     []string{"LDAPForge-Admins"},
	})
	if err != nil {
		t.Fatal(err)
	}

	sess, err := sm.Decode(tok)
	if err != nil {
		t.Fatalf("Decode error: %v", err)
	}
	if sess.Username != "alice" || sess.AuthMethod != "ldap" || len(sess.Groups) != 1 {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// Tampered token must fail
	bad := tok[:len(tok)-2] + "AA"
	if _, err := sm.Decode(bad); err == nil {
		t.Fatal("expected error for tampered session token")
	}

	// Expired session must fail
	expTok, _ := sm.Encode(Session{
		Username:  "alice",
		ExpiresAt: time.Now().Add(-time.Minute),
	})
	if _, err := sm.Decode(expTok); err == nil {
		t.Fatal("expected error for expired session")
	}
}

func TestVerifyCSRF(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", nil)
	req.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: "secret-token-123"})
	req.Header.Set(CSRFHeaderName, "secret-token-123")
	if !VerifyCSRF(req) {
		t.Fatal("expected CSRF verification to pass")
	}

	req.Header.Set(CSRFHeaderName, "wrong-token")
	if VerifyCSRF(req) {
		t.Fatal("expected CSRF verification to fail")
	}
}

func TestLoginLimiterAndExtractClientIP(t *testing.T) {
	lim := NewLoginLimiter(60, 2)
	defer lim.Close()

	if ok, _ := lim.Allow("1.2.3.4", "alice"); !ok {
		t.Fatal("attempt 1 should pass")
	}
	if ok, _ := lim.Allow("1.2.3.4", "alice"); !ok {
		t.Fatal("attempt 2 should pass")
	}
	if ok, scope := lim.Allow("1.2.3.4", "alice"); ok || scope != "ip" {
		t.Fatalf("attempt 3 should fail on ip scope, got ok=%v scope=%q", ok, scope)
	}

	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = "10.1.2.3:44321"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.5")
	if ip := ExtractClientIP(req, trusted); ip != "203.0.113.9" {
		t.Fatalf("expected 203.0.113.9, got %q", ip)
	}

	// Direct untrusted peer cannot spoof X-Forwarded-For
	req.RemoteAddr = "198.51.100.7:12345"
	if ip := ExtractClientIP(req, trusted); ip != "198.51.100.7" {
		t.Fatalf("expected untrusted peer IP 198.51.100.7, got %q", ip)
	}
}
