package auth

import (
	"errors"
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

func TestSessionCookiesOIDCStateAndCrossPurposeIsolation(t *testing.T) {
	if _, err := NewSessionManager("short-secret", "", true, time.Hour); err == nil {
		t.Fatal("expected short session secret to be rejected")
	}

	sm, err := NewSessionManager("0123456789abcdef0123456789abcdef", "", true, 0)
	if err != nil {
		t.Fatalf("NewSessionManager defaults failed: %v", err)
	}
	if sm.cookieName != "ldapforge_session" || sm.ttl != 8*time.Hour {
		t.Fatalf("unexpected defaults: cookieName=%q ttl=%v", sm.cookieName, sm.ttl)
	}

	// SetSessionCookies -> ReadSession round-trip & cookie security flags.
	rec := httptest.NewRecorder()
	csrf, err := sm.SetSessionCookies(rec, Session{
		Username:    "alice",
		DisplayName: "Alice",
		AuthMethod:  "ldap",
		Groups:      []string{"Admins"},
	})
	if err != nil || csrf == "" {
		t.Fatalf("SetSessionCookies failed: csrf=%q err=%v", csrf, err)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("expected 2 cookies (session + csrf), got %d", len(cookies))
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", nil)
	var sessCookieVal string
	for _, c := range cookies {
		req.AddCookie(c)
		if c.Name == sm.cookieName {
			sessCookieVal = c.Value
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("session cookie missing security attributes: %+v", c)
			}
		}
		if c.Name == CSRFCookieName {
			if c.HttpOnly || !c.Secure || c.Value != csrf {
				t.Fatalf("csrf cookie unexpected attributes: %+v", c)
			}
		}
	}

	gotSess, err := sm.ReadSession(req)
	if err != nil || gotSess.Username != "alice" {
		t.Fatalf("ReadSession failed: sess=%+v err=%v", gotSess, err)
	}
	if _, err := sm.ReadSession(httptest.NewRequest(http.MethodGet, "/", nil)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected ErrNoSession without cookie, got %v", err)
	}

	// ClearSessionCookies must expire session, CSRF, and OIDC state cookies.
	clearRec := httptest.NewRecorder()
	sm.ClearSessionCookies(clearRec)
	cleared := clearRec.Result().Cookies()
	if len(cleared) != 3 {
		t.Fatalf("expected 3 cleared cookies, got %d", len(cleared))
	}
	for _, c := range cleared {
		if c.MaxAge != -1 || c.Value != "" {
			t.Errorf("cookie %q not properly cleared: maxAge=%d value=%q", c.Name, c.MaxAge, c.Value)
		}
	}

	// OIDC state cookie round-trip.
	stRec := httptest.NewRecorder()
	if err := sm.SetOIDCStateCookie(stRec, OIDCState{
		State:        "state-1",
		Nonce:        "nonce-1",
		CodeVerifier: "verifier-1",
	}); err != nil {
		t.Fatalf("SetOIDCStateCookie failed: %v", err)
	}
	stReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback", nil)
	for _, c := range stRec.Result().Cookies() {
		stReq.AddCookie(c)
	}
	readRec := httptest.NewRecorder()
	st, err := sm.ReadAndClearOIDCStateCookie(readRec, stReq)
	if err != nil || st.State != "state-1" || st.Nonce != "nonce-1" || st.CodeVerifier != "verifier-1" {
		t.Fatalf("ReadAndClearOIDCStateCookie failed: st=%+v err=%v", st, err)
	}
	if len(readRec.Result().Cookies()) != 1 || readRec.Result().Cookies()[0].MaxAge != -1 {
		t.Fatalf("expected OIDC state cookie to be cleared after read")
	}

	// Cross-purpose AEAD isolation: a valid session cookie MUST NOT decrypt as OIDC state.
	crossReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback", nil)
	crossReq.AddCookie(&http.Cookie{Name: OIDCStateCookieName, Value: sessCookieVal})
	if _, err := sm.ReadAndClearOIDCStateCookie(httptest.NewRecorder(), crossReq); err == nil {
		t.Fatal("session ciphertext must not decrypt with OIDC state AEAD key")
	}

	// Expired OIDC state must be rejected.
	expRec := httptest.NewRecorder()
	_ = sm.SetOIDCStateCookie(expRec, OIDCState{State: "s", ExpiresAt: time.Now().Add(-time.Minute)})
	expReq := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range expRec.Result().Cookies() {
		expReq.AddCookie(c)
	}
	if _, err := sm.ReadAndClearOIDCStateCookie(httptest.NewRecorder(), expReq); err == nil {
		t.Fatal("expected expired OIDC state to be rejected")
	}

	// Missing OIDC state cookie must fail.
	if _, err := sm.ReadAndClearOIDCStateCookie(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)); err == nil {
		t.Fatal("expected missing OIDC state cookie to fail")
	}

	// VerifyCSRF edge cases: missing cookie, empty header, mismatched length.
	if VerifyCSRF(httptest.NewRequest(http.MethodPost, "/", nil)) {
		t.Fatal("expected VerifyCSRF false when cookie missing")
	}
	reqNoHdr := httptest.NewRequest(http.MethodPost, "/", nil)
	reqNoHdr.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: "abc"})
	if VerifyCSRF(reqNoHdr) {
		t.Fatal("expected VerifyCSRF false when header missing")
	}
	reqShort := httptest.NewRequest(http.MethodPost, "/", nil)
	reqShort.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: "abcdef"})
	reqShort.Header.Set(CSRFHeaderName, "abc")
	if VerifyCSRF(reqShort) {
		t.Fatal("expected VerifyCSRF false on length mismatch")
	}
}

func TestLoginLimiterUsernameScopeAndExtractClientIPEdgeCases(t *testing.T) {
	var nilLim *LoginLimiter
	if ok, scope := nilLim.Allow("1.2.3.4", "alice"); !ok || scope != "" {
		t.Fatalf("nil LoginLimiter must allow: ok=%v scope=%q", ok, scope)
	}

	lim := NewLoginLimiter(0, 0) // exercise default fallback
	defer lim.Close()
	if lim.burst != 5 {
		t.Fatalf("expected default burst 5, got %d", lim.burst)
	}

	// Username rate limit across rotating client IPs (case-insensitive username).
	limUser := NewLoginLimiter(60, 2)
	defer limUser.Close()
	if ok, _ := limUser.Allow("198.51.100.1", "Alice"); !ok {
		t.Fatal("attempt 1 should pass")
	}
	if ok, _ := limUser.Allow("198.51.100.2", "alice"); !ok {
		t.Fatal("attempt 2 should pass")
	}
	if ok, scope := limUser.Allow("198.51.100.3", "  ALICE "); ok || scope != "username" {
		t.Fatalf("attempt 3 should hit username limit, got ok=%v scope=%q", ok, scope)
	}

	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fd00::/8"),
	}

	// X-Real-IP fallback when XFF is absent.
	reqXRI := httptest.NewRequest(http.MethodGet, "/", nil)
	reqXRI.RemoteAddr = "10.0.0.2:1234"
	reqXRI.Header.Set("X-Real-IP", "203.0.113.55")
	if ip := ExtractClientIP(reqXRI, trusted); ip != "203.0.113.55" {
		t.Fatalf("expected X-Real-IP 203.0.113.55, got %q", ip)
	}

	// All XFF hops trusted + invalid entry -> falls back to peer IP.
	reqAllTrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAllTrusted.RemoteAddr = "10.0.0.2:1234"
	reqAllTrusted.Header.Set("X-Forwarded-For", "garbage, 10.0.0.9, 10.0.0.8")
	if ip := ExtractClientIP(reqAllTrusted, trusted); ip != "10.0.0.2" {
		t.Fatalf("expected fallback to peer 10.0.0.2, got %q", ip)
	}

	// IPv4-mapped IPv6 peer matching IPv4 trusted CIDR + IPv6 client in XFF.
	reqV6 := httptest.NewRequest(http.MethodGet, "/", nil)
	reqV6.RemoteAddr = "[::ffff:10.0.0.2]:443"
	reqV6.Header.Set("X-Forwarded-For", "2001:db8::42, fd00::1")
	if ip := ExtractClientIP(reqV6, trusted); ip != "2001:db8::42" {
		t.Fatalf("expected 2001:db8::42, got %q", ip)
	}

	// Unparseable RemoteAddr without port returned as-is.
	reqRaw := httptest.NewRequest(http.MethodGet, "/", nil)
	reqRaw.RemoteAddr = "unix-socket"
	if ip := ExtractClientIP(reqRaw, trusted); ip != "unix-socket" {
		t.Fatalf("expected raw RemoteAddr unix-socket, got %q", ip)
	}
}
