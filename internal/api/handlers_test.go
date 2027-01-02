package api

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tkushnir/ldapforge/internal/audit"
	"github.com/tkushnir/ldapforge/internal/auth"
	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
	"github.com/tkushnir/ldapforge/internal/metrics"
	"github.com/tkushnir/ldapforge/internal/rbac"
)

func TestAPIPublicProbesAuthConfigLogoutAndLoginFailures(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, drv := newTestServer(t, &auditBuf)

	// /healthz returns 200 ok.
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// /readyz returns 503 when Ping fails.
	drv.pingErr = errors.New("dc unreachable")
	resp, err = http.Get(ts.URL + "/readyz")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on failing /readyz, got resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
	drv.pingErr = nil

	// /api/v1/auth/config exposes driver and auth methods.
	resp, err = http.Get(ts.URL + "/api/v1/auth/config")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/auth/config, got resp=%v err=%v", resp, err)
	}
	var authCfg map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&authCfg)
	resp.Body.Close()
	if authCfg["driver"] != "samba-ad" || authCfg["ldap_enabled"] != true || authCfg["oidc_enabled"] != false {
		t.Fatalf("unexpected auth config: %+v", authCfg)
	}

	// Unauthenticated private route -> 401.
	resp, err = http.Get(ts.URL + "/api/v1/me")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /api/v1/me, got resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Bad login payloads -> 400.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/v1/auth/login", nil, "", map[string]string{"username": "", "password": ""})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty credentials, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Invalid credentials -> 401.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/v1/auth/login", nil, "", map[string]string{"username": "admin", "password": "wrong"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Authenticated user with no matching role -> 403.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/v1/auth/login", nil, "", map[string]string{"username": "nobody", "password": "goodpass"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unmatched role, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Logout clears cookies and records audit event.
	cookies, csrf := loginAs(t, ts.URL, "admin")
	resp = doReq(t, http.MethodPost, ts.URL+"/api/v1/auth/logout", cookies, csrf, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", resp.StatusCode)
	}
	if len(resp.Cookies()) < 2 {
		t.Fatalf("expected cleared cookies on logout, got %d", len(resp.Cookies()))
	}
	resp.Body.Close()
	if !strings.Contains(auditBuf.String(), `"action":"auth.logout"`) {
		t.Fatalf("expected auth.logout audit event, got: %s", auditBuf.String())
	}

	// OIDC endpoints when OIDC is disabled.
	noRedirectClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = noRedirectClient.Get(ts.URL + "/api/v1/auth/oidc/login")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on disabled OIDC login, got resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
	resp, err = noRedirectClient.Get(ts.URL + "/api/v1/auth/oidc/callback")
	if err != nil || resp.StatusCode != http.StatusFound || !strings.Contains(resp.Header.Get("Location"), "oidc_disabled") {
		t.Fatalf("expected redirect to oidc_disabled, got status=%v loc=%q err=%v", resp.StatusCode, resp.Header.Get("Location"), err)
	}
	resp.Body.Close()
}

func TestAPILDAPDisabledRateLimitAndRevokedRoleSession(t *testing.T) {
	roles := config.DefaultRoles([]string{"LDAPForge-Admins"}, nil, nil, "OU=Users,DC=lab,DC=local", "OU=Groups,DC=lab,DC=local")
	cfg := &config.Config{
		LDAP: config.LDAPConfig{Driver: config.DriverSambaAD, BaseDN: "DC=lab,DC=local"},
		Auth: config.AuthConfig{
			SessionSecret: "0123456789abcdef0123456789abcdef",
			SessionTTL:    time.Hour,
			CookieName:    "ldapforge_session",
			LDAPEnabled:   false,
		},
		Roles: roles,
	}
	sm, err := auth.NewSessionManager(cfg.Auth.SessionSecret, cfg.Auth.CookieName, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lim := auth.NewLoginLimiter(1, 1)
	defer lim.Close()

	var auditBuf bytes.Buffer
	slogger := slog.New(slog.NewJSONHandler(&auditBuf, nil))
	srv := NewServer(Dependencies{
		Config:   cfg,
		Driver:   &mockDriver{users: map[string]directory.User{}, groups: map[string]directory.Group{}},
		RBAC:     rbac.NewEngine(roles),
		Sessions: sm,
		Limiter:  lim,
		Audit:    audit.NewLogger(slogger),
		Metrics:  metrics.New(),
		Logger:   slogger,
		Version:  "test",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// LDAP login disabled -> 403.
	r := doReq(t, http.MethodPost, ts.URL+"/api/v1/auth/login", nil, "", map[string]string{"username": "admin", "password": "goodpass"})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when LDAP auth disabled, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Enable LDAP auth and verify rate limiting returns 429 on 2nd request (burst=1).
	cfg.Auth.LDAPEnabled = true
	r1 := doReq(t, http.MethodPost, ts.URL+"/api/v1/auth/login", nil, "", map[string]string{"username": "admin", "password": "wrong"})
	r1.Body.Close()
	r2 := doReq(t, http.MethodPost, ts.URL+"/api/v1/auth/login", nil, "", map[string]string{"username": "admin", "password": "wrong"})
	if r2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on rate-limited login, got %d", r2.StatusCode)
	}
	r2.Body.Close()

	// Valid encrypted session whose groups match no role -> 403 and cookies cleared.
	tok, err := sm.Encode(auth.Session{Username: "revoked", AuthMethod: "ldap", Groups: []string{"NoRoleGroup"}})
	if err != nil {
		t.Fatal(err)
	}
	r3 := doReq(t, http.MethodGet, ts.URL+"/api/v1/me", []*http.Cookie{{Name: cfg.Auth.CookieName, Value: tok}}, "", nil)
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for session without role, got %d", r3.StatusCode)
	}
	r3.Body.Close()
}

func TestAPIOIDCLoginAndCallbackFlow(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var currentGroups []string
	var idpSrv *httptest.Server
	var lastNonce string

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idpSrv.URL,
			"authorization_endpoint":                idpSrv.URL + "/authorize",
			"token_endpoint":                        idpSrv.URL + "/token",
			"jwks_uri":                              idpSrv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		pub := &key.PublicKey
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "k1",
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		pay, _ := json.Marshal(map[string]any{
			"iss":                idpSrv.URL,
			"sub":                "oidc-user-1",
			"aud":                "ldapforge-app",
			"nonce":              lastNonce,
			"iat":                time.Now().Unix(),
			"exp":                time.Now().Add(5 * time.Minute).Unix(),
			"preferred_username": "ssoadmin",
			"name":               "SSO Admin",
			"email":              "ssoadmin@lab.local",
			"groups":             currentGroups,
		})
		signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
		digest := sha256.Sum256([]byte(signingInput))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		idToken := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     idToken,
		})
	})
	idpSrv = httptest.NewServer(mux)
	defer idpSrv.Close()

	oidcProv, err := auth.NewOIDCProvider(t.Context(), config.OIDCConfig{
		IssuerURL:     idpSrv.URL,
		ClientID:      "ldapforge-app",
		ClientSecret:  "secret",
		RedirectURL:   "http://localhost/api/v1/auth/oidc/callback",
		GroupsClaim:   "groups",
		UsernameClaim: "preferred_username",
	})
	if err != nil {
		t.Fatalf("NewOIDCProvider: %v", err)
	}

	roles := config.DefaultRoles([]string{"LDAPForge-Admins"}, nil, nil, "OU=Users,DC=lab,DC=local", "OU=Groups,DC=lab,DC=local")
	cfg := &config.Config{
		LDAP: config.LDAPConfig{Driver: config.DriverSambaAD, BaseDN: "DC=lab,DC=local"},
		Auth: config.AuthConfig{
			SessionSecret: "0123456789abcdef0123456789abcdef",
			SessionTTL:    time.Hour,
			CookieName:    "ldapforge_session",
			OIDCEnabled:   true,
		},
		Roles: roles,
	}
	sm, err := auth.NewSessionManager(cfg.Auth.SessionSecret, cfg.Auth.CookieName, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lim := auth.NewLoginLimiter(60, 10)
	defer lim.Close()

	var auditBuf bytes.Buffer
	slogger := slog.New(slog.NewJSONHandler(&auditBuf, nil))
	srv := NewServer(Dependencies{
		Config:   cfg,
		Driver:   &mockDriver{users: map[string]directory.User{}, groups: map[string]directory.Group{}},
		RBAC:     rbac.NewEngine(roles),
		Sessions: sm,
		OIDC:     oidcProv,
		Limiter:  lim,
		Audit:    audit.NewLogger(slogger),
		Metrics:  metrics.New(),
		Logger:   slogger,
		Version:  "test",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// 1. Start OIDC login -> redirects to IdP with state, nonce, PKCE challenge + sets encrypted state cookie.
	resp, err := noRedirect.Get(ts.URL + "/api/v1/auth/oidc/login")
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from oidc login, got resp=%v err=%v", resp, err)
	}
	locURL, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := locURL.Query().Get("state")
	lastNonce = locURL.Query().Get("nonce")
	stateCookies := resp.Cookies()
	resp.Body.Close()
	if state == "" || lastNonce == "" || len(stateCookies) == 0 {
		t.Fatalf("missing OIDC state/nonce/cookie: state=%q nonce=%q cookies=%d", state, lastNonce, len(stateCookies))
	}

	// 2. Callback error branches.
	reqErr, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/oidc/callback?error=access_denied", nil)
	rErr, _ := noRedirect.Do(reqErr)
	if rErr.StatusCode != http.StatusFound || !strings.Contains(rErr.Header.Get("Location"), "error=access_denied") {
		t.Fatalf("expected IdP error redirect, got %d %q", rErr.StatusCode, rErr.Header.Get("Location"))
	}
	rErr.Body.Close()

	reqNoCookie, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/oidc/callback?state=x&code=y", nil)
	rNoC, _ := noRedirect.Do(reqNoCookie)
	if !strings.Contains(rNoC.Header.Get("Location"), "invalid_state") {
		t.Fatalf("expected invalid_state redirect, got %q", rNoC.Header.Get("Location"))
	}
	rNoC.Body.Close()

	reqMismatch, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/oidc/callback?state=wrong&code=y", nil)
	for _, c := range stateCookies {
		reqMismatch.AddCookie(c)
	}
	rMis, _ := noRedirect.Do(reqMismatch)
	if !strings.Contains(rMis.Header.Get("Location"), "state_mismatch") {
		t.Fatalf("expected state_mismatch redirect, got %q", rMis.Header.Get("Location"))
	}
	rMis.Body.Close()

	reqNoCode, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/oidc/callback?state="+state, nil)
	for _, c := range stateCookies {
		reqNoCode.AddCookie(c)
	}
	rNoCode, _ := noRedirect.Do(reqNoCode)
	if !strings.Contains(rNoCode.Header.Get("Location"), "missing_code") {
		t.Fatalf("expected missing_code redirect, got %q", rNoCode.Header.Get("Location"))
	}
	rNoCode.Body.Close()

	// 3. Callback with unmatched role -> redirects to no_role.
	currentGroups = []string{"UnrelatedGroup"}
	reqNoRole, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/oidc/callback?state="+state+"&code=c1", nil)
	for _, c := range stateCookies {
		reqNoRole.AddCookie(c)
	}
	rNoRole, _ := noRedirect.Do(reqNoRole)
	if !strings.Contains(rNoRole.Header.Get("Location"), "no_role") {
		t.Fatalf("expected no_role redirect, got %q", rNoRole.Header.Get("Location"))
	}
	rNoRole.Body.Close()

	// 4. Happy path callback -> redirects to "/" and sets usable session cookies.
	currentGroups = []string{"LDAPForge-Admins"}
	reqOK, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/oidc/callback?state="+state+"&code=c2", nil)
	for _, c := range stateCookies {
		reqOK.AddCookie(c)
	}
	rOK, err := noRedirect.Do(reqOK)
	if err != nil || rOK.StatusCode != http.StatusFound || rOK.Header.Get("Location") != "/" {
		t.Fatalf("expected 302 to / on OIDC callback success, got status=%v loc=%q err=%v", rOK.StatusCode, rOK.Header.Get("Location"), err)
	}
	sessCookies := rOK.Cookies()
	rOK.Body.Close()

	// Verify /api/v1/me accepts the OIDC session cookie.
	rMe := doReq(t, http.MethodGet, ts.URL+"/api/v1/me", sessCookies, "", nil)
	if rMe.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/me with OIDC session, got %d", rMe.StatusCode)
	}
	var me map[string]any
	_ = json.NewDecoder(rMe.Body).Decode(&me)
	rMe.Body.Close()
	userObj, _ := me["user"].(map[string]any)
	if userObj["username"] != "ssoadmin" || userObj["auth_method"] != "oidc" {
		t.Fatalf("unexpected OIDC /me user: %+v", userObj)
	}
}

func TestAPIUserGroupOUPOSIXAndRBACEndpoints(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, _ := newTestServer(t, &auditBuf)
	admCookies, admCSRF := loginAs(t, ts.URL, "admin")
	opCookies, opCSRF := loginAs(t, ts.URL, "hrop")

	aliceDN := "CN=alice,OU=Employees,DC=lab,DC=local"
	aliceID := directory.EncodeDN(aliceDN)

	// Invalid user ID -> 400.
	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/users/!!!not-base64!!!", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid user id, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Create user RBAC denials for operator (wrong OU and denied initial group).
	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users", opCookies, opCSRF, map[string]any{
		"username":  "outsider",
		"target_ou": "OU=IT,DC=lab,DC=local",
		"password":  "Str0ngPass1234!",
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 creating user outside operator OU, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users", opCookies, opCSRF, map[string]any{
		"username":  "escalated",
		"target_ou": "OU=Employees,DC=lab,DC=local",
		"password":  "Str0ngPass1234!",
		"groups":    []string{"CN=Domain Admins,CN=Users,DC=lab,DC=local"},
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 creating user with denied initial group, got %d", r.StatusCode)
	}
	r.Body.Close()

	// UAC, Unlock, Disable (with archive), Move user.
	pwNever := true
	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+aliceID+"/uac", admCookies, admCSRF, map[string]any{"password_never_expires": pwNever})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on UAC update, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users/"+aliceID+"/unlock", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on unlock, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users/"+aliceID+"/unlock", opCookies, opCSRF, nil)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for operator unlock, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users/"+aliceID+"/disable", admCookies, admCSRF, map[string]bool{"move_to_archive": true})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on disable, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users/"+aliceID+"/move", opCookies, opCSRF, map[string]string{"target_ou": "OU=IT,DC=lab,DC=local"})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for operator move, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users/"+aliceID+"/move", admCookies, admCSRF, map[string]string{"target_ou": "OU=IT,DC=lab,DC=local"})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin move user, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Remove user group (operator denied for Domain Admins, admin succeeds).
	domAdminID := directory.EncodeDN("CN=Domain Admins,CN=Users,DC=lab,DC=local")
	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/users/"+aliceID+"/groups/"+domAdminID, opCookies, opCSRF, nil)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 removing Domain Admins as operator, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/users/"+aliceID+"/groups/"+domAdminID, admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 removing group as admin, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Groups CRUD + membership + confirm_name deletion guardrail.
	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/groups", opCookies, opCSRF, map[string]string{"name": "denied-grp"})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 creating group as operator, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/groups", admCookies, admCSRF, map[string]string{"name": "devs", "description": "Dev team"})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating group, got %d", r.StatusCode)
	}
	var createdGroup directory.Group
	_ = json.NewDecoder(r.Body).Decode(&createdGroup)
	r.Body.Close()

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups/"+createdGroup.ID, admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 getting group, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/groups/"+createdGroup.ID, admCookies, admCSRF, map[string]string{"description": "Updated"})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 updating group, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/groups/"+createdGroup.ID+"/move", admCookies, admCSRF, map[string]string{"target_ou": "OU=Teams,DC=lab,DC=local"})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 moving group, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/groups/"+createdGroup.ID+"/members", admCookies, admCSRF, map[string]string{"user_id": aliceID})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 adding group member, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/groups/"+createdGroup.ID+"/members/"+aliceID, admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 removing group member, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/groups/"+createdGroup.ID, admCookies, admCSRF, map[string]string{"confirm_name": "wrong"})
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on mismatched group confirm_name, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/groups/"+createdGroup.ID, admCookies, admCSRF, map[string]string{"confirm_name": "devs"})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting group, got %d", r.StatusCode)
	}
	r.Body.Close()

	// OU CRUD endpoints + operator 403.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/ous/tree", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on OU tree, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/ous", opCookies, opCSRF, map[string]string{"name": "BlockedOU"})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 creating OU as operator, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/ous", admCookies, admCSRF, map[string]string{"name": "BranchOU", "description": "Branch"})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating OU, got %d", r.StatusCode)
	}
	var ou directory.OUNode
	_ = json.NewDecoder(r.Body).Decode(&ou)
	r.Body.Close()

	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/ous/"+ou.ID, admCookies, admCSRF, map[string]string{"name": "BranchOU2"})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 renaming OU, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/ous/"+ou.ID, admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting OU, got %d", r.StatusCode)
	}
	r.Body.Close()

	// POSIX helper endpoints.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/posix/next-id?type=gid", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on next-id, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/posix/check-id?type=uid&id=20001&exclude_id="+aliceID, admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on check-id, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/posix/check-id?type=uid&id=notanumber", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid check-id, got %d", r.StatusCode)
	}
	r.Body.Close()

	// RBAC matrix (admin 200 vs operator 403) + invalid YAML validation.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/rbac/matrix", opCookies, opCSRF, nil)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on rbac matrix as operator, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/rbac/matrix", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on rbac matrix as admin, got %d", r.StatusCode)
	}
	var matrixRes map[string]any
	_ = json.NewDecoder(r.Body).Decode(&matrixRes)
	r.Body.Close()
	if helmYAML, _ := matrixRes["helm_values_yaml"].(string); !strings.HasPrefix(helmYAML, "rolesYAML: |\n  roles:\n") {
		t.Fatalf("expected helm_values_yaml block in rbac matrix response, got %q", helmYAML)
	}

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/rbac/validate", admCookies, admCSRF, map[string]string{"yaml": "roles: []"})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on invalid rbac validate payload, got %d", r.StatusCode)
	}
	var invalidRes map[string]any
	_ = json.NewDecoder(r.Body).Decode(&invalidRes)
	r.Body.Close()
	if valid, _ := invalidRes["valid"].(bool); valid {
		t.Fatalf("expected valid=false for empty roles YAML, got %+v", invalidRes)
	}
}

func TestAPIScopeFilteringUsersAndGroups(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, drv := newTestServer(t, &auditBuf)

	drv.users["cn=administrator,cn=users,dc=lab,dc=local"] = directory.User{
		DN:        "CN=Administrator,CN=Users,DC=lab,DC=local",
		ID:        directory.EncodeDN("CN=Administrator,CN=Users,DC=lab,DC=local"),
		Username:  "Administrator",
		OU:        "CN=Users,DC=lab,DC=local",
		Enabled:   true,
		Protected: true,
		System:    true,
	}
	drv.groups["cn=domain users,cn=users,dc=lab,dc=local"] = directory.Group{
		DN:        "CN=Domain Users,CN=Users,DC=lab,DC=local",
		ID:        directory.EncodeDN("CN=Domain Users,CN=Users,DC=lab,DC=local"),
		Name:      "Domain Users",
		Kind:      "ad_group",
		OU:        "CN=Users,DC=lab,DC=local",
		Protected: true,
		System:    true,
	}

	admCookies, admCSRF := loginAs(t, ts.URL, "admin")

	// Organization scope excludes system objects; system scope returns only system objects.
	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/users?scope=organization", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on users?scope=organization, got %d", r.StatusCode)
	}
	var orgUsers directory.PageResult[directory.User]
	_ = json.NewDecoder(r.Body).Decode(&orgUsers)
	r.Body.Close()
	for _, u := range orgUsers.Items {
		if u.System {
			t.Fatalf("expected no system users in organization scope, got %+v", u)
		}
	}

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users?scope=system", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on users?scope=system, got %d", r.StatusCode)
	}
	var sysUsers directory.PageResult[directory.User]
	_ = json.NewDecoder(r.Body).Decode(&sysUsers)
	r.Body.Close()
	if sysUsers.Total != 1 || sysUsers.Items[0].Username != "Administrator" {
		t.Fatalf("expected only Administrator in system users scope, got %+v", sysUsers)
	}

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?scope=organization", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on groups?scope=organization, got %d", r.StatusCode)
	}
	var orgGroups directory.PageResult[directory.Group]
	_ = json.NewDecoder(r.Body).Decode(&orgGroups)
	r.Body.Close()
	for _, g := range orgGroups.Items {
		if g.System {
			t.Fatalf("expected no system groups in organization scope, got %+v", g)
		}
	}

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?scope=system", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on groups?scope=system, got %d", r.StatusCode)
	}
	var sysGroups directory.PageResult[directory.Group]
	_ = json.NewDecoder(r.Body).Decode(&sysGroups)
	r.Body.Close()
	if sysGroups.Total != 1 || sysGroups.Items[0].Name != "Domain Users" {
		t.Fatalf("expected only Domain Users in system groups scope, got %+v", sysGroups)
	}
}

func makeAPITestPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for y := range 64 {
		for x := range 64 {
			if x < 16 && y < 16 {
				img.SetNRGBA(x, y, color.NRGBA{R: 0, G: 0, B: 0, A: 0})
			} else {
				img.SetNRGBA(x, y, color.NRGBA{R: 59, G: 130, B: 246, A: 255})
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestAPIAvatarLifecycleAndRBAC(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, drv := newTestServer(t, &auditBuf)

	// Add Admin and protected Administrator to mock driver so /me/avatar and protected checks work.
	adminDN := "CN=Admin,CN=Users,DC=lab,DC=local"
	adminID := directory.EncodeDN(adminDN)
	drv.users[adminDN] = directory.User{
		DN: adminDN, ID: adminID, Username: "admin", DisplayName: "Admin", OU: "CN=Users,DC=lab,DC=local", Enabled: true,
	}
	aliceDN := "CN=alice,OU=Employees,DC=lab,DC=local"
	aliceID := directory.EncodeDN(aliceDN)
	protDN := "CN=Administrator,CN=Users,DC=lab,DC=local"
	protID := directory.EncodeDN(protDN)
	drv.users[protDN] = directory.User{
		DN: protDN, ID: protID, Username: "Administrator", OU: "CN=Users,DC=lab,DC=local", Enabled: true, Protected: true, System: true,
	}

	admCookies, admCSRF := loginAs(t, ts.URL, "admin")
	opCookies, opCSRF := loginAs(t, ts.URL, "hrop")

	// /me exposes avatar configuration limits.
	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/me", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /me, got %d", r.StatusCode)
	}
	var meRes map[string]any
	_ = json.NewDecoder(r.Body).Decode(&meRes)
	r.Body.Close()
	dirMap, ok := meRes["directory"].(map[string]any)
	if !ok {
		t.Fatalf("expected directory map in /me, got %+v", meRes)
	}
	avCfg, ok := dirMap["avatar"].(map[string]any)
	if !ok || avCfg["max_size_px"] == nil || avCfg["max_bytes"] == nil {
		t.Fatalf("expected avatar config in /me, got %+v", dirMap)
	}

	// Upload multipart PNG avatar for Alice.
	pngBytes := makeAPITestPNG(t)
	uploadMultipart := func(targetURL string, cookies []*http.Cookie, csrf string, payload []byte) *http.Response {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, err := mw.CreateFormFile("file", "avatar.png")
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		_, _ = fw.Write(payload)
		_ = mw.Close()

		req, err := http.NewRequest(http.MethodPut, targetURL, &body)
		if err != nil {
			t.Fatalf("new put request: %v", err)
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("X-Csrf-Token", csrf)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("put avatar request: %v", err)
		}
		return resp
	}

	// Operator without avatar in editable_fields gets 403.
	r = uploadMultipart(ts.URL+"/api/v1/users/"+aliceID+"/avatar", opCookies, opCSRF, pngBytes)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 uploading avatar as operator without editable avatar field, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Protected object cannot have avatar modified.
	r = uploadMultipart(ts.URL+"/api/v1/users/"+protID+"/avatar", admCookies, admCSRF, pngBytes)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 uploading avatar on protected object, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Invalid image payload returns 400.
	r = uploadMultipart(ts.URL+"/api/v1/users/"+aliceID+"/avatar", admCookies, admCSRF, []byte("not-a-png"))
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 uploading non-image payload, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Valid transparent PNG upload succeeds.
	r = uploadMultipart(ts.URL+"/api/v1/users/"+aliceID+"/avatar", admCookies, admCSRF, pngBytes)
	if r.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(r.Body)
		r.Body.Close()
		t.Fatalf("expected 200 uploading avatar, got %d: %s", r.StatusCode, string(rawErr))
	}
	var upRes map[string]any
	_ = json.NewDecoder(r.Body).Decode(&upRes)
	r.Body.Close()
	if upRes["content_type"] != "image/png" || upRes["has_avatar"] != true {
		t.Fatalf("unexpected upload response: %+v", upRes)
	}

	// GET returns PNG with ETag, and If-None-Match yields 304 Not Modified.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users/"+aliceID+"/avatar", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("expected 200 image/png, got status=%d ct=%q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	etag := r.Header.Get("ETag")
	r.Body.Close()
	if etag == "" {
		t.Fatal("expected non-empty ETag header")
	}

	req304, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/users/"+aliceID+"/avatar", nil)
	req304.Header.Set("If-None-Match", etag)
	for _, c := range admCookies {
		req304.AddCookie(c)
	}
	r304, err := http.DefaultClient.Do(req304)
	if err != nil {
		t.Fatalf("304 request failed: %v", err)
	}
	r304.Body.Close()
	if r304.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", r304.StatusCode)
	}

	// Upload own avatar for admin and fetch via /api/v1/me/avatar.
	r = uploadMultipart(ts.URL+"/api/v1/users/"+adminID+"/avatar", admCookies, admCSRF, pngBytes)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 uploading admin avatar, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/me/avatar", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("expected 200 image/png on /me/avatar, got status=%d ct=%q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	r.Body.Close()

	// Delete Alice's avatar and confirm subsequent GET returns 404.
	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/users/"+aliceID+"/avatar", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting avatar, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users/"+aliceID+"/avatar", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting avatar, got %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestAPIWriteDirErrorMappingAndSPARouting(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"not found", directory.ErrNotFound, http.StatusNotFound, "not_found"},
		{"already exists", directory.ErrAlreadyExists, http.StatusConflict, "already_exists"},
		{"duplicate posix", directory.ErrDuplicatePOSIXID, http.StatusConflict, "duplicate_posix_id"},
		{"protected", directory.ErrProtectedObject, http.StatusForbidden, "protected_object"},
		{"tls required", directory.ErrTLSRequired, http.StatusPreconditionFailed, "tls_required"},
		{"password policy", directory.ErrPasswordPolicy, http.StatusUnprocessableEntity, "password_policy"},
		{"not empty", directory.ErrNotEmpty, http.StatusConflict, "ou_not_empty"},
		{"invalid email", directory.ErrInvalidEmail, http.StatusBadRequest, "invalid_email"},
		{"unsupported", directory.ErrUnsupported, http.StatusNotImplemented, "unsupported"},
		{"generic", errors.New("boom"), http.StatusInternalServerError, "directory_error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeDirError(rec, tc.err)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d, want %d", rec.Code, tc.wantStatus)
			}
			var body struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			_ = json.NewDecoder(rec.Body).Decode(&body)
			if body.Error.Code != tc.wantCode {
				t.Fatalf("code=%q, want %q", body.Error.Code, tc.wantCode)
			}
		})
	}

	// SPA asset serving, history fallback, and /api/ 404 JSON.
	srv := NewServer(Dependencies{
		Config:  &config.Config{},
		Driver:  &mockDriver{},
		Metrics: metrics.New(),
		WebFS: fstest.MapFS{
			"index.html":    {Data: []byte("<html>spa</html>")},
			"assets/app.js": {Data: []byte("console.log('ok');")},
		},
	})
	h := srv.Handler()

	recAsset := httptest.NewRecorder()
	h.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if recAsset.Code != http.StatusOK || !strings.Contains(recAsset.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("unexpected static asset response: code=%d cache=%q", recAsset.Code, recAsset.Header().Get("Cache-Control"))
	}

	recRoute := httptest.NewRecorder()
	h.ServeHTTP(recRoute, httptest.NewRequest(http.MethodGet, "/users/some-id", nil))
	if recRoute.Code != http.StatusOK || !strings.Contains(recRoute.Body.String(), "<html>spa</html>") || recRoute.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected SPA fallback response: code=%d cache=%q body=%q", recRoute.Code, recRoute.Header().Get("Cache-Control"), recRoute.Body.String())
	}

	recAPI404 := httptest.NewRecorder()
	h.ServeHTTP(recAPI404, httptest.NewRequest(http.MethodGet, "/api/v1/does-not-exist", nil))
	if recAPI404.Code != http.StatusNotFound || !strings.Contains(recAPI404.Body.String(), `"not_found"`) {
		t.Fatalf("expected JSON 404 for unknown /api/ path, got code=%d body=%q", recAPI404.Code, recAPI404.Body.String())
	}
}

func TestAPIProfileFieldsAndTelegramRBAC(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, drv := newTestServer(t, &auditBuf)
	drv.supportsTelegram = true

	admCookies, admCSRF := loginAs(t, ts.URL, "admin")
	opCookies, opCSRF := loginAs(t, ts.URL, "hrop")

	// /api/v1/me refreshes schema and exposes supports_telegram.
	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/me", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/me failed: %d", r.StatusCode)
	}
	var meResp struct {
		Capabilities struct {
			SupportsTelegram     bool `json:"supports_telegram"`
			SupportsOtherMailbox bool `json:"supports_other_mailbox"`
		} `json:"capabilities"`
		UI struct {
			Fields map[string]struct {
				Label map[string]string `json:"label"`
			} `json:"fields"`
		} `json:"ui"`
	}
	_ = json.NewDecoder(r.Body).Decode(&meResp)
	r.Body.Close()
	if !drv.schemaRefreshed || !meResp.Capabilities.SupportsTelegram || !meResp.Capabilities.SupportsOtherMailbox {
		t.Fatalf("expected schema refreshed and supports_telegram/supports_other_mailbox=true, got refreshed=%v caps=%+v", drv.schemaRefreshed, meResp.Capabilities)
	}
	if len(meResp.UI.Fields) != 0 {
		t.Fatalf("expected empty ui.fields when no custom labels configured, got %+v", meResp.UI.Fields)
	}

	// Admin creates user with name (cn), middle_name, other_mailbox, mobile, company, l, telegram, gecos.
	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users", admCookies, admCSRF, map[string]any{
		"username":      "contactuser",
		"name":          "Contact User CN",
		"display_name":  "Contact User",
		"middle_name":   "Sergeevich",
		"other_mailbox": "contact.alt@example.com",
		"mobile":        "+1-555-7777",
		"company":       "Acme",
		"l":             "Berlin",
		"telegram":      "@contactuser",
		"posix":         map[string]any{"gecos": "Contact User"},
		"target_ou":     "OU=Employees,DC=lab,DC=local",
	})
	if r.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		t.Fatalf("expected 201 creating user, got %d: %s", r.StatusCode, string(raw))
	}
	var created directory.User
	_ = json.NewDecoder(r.Body).Decode(&created)
	r.Body.Close()
	if created.CN != "Contact User CN" || created.MiddleName != "Sergeevich" || created.OtherMailbox != "contact.alt@example.com" || created.Mobile != "+1-555-7777" || created.Company != "Acme" || created.Locality != "Berlin" || created.Telegram != "@contactuser" || created.POSIX == nil || created.POSIX.Gecos != "Contact User" {
		t.Fatalf("unexpected created user fields: %+v", created)
	}

	// Invalid other_mailbox returns 400 Bad Request on Create and Update.
	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users", admCookies, admCSRF, map[string]any{
		"username":      "badmailuser",
		"other_mailbox": "user@localhost",
		"target_ou":     "OU=Employees,DC=lab,DC=local",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid other_mailbox on create, got %d", r.StatusCode)
	}
	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+created.ID, admCookies, admCSRF, map[string]any{"other_mailbox": "not-an-email"})
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid other_mailbox on update, got %d", r.StatusCode)
	}

	// Empty cn and non-ASCII gecos return 400 Bad Request.
	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+created.ID, admCookies, admCSRF, map[string]any{"cn": "   "})
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty cn, got %d", r.StatusCode)
	}
	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+created.ID, admCookies, admCSRF, map[string]any{"posix": map[string]any{"gecos": "Кириллица"}})
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-ASCII gecos, got %d", r.StatusCode)
	}

	// Admin updates name (cn rename), middle_name, other_mailbox, mobile, company, l, telegram, clear_gecos.
	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+created.ID, admCookies, admCSRF, map[string]any{
		"name":          "Contact User Renamed",
		"middle_name":   "Petrovich",
		"other_mailbox": "contact.new@example.org",
		"mobile":        "+1-555-8888",
		"company":       "Acme Inc",
		"l":             "Munich",
		"telegram":      "@contact_new",
		"posix":         map[string]any{"clear_gecos": true},
	})
	if r.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		t.Fatalf("expected 200 updating profile fields, got %d: %s", r.StatusCode, string(raw))
	}
	var updated directory.User
	_ = json.NewDecoder(r.Body).Decode(&updated)
	r.Body.Close()
	if updated.CN != "Contact User Renamed" || updated.ID == created.ID || updated.MiddleName != "Petrovich" || updated.OtherMailbox != "contact.new@example.org" || updated.Mobile != "+1-555-8888" || updated.Company != "Acme Inc" || updated.Locality != "Munich" || updated.Telegram != "@contact_new" || updated.POSIX == nil || updated.POSIX.Gecos != "" {
		t.Fatalf("unexpected updated user fields: %+v", updated)
	}

	// HR operator whose role only lists displayName/mail/department must see masked cn/middleName/otherMailbox/mobile/company/l/telegram and get 403 editing them.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users/"+updated.ID, opCookies, opCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 GET user as hrop, got %d", r.StatusCode)
	}
	var masked directory.User
	_ = json.NewDecoder(r.Body).Decode(&masked)
	r.Body.Close()
	if masked.CN != "" || masked.MiddleName != "" || masked.OtherMailbox != "" || masked.Mobile != "" || masked.Company != "" || masked.Locality != "" || masked.Telegram != "" {
		t.Fatalf("expected restricted fields masked for hrop, got %+v", masked)
	}

	for _, body := range []map[string]any{
		{"cn": "Blocked Name"},
		{"middle_name": "Blocked"},
		{"other_mailbox": "blocked@example.com"},
		{"physical_delivery_office_name": "Blocked Room"},
		{"room_number": "999"},
		{"mobile": "+1-000"},
		{"l": "Paris"},
		{"telegram": "@blocked"},
	} {
		r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+updated.ID, opCookies, opCSRF, body)
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 editing restricted field %v as hrop, got %d", body, r.StatusCode)
		}
	}
}

func TestAPIMeExposesLocalizedOtherMailboxLabel(t *testing.T) {
	roles := config.DefaultRoles([]string{"LDAPForge-Admins"}, nil, nil, "OU=Users,DC=lab,DC=local", "OU=Groups,DC=lab,DC=local")
	cfg := &config.Config{
		LDAP: config.LDAPConfig{
			Driver:    config.DriverSambaAD,
			BaseDN:    "DC=lab,DC=local",
			DefaultCN: config.DefaultCNUsername,
		},
		UI: config.UIConfig{
			Fields: config.UIFieldsConfig{
				OtherMailbox: config.FieldDisplayConfig{
					Label: config.LocalizedString{
						Default: "Secondary Email",
						Locales: map[string]string{
							"en": "Personal Email",
							"ru": "Личный e-mail",
						},
					},
				},
			},
			UserCreate: config.UserCreateConfig{
				Mode:   config.UserCreateModeSimplified,
				Layout: config.UserCreateLayoutSingleColumn,
				Defaults: config.UserCreateDefaultsConfig{
					LoginShell: "/bin/zsh",
				},
				Autofill: map[string]string{
					"cn":    "{{username}}",
					"gecos": "{{first_name_en}} {{last_name_en}}",
				},
			},
		},
		Auth: config.AuthConfig{
			SessionSecret: "0123456789abcdef0123456789abcdef",
			SessionTTL:    time.Hour,
			CookieName:    "ldapforge_session",
			LDAPEnabled:   true,
		},
		Roles: roles,
	}
	if err := cfg.UI.UserCreate.Validate(); err != nil {
		t.Fatal(err)
	}
	sm, err := auth.NewSessionManager(cfg.Auth.SessionSecret, cfg.Auth.CookieName, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lim := auth.NewLoginLimiter(100, 100)
	defer lim.Close()
	slogger := slog.New(slog.DiscardHandler)
	srv := NewServer(Dependencies{
		Config:   cfg,
		Driver:   &mockDriver{users: map[string]directory.User{}, groups: map[string]directory.Group{}},
		RBAC:     rbac.NewEngine(roles),
		Sessions: sm,
		Limiter:  lim,
		Audit:    audit.NewLogger(slogger),
		Metrics:  metrics.New(),
		Logger:   slogger,
		Version:  "test",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cookies, csrf := loginAs(t, ts.URL, "admin")
	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/me", cookies, csrf, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/me failed: %d", r.StatusCode)
	}
	var resp struct {
		Directory struct {
			DefaultCN string `json:"default_cn"`
		} `json:"directory"`
		UI struct {
			Fields struct {
				OtherMailbox struct {
					Label map[string]string `json:"label"`
				} `json:"other_mailbox"`
			} `json:"fields"`
			UserCreate struct {
				Mode     string            `json:"mode"`
				Layout   string            `json:"layout"`
				Autofill map[string]string `json:"autofill"`
				Defaults struct {
					LoginShell string `json:"login_shell"`
				} `json:"defaults"`
			} `json:"user_create"`
		} `json:"ui"`
	}
	_ = json.NewDecoder(r.Body).Decode(&resp)
	r.Body.Close()

	if resp.Directory.DefaultCN != config.DefaultCNUsername {
		t.Fatalf("expected directory.default_cn=%q, got %q", config.DefaultCNUsername, resp.Directory.DefaultCN)
	}
	lbl := resp.UI.Fields.OtherMailbox.Label
	if lbl["default"] != "Secondary Email" || lbl["en"] != "Personal Email" || lbl["ru"] != "Личный e-mail" {
		t.Fatalf("unexpected ui.fields.other_mailbox.label: %+v", lbl)
	}
	if resp.UI.UserCreate.Mode != config.UserCreateModeSimplified || resp.UI.UserCreate.Defaults.LoginShell != "/bin/zsh" || resp.UI.UserCreate.Autofill["cn"] != "{{username}}" {
		t.Fatalf("unexpected ui.user_create payload: %+v", resp.UI.UserCreate)
	}
}

func TestAPIGroupScopeAssignableAndUserGroupCanManage(t *testing.T) {
	roles := []config.RoleDefinition{
		{
			Name:        "admin",
			DisplayName: "Administrator",
			MatchGroups: []string{"LDAPForge-Admins"},
			UIMode:      config.UIModeTree,
			Capabilities: config.ResourceCapabilities{
				Users:  []string{config.ActionRead, config.ActionManageGroups},
				Groups: []string{config.ActionRead, config.ActionUpdate, config.ActionDelete, config.ActionManageMembers},
			},
			Scope: config.RoleScope{
				AllowedOUs:    []string{"*"},
				AllowedGroups: []string{"*"},
			},
			Fields: config.RoleFields{
				Users: config.FieldPolicy{Visible: []string{"*"}, Editable: []string{"*"}},
			},
		},
		{
			Name:        "scoped-helpdesk",
			DisplayName: "Scoped Helpdesk",
			MatchGroups: []string{"HR-Operators"},
			UIMode:      config.UIModeTree,
			Capabilities: config.ResourceCapabilities{
				Users:  []string{config.ActionRead, config.ActionManageGroups},
				Groups: []string{config.ActionRead, config.ActionUpdate, config.ActionDelete, config.ActionManageMembers},
			},
			Scope: config.RoleScope{
				AllowedOUs:    []string{"OU=Org,DC=lab,DC=local"},
				AllowedGroups: []string{"*"},
				DeniedGroups:  []string{"OU=Restricted,OU=Org,DC=lab,DC=local"},
			},
			Fields: config.RoleFields{
				Users: config.FieldPolicy{Visible: []string{"*"}, Editable: []string{"*"}},
			},
		},
	}

	devsDN := "CN=Devs,OU=Groups,OU=Org,DC=lab,DC=local"
	secretDN := "CN=Secret,OU=Restricted,OU=Org,DC=lab,DC=local"
	builtinDN := "CN=Backup Operators,CN=Builtin,DC=lab,DC=local"
	externalDN := "CN=External,OU=Other,DC=lab,DC=local"
	aliceDN := "CN=Alice,OU=Users,OU=Org,DC=lab,DC=local"

	drv := &mockDriver{
		users: map[string]directory.User{
			aliceDN: {
				DN:          aliceDN,
				ID:          directory.EncodeDN(aliceDN),
				Username:    "alice",
				DisplayName: "Alice",
				OU:          "OU=Users,OU=Org,DC=lab,DC=local",
				Enabled:     true,
				Groups: []directory.GroupRef{
					{DN: devsDN, ID: directory.EncodeDN(devsDN), Name: "Devs"},
					{DN: secretDN, ID: directory.EncodeDN(secretDN), Name: "Secret"},
					{DN: builtinDN, ID: directory.EncodeDN(builtinDN), Name: "Backup Operators"},
				},
			},
		},
		groups: map[string]directory.Group{
			devsDN:     {DN: devsDN, ID: directory.EncodeDN(devsDN), Name: "Devs", Kind: "ad_group", System: false, Protected: false},
			secretDN:   {DN: secretDN, ID: directory.EncodeDN(secretDN), Name: "Secret", Kind: "ad_group", System: false, Protected: false},
			builtinDN:  {DN: builtinDN, ID: directory.EncodeDN(builtinDN), Name: "Backup Operators", Kind: "ad_group", System: true, Protected: true},
			externalDN: {DN: externalDN, ID: directory.EncodeDN(externalDN), Name: "External", Kind: "ad_group", System: false, Protected: false},
		},
	}

	cfg := &config.Config{
		LDAP: config.LDAPConfig{Driver: config.DriverSambaAD, BaseDN: "DC=lab,DC=local"},
		Auth: config.AuthConfig{
			SessionSecret: "0123456789abcdef0123456789abcdef",
			SessionTTL:    time.Hour,
			CookieName:    "ldapforge_session",
			LDAPEnabled:   true,
		},
		Roles: roles,
	}
	sm, err := auth.NewSessionManager(cfg.Auth.SessionSecret, cfg.Auth.CookieName, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lim := auth.NewLoginLimiter(100, 100)
	defer lim.Close()
	slogger := slog.New(slog.DiscardHandler)
	srv := NewServer(Dependencies{
		Config:   cfg,
		Driver:   drv,
		RBAC:     rbac.NewEngine(roles),
		Sessions: sm,
		Limiter:  lim,
		Audit:    audit.NewLogger(slogger),
		Metrics:  metrics.New(),
		Logger:   slogger,
		Version:  "test",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Admin with scope=organization sees only non-system assignable groups, and has_assignable_system_groups is true.
	adminCookies, adminCSRF := loginAs(t, ts.URL, "admin")
	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?assignable=true&scope=organization&page_size=200", adminCookies, adminCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("admin list org groups failed: %d", r.StatusCode)
	}
	var orgPage groupListResponse
	_ = json.NewDecoder(r.Body).Decode(&orgPage)
	r.Body.Close()
	if orgPage.Total != 3 {
		t.Fatalf("expected 3 organization assignable groups for admin, got %d (%+v)", orgPage.Total, orgPage.Items)
	}
	if orgPage.HasAssignableSystemGroups == nil || !*orgPage.HasAssignableSystemGroups {
		t.Fatalf("expected has_assignable_system_groups=true for admin, got %v", orgPage.HasAssignableSystemGroups)
	}
	for _, g := range orgPage.Items {
		if g.System {
			t.Fatalf("unexpected system group in organization scope: %+v", g)
		}
	}

	// Non-assignable list omits has_assignable_system_groups.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?scope=organization&page_size=200", adminCookies, adminCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("admin list non-assignable groups failed: %d", r.StatusCode)
	}
	var plainPage groupListResponse
	_ = json.NewDecoder(r.Body).Decode(&plainPage)
	r.Body.Close()
	if plainPage.HasAssignableSystemGroups != nil {
		t.Fatalf("expected has_assignable_system_groups omitted when assignable!=true, got %v", *plainPage.HasAssignableSystemGroups)
	}

	// Admin with scope=all sees all 4 assignable groups including Backup Operators.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?assignable=true&scope=all&page_size=200", adminCookies, adminCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("admin list all groups failed: %d", r.StatusCode)
	}
	var allPage groupListResponse
	_ = json.NewDecoder(r.Body).Decode(&allPage)
	r.Body.Close()
	if allPage.Total != 4 {
		t.Fatalf("expected 4 total assignable groups for admin, got %d", allPage.Total)
	}
	if allPage.HasAssignableSystemGroups == nil || !*allPage.HasAssignableSystemGroups {
		t.Fatalf("expected has_assignable_system_groups=true for admin on scope=all, got %v", allPage.HasAssignableSystemGroups)
	}

	// Scoped helpdesk with scope=organization gets has_assignable_system_groups=false (no assignable system groups).
	hdCookies, hdCSRF := loginAs(t, ts.URL, "hrop")
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?assignable=true&scope=organization&page_size=200", hdCookies, hdCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("helpdesk list org groups failed: %d", r.StatusCode)
	}
	var hdOrgPage groupListResponse
	_ = json.NewDecoder(r.Body).Decode(&hdOrgPage)
	r.Body.Close()
	if hdOrgPage.Total != 1 || hdOrgPage.Items[0].DN != devsDN {
		t.Fatalf("expected only Devs assignable for scoped helpdesk, got %+v", hdOrgPage.Items)
	}
	if hdOrgPage.HasAssignableSystemGroups == nil || *hdOrgPage.HasAssignableSystemGroups {
		t.Fatalf("expected has_assignable_system_groups=false for scoped helpdesk, got %v", hdOrgPage.HasAssignableSystemGroups)
	}

	// Scoped helpdesk even with scope=all only sees Devs (Secret denied by OU suffix, Backup Operators & External outside allowed_ous).
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?assignable=true&scope=all&page_size=200", hdCookies, hdCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("helpdesk list all groups failed: %d", r.StatusCode)
	}
	var hdPage groupListResponse
	_ = json.NewDecoder(r.Body).Decode(&hdPage)
	r.Body.Close()
	if hdPage.Total != 1 || hdPage.Items[0].DN != devsDN {
		t.Fatalf("expected only Devs assignable for scoped helpdesk, got %+v", hdPage.Items)
	}

	// GET /api/v1/groups/:id returns can_update and can_delete respecting both allowed_ous and protected flag.
	getGroupView := func(cookies []*http.Cookie, csrf, dn string) groupView {
		t.Helper()
		resp := doReq(t, http.MethodGet, ts.URL+"/api/v1/groups/"+directory.EncodeDN(dn), cookies, csrf, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET group %s failed: %d", dn, resp.StatusCode)
		}
		var gv groupView
		_ = json.NewDecoder(resp.Body).Decode(&gv)
		resp.Body.Close()
		return gv
	}

	adminDevs := getGroupView(adminCookies, adminCSRF, devsDN)
	if !adminDevs.CanUpdate || !adminDevs.CanDelete || !adminDevs.CanManageMembers {
		t.Fatalf("expected admin full permissions on non-protected org group, got %+v", adminDevs)
	}
	adminBuiltin := getGroupView(adminCookies, adminCSRF, builtinDN)
	if adminBuiltin.CanUpdate || adminBuiltin.CanDelete || !adminBuiltin.CanManageMembers {
		t.Fatalf("expected protected built-in group to have can_update=false, can_delete=false, can_manage_members=true; got %+v", adminBuiltin)
	}
	hdDevs := getGroupView(hdCookies, hdCSRF, devsDN)
	if !hdDevs.CanUpdate || !hdDevs.CanDelete {
		t.Fatalf("expected scoped helpdesk to update/delete non-protected group inside allowed_ous, got %+v", hdDevs)
	}
	hdExternal := getGroupView(hdCookies, hdCSRF, externalDN)
	if hdExternal.CanUpdate || hdExternal.CanDelete {
		t.Fatalf("expected scoped helpdesk can_update=false, can_delete=false outside allowed_ous, got %+v", hdExternal)
	}

	// GET /api/v1/users/:id populates per-group can_manage_members according to actor RBAC.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users/"+directory.EncodeDN(aliceDN), hdCookies, hdCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("helpdesk get user failed: %d", r.StatusCode)
	}
	var userResp directory.User
	_ = json.NewDecoder(r.Body).Decode(&userResp)
	r.Body.Close()
	if len(userResp.Groups) != 3 {
		t.Fatalf("expected 3 groups on user, got %d", len(userResp.Groups))
	}
	canManageByName := map[string]bool{}
	for _, g := range userResp.Groups {
		if g.CanManageMembers == nil {
			t.Fatalf("expected can_manage_members populated for group %q", g.Name)
		}
		canManageByName[g.Name] = *g.CanManageMembers
	}
	if !canManageByName["Devs"] || canManageByName["Secret"] || canManageByName["Backup Operators"] {
		t.Fatalf("unexpected can_manage_members flags: %+v", canManageByName)
	}

	// Direct attempt to assign Backup Operators as scoped helpdesk is rejected with 403.
	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users/"+directory.EncodeDN(aliceDN)+"/groups", hdCookies, hdCSRF, map[string]string{
		"group_dn": builtinDN,
	})
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 assigning built-in group outside allowed_ous, got %d", r.StatusCode)
	}
}

func TestAPIAdvancedADGroupManagement(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, drv := newTestServer(t, &auditBuf)

	aliceDN := "CN=alice,OU=Employees,DC=lab,DC=local"
	aliceID := directory.EncodeDN(aliceDN)
	devsDN := "CN=Devs,OU=Groups,DC=lab,DC=local"
	distDN := "CN=Newsletter,OU=Groups,DC=lab,DC=local"
	dlDN := "CN=Files-RW,OU=Groups,DC=lab,DC=local"

	drv.groups[devsDN] = directory.Group{
		DN:            devsDN,
		ID:            directory.EncodeDN(devsDN),
		Name:          "Devs",
		Kind:          "ad_group",
		GroupCategory: directory.GroupCategorySecurity,
		GroupScope:    directory.GroupScopeGlobal,
		OU:            "OU=Groups,DC=lab,DC=local",
		MemberOf: []directory.GroupRef{
			{DN: dlDN, ID: directory.EncodeDN(dlDN), Name: "Files-RW", GroupCategory: directory.GroupCategorySecurity, GroupScope: directory.GroupScopeDomainLocal},
		},
	}
	drv.groups[distDN] = directory.Group{
		DN:            distDN,
		ID:            directory.EncodeDN(distDN),
		Name:          "Newsletter",
		Kind:          "ad_group",
		Mail:          "news@lab.local",
		GroupCategory: directory.GroupCategoryDistribution,
		GroupScope:    directory.GroupScopeUniversal,
		OU:            "OU=Groups,DC=lab,DC=local",
	}
	drv.groups[dlDN] = directory.Group{
		DN:            dlDN,
		ID:            directory.EncodeDN(dlDN),
		Name:          "Files-RW",
		Kind:          "ad_group",
		GroupCategory: directory.GroupCategorySecurity,
		GroupScope:    directory.GroupScopeDomainLocal,
		OU:            "OU=Groups,DC=lab,DC=local",
	}
	drv.effectiveMembers = map[string][]directory.MemberRef{
		dlDN: {
			{DN: aliceDN, ID: aliceID, Username: "alice", DisplayName: "Alice", ObjectType: directory.MemberTypeUser, IsInherited: true},
		},
	}

	admCookies, admCSRF := loginAs(t, ts.URL, "admin")
	opCookies, opCSRF := loginAs(t, ts.URL, "hrop")

	// 1. Create group with AD category, scope, mail; reject invalid mail with 400.
	r := doReq(t, http.MethodPost, ts.URL+"/api/v1/groups", admCookies, admCSRF, map[string]any{
		"name":           "BadMailGrp",
		"mail":           "not-valid",
		"group_category": "distribution",
		"group_scope":    "universal",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid group mail, got %d", r.StatusCode)
	}

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/groups", admCookies, admCSRF, map[string]any{
		"name":           "QA",
		"description":    "QA Team",
		"mail":           "qa@lab.local",
		"group_category": "distribution",
		"group_scope":    "universal",
		"target_ou":      "OU=Groups,DC=lab,DC=local",
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating AD group, got %d", r.StatusCode)
	}
	var created directory.Group
	_ = json.NewDecoder(r.Body).Decode(&created)
	r.Body.Close()
	if created.GroupCategory != directory.GroupCategoryDistribution || created.GroupScope != directory.GroupScopeUniversal || created.Mail != "qa@lab.local" {
		t.Fatalf("unexpected created group: %+v", created)
	}

	// 2. List groups filtered by category & group_scope.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?category=distribution&group_scope=universal", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing distribution/universal groups, got %d", r.StatusCode)
	}
	var filtered groupListResponse
	_ = json.NewDecoder(r.Body).Decode(&filtered)
	r.Body.Close()
	if filtered.Total != 2 {
		t.Fatalf("expected 2 universal distribution groups (Newsletter, QA), got %d", filtered.Total)
	}

	// 3. GetGroup populates can_move and member_of.can_manage_members.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups/"+directory.EncodeDN(devsDN), admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 getting Devs group, got %d", r.StatusCode)
	}
	var devsView groupView
	_ = json.NewDecoder(r.Body).Decode(&devsView)
	r.Body.Close()
	if !devsView.CanMove || len(devsView.MemberOf) != 1 || devsView.MemberOf[0].CanManageMembers == nil || !*devsView.MemberOf[0].CanManageMembers {
		t.Fatalf("expected can_move=true and annotated member_of, got %+v", devsView)
	}

	// 4. Add nested group member via member_dn and fetch effective members.
	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/groups/"+directory.EncodeDN(dlDN)+"/members", admCookies, admCSRF, map[string]string{
		"member_dn": devsDN,
	})
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 adding nested group via member_dn, got %d", r.StatusCode)
	}

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups/"+directory.EncodeDN(dlDN)+"/effective-members?page=1&page_size=25", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on effective-members, got %d", r.StatusCode)
	}
	var effRes directory.PageResult[directory.MemberRef]
	_ = json.NewDecoder(r.Body).Decode(&effRes)
	r.Body.Close()
	if effRes.Total != 1 || effRes.Items[0].Username != "alice" || !effRes.Items[0].IsInherited {
		t.Fatalf("unexpected effective members response: %+v", effRes)
	}

	// 5. PUT /api/v1/users/{id}/primary-group: operator denied for unpermitted group (403), invalid target -> 422, valid -> 200.
	r = doReq(t, http.MethodPut, ts.URL+"/api/v1/users/"+aliceID+"/primary-group", opCookies, opCSRF, map[string]string{
		"group_dn": devsDN,
	})
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for operator setting unpermitted primary group, got %d", r.StatusCode)
	}

	r = doReq(t, http.MethodPut, ts.URL+"/api/v1/users/"+aliceID+"/primary-group", admCookies, admCSRF, map[string]string{
		"group_dn": distDN,
	})
	r.Body.Close()
	if r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 setting distribution group as primary group, got %d", r.StatusCode)
	}

	r = doReq(t, http.MethodPut, ts.URL+"/api/v1/users/"+aliceID+"/primary-group", admCookies, admCSRF, map[string]string{
		"group_dn": devsDN,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 setting Global Security group as primary group, got %d", r.StatusCode)
	}
	var updUser directory.User
	_ = json.NewDecoder(r.Body).Decode(&updUser)
	r.Body.Close()
	if updUser.PrimaryGroup == nil || updUser.PrimaryGroup.DN != devsDN || !updUser.PrimaryGroup.IsPrimary {
		t.Fatalf("expected updated user primary_group=%s, got %+v", devsDN, updUser.PrimaryGroup)
	}
}

func TestAPIUserFieldFiltersAndRBACVisibility(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, drv := newTestServer(t, &auditBuf)

	aliceDN := "CN=alice,OU=Employees,DC=lab,DC=local"
	bobDN := "CN=bob,OU=Employees,DC=lab,DC=local"
	carolDN := "CN=carol,OU=Employees,DC=lab,DC=local"

	drv.users = map[string]directory.User{
		aliceDN: {
			DN:              aliceDN,
			ID:              directory.EncodeDN(aliceDN),
			Username:        "alice",
			DisplayName:     "Alice",
			Email:           "alice@lab.local",
			OtherMailbox:    "alice.alt@example.com",
			TelephoneNumber: "101",
			Mobile:          "+79001112233",
			Department:      "IT Department",
			Title:           "Lead Dev",
			Company:         "Acme",
			HasAvatar:       true,
			OU:              "OU=Employees,DC=lab,DC=local",
			Enabled:         true,
		},
		bobDN: {
			DN:              bobDN,
			ID:              directory.EncodeDN(bobDN),
			Username:        "bob",
			DisplayName:     "Bob",
			Email:           "bob@lab.local",
			TelephoneNumber: "102",
			Department:      "IT Support",
			Title:           "Support",
			Company:         "Acme",
			HasAvatar:       false,
			OU:              "OU=Employees,DC=lab,DC=local",
			Enabled:         true,
		},
		carolDN: {
			DN:          carolDN,
			ID:          directory.EncodeDN(carolDN),
			Username:    "carol",
			DisplayName: "Carol",
			Email:       "",
			Department:  "Accounting",
			Title:       "Accountant",
			HasAvatar:   false,
			OU:          "OU=Employees,DC=lab,DC=local",
			Enabled:     true,
		},
	}

	admCookies, admCSRF := loginAs(t, ts.URL, "admin")
	opCookies, opCSRF := loginAs(t, ts.URL, "hrop")

	fetchUsers := func(cookies []*http.Cookie, csrf, qs string) directory.PageResult[directory.User] {
		t.Helper()
		resp := doReq(t, http.MethodGet, ts.URL+"/api/v1/users?"+qs, cookies, csrf, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/users?%s failed with %d", qs, resp.StatusCode)
		}
		var page directory.PageResult[directory.User]
		_ = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		return page
	}

	// 1. Shorthand department + missing mobile -> only bob.
	p := fetchUsers(admCookies, admCSRF, "department=IT&has_mobile=without")
	if p.Total != 1 || p.Items[0].Username != "bob" {
		t.Fatalf("expected only bob for department=IT&has_mobile=without, got %+v", p.Items)
	}

	// 2. Presence of otherMailbox + avatar -> only alice.
	p = fetchUsers(admCookies, admCSRF, "has_other_mailbox=with&has_avatar=with")
	if p.Total != 1 || p.Items[0].Username != "alice" {
		t.Fatalf("expected only alice for has_other_mailbox=with&has_avatar=with, got %+v", p.Items)
	}

	// 3. Absence of telephoneNumber -> only carol.
	p = fetchUsers(admCookies, admCSRF, "has_telephone=without")
	if p.Total != 1 || p.Items[0].Username != "carol" {
		t.Fatalf("expected only carol for has_telephone=without, got %+v", p.Items)
	}

	// 4. Generic repeatable filter expressions (title contains + company equals).
	p = fetchUsers(admCookies, admCSRF, "filter=title:contains:dev&filter=company:equals:acme")
	if p.Total != 1 || p.Items[0].Username != "alice" {
		t.Fatalf("expected only alice for generic filter rules, got %+v", p.Items)
	}

	// 5. Invalid filter expressions return 400.
	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/users?has_mobile=maybe", admCookies, admCSRF, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid has_mobile value, got %d", r.StatusCode)
	}
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users?filter=nonexistent:present", admCookies, admCSRF, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported filter field, got %d", r.StatusCode)
	}

	// 6. RBAC side-channel protection: HR operator only has visible_fields=[username, displayName, mail].
	// Probing hidden fields (mobile, department, title) must be ignored and return all 3 users.
	p = fetchUsers(opCookies, opCSRF, "department=IT&has_mobile=with&filter=title:contains:Lead")
	if p.Total != 3 {
		t.Fatalf("expected hidden field filters ignored for operator (3 users), got %d", p.Total)
	}
	// Filtering by visible field "mail" works for operator (carol has empty mail).
	p = fetchUsers(opCookies, opCSRF, "has_mail=without")
	if p.Total != 1 || p.Items[0].Username != "carol" {
		t.Fatalf("expected visible field filter has_mail=without to return carol for operator, got %+v", p.Items)
	}
}
