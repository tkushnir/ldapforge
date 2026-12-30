package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tkushnir/ldapforge/internal/config"
)

type mockOIDCIdP struct {
	server         *httptest.Server
	key            *rsa.PrivateKey
	kid            string
	mu             sync.Mutex
	idTokenClaims  map[string]any
	userInfoClaims map[string]any
	omitIDToken    bool
	signWithKey    *rsa.PrivateKey
	lastVerifier   string
}

func newMockOIDCIdP(t *testing.T, useTLS bool) *mockOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	idp := &mockOIDCIdP{
		key:         key,
		signWithKey: key,
		kid:         "test-rsa-key-1",
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idp.server.URL,
			"authorization_endpoint":                idp.server.URL + "/authorize",
			"token_endpoint":                        idp.server.URL + "/token",
			"userinfo_endpoint":                     idp.server.URL + "/userinfo",
			"jwks_uri":                              idp.server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		pub := &idp.key.PublicKey
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": idp.kid,
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		idp.mu.Lock()
		idp.lastVerifier = r.FormValue("code_verifier")
		omit := idp.omitIDToken
		claims := make(map[string]any, len(idp.idTokenClaims)+3)
		maps.Copy(claims, idp.idTokenClaims)
		signingKey := idp.signWithKey
		idp.mu.Unlock()

		claims["iss"] = idp.server.URL
		if _, ok := claims["iat"]; !ok {
			claims["iat"] = time.Now().Unix()
		}
		if _, ok := claims["exp"]; !ok {
			claims["exp"] = time.Now().Add(5 * time.Minute).Unix()
		}

		resp := map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"expires_in":   300,
		}
		if !omit {
			resp["id_token"] = idp.signRS256JWT(t, signingKey, claims)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		idp.mu.Lock()
		ui := idp.userInfoClaims
		idp.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ui)
	})

	if useTLS {
		idp.server = httptest.NewTLSServer(mux)
	} else {
		idp.server = httptest.NewServer(mux)
	}
	t.Cleanup(idp.server.Close)
	return idp
}

func (idp *mockOIDCIdP) signRS256JWT(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	hdrBytes, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": idp.kid})
	if err != nil {
		t.Fatal(err)
	}
	payBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCProviderAuthCodeURLAndExchangeAndVerify(t *testing.T) {
	idp := newMockOIDCIdP(t, false)
	prov, err := NewOIDCProvider(t.Context(), config.OIDCConfig{
		IssuerURL:     idp.server.URL,
		ClientID:      "ldapforge-client",
		ClientSecret:  "client-secret",
		RedirectURL:   "https://ldapforge.lab.local/api/v1/auth/oidc/callback",
		GroupsClaim:   "groups",
		UsernameClaim: "preferred_username",
	})
	if err != nil {
		t.Fatalf("NewOIDCProvider: %v", err)
	}

	// Verify AuthCodeURL embeds PKCE S256 challenge, state, and nonce.
	verifier := "pkce-code-verifier-abcdefghijklmnopqrstuvwxyz-0123456789"
	authURL := prov.AuthCodeURL("st-123", "nc-456", verifier)
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse AuthCodeURL: %v", err)
	}
	q := parsed.Query()
	expectedSum := sha256.Sum256([]byte(verifier))
	expectedChallenge := base64.RawURLEncoding.EncodeToString(expectedSum[:])
	if q.Get("state") != "st-123" || q.Get("nonce") != "nc-456" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != expectedChallenge {
		t.Fatalf("unexpected AuthCodeURL params: %v", q)
	}

	// 1. Happy path: ID token contains groups and user claims.
	idp.mu.Lock()
	idp.idTokenClaims = map[string]any{
		"sub":                "user-1",
		"aud":                "ldapforge-client",
		"nonce":              "nc-456",
		"preferred_username": "alice",
		"name":               "Alice Admin",
		"email":              "alice@lab.local",
		"groups":             []string{"LDAPForge-Admins", "Engineering"},
	}
	idp.mu.Unlock()

	ident, err := prov.ExchangeAndVerify(t.Context(), "auth-code-1", "nc-456", verifier)
	if err != nil {
		t.Fatalf("ExchangeAndVerify failed: %v", err)
	}
	if ident.Username != "alice" || ident.DisplayName != "Alice Admin" || ident.Email != "alice@lab.local" || len(ident.Groups) != 2 {
		t.Fatalf("unexpected OIDCIdentity: %+v", ident)
	}
	idp.mu.Lock()
	gotVerifier := idp.lastVerifier
	idp.mu.Unlock()
	if gotVerifier != verifier {
		t.Fatalf("expected PKCE code_verifier %q sent to token endpoint, got %q", verifier, gotVerifier)
	}

	// 2. Nonce mismatch must be rejected.
	if _, err := prov.ExchangeAndVerify(t.Context(), "auth-code-1", "wrong-nonce", verifier); err == nil || !strings.Contains(err.Error(), "nonce mismatch") {
		t.Fatalf("expected nonce mismatch error, got %v", err)
	}

	// 3. Fallback to UserInfo when ID token omits groups, plus subject username fallback.
	idp.mu.Lock()
	idp.idTokenClaims = map[string]any{
		"sub":   "sub-fallback-user",
		"aud":   "ldapforge-client",
		"nonce": "nc-ui",
	}
	idp.userInfoClaims = map[string]any{
		"sub":    "sub-fallback-user",
		"email":  "ui@lab.local",
		"groups": "Helpdesk, Auditors",
	}
	idp.mu.Unlock()

	identUI, err := prov.ExchangeAndVerify(t.Context(), "auth-code-ui", "nc-ui", verifier)
	if err != nil {
		t.Fatalf("ExchangeAndVerify(userinfo fallback) failed: %v", err)
	}
	if identUI.Username != "ui@lab.local" || identUI.DisplayName != "ui@lab.local" || len(identUI.Groups) != 2 {
		t.Fatalf("unexpected UserInfo fallback identity: %+v", identUI)
	}

	// 4. Missing id_token in token response must fail.
	idp.mu.Lock()
	idp.omitIDToken = true
	idp.mu.Unlock()
	if _, err := prov.ExchangeAndVerify(t.Context(), "auth-code-no-id", "nc-ui", verifier); err == nil || !strings.Contains(err.Error(), "missing id_token") {
		t.Fatalf("expected missing id_token error, got %v", err)
	}

	// 5. Token signed by untrusted key must fail signature verification.
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp.mu.Lock()
	idp.omitIDToken = false
	idp.signWithKey = wrongKey
	idp.mu.Unlock()
	if _, err := prov.ExchangeAndVerify(t.Context(), "auth-code-bad-sig", "nc-ui", verifier); err == nil {
		t.Fatal("expected invalid JWT signature to be rejected")
	}
}

func TestOIDCProviderCustomCAAndErrors(t *testing.T) {
	tlsIDP := newMockOIDCIdP(t, true)
	dir := t.TempDir()

	// Write test server's self-signed certificate as CA PEM.
	caPath := filepath.Join(dir, "oidc-ca.crt")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsIDP.server.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := NewOIDCProvider(t.Context(), config.OIDCConfig{
		IssuerURL:  tlsIDP.server.URL,
		ClientID:   "ldapforge",
		CACertFile: caPath,
	}); err != nil {
		t.Fatalf("NewOIDCProvider with custom TLS CA failed: %v", err)
	}

	// Invalid PEM CA file must fail.
	badCA := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(badCA, []byte("not-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewOIDCProvider(t.Context(), config.OIDCConfig{
		IssuerURL:  tlsIDP.server.URL,
		ClientID:   "ldapforge",
		CACertFile: badCA,
	}); err == nil || !strings.Contains(err.Error(), "invalid OIDC CA PEM") {
		t.Fatalf("expected invalid OIDC CA PEM error, got %v", err)
	}

	// Missing CA file must fail.
	if _, err := NewOIDCProvider(t.Context(), config.OIDCConfig{
		IssuerURL:  tlsIDP.server.URL,
		ClientID:   "ldapforge",
		CACertFile: filepath.Join(dir, "missing.crt"),
	}); err == nil {
		t.Fatal("expected missing CA cert file error")
	}
}

func TestExtractGroupsAndStringClaimHelpers(t *testing.T) {
	if got := stringClaim(map[string]any{"k": "  val  "}, "k"); got != "val" {
		t.Fatalf("expected trimmed stringClaim, got %q", got)
	}
	if got := stringClaim(map[string]any{"k": 123}, "k"); got != "" {
		t.Fatalf("expected empty stringClaim for non-string, got %q", got)
	}
	if got := stringClaim(map[string]any{"k": "v"}, ""); got != "" {
		t.Fatalf("expected empty stringClaim for empty key, got %q", got)
	}

	if got := extractGroupsClaim(map[string]any{"groups": []string{"a", "b"}}, ""); len(got) != 2 {
		t.Fatalf("expected 2 groups from []string, got %v", got)
	}
	if got := extractGroupsClaim(map[string]any{"roles": []any{" a ", "", 42, "b"}}, "roles"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("expected [a b] from []any, got %v", got)
	}
	if got := extractGroupsClaim(map[string]any{"groups": "admins, , helpdesk"}, "groups"); len(got) != 2 || got[0] != "admins" || got[1] != "helpdesk" {
		t.Fatalf("expected [admins helpdesk] from CSV string, got %v", got)
	}
	if got := extractGroupsClaim(map[string]any{"groups": 12345}, "groups"); got != nil {
		t.Fatalf("expected nil for unsupported claim type, got %v", got)
	}
}
