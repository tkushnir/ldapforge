package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/tkushnir/ldapforge/internal/config"
)

// OIDCIdentity holds the verified identity and group claims from an OIDC IdP (Authentik / Authelia).
type OIDCIdentity struct {
	Username    string
	DisplayName string
	Email       string
	Groups      []string
}

// OIDCProvider implements Authorization Code + PKCE flow against Authentik, Authelia, etc.
type OIDCProvider struct {
	cfg        config.OIDCConfig
	provider   *oidc.Provider
	verifier   *oidc.IDTokenVerifier
	oauth2Cfg  oauth2.Config
	httpClient *http.Client
}

func NewOIDCProvider(ctx context.Context, cfg config.OIDCConfig) (*OIDCProvider, error) {
	httpClient := &http.Client{Timeout: 15 * time.Second}
	if cfg.CACertFile != "" {
		pemBytes, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("read OIDC CA cert %q: %w", cfg.CACertFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid OIDC CA PEM in %q", cfg.CACertFile)
		}
		httpClient.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		}
	}

	oidcCtx := oidc.ClientContext(ctx, httpClient)
	provider, err := oidc.NewProvider(oidcCtx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery (%s): %w", cfg.IssuerURL, err)
	}

	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email", "groups"}
	}

	return &OIDCProvider{
		cfg:      cfg,
		provider: provider,
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth2Cfg: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURL,
			Scopes:       scopes,
		},
		httpClient: httpClient,
	}, nil
}

// AuthCodeURL creates the IdP redirect URL with PKCE S256 challenge and nonce.
func (p *OIDCProvider) AuthCodeURL(state, nonce, codeVerifier string) string {
	return p.oauth2Cfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(codeVerifier),
	)
}

// ExchangeAndVerify exchanges the authorization code using PKCE and verifies the ID token.
func (p *OIDCProvider) ExchangeAndVerify(ctx context.Context, code, expectedNonce, codeVerifier string) (*OIDCIdentity, error) {
	oidcCtx := oidc.ClientContext(ctx, p.httpClient)
	tok, err := p.oauth2Cfg.Exchange(oidcCtx, code, oauth2.VerifierOption(codeVerifier))
	if err != nil {
		return nil, fmt.Errorf("OIDC code exchange: %w", err)
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, errors.New("OIDC token response missing id_token")
	}

	idToken, err := p.verifier.Verify(oidcCtx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("OIDC verify id_token: %w", err)
	}
	if expectedNonce != "" && idToken.Nonce != expectedNonce {
		return nil, errors.New("OIDC nonce mismatch")
	}

	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("decode ID token claims: %w", err)
	}

	groups := extractGroupsClaim(claims, p.cfg.GroupsClaim)
	// Fallback to UserInfo endpoint if groups claim wasn't embedded in ID Token (common in Authelia/Authentik).
	if len(groups) == 0 {
		if ui, err := p.provider.UserInfo(oidcCtx, oauth2.StaticTokenSource(tok)); err == nil {
			uiClaims := map[string]any{}
			if err := ui.Claims(&uiClaims); err == nil {
				for k, v := range uiClaims {
					if _, exists := claims[k]; !exists {
						claims[k] = v
					}
				}
				groups = extractGroupsClaim(uiClaims, p.cfg.GroupsClaim)
			}
		}
	}

	username := stringClaim(claims, p.cfg.UsernameClaim)
	if username == "" {
		username = stringClaim(claims, "preferred_username")
	}
	if username == "" {
		username = stringClaim(claims, "email")
	}
	if username == "" {
		username = idToken.Subject
	}

	displayName := stringClaim(claims, "name")
	if displayName == "" {
		displayName = username
	}

	return &OIDCIdentity{
		Username:    username,
		DisplayName: displayName,
		Email:       stringClaim(claims, "email"),
		Groups:      groups,
	}, nil
}

func stringClaim(claims map[string]any, key string) string {
	if key == "" {
		return ""
	}
	if v, ok := claims[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func extractGroupsClaim(claims map[string]any, key string) []string {
	if key == "" {
		key = "groups"
	}
	raw, ok := claims[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case string:
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
