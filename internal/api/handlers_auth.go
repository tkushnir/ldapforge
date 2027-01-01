package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/tkushnir/ldapforge/internal/audit"
	"github.com/tkushnir/ldapforge/internal/auth"
	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
)

func (s *Server) handleAuthConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ldap_enabled":      s.cfg.Auth.LDAPEnabled,
		"oidc_enabled":      s.cfg.Auth.OIDCEnabled && s.oidc != nil,
		"oidc_display_name": s.cfg.Auth.OIDC.DisplayName,
		"driver":            s.driver.Name(),
		"version":           s.version,
	})
}

func (s *Server) handleLDAPLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.LDAPEnabled {
		writeError(w, http.StatusForbidden, "ldap_auth_disabled", "Direct LDAP login is disabled")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid login payload")
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "Username and password are required")
		return
	}

	clientIP := auth.ExtractClientIP(r, s.cfg.Server.ParsedTrustedProxies)
	reqID := middleware.GetReqID(r.Context())

	if ok, scope := s.limiter.Allow(clientIP, username); !ok {
		s.metrics.ObserveRateLimit(scope)
		s.metrics.ObserveAuth("ldap", "rate_limited")
		s.audit.Record(audit.Event{
			RequestID:  reqID,
			Actor:      username,
			AuthMethod: "ldap",
			Action:     "auth.login",
			Result:     "denied",
			Error:      "rate_limited:" + scope,
			ClientIP:   clientIP,
		})
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many login attempts, please wait before retrying")
		return
	}

	start := time.Now()
	ident, err := s.driver.AuthenticateUser(r.Context(), username, req.Password)
	s.metrics.ObserveLDAP(s.driver.Name(), "authenticate", err, time.Since(start))
	if err != nil {
		s.metrics.ObserveAuth("ldap", "failure")
		s.audit.Record(audit.Event{
			RequestID:  reqID,
			Actor:      username,
			AuthMethod: "ldap",
			Action:     "auth.login",
			Result:     "denied",
			Error:      "invalid_credentials",
			ClientIP:   clientIP,
		})
		if errors.Is(err, directory.ErrInvalidCredentials) {
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password")
			return
		}
		writeError(w, http.StatusBadGateway, "directory_unavailable", "Directory authentication failed")
		return
	}

	policy := s.rbac.Resolve(ident.Groups)
	if policy == nil {
		s.metrics.ObserveAuth("ldap", "no_role")
		s.audit.Record(audit.Event{
			RequestID:  reqID,
			Actor:      ident.Username,
			AuthMethod: "ldap",
			Action:     "auth.login",
			TargetDN:   ident.DN,
			Result:     "denied",
			Error:      "no_matching_role",
			ClientIP:   clientIP,
		})
		writeError(w, http.StatusForbidden, "no_role", "Authenticated, but your account is not a member of any authorized role group")
		return
	}

	sess := auth.Session{
		Username:    ident.Username,
		DisplayName: ident.DisplayName,
		Email:       ident.Email,
		DN:          ident.DN,
		AuthMethod:  "ldap",
		Groups:      ident.Groups,
	}
	if _, err := s.sessions.SetSessionCookies(w, sess); err != nil {
		writeError(w, http.StatusInternalServerError, "session_error", "Failed to create session")
		return
	}

	s.metrics.ObserveAuth("ldap", "success")
	s.audit.Record(audit.Event{
		RequestID:  reqID,
		Actor:      ident.Username,
		AuthMethod: "ldap",
		Roles:      policy.MatchedRoles,
		Action:     "auth.login",
		TargetDN:   ident.DN,
		Result:     "success",
		ClientIP:   clientIP,
	})

	writeJSON(w, http.StatusOK, s.buildMeResponse(r.Context(), &sess, policy))
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.OIDCEnabled || s.oidc == nil {
		writeError(w, http.StatusNotFound, "oidc_disabled", "OIDC login is not enabled")
		return
	}
	state, err := auth.RandomToken(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Failed to generate state")
		return
	}
	nonce, err := auth.RandomToken(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Failed to generate nonce")
		return
	}
	verifier, err := auth.RandomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Failed to generate PKCE verifier")
		return
	}

	if err := s.sessions.SetOIDCStateCookie(w, auth.OIDCState{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "session_error", "Failed to store OIDC state")
		return
	}

	http.Redirect(w, r, s.oidc.AuthCodeURL(state, nonce, verifier), http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.OIDCEnabled || s.oidc == nil {
		http.Redirect(w, r, "/login?error=oidc_disabled", http.StatusFound)
		return
	}

	clientIP := auth.ExtractClientIP(r, s.cfg.Server.ParsedTrustedProxies)
	reqID := middleware.GetReqID(r.Context())

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		s.metrics.ObserveAuth("oidc", "idp_error")
		http.Redirect(w, r, "/login?error="+url.QueryEscape(errParam), http.StatusFound)
		return
	}

	st, err := s.sessions.ReadAndClearOIDCStateCookie(w, r)
	if err != nil {
		s.metrics.ObserveAuth("oidc", "state_error")
		http.Redirect(w, r, "/login?error=invalid_state", http.StatusFound)
		return
	}
	if r.URL.Query().Get("state") != st.State {
		s.metrics.ObserveAuth("oidc", "state_mismatch")
		http.Redirect(w, r, "/login?error=state_mismatch", http.StatusFound)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Redirect(w, r, "/login?error=missing_code", http.StatusFound)
		return
	}

	ident, err := s.oidc.ExchangeAndVerify(r.Context(), code, st.Nonce, st.CodeVerifier)
	if err != nil {
		s.metrics.ObserveAuth("oidc", "exchange_failed")
		s.audit.Record(audit.Event{
			RequestID:  reqID,
			Actor:      "oidc_unknown",
			AuthMethod: "oidc",
			Action:     "auth.oidc_callback",
			Result:     "error",
			Error:      err.Error(),
			ClientIP:   clientIP,
		})
		http.Redirect(w, r, "/login?error=oidc_exchange_failed", http.StatusFound)
		return
	}

	policy := s.rbac.Resolve(ident.Groups)
	if policy == nil {
		s.metrics.ObserveAuth("oidc", "no_role")
		s.audit.Record(audit.Event{
			RequestID:  reqID,
			Actor:      ident.Username,
			AuthMethod: "oidc",
			Action:     "auth.oidc_callback",
			Result:     "denied",
			Error:      "no_matching_role",
			ClientIP:   clientIP,
		})
		http.Redirect(w, r, "/login?error=no_role", http.StatusFound)
		return
	}

	sess := auth.Session{
		Username:    ident.Username,
		DisplayName: ident.DisplayName,
		Email:       ident.Email,
		AuthMethod:  "oidc",
		Groups:      ident.Groups,
	}
	if _, err := s.sessions.SetSessionCookies(w, sess); err != nil {
		http.Redirect(w, r, "/login?error=session_error", http.StatusFound)
		return
	}

	s.metrics.ObserveAuth("oidc", "success")
	s.audit.Record(audit.Event{
		RequestID:  reqID,
		Actor:      ident.Username,
		AuthMethod: "oidc",
		Roles:      policy.MatchedRoles,
		Action:     "auth.login",
		Result:     "success",
		ClientIP:   clientIP,
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessions.ReadSession(r)
	s.sessions.ClearSessionCookies(w)
	if sess != nil {
		s.audit.Record(audit.Event{
			RequestID:  middleware.GetReqID(r.Context()),
			Actor:      sess.Username,
			AuthMethod: sess.AuthMethod,
			Action:     "auth.logout",
			Result:     "success",
			ClientIP:   auth.ExtractClientIP(r, s.cfg.Server.ParsedTrustedProxies),
		})
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	writeJSON(w, http.StatusOK, s.buildMeResponse(r.Context(), actor.Session, actor.Policy))
}

func (s *Server) handleGetMyAvatar(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn := s.resolveSessionUserDN(r.Context(), actor.Session)
	if dn == "" {
		writeError(w, http.StatusNotFound, "not_found", directory.ErrNotFound.Error())
		return
	}
	s.serveUserAvatar(w, r, dn)
}

func (s *Server) resolveSessionUserDN(ctx context.Context, sess *auth.Session) string {
	if sess == nil {
		return ""
	}
	if strings.TrimSpace(sess.DN) != "" {
		return sess.DN
	}
	uname := strings.TrimSpace(sess.Username)
	if uname == "" {
		return ""
	}
	res, err := s.driver.ListUsers(ctx, directory.UserQuery{Search: uname, All: true})
	if err != nil {
		return ""
	}
	for _, u := range res.Items {
		if strings.EqualFold(u.Username, uname) {
			return u.DN
		}
	}
	return ""
}

func (s *Server) buildMeResponse(ctx context.Context, sess *auth.Session, policy any) map[string]any {
	userDN := s.resolveSessionUserDN(ctx, sess)
	hasAvatar := false
	avatarETag := ""
	if userDN != "" {
		if raw, _, err := s.driver.GetUserAvatar(ctx, userDN); err == nil && len(raw) > 0 {
			hasAvatar = true
			avatarETag = directory.AvatarETag(raw)
		}
	}

	userMap := map[string]any{
		"username":     sess.Username,
		"display_name": sess.DisplayName,
		"email":        sess.Email,
		"dn":           userDN,
		"auth_method":  sess.AuthMethod,
		"groups":       sess.Groups,
		"has_avatar":   hasAvatar,
	}
	if userDN != "" {
		userMap["id"] = directory.EncodeDN(userDN)
	}
	if avatarETag != "" {
		userMap["avatar_etag"] = avatarETag
	}

	maxSizePx := s.cfg.Avatar.MaxSizePx
	if maxSizePx <= 0 {
		maxSizePx = directory.DefaultAvatarMaxSizePx
	}
	maxBytes := s.cfg.Avatar.MaxBytes
	if maxBytes <= 0 {
		maxBytes = directory.DefaultAvatarMaxBytes
	}

	if sr, ok := s.driver.(directory.SchemaRefresher); ok {
		sr.RefreshSchema(ctx)
	}

	uiFields := map[string]any{}
	if lbl := s.cfg.UI.Fields.OtherMailbox.Label.ToMap(); len(lbl) > 0 {
		uiFields["other_mailbox"] = map[string]any{
			"label": lbl,
		}
	}
	uiMap := map[string]any{
		"fields": uiFields,
	}
	if uc := s.cfg.UI.UserCreate.ToAPI(); uc != nil {
		uiMap["user_create"] = uc
	}

	defaultCN := s.cfg.LDAP.DefaultCN
	if defaultCN == "" {
		defaultCN = config.DefaultCNDisplayName
	}

	return map[string]any{
		"user":         userMap,
		"policy":       policy,
		"capabilities": s.driver.Capabilities(),
		"ui":           uiMap,
		"directory": map[string]any{
			"base_dn":             s.cfg.LDAP.BaseDN,
			"user_base_dn":        s.cfg.LDAP.UserBaseDN,
			"group_base_dn":       s.cfg.LDAP.GroupBaseDN,
			"default_cn":          defaultCN,
			"archive_ou":          s.cfg.Guardrails.ArchiveOU,
			"password_min_length": s.cfg.Guardrails.PasswordMinLength,
			"avatar": map[string]any{
				"max_size_px": maxSizePx,
				"max_bytes":   maxBytes,
			},
			"posix": map[string]any{
				"mode":               s.cfg.POSIX.Mode,
				"auto_allocate":      s.cfg.POSIX.AutoAllocate,
				"user_private_group": s.cfg.POSIX.UserPrivateGroup,
				"uid_min":            s.cfg.POSIX.UIDMin,
				"uid_max":            s.cfg.POSIX.UIDMax,
				"gid_min":            s.cfg.POSIX.GIDMin,
				"gid_max":            s.cfg.POSIX.GIDMax,
				"default_gid":        s.cfg.POSIX.DefaultGID,
				"default_shell":      s.cfg.POSIX.DefaultShell,
				"home_dir_template":  s.cfg.POSIX.HomeDirTemplate,
			},
		},
	}
}
