package api

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/tkushnir/ldapforge/internal/audit"
	"github.com/tkushnir/ldapforge/internal/auth"
	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
	"github.com/tkushnir/ldapforge/internal/metrics"
	"github.com/tkushnir/ldapforge/internal/rbac"
)

type ctxKey string

const actorCtxKey ctxKey = "actor"

type Actor struct {
	Session   *auth.Session
	Policy    *rbac.EffectivePolicy
	ClientIP  string
	RequestID string
}

// Server wires together HTTP routes, middleware, RBAC, directory driver, and SPA assets.
type Server struct {
	cfg      *config.Config
	driver   directory.DirectoryDriver
	rbac     *rbac.Engine
	sessions *auth.SessionManager
	oidc     *auth.OIDCProvider
	limiter  *auth.LoginLimiter
	audit    *audit.Logger
	metrics  *metrics.Collector
	logger   *slog.Logger
	webFS    fs.FS
	version  string
}

type Dependencies struct {
	Config   *config.Config
	Driver   directory.DirectoryDriver
	RBAC     *rbac.Engine
	Sessions *auth.SessionManager
	OIDC     *auth.OIDCProvider
	Limiter  *auth.LoginLimiter
	Audit    *audit.Logger
	Metrics  *metrics.Collector
	Logger   *slog.Logger
	WebFS    fs.FS
	Version  string
}

func NewServer(deps Dependencies) *Server {
	return &Server{
		cfg:      deps.Config,
		driver:   deps.Driver,
		rbac:     deps.RBAC,
		sessions: deps.Sessions,
		oidc:     deps.OIDC,
		limiter:  deps.Limiter,
		audit:    deps.Audit,
		metrics:  deps.Metrics,
		logger:   deps.Logger,
		webFS:    deps.WebFS,
		version:  deps.Version,
	}
}

func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeaders)
	r.Use(s.metricsMiddleware)

	// Unauthenticated Kubernetes probes.
	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)

	r.Route("/api/v1", func(api chi.Router) {
		// Public authentication endpoints.
		api.Get("/auth/config", s.handleAuthConfig)
		api.Post("/auth/login", s.handleLDAPLogin)
		api.Post("/auth/logout", s.handleLogout)
		api.Get("/auth/oidc/login", s.handleOIDCLogin)
		api.Get("/auth/oidc/callback", s.handleOIDCCallback)

		// Authenticated endpoints.
		api.Group(func(priv chi.Router) {
			priv.Use(s.requireAuth)
			priv.Use(s.requireCSRF)

			priv.Get("/me", s.handleMe)
			priv.Get("/me/avatar", s.handleGetMyAvatar)

			// Users
			priv.Get("/users", s.handleListUsers)
			priv.Post("/users", s.handleCreateUser)
			priv.Get("/users/{id}", s.handleGetUser)
			priv.Patch("/users/{id}", s.handleUpdateUser)
			priv.Get("/users/{id}/avatar", s.handleGetUserAvatar)
			priv.Put("/users/{id}/avatar", s.handleSetUserAvatar)
			priv.Delete("/users/{id}/avatar", s.handleDeleteUserAvatar)
			priv.Post("/users/{id}/password", s.handleResetPassword)
			priv.Patch("/users/{id}/uac", s.handleUpdateUAC)
			priv.Post("/users/{id}/unlock", s.handleUnlockUser)
			priv.Post("/users/{id}/disable", s.handleDisableUser)
			priv.Post("/users/{id}/move", s.handleMoveUser)
			priv.Delete("/users/{id}", s.handleDeleteUser)
			priv.Post("/users/{id}/groups", s.handleAddUserGroup)
			priv.Delete("/users/{id}/groups/{groupId}", s.handleRemoveUserGroup)
			priv.Put("/users/{id}/primary-group", s.handleSetUserPrimaryGroup)

			// Groups
			priv.Get("/groups", s.handleListGroups)
			priv.Post("/groups", s.handleCreateGroup)
			priv.Get("/groups/{id}", s.handleGetGroup)
			priv.Patch("/groups/{id}", s.handleUpdateGroup)
			priv.Post("/groups/{id}/move", s.handleMoveGroup)
			priv.Delete("/groups/{id}", s.handleDeleteGroup)
			priv.Post("/groups/{id}/members", s.handleAddGroupMember)
			priv.Delete("/groups/{id}/members/{memberId}", s.handleRemoveGroupMember)
			priv.Get("/groups/{id}/effective-members", s.handleListEffectiveGroupMembers)

			// Organizational Units
			priv.Get("/ous/tree", s.handleOUTree)
			priv.Post("/ous", s.handleCreateOU)
			priv.Patch("/ous/{id}", s.handleRenameOU)
			priv.Delete("/ous/{id}", s.handleDeleteOU)

			// POSIX helpers
			priv.Get("/posix/next-id", s.handleNextPOSIXID)
			priv.Get("/posix/check-id", s.handleCheckPOSIXID)

			// RBAC matrix & YAML builder
			priv.Get("/rbac/matrix", s.handleRBACMatrix)
			priv.Post("/rbac/validate", s.handleRBACValidate)
		})
	})

	// Embedded SPA static files + history API fallback.
	if s.webFS != nil {
		r.NotFound(s.handleSPA)
	}

	return r
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (sw *statusWriter) WriteHeader(code int) {
	sw.status = code
	sw.ResponseWriter.WriteHeader(code)
}

func (s *Server) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		route := chi.RouteContext(r.Context()).RoutePattern()
		if route == "" {
			route = "static"
		}
		s.metrics.ObserveHTTP(r.Method, route, sw.status, time.Since(start))
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.sessions.ReadSession(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required")
			return
		}
		policy := s.rbac.Resolve(sess.Groups)
		if policy == nil {
			s.sessions.ClearSessionCookies(w)
			writeError(w, http.StatusForbidden, "forbidden", "Your account has no assigned role in LDAPForge")
			return
		}
		actor := &Actor{
			Session:   sess,
			Policy:    policy,
			ClientIP:  auth.ExtractClientIP(r, s.cfg.Server.ParsedTrustedProxies),
			RequestID: middleware.GetReqID(r.Context()),
		}
		ctx := context.WithValue(r.Context(), actorCtxKey, actor)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if !auth.VerifyCSRF(r) {
			writeError(w, http.StatusForbidden, "csrf_invalid", "Missing or invalid CSRF token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func getActor(r *http.Request) *Actor {
	v, _ := r.Context().Value(actorCtxKey).(*Actor)
	return v
}

func (s *Server) auditEvent(a *Actor, action, targetDN string, attrs map[string]any, err error) {
	ev := audit.Event{
		Action:       action,
		TargetDN:     targetDN,
		ChangedAttrs: attrs,
		Result:       "success",
	}
	if a != nil {
		ev.RequestID = a.RequestID
		ev.ClientIP = a.ClientIP
		if a.Session != nil {
			ev.Actor = a.Session.Username
			ev.AuthMethod = a.Session.AuthMethod
		}
		if a.Policy != nil {
			ev.Roles = a.Policy.MatchedRoles
		}
	}
	if err != nil {
		if errors.Is(err, errDenied) || errors.Is(err, directory.ErrProtectedObject) {
			ev.Result = "denied"
		} else {
			ev.Result = "error"
		}
		ev.Error = err.Error()
	}
	s.audit.Record(ev)
}

var errDenied = errors.New("access denied by RBAC policy")

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, "not_found", "API endpoint not found")
		return
	}
	cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if cleanPath == "" {
		cleanPath = "index.html"
	}

	if f, err := s.webFS.Open(cleanPath); err == nil {
		defer func() { _ = f.Close() }()
		if stat, err := f.Stat(); err == nil && !stat.IsDir() {
			if strings.HasPrefix(cleanPath, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.FileServer(http.FS(s.webFS)).ServeHTTP(w, r)
			return
		}
	}

	// SPA client-side router fallback to index.html.
	indexBytes, err := fs.ReadFile(s.webFS, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(indexBytes)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": s.version,
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	err := s.driver.Ping(ctx)
	s.metrics.ObserveLDAP(s.driver.Name(), "ping", err, time.Since(start))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready",
			"driver": s.driver.Name(),
			"error":  err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ready",
		"driver": s.driver.Name(),
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Debug("failed encoding JSON response", "error", err)
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func writeDirError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, directory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, directory.ErrAlreadyExists):
		writeError(w, http.StatusConflict, "already_exists", err.Error())
	case errors.Is(err, directory.ErrDuplicatePOSIXID):
		writeError(w, http.StatusConflict, "duplicate_posix_id", err.Error())
	case errors.Is(err, directory.ErrProtectedObject):
		writeError(w, http.StatusForbidden, "protected_object", err.Error())
	case errors.Is(err, directory.ErrTLSRequired):
		writeError(w, http.StatusPreconditionFailed, "tls_required", err.Error())
	case errors.Is(err, directory.ErrPasswordPolicy):
		writeError(w, http.StatusUnprocessableEntity, "password_policy", err.Error())
	case errors.Is(err, directory.ErrNotEmpty):
		writeError(w, http.StatusConflict, "ou_not_empty", err.Error())
	case errors.Is(err, directory.ErrInvalidAvatar):
		writeError(w, http.StatusBadRequest, "invalid_avatar", err.Error())
	case errors.Is(err, directory.ErrAvatarTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "avatar_too_large", err.Error())
	case errors.Is(err, directory.ErrInvalidEmail):
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
	case errors.Is(err, directory.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, directory.ErrConstraintViolation):
		writeError(w, http.StatusUnprocessableEntity, "constraint_violation", err.Error())
	case errors.Is(err, directory.ErrUnsupported):
		writeError(w, http.StatusNotImplemented, "unsupported", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "directory_error", err.Error())
	}
}

func decodeJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}
