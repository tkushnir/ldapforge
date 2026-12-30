package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tkushnir/ldapforge/internal/api"
	"github.com/tkushnir/ldapforge/internal/audit"
	"github.com/tkushnir/ldapforge/internal/auth"
	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
	_ "github.com/tkushnir/ldapforge/internal/directory/openldap"
	_ "github.com/tkushnir/ldapforge/internal/directory/sambaad"
	"github.com/tkushnir/ldapforge/internal/metrics"
	"github.com/tkushnir/ldapforge/internal/rbac"
	"github.com/tkushnir/ldapforge/web"
)

var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	os.Exit(run())
}

func run() int {
	var (
		configFile     = flag.String("config", "", "Path to config.yaml (optional, ENV overrides YAML)")
		rolesFile      = flag.String("roles", "", "Path to roles.yaml (optional)")
		validateConfig = flag.Bool("validate-config", false, "Validate configuration and exit")
		healthcheck    = flag.Bool("healthcheck", false, "Probe local /healthz endpoint and exit (for Docker HEALTHCHECK)")
		showVersion    = flag.Bool("version", false, "Print version information and exit")
	)
	flag.Parse()

	if *showVersion {
		_, _ = fmt.Fprintf(os.Stdout, "ldapforge %s (commit=%s, built=%s)\n", version, commit, buildDate)
		return 0
	}

	if *healthcheck {
		if err := runHealthcheck(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			return 1
		}
		return 0
	}

	cfg, err := config.Load(*configFile, *rolesFile)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}

	if *validateConfig {
		_, _ = fmt.Fprintf(os.Stdout, "Configuration valid (driver=%s, roles=%d, posix=%s, oidc=%v, metrics=%v)\n",
			cfg.LDAP.Driver, len(cfg.Roles), cfg.POSIX.Mode, cfg.Auth.OIDCEnabled, cfg.Metrics.Enabled)
		return 0
	}

	logger := initLogger(cfg.Log)
	slog.SetDefault(logger)

	if cfg.POSIX.Mode == config.POSIXModeRFC2307 && cfg.POSIX.UserPrivateGroup && cfg.POSIX.RangesOverlap() {
		logger.Warn("posix.user_private_group is enabled with overlapping UID and GID ranges; configure disjoint uid_min..uid_max and gid_min..gid_max ranges for SSSD auto_private_groups",
			"uid_min", cfg.POSIX.UIDMin,
			"uid_max", cfg.POSIX.UIDMax,
			"gid_min", cfg.POSIX.GIDMin,
			"gid_max", cfg.POSIX.GIDMax,
		)
	}

	driver, err := directory.NewDriver(cfg)
	if err != nil {
		logger.Error("failed to initialize directory driver", "error", err)
		return 1
	}

	sessions, err := auth.NewSessionManager(cfg.Auth.SessionSecret, cfg.Auth.CookieName, cfg.Auth.CookieSecure, cfg.Auth.SessionTTL)
	if err != nil {
		logger.Error("failed to initialize session manager", "error", err)
		return 1
	}

	var oidcProvider *auth.OIDCProvider
	if cfg.Auth.OIDCEnabled {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		oidcProvider, err = auth.NewOIDCProvider(ctx, cfg.Auth.OIDC)
		cancel()
		if err != nil {
			logger.Error("failed to initialize OIDC provider", "issuer", cfg.Auth.OIDC.IssuerURL, "error", err)
			return 1
		}
	}

	limiter := auth.NewLoginLimiter(cfg.Auth.RateLimit.RequestsPerMinute, cfg.Auth.RateLimit.Burst)
	defer limiter.Close()

	rbacEngine := rbac.NewEngine(cfg.Roles)
	auditLogger := audit.NewLogger(logger)
	metricsCollector := metrics.New()

	webFS, err := web.Assets()
	if err != nil {
		logger.Error("failed to load embedded web assets", "error", err)
		return 1
	}

	srv := api.NewServer(api.Dependencies{
		Config:   cfg,
		Driver:   driver,
		RBAC:     rbacEngine,
		Sessions: sessions,
		OIDC:     oidcProvider,
		Limiter:  limiter,
		Audit:    auditLogger,
		Metrics:  metricsCollector,
		Logger:   logger,
		WebFS:    webFS,
		Version:  version,
	})

	httpServer := &http.Server{
		Addr:         cfg.Server.Addr,
		Handler:      srv.Handler(),
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	var metricsServer *http.Server
	if cfg.Metrics.Enabled {
		mux := http.NewServeMux()
		mux.Handle("/metrics", metricsCollector.Handler())
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		})
		metricsServer = &http.Server{
			Addr:         cfg.Metrics.Addr,
			Handler:      mux,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 10 * time.Second,
		}
		go func() {
			logger.Info("metrics server listening", "addr", cfg.Metrics.Addr)
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics server error", "error", err)
			}
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("ldapforge server listening",
			"addr", cfg.Server.Addr,
			"version", version,
			"driver", cfg.LDAP.Driver,
			"posix_mode", cfg.POSIX.Mode,
			"ldap_auth", cfg.Auth.LDAPEnabled,
			"oidc_auth", cfg.Auth.OIDCEnabled,
			"metrics_enabled", cfg.Metrics.Enabled,
		)
		errCh <- httpServer.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("shutdown signal received", "signal", sig.String())
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "error", err)
			return 1
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	if metricsServer != nil {
		_ = metricsServer.Shutdown(shutdownCtx)
	}
	logger.Info("ldapforge shutdown complete")
	return 0
}

func runHealthcheck() error {
	addr := strings.TrimSpace(os.Getenv("SERVER_ADDR"))
	if addr == "" {
		addr = ":8080"
	}
	port := addr
	if idx := strings.LastIndexByte(addr, ':'); idx >= 0 {
		port = addr[idx+1:]
	}
	if port == "" {
		port = "8080"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func initLogger(cfg config.LogConfig) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(cfg.Level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if strings.EqualFold(cfg.Format, "text") {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}
