package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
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
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ldapforge", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configFile     = fs.String("config", "", "Path to config.yaml (optional, ENV overrides YAML)")
		rolesFile      = fs.String("roles", "", "Path to roles.yaml (optional)")
		validateConfig = fs.Bool("validate-config", false, "Validate configuration and exit")
		healthcheck    = fs.Bool("healthcheck", false, "Probe local /healthz endpoint and exit (for Docker HEALTHCHECK)")
		showVersion    = fs.Bool("version", false, "Print version information and exit")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "ldapforge %s (commit=%s, built=%s)\n", version, commit, buildDate)
		return 0
	}

	if *healthcheck {
		if err := runHealthcheck(os.Getenv("SERVER_ADDR")); err != nil {
			_, _ = fmt.Fprintf(stderr, "healthcheck failed: %v\n", err)
			return 1
		}
		return 0
	}

	cfg, err := config.Load(*configFile, *rolesFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}

	if *validateConfig {
		_, _ = fmt.Fprintf(stdout, "Configuration valid (driver=%s, roles=%d, posix=%s, oidc=%v, metrics=%v)\n",
			cfg.LDAP.Driver, len(cfg.Roles), cfg.POSIX.Mode, cfg.Auth.OIDCEnabled, cfg.Metrics.Enabled)
		return 0
	}

	logger := initLogger(cfg.Log)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return runServer(ctx, cfg, logger)
}

func runServer(ctx context.Context, cfg *config.Config, logger *slog.Logger) int {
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
		oidcCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		oidcProvider, err = auth.NewOIDCProvider(oidcCtx, cfg.Auth.OIDC)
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

	lc := &net.ListenConfig{}
	httpLn, err := lc.Listen(ctx, "tcp", cfg.Server.Addr)
	if err != nil {
		logger.Error("http server listen error", "addr", cfg.Server.Addr, "error", err)
		return 1
	}

	httpServer := &http.Server{
		Addr:         cfg.Server.Addr,
		Handler:      srv.Handler(),
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	var (
		metricsServer *http.Server
		wg            sync.WaitGroup
	)
	if cfg.Metrics.Enabled {
		metricsLn, err := lc.Listen(ctx, "tcp", cfg.Metrics.Addr)
		if err != nil {
			_ = httpLn.Close()
			logger.Error("metrics server listen error", "addr", cfg.Metrics.Addr, "error", err)
			return 1
		}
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
		wg.Go(func() {
			logger.Info("metrics server listening", "addr", metricsLn.Addr().String())
			if err := metricsServer.Serve(metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics server error", "error", err)
			}
		})
	}

	errCh := make(chan error, 1)
	wg.Go(func() {
		logger.Info("ldapforge server listening",
			"addr", httpLn.Addr().String(),
			"version", version,
			"driver", cfg.LDAP.Driver,
			"posix_mode", cfg.POSIX.Mode,
			"ldap_auth", cfg.Auth.LDAPEnabled,
			"oidc_auth", cfg.Auth.OIDCEnabled,
			"metrics_enabled", cfg.Metrics.Enabled,
		)
		errCh <- httpServer.Serve(httpLn)
	})

	exitCode := 0
	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "error", err)
			exitCode = 1
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	if metricsServer != nil {
		_ = metricsServer.Shutdown(shutdownCtx)
	}
	wg.Wait()
	if exitCode == 0 {
		logger.Info("ldapforge shutdown complete")
	}
	return exitCode
}

func healthcheckURL(serverAddr string) string {
	addr := strings.TrimSpace(serverAddr)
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
	return "http://" + net.JoinHostPort("127.0.0.1", port) + "/healthz"
}

func runHealthcheck(serverAddr string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthcheckURL(serverAddr), nil)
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
	return initLoggerTo(cfg, os.Stdout)
}

func initLoggerTo(cfg config.LogConfig, w io.Writer) *slog.Logger {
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
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
