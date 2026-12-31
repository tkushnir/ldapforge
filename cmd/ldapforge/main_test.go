package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tkushnir/ldapforge/internal/config"
)

func writeValidConfigFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := `server:
  addr: "127.0.0.1:0"
ldap:
  driver: samba-ad
  urls:
    - "ldaps://dc1.lab.local:636"
  base_dn: "DC=lab,DC=local"
  bind_dn: "CN=svc,CN=Users,DC=lab,DC=local"
  bind_password: "SvcPassword123!"
auth:
  ldap_enabled: true
  session_secret: "0123456789abcdef0123456789abcdef"
`
	t.Setenv("ROLE_ADMIN_GROUPS", "LDAPForge-Admins")
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}
	return cfgPath
}

func TestRunVersionAndHelpAndUnknownFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"--version"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on --version, got %d (stderr=%q)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ldapforge ") {
		t.Fatalf("expected version banner, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on --help, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--does-not-exist"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown flag, got %d", code)
	}
}

func TestRunValidateConfig(t *testing.T) {
	cfgPath := writeValidConfigFile(t)

	var out, errBuf bytes.Buffer
	code := run([]string{"--config", cfgPath, "--validate-config"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for valid config, got %d (stderr=%q)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Configuration valid (driver=samba-ad") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"--config", filepath.Join(t.TempDir(), "missing.yaml"), "--validate-config"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for missing config, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "ERROR:") {
		t.Fatalf("expected ERROR prefix on stderr, got %q", errBuf.String())
	}
}

func TestHealthcheckURLAndRunHealthcheck(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"", "http://127.0.0.1:8080/healthz"},
		{":8080", "http://127.0.0.1:8080/healthz"},
		{"0.0.0.0:9090", "http://127.0.0.1:9090/healthz"},
		{"[::]:9091", "http://127.0.0.1:9091/healthz"},
		{":", "http://127.0.0.1:8080/healthz"},
		{"1234", "http://127.0.0.1:1234/healthz"},
	}
	for _, tc := range cases {
		if got := healthcheckURL(tc.addr); got != tc.want {
			t.Fatalf("healthcheckURL(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	_, okPort, err := net.SplitHostPort(strings.TrimPrefix(okSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	t.Setenv("SERVER_ADDR", ":"+okPort)

	var out, errBuf bytes.Buffer
	if code := run([]string{"--healthcheck"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for healthy server, got %d (stderr=%q)", code, errBuf.String())
	}

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()

	_, badPort, err := net.SplitHostPort(strings.TrimPrefix(badSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("split bad host port: %v", err)
	}
	t.Setenv("SERVER_ADDR", ":"+badPort)

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--healthcheck"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for 503 healthcheck, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "unexpected status 503") {
		t.Fatalf("expected unexpected status 503 in stderr, got %q", errBuf.String())
	}

	// Unreachable closed port.
	closedLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	_, closedPort, _ := net.SplitHostPort(closedLn.Addr().String())
	_ = closedLn.Close()
	if err := runHealthcheck(":" + closedPort); err == nil {
		t.Fatal("expected error probing closed port")
	}
}

func TestInitLoggerLevelsAndFormats(t *testing.T) {
	if initLogger(config.LogConfig{Level: "info", Format: "json"}) == nil {
		t.Fatal("expected non-nil default logger")
	}

	cases := []struct {
		level     string
		wantLevel slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"warning", slog.LevelWarn},
		{"error", slog.LevelError},
		{"unknown", slog.LevelInfo},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		l := initLoggerTo(config.LogConfig{Level: tc.level, Format: "json"}, &buf)
		if !l.Enabled(t.Context(), tc.wantLevel) {
			t.Fatalf("level %q should enable %v", tc.level, tc.wantLevel)
		}
		if tc.wantLevel > slog.LevelDebug && l.Enabled(t.Context(), tc.wantLevel-1) {
			t.Fatalf("level %q should not enable below %v", tc.level, tc.wantLevel)
		}
	}

	var jsonBuf bytes.Buffer
	jl := initLoggerTo(config.LogConfig{Level: "info", Format: "json"}, &jsonBuf)
	jl.Info("hello json", "k", "v")
	var parsed map[string]any
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("expected valid json log output, got %q: %v", jsonBuf.String(), err)
	}
	if parsed["msg"] != "hello json" {
		t.Fatalf("unexpected json msg: %+v", parsed)
	}

	var textBuf bytes.Buffer
	tl := initLoggerTo(config.LogConfig{Level: "debug", Format: "text"}, &textBuf)
	tl.Debug("hello text", "k", "v")
	if !strings.Contains(textBuf.String(), `msg="hello text"`) {
		t.Fatalf("unexpected text log output: %q", textBuf.String())
	}
}

func TestRunServerLifecycleAndErrorBranches(t *testing.T) {
	cfgPath := writeValidConfigFile(t)
	cfg, err := config.Load(cfgPath, "")
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	cfg.POSIX.Mode = config.POSIXModeRFC2307
	cfg.POSIX.UserPrivateGroup = true
	cfg.POSIX.UIDMin = 10000
	cfg.POSIX.UIDMax = 20000
	cfg.POSIX.GIDMin = 15000
	cfg.POSIX.GIDMax = 25000
	cfg.Metrics.Enabled = true
	cfg.Metrics.Addr = "127.0.0.1:0"

	var logBuf bytes.Buffer
	logger := initLoggerTo(config.LogConfig{Level: "info", Format: "json"}, &logBuf)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() {
		done <- runServer(ctx, cfg, logger)
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("expected graceful exit code 0, got %d (logs=%s)", code, logBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server shutdown")
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "overlapping UID and GID ranges") {
		t.Fatalf("expected UPG overlap warning in logs, got %s", logs)
	}
	if !strings.Contains(logs, "ldapforge shutdown complete") {
		t.Fatalf("expected shutdown log entry, got %s", logs)
	}

	// Unknown driver failure.
	badDriverCfg := *cfg
	badDriverCfg.LDAP.Driver = "nonexistent-driver"
	if code := runServer(t.Context(), &badDriverCfg, logger); code != 1 {
		t.Fatalf("expected exit 1 on unknown driver, got %d", code)
	}

	// Invalid session secret failure.
	badSecretCfg := *cfg
	badSecretCfg.Auth.SessionSecret = "short"
	if code := runServer(t.Context(), &badSecretCfg, logger); code != 1 {
		t.Fatalf("expected exit 1 on short session secret, got %d", code)
	}

	// Invalid HTTP listen address failure.
	badAddrCfg := *cfg
	badAddrCfg.Server.Addr = "127.0.0.1:99999"
	if code := runServer(t.Context(), &badAddrCfg, logger); code != 1 {
		t.Fatalf("expected exit 1 on invalid http addr, got %d", code)
	}

	// Invalid metrics listen address failure.
	badMetricsCfg := *cfg
	badMetricsCfg.Metrics.Enabled = true
	badMetricsCfg.Metrics.Addr = "127.0.0.1:99999"
	if code := runServer(t.Context(), &badMetricsCfg, logger); code != 1 {
		t.Fatalf("expected exit 1 on invalid metrics addr, got %d", code)
	}
}
