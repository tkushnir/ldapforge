package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadFromEnvSuccess(t *testing.T) {
	t.Setenv("LDAP_DRIVER", "samba-ad")
	t.Setenv("LDAP_URLS", "ldaps://dc1.lab.local:636,ldaps://dc2.lab.local:636")
	t.Setenv("LDAP_BASE_DN", "DC=lab,DC=local")
	t.Setenv("LDAP_BIND_DN", "CN=svc-ldapforge,CN=Users,DC=lab,DC=local")
	t.Setenv("LDAP_BIND_PASSWORD", "SuperSecretBindPass!")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("ROLE_ADMIN_GROUPS", "LDAPForge-Admins,Domain Admins")
	t.Setenv("ROLE_HELPDESK_GROUPS", "Helpdesk")

	cfg, err := Load("", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LDAP.Driver != DriverSambaAD {
		t.Fatalf("expected driver %q, got %q", DriverSambaAD, cfg.LDAP.Driver)
	}
	if len(cfg.LDAP.URLs) != 2 {
		t.Fatalf("expected 2 URLs, got %d", len(cfg.LDAP.URLs))
	}
	if cfg.LDAP.FailoverMode != FailoverModePriority {
		t.Fatalf("expected default failover_mode %q, got %q", FailoverModePriority, cfg.LDAP.FailoverMode)
	}
	if cfg.LDAP.UPNDomain != "lab.local" {
		t.Fatalf("expected derived UPN domain lab.local, got %q", cfg.LDAP.UPNDomain)
	}
	if cfg.Metrics.Enabled {
		t.Fatalf("expected metrics disabled by default")
	}
	if cfg.POSIX.Mode != POSIXModeDisabled {
		t.Fatalf("expected samba-ad default posix mode disabled, got %q", cfg.POSIX.Mode)
	}
	if len(cfg.Roles) != 2 {
		t.Fatalf("expected 2 default roles (admin, helpdesk), got %d", len(cfg.Roles))
	}
}

func TestLoadSecretFromFile(t *testing.T) {
	dir := t.TempDir()
	bindFile := filepath.Join(dir, "bind_pw")
	sessFile := filepath.Join(dir, "sess_secret")
	if err := os.WriteFile(bindFile, []byte("file-bind-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sessFile, []byte("abcdef0123456789abcdef0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("LDAP_DRIVER", "openldap")
	t.Setenv("LDAP_URLS", "ldap://openldap:389")
	t.Setenv("LDAP_STARTTLS", "true")
	t.Setenv("LDAP_BASE_DN", "dc=lab,dc=local")
	t.Setenv("LDAP_BIND_DN", "cn=admin,dc=lab,dc=local")
	t.Setenv("LDAP_BIND_PASSWORD_FILE", bindFile)
	t.Setenv("SESSION_SECRET_FILE", sessFile)
	t.Setenv("ROLE_ADMIN_GROUPS", "cn=admins,ou=groups,dc=lab,dc=local")
	t.Setenv("METRICS_ENABLED", "true")

	cfg, err := Load("", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LDAP.BindPassword != "file-bind-pass" {
		t.Fatalf("expected bind password from file, got %q", cfg.LDAP.BindPassword)
	}
	if cfg.POSIX.Mode != POSIXModeRFC2307 {
		t.Fatalf("expected openldap default posix mode rfc2307, got %q", cfg.POSIX.Mode)
	}
	if !cfg.Metrics.Enabled {
		t.Fatalf("expected metrics enabled when METRICS_ENABLED=true")
	}
}

func TestValidateRejectsPlainLDAPWithoutStartTLS(t *testing.T) {
	t.Setenv("LDAP_DRIVER", "samba-ad")
	t.Setenv("LDAP_URLS", "ldap://dc1.lab.local:389")
	t.Setenv("LDAP_BASE_DN", "DC=lab,DC=local")
	t.Setenv("LDAP_BIND_DN", "CN=svc,DC=lab,DC=local")
	t.Setenv("LDAP_BIND_PASSWORD", "pw")
	t.Setenv("SESSION_SECRET", "short")
	t.Setenv("ROLE_ADMIN_GROUPS", "Admins")

	_, err := Load("", "")
	if err == nil {
		t.Fatal("expected validation failure")
	}
	msg := err.Error()
	if !strings.Contains(msg, "ldap.starttls=true") {
		t.Errorf("expected TLS error in message, got: %s", msg)
	}
	if !strings.Contains(msg, "at least 32 characters") {
		t.Errorf("expected session secret length error in message, got: %s", msg)
	}
}

func TestParseRolesYAMLRoundTrip(t *testing.T) {
	raw := []byte(`
roles:
  - name: hr-operator
    display_name: "HR Onboarding"
    match_groups: ["HR-Operators"]
    ui_mode: operator
    capabilities:
      users: [read, create, update, disable, manage_groups]
      groups: [read]
      ous: []
      rbac: []
    scope:
      allowed_ous: ["OU=Employees,DC=lab,DC=local"]
      default_user_ou: "OU=Employees,DC=lab,DC=local"
      allowed_groups: ["All-Staff", "VPN-Users"]
      denied_groups: ["Domain Admins"]
    fields:
      users:
        visible: ["username", "displayName", "mail"]
        editable: ["displayName", "mail"]
        required: ["username", "mail"]
`)
	rc, err := ParseRolesYAML(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out, err := rc.MarshalYAMLBytes()
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	rc2, err := ParseRolesYAML(out)
	if err != nil {
		t.Fatalf("re-parse error: %v", err)
	}
	if len(rc2.Roles) != 1 || rc2.Roles[0].UIMode != UIModeOperator {
		t.Fatalf("unexpected round-trip roles: %+v", rc2.Roles)
	}
}

func TestFailoverModeAndNISDomainConfig(t *testing.T) {
	t.Setenv("LDAP_DRIVER", "samba-ad")
	t.Setenv("LDAP_URLS", "ldaps://dc1.lab.local:636,ldaps://dc2.lab.local:636")
	t.Setenv("LDAP_FAILOVER_MODE", "round_robin")
	t.Setenv("LDAP_BASE_DN", "DC=lab,DC=local")
	t.Setenv("LDAP_BIND_DN", "CN=svc,CN=Users,DC=lab,DC=local")
	t.Setenv("LDAP_BIND_PASSWORD", "SuperSecretBindPass!")
	t.Setenv("POSIX_MODE", "rfc2307")
	t.Setenv("POSIX_NIS_DOMAIN", "  lab  ")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("ROLE_ADMIN_GROUPS", "Admins")

	cfg, err := Load("", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LDAP.FailoverMode != FailoverModeRoundRobin {
		t.Fatalf("expected failover_mode %q, got %q", FailoverModeRoundRobin, cfg.LDAP.FailoverMode)
	}
	if cfg.POSIX.NISDomain != "lab" {
		t.Fatalf("expected trimmed nis_domain %q, got %q", "lab", cfg.POSIX.NISDomain)
	}

	t.Setenv("LDAP_FAILOVER_MODE", "invalid_mode")
	_, err = Load("", "")
	if err == nil || !strings.Contains(err.Error(), "ldap.failover_mode") {
		t.Fatalf("expected failover_mode validation error, got: %v", err)
	}
}

func TestPOSIXUserPrivateGroupAndRangesOverlap(t *testing.T) {
	t.Setenv("LDAP_DRIVER", "samba-ad")
	t.Setenv("LDAP_URLS", "ldaps://dc1.lab.local:636")
	t.Setenv("LDAP_BASE_DN", "DC=lab,DC=local")
	t.Setenv("LDAP_BIND_DN", "CN=svc,CN=Users,DC=lab,DC=local")
	t.Setenv("LDAP_BIND_PASSWORD", "SuperSecretBindPass!")
	t.Setenv("POSIX_MODE", "rfc2307")
	t.Setenv("POSIX_USER_PRIVATE_GROUP", "true")
	t.Setenv("POSIX_UID_MIN", "20000")
	t.Setenv("POSIX_UID_MAX", "49999")
	t.Setenv("POSIX_GID_MIN", "10000")
	t.Setenv("POSIX_GID_MAX", "19999")
	t.Setenv("POSIX_DEFAULT_GID", "10000")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("ROLE_ADMIN_GROUPS", "Admins")

	cfg, err := Load("", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.POSIX.UserPrivateGroup {
		t.Fatal("expected posix.user_private_group=true")
	}
	if cfg.POSIX.DefaultGID != 10000 {
		t.Fatalf("expected posix.default_gid=10000, got %d", cfg.POSIX.DefaultGID)
	}
	if cfg.POSIX.RangesOverlap() {
		t.Fatal("expected disjoint UID [20000..49999] and GID [10000..19999] ranges not to overlap")
	}
	if !(POSIXConfig{UIDMin: 10000, UIDMax: 60000, GIDMin: 10000, GIDMax: 60000}).RangesOverlap() {
		t.Fatal("expected identical UID/GID ranges to report overlap")
	}
	if !(POSIXConfig{UIDMin: 10000, UIDMax: 20000, GIDMin: 20000, GIDMax: 30000}).RangesOverlap() {
		t.Fatal("expected touching UID/GID boundary 20000 to report overlap")
	}
}
