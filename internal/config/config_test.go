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
	if cfg.LDAP.DefaultCN != DefaultCNDisplayName {
		t.Fatalf("expected default default_cn %q, got %q", DefaultCNDisplayName, cfg.LDAP.DefaultCN)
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

func TestLoadFromYAMLAndRolesFileAndInlineRolesYAML(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	rolesPath := filepath.Join(dir, "roles.yaml")

	cfgYAML := `
server:
  addr: ":8081"
  external_url: "https://ldapforge.lab.local/"
  trusted_proxies: ["10.0.0.0/8", "192.168.1.10"]
ldap:
  driver: samba-ad
  urls: ["ldaps://dc1.lab.local:636"]
  base_dn: "DC=lab,DC=local"
  bind_dn: "CN=svc,CN=Users,DC=lab,DC=local"
  bind_password: "YamlPassword123!"
  page_size: 250
posix:
  mode: rfc2307
  uid_min: 20000
  uid_max: 29999
  gid_min: 10000
  gid_max: 19999
guardrails:
  password_min_length: 12
auth:
  session_secret: "0123456789abcdef0123456789abcdef"
  session_ttl: 2h
  ldap_enabled: true
  oidc_enabled: true
  oidc:
    issuer_url: "https://sso.lab.local"
    client_id: "ldapforge"
`
	rolesYAML := `
roles:
  - name: custom-admin
    display_name: "Custom Admin"
    match_groups: ["Admins"]
    ui_mode: tree
    capabilities:
      users: [read, create]
      groups: [read]
      ous: [read]
      rbac: [read]
    scope:
      allowed_ous: ["*"]
      allowed_groups: ["*"]
    fields:
      users:
        visible: ["*"]
        editable: ["*"]
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rolesPath, []byte(rolesYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath, rolesPath)
	if err != nil {
		t.Fatalf("Load(cfgPath, rolesPath) failed: %v", err)
	}
	if cfg.Server.Addr != ":8081" || len(cfg.Server.ParsedTrustedProxies) != 2 {
		t.Fatalf("unexpected server config: addr=%q proxies=%v", cfg.Server.Addr, cfg.Server.ParsedTrustedProxies)
	}
	if cfg.Auth.OIDC.RedirectURL != "https://ldapforge.lab.local/api/v1/auth/oidc/callback" {
		t.Fatalf("expected derived OIDC redirect URL, got %q", cfg.Auth.OIDC.RedirectURL)
	}
	if len(cfg.Roles) != 1 || cfg.Roles[0].Name != "custom-admin" {
		t.Fatalf("expected roles loaded from file, got %+v", cfg.Roles)
	}

	// Test ROLES_YAML env fallback when rolesFile is omitted.
	t.Setenv("ROLES_YAML", rolesYAML)
	cfg2, err := Load(cfgPath, "")
	if err != nil || len(cfg2.Roles) != 1 {
		t.Fatalf("expected ROLES_YAML to load cleanly, err=%v roles=%+v", err, cfg2)
	}

	// Unknown field in config.yaml must be rejected (KnownFields).
	badCfgPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badCfgPath, []byte("unknown_top_level: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badCfgPath, rolesPath); err == nil {
		t.Fatal("expected unknown YAML field to fail Load")
	}
}

func TestConfigValidateAggregatesErrors(t *testing.T) {
	cfg := defaults()
	cfg.LDAP.Driver = "unknown"
	cfg.LDAP.URLs = []string{"://bad-url", "ftp://dc1.lab.local"}
	cfg.LDAP.CACertPEM = "not-a-valid-pem"
	cfg.LDAP.PageSize = 0
	cfg.POSIX.Mode = "bogus"
	cfg.Auth.SessionSecret = "short"
	cfg.Auth.SessionTTL = 0
	cfg.Auth.LDAPEnabled = false
	cfg.Auth.OIDCEnabled = false
	cfg.Server.TrustedProxies = []string{"not-an-ip", "10.0.0.0/99"}
	cfg.Guardrails.PasswordMinLength = 4
	cfg.Avatar.MaxSizePx = 16
	cfg.Avatar.MaxBytes = 1024

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation failure")
	}
	msg := err.Error()
	for _, want := range []string{
		"ldap.driver",
		"invalid URL",
		"unsupported scheme",
		"valid PEM",
		"ldap.base_dn",
		"ldap.bind_dn",
		"ldap.bind_password",
		"ldap.page_size",
		"posix.mode",
		"avatar.max_size_px",
		"avatar.max_bytes",
		"session_secret",
		"session_ttl",
		"at least one authentication method",
		"invalid IP",
		"invalid CIDR",
		"password_min_length",
		"at least one role",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("expected %q in validation error:\n%s", want, msg)
		}
	}

	// Verify OIDC required fields and POSIX range bounds.
	cfg2 := defaults()
	cfg2.LDAP.URLs = []string{"ldaps://dc1.lab.local:636"}
	cfg2.LDAP.BaseDN = "DC=lab,DC=local"
	cfg2.LDAP.BindDN = "CN=svc,DC=lab,DC=local"
	cfg2.LDAP.BindPassword = "pw"
	cfg2.POSIX.Mode = POSIXModeRFC2307
	cfg2.POSIX.UIDMin = 50000
	cfg2.POSIX.UIDMax = 10000
	cfg2.POSIX.GIDMin = 0
	cfg2.POSIX.GIDMax = 10000
	cfg2.Auth.SessionSecret = "0123456789abcdef0123456789abcdef"
	cfg2.Auth.OIDCEnabled = true
	cfg2.Roles = DefaultRoles([]string{"Admins"}, nil, []string{"Auditors"}, "OU=U,DC=lab,DC=local", "OU=G,DC=lab,DC=local")

	err2 := cfg2.Validate()
	if err2 == nil {
		t.Fatal("expected OIDC and POSIX range validation failure")
	}
	for _, want := range []string{"posix uid range invalid", "posix gid range invalid", "issuer_url", "client_id", "redirect_url"} {
		if !strings.Contains(err2.Error(), want) {
			t.Errorf("expected %q in error:\n%s", want, err2.Error())
		}
	}
}

func TestConfigEnvParseErrors(t *testing.T) {
	t.Run("invalid bool", func(t *testing.T) {
		t.Setenv("LDAP_STARTTLS", "notabool")
		if _, err := Load("", ""); err == nil || !strings.Contains(err.Error(), "LDAP_STARTTLS") {
			t.Fatalf("expected LDAP_STARTTLS error, got %v", err)
		}
	})
	t.Run("invalid int64", func(t *testing.T) {
		t.Setenv("POSIX_UID_MIN", "abc")
		if _, err := Load("", ""); err == nil || !strings.Contains(err.Error(), "POSIX_UID_MIN") {
			t.Fatalf("expected POSIX_UID_MIN error, got %v", err)
		}
	})
	t.Run("invalid duration", func(t *testing.T) {
		t.Setenv("SESSION_TTL", "never")
		if _, err := Load("", ""); err == nil || !strings.Contains(err.Error(), "SESSION_TTL") {
			t.Fatalf("expected SESSION_TTL error, got %v", err)
		}
	})
	t.Run("missing secret file", func(t *testing.T) {
		t.Setenv("LDAP_BIND_PASSWORD_FILE", filepath.Join(t.TempDir(), "does-not-exist"))
		if _, err := Load("", ""); err == nil || !strings.Contains(err.Error(), "LDAP_BIND_PASSWORD_FILE") {
			t.Fatalf("expected LDAP_BIND_PASSWORD_FILE error, got %v", err)
		}
	})
}

func TestRolesValidateErrorCases(t *testing.T) {
	if err := (&RolesConfig{}).Validate(); err == nil {
		t.Fatal("expected empty RolesConfig to fail validation")
	}

	rc := &RolesConfig{
		Roles: []RoleDefinition{
			{Name: "   "},
			{
				Name:        "dup",
				MatchGroups: []string{},
				UIMode:      "invalid",
				Capabilities: ResourceCapabilities{
					Users:  []string{"bad_user_cap"},
					Groups: []string{"bad_group_cap"},
					OUs:    []string{"bad_ou_cap"},
					RBAC:   []string{"bad_rbac_cap"},
				},
			},
			{
				Name:        "DUP",
				MatchGroups: []string{"G"},
				UIMode:      UIModeTree,
				Scope:       RoleScope{AllowedOUs: []string{"*"}},
				Fields:      RoleFields{Users: FieldPolicy{Visible: []string{"*"}}},
			},
		},
	}
	err := rc.Validate()
	if err == nil {
		t.Fatal("expected RolesConfig validation failure")
	}
	msg := err.Error()
	for _, want := range []string{
		"name is required",
		"duplicate role name",
		"match_groups must not be empty",
		"ui_mode must be",
		"unknown users capability",
		"unknown groups capability",
		"unknown ous capability",
		"unknown rbac capability",
		"scope.allowed_ous must not be empty",
		"fields.users.visible must not be empty",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("expected %q in roles validation error:\n%s", want, msg)
		}
	}

	if _, err := ParseRolesYAML([]byte("roles:\n  - unknown_field: 1\n")); err == nil {
		t.Fatal("expected unknown field in ParseRolesYAML to fail")
	}
}

func TestLocalizedStringAndUIOtherMailboxLabelConfig(t *testing.T) {
	dir := t.TempDir()
	rolesPath := filepath.Join(dir, "roles.yaml")
	rolesYAML := `
roles:
  - name: admin
    display_name: "Admin"
    match_groups: ["Admins"]
    ui_mode: tree
    capabilities:
      users: [read]
      groups: [read]
      ous: [read]
      rbac: [read]
    scope:
      allowed_ous: ["*"]
      allowed_groups: ["*"]
    fields:
      users:
        visible: ["*"]
        editable: ["*"]
`
	if err := os.WriteFile(rolesPath, []byte(rolesYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	baseYAML := `
ldap:
  driver: samba-ad
  urls: ["ldaps://dc1.lab.local:636"]
  base_dn: "DC=lab,DC=local"
  bind_dn: "CN=svc,CN=Users,DC=lab,DC=local"
  bind_password: "YamlPassword123!"
auth:
  session_secret: "0123456789abcdef0123456789abcdef"
`

	t.Run("plain string in YAML", func(t *testing.T) {
		p := filepath.Join(dir, "plain.yaml")
		body := baseYAML + "ui:\n  fields:\n    other_mailbox:\n      label: \"  Personal Email  \"\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		got := cfg.UI.Fields.OtherMailbox.Label.ToMap()
		if len(got) != 1 || got["default"] != "Personal Email" {
			t.Fatalf("unexpected plain label map: %+v", got)
		}
	})

	t.Run("localized map in YAML with default and underscore locale", func(t *testing.T) {
		p := filepath.Join(dir, "map.yaml")
		body := baseYAML + `
ui:
  fields:
    other_mailbox:
      label:
        default: "Secondary Email"
        EN: "Personal Email"
        ru_RU: "Личный e-mail"
        de: "   "
`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		got := cfg.UI.Fields.OtherMailbox.Label.ToMap()
		if got["default"] != "Secondary Email" || got["en"] != "Personal Email" || got["ru-ru"] != "Личный e-mail" {
			t.Fatalf("unexpected localized label map: %+v", got)
		}
		if _, exists := got["de"]; exists {
			t.Fatalf("expected blank locale entry omitted, got %+v", got)
		}
	})

	t.Run("null or omitted label yields nil map", func(t *testing.T) {
		p := filepath.Join(dir, "null.yaml")
		body := baseYAML + "ui:\n  fields:\n    other_mailbox:\n      label: null\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if got := cfg.UI.Fields.OtherMailbox.Label.ToMap(); got != nil {
			t.Fatalf("expected nil map for null label, got %+v", got)
		}
	})

	t.Run("invalid YAML sequence rejected", func(t *testing.T) {
		p := filepath.Join(dir, "seq.yaml")
		body := baseYAML + "ui:\n  fields:\n    other_mailbox:\n      label:\n        - one\n        - two\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p, rolesPath); err == nil {
			t.Fatal("expected YAML sequence label to fail Load")
		}
	})

	t.Run("invalid locale key or control chars rejected", func(t *testing.T) {
		p := filepath.Join(dir, "badkey.yaml")
		body := baseYAML + "ui:\n  fields:\n    other_mailbox:\n      label:\n        \"1bad\": \"Oops\"\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p, rolesPath); err == nil || !strings.Contains(err.Error(), "invalid locale key") {
			t.Fatalf("expected invalid locale key error, got %v", err)
		}

		ls := LocalizedString{Default: "bad\nline"}
		if err := ls.Validate(); err == nil || !strings.Contains(err.Error(), "control characters") {
			t.Fatalf("expected control char error, got %v", err)
		}
		lsLong := LocalizedString{Default: strings.Repeat("a", 129)}
		if err := lsLong.Validate(); err == nil || !strings.Contains(err.Error(), "128 characters") {
			t.Fatalf("expected max length error, got %v", err)
		}
	})

	t.Run("UI_OTHER_MAILBOX_LABEL env overrides plain string and JSON map", func(t *testing.T) {
		p := filepath.Join(dir, "base.yaml")
		if err := os.WriteFile(p, []byte(baseYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		t.Setenv("UI_OTHER_MAILBOX_LABEL", "Backup Mail")
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load with plain env failed: %v", err)
		}
		if got := cfg.UI.Fields.OtherMailbox.Label.ToMap(); got["default"] != "Backup Mail" || len(got) != 1 {
			t.Fatalf("unexpected plain env label: %+v", got)
		}

		t.Setenv("UI_OTHER_MAILBOX_LABEL", `{"en":"Personal Email","ru":"Личный e-mail"}`)
		cfg, err = Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load with JSON env failed: %v", err)
		}
		got := cfg.UI.Fields.OtherMailbox.Label.ToMap()
		if got["en"] != "Personal Email" || got["ru"] != "Личный e-mail" {
			t.Fatalf("unexpected JSON env label: %+v", got)
		}

		t.Setenv("UI_OTHER_MAILBOX_LABEL", `{bad json}`)
		if _, err := Load(p, rolesPath); err == nil || !strings.Contains(err.Error(), "UI_OTHER_MAILBOX_LABEL") {
			t.Fatalf("expected invalid JSON env error, got %v", err)
		}
	})
}

func TestDefaultCNConfig(t *testing.T) {
	dir := t.TempDir()
	rolesPath := filepath.Join(dir, "roles.yaml")
	rolesYAML := `
roles:
  - name: admin
    display_name: "Admin"
    match_groups: ["Admins"]
    ui_mode: tree
    capabilities:
      users: [read]
      groups: [read]
      ous: [read]
      rbac: [read]
    scope:
      allowed_ous: ["*"]
      allowed_groups: ["*"]
    fields:
      users:
        visible: ["*"]
        editable: ["*"]
`
	if err := os.WriteFile(rolesPath, []byte(rolesYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	baseYAML := `
ldap:
  driver: samba-ad
  urls: ["ldaps://dc1.lab.local:636"]
  base_dn: "DC=lab,DC=local"
  bind_dn: "CN=svc,CN=Users,DC=lab,DC=local"
  bind_password: "YamlPassword123!"
`
	authYAML := `
auth:
  session_secret: "0123456789abcdef0123456789abcdef"
`

	t.Run("YAML username mode", func(t *testing.T) {
		p := filepath.Join(dir, "cn_user.yaml")
		body := baseYAML + "  default_cn: \"  USERNAME  \"\n" + authYAML
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if cfg.LDAP.DefaultCN != DefaultCNUsername {
			t.Fatalf("expected default_cn %q, got %q", DefaultCNUsername, cfg.LDAP.DefaultCN)
		}
	})

	t.Run("YAML display_name mode and env override", func(t *testing.T) {
		p := filepath.Join(dir, "cn_display.yaml")
		body := baseYAML + "  default_cn: display_name\n" + authYAML
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if cfg.LDAP.DefaultCN != DefaultCNDisplayName {
			t.Fatalf("expected default_cn %q, got %q", DefaultCNDisplayName, cfg.LDAP.DefaultCN)
		}

		t.Setenv("LDAP_DEFAULT_CN", "username")
		cfg, err = Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load with LDAP_DEFAULT_CN env failed: %v", err)
		}
		if cfg.LDAP.DefaultCN != DefaultCNUsername {
			t.Fatalf("expected env override default_cn %q, got %q", DefaultCNUsername, cfg.LDAP.DefaultCN)
		}
	})

	t.Run("invalid default_cn rejected", func(t *testing.T) {
		p := filepath.Join(dir, "cn_bad.yaml")
		body := baseYAML + "  default_cn: email\n" + authYAML
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p, rolesPath); err == nil || !strings.Contains(err.Error(), "ldap.default_cn") {
			t.Fatalf("expected ldap.default_cn validation error, got %v", err)
		}
	})
}
