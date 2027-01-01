package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	DriverSambaAD  = "samba-ad"
	DriverOpenLDAP = "openldap"

	FailoverModePriority   = "priority"
	FailoverModeRoundRobin = "round_robin"

	DefaultCNDisplayName = "display_name"
	DefaultCNUsername    = "username"

	POSIXModeDisabled = "disabled"
	POSIXModeRFC2307  = "rfc2307"
)

// Config holds the full validated runtime configuration for LDAPForge.
type Config struct {
	Server     ServerConfig     `yaml:"server"`
	Metrics    MetricsConfig    `yaml:"metrics"`
	Log        LogConfig        `yaml:"log"`
	LDAP       LDAPConfig       `yaml:"ldap"`
	POSIX      POSIXConfig      `yaml:"posix"`
	Avatar     AvatarConfig     `yaml:"avatar"`
	UI         UIConfig         `yaml:"ui"`
	Guardrails GuardrailsConfig `yaml:"guardrails"`
	Auth       AuthConfig       `yaml:"auth"`
	RolesFile  string           `yaml:"roles_file"`
	Roles      []RoleDefinition `yaml:"roles"`
}

type ServerConfig struct {
	Addr           string        `yaml:"addr"`
	ExternalURL    string        `yaml:"external_url"`
	TrustedProxies []string      `yaml:"trusted_proxies"`
	ReadTimeout    time.Duration `yaml:"read_timeout"`
	WriteTimeout   time.Duration `yaml:"write_timeout"`
	IdleTimeout    time.Duration `yaml:"idle_timeout"`

	ParsedTrustedProxies []netip.Prefix `yaml:"-"`
}

type MetricsConfig struct {
	Enabled bool   `yaml:"enabled"`
	Addr    string `yaml:"addr"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

type LDAPConfig struct {
	Driver             string        `yaml:"driver"`
	URLs               []string      `yaml:"urls"`
	FailoverMode       string        `yaml:"failover_mode"`
	StartTLS           bool          `yaml:"starttls"`
	AllowInsecure      bool          `yaml:"allow_insecure"`
	InsecureSkipVerify bool          `yaml:"insecure_skip_verify"`
	CACertFile         string        `yaml:"ca_cert_file"`
	CACertPEM          string        `yaml:"ca_cert_pem"`
	BaseDN             string        `yaml:"base_dn"`
	BindDN             string        `yaml:"bind_dn"`
	BindPassword       string        `yaml:"bind_password"`
	Timeout            time.Duration `yaml:"timeout"`
	PageSize           uint32        `yaml:"page_size"`
	UserBaseDN         string        `yaml:"user_base_dn"`
	GroupBaseDN        string        `yaml:"group_base_dn"`
	DefaultCN          string        `yaml:"default_cn"`
	UserSearchFilter   string        `yaml:"user_search_filter"`
	UPNDomain          string        `yaml:"upn_domain"`
	OpenLDAPGroupClass string        `yaml:"openldap_group_class"`

	LoadedCAPEM []byte `yaml:"-"`
}

type POSIXConfig struct {
	Mode             string `yaml:"mode"`
	AutoAllocate     bool   `yaml:"auto_allocate"`
	UserPrivateGroup bool   `yaml:"user_private_group"`
	UIDMin           int64  `yaml:"uid_min"`
	UIDMax           int64  `yaml:"uid_max"`
	GIDMin           int64  `yaml:"gid_min"`
	GIDMax           int64  `yaml:"gid_max"`
	DefaultShell     string `yaml:"default_shell"`
	HomeDirTemplate  string `yaml:"home_dir_template"`
	DefaultGID       int64  `yaml:"default_gid"`
	NISDomain        string `yaml:"nis_domain"`
}

// RangesOverlap reports whether the configured POSIX UID and GID allocation ranges overlap.
func (p POSIXConfig) RangesOverlap() bool {
	return p.UIDMin <= p.GIDMax && p.GIDMin <= p.UIDMax
}

type GuardrailsConfig struct {
	ProtectedObjects  []string `yaml:"protected_objects"`
	ArchiveOU         string   `yaml:"archive_ou"`
	PasswordMinLength int      `yaml:"password_min_length"`
}

// AvatarConfig controls user avatar target/maximum dimensions and stored byte size limit.
type AvatarConfig struct {
	MaxSizePx int `yaml:"max_size_px"`
	MaxBytes  int `yaml:"max_bytes"`
}

// UIConfig holds presentation customization for the web UI.
type UIConfig struct {
	Fields     UIFieldsConfig   `yaml:"fields"`
	UserCreate UserCreateConfig `yaml:"user_create"`
}

// UIFieldsConfig holds per-attribute UI presentation overrides.
type UIFieldsConfig struct {
	OtherMailbox FieldDisplayConfig `yaml:"other_mailbox"`
}

// FieldDisplayConfig configures display metadata for a user attribute in the UI.
type FieldDisplayConfig struct {
	Label LocalizedString `yaml:"label"`
}

// LocalizedString supports either a single string (used as the default across
// all UI locales) or a map of language codes to localized strings
// (e.g. {"en": "Personal Email", "ru": "Личный e-mail"}).
type LocalizedString struct {
	Default string
	Locales map[string]string
}

type AuthConfig struct {
	SessionSecret string          `yaml:"session_secret"`
	SessionTTL    time.Duration   `yaml:"session_ttl"`
	CookieSecure  bool            `yaml:"cookie_secure"`
	CookieName    string          `yaml:"cookie_name"`
	LDAPEnabled   bool            `yaml:"ldap_enabled"`
	OIDCEnabled   bool            `yaml:"oidc_enabled"`
	OIDC          OIDCConfig      `yaml:"oidc"`
	RateLimit     RateLimitConfig `yaml:"rate_limit"`
}

type OIDCConfig struct {
	IssuerURL     string   `yaml:"issuer_url"`
	ClientID      string   `yaml:"client_id"`
	ClientSecret  string   `yaml:"client_secret"`
	RedirectURL   string   `yaml:"redirect_url"`
	Scopes        []string `yaml:"scopes"`
	GroupsClaim   string   `yaml:"groups_claim"`
	UsernameClaim string   `yaml:"username_claim"`
	DisplayName   string   `yaml:"display_name"`
	CACertFile    string   `yaml:"ca_cert_file"`
}

type RateLimitConfig struct {
	RequestsPerMinute float64 `yaml:"requests_per_minute"`
	Burst             int     `yaml:"burst"`
}

// UnmarshalYAML decodes either a plain YAML scalar string or a locale mapping.
func (l *LocalizedString) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Tag == "!!null" {
			*l = LocalizedString{}
			return nil
		}
		var s string
		if err := value.Decode(&s); err != nil {
			return fmt.Errorf("decode localized label string: %w", err)
		}
		*l = LocalizedString{Default: strings.TrimSpace(s)}
		return nil
	case yaml.MappingNode:
		var raw map[string]string
		if err := value.Decode(&raw); err != nil {
			return fmt.Errorf("decode localized label map: %w", err)
		}
		return l.setFromMap(raw)
	default:
		return errors.New("localized label must be a string or a language map (e.g. {en: ..., ru: ...})")
	}
}

// SetFromEnv parses an environment override as either a plain string or a JSON object map.
func (l *LocalizedString) SetFromEnv(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		*l = LocalizedString{}
		return nil
	}
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var m map[string]string
		if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
			return fmt.Errorf("parse JSON locale map: %w", err)
		}
		return l.setFromMap(m)
	}
	*l = LocalizedString{Default: trimmed}
	return nil
}

// ToMap returns a JSON-ready locale map (with key "default" when a fallback string is set),
// or nil when no custom label is configured.
func (l *LocalizedString) ToMap() map[string]string {
	if l == nil {
		return nil
	}
	n := len(l.Locales)
	if l.Default != "" {
		n++
	}
	if n == 0 {
		return nil
	}
	out := make(map[string]string, n)
	maps.Copy(out, l.Locales)
	if l.Default != "" {
		out["default"] = l.Default
	}
	return out
}

// Validate checks locale keys and label text for invalid characters or excessive length.
func (l *LocalizedString) Validate() error {
	if l == nil {
		return nil
	}
	if err := validateLabelText(l.Default); err != nil {
		return err
	}
	for k, v := range l.Locales {
		if !isValidLocaleKey(k) {
			return fmt.Errorf("invalid locale key %q", k)
		}
		if err := validateLabelText(v); err != nil {
			return fmt.Errorf("locale %q: %w", k, err)
		}
	}
	return nil
}

func (l *LocalizedString) setFromMap(raw map[string]string) error {
	*l = LocalizedString{}
	for k, v := range raw {
		key := normalizeLocaleKey(k)
		if key == "" {
			return errors.New("localized label map contains an empty language key")
		}
		val := strings.TrimSpace(v)
		if val == "" {
			continue
		}
		if key == "default" {
			l.Default = val
			continue
		}
		if l.Locales == nil {
			l.Locales = make(map[string]string, len(raw))
		}
		l.Locales[key] = val
	}
	return nil
}

func normalizeLocaleKey(k string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "_", "-")
}

func isValidLocaleKey(k string) bool {
	if len(k) < 2 || len(k) > 16 {
		return false
	}
	for i := range len(k) {
		ch := k[i]
		isLetter := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit && ch != '-' {
			return false
		}
		if ch == '-' && (i == len(k)-1 || k[i-1] == '-') {
			return false
		}
	}
	return true
}

func validateLabelText(val string) error {
	if val == "" {
		return nil
	}
	if utf8.RuneCountInString(val) > 128 {
		return errors.New("label must be at most 128 characters")
	}
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return errors.New("label must not contain control characters")
		}
	}
	return nil
}

// Load reads configuration from optional configFile, optional rolesFile, and environment variables.
// Precedence: ENV / *_FILE > config.yaml > built-in defaults.
func Load(configFile, rolesFile string) (*Config, error) {
	cfg := defaults()

	if configFile == "" {
		configFile = os.Getenv("CONFIG_FILE")
	}
	if configFile != "" {
		raw, err := os.ReadFile(configFile)
		if err != nil {
			return nil, fmt.Errorf("read config file %q: %w", configFile, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(cfg); err != nil {
			return nil, fmt.Errorf("parse config file %q: %w", configFile, err)
		}
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	// Apply driver-specific defaults after driver is known.
	if cfg.POSIX.Mode == "" {
		if cfg.LDAP.Driver == DriverOpenLDAP {
			cfg.POSIX.Mode = POSIXModeRFC2307
		} else {
			cfg.POSIX.Mode = POSIXModeDisabled
		}
	}
	if cfg.LDAP.Driver == DriverSambaAD && cfg.LDAP.UPNDomain == "" && cfg.LDAP.BaseDN != "" {
		cfg.LDAP.UPNDomain = DeriveDomainFromBaseDN(cfg.LDAP.BaseDN)
	}
	if cfg.LDAP.UserBaseDN == "" && cfg.LDAP.BaseDN != "" {
		if cfg.LDAP.Driver == DriverSambaAD {
			cfg.LDAP.UserBaseDN = "CN=Users," + cfg.LDAP.BaseDN
		} else {
			cfg.LDAP.UserBaseDN = "ou=users," + cfg.LDAP.BaseDN
		}
	}
	if cfg.LDAP.GroupBaseDN == "" && cfg.LDAP.BaseDN != "" {
		if cfg.LDAP.Driver == DriverSambaAD {
			cfg.LDAP.GroupBaseDN = "CN=Users," + cfg.LDAP.BaseDN
		} else {
			cfg.LDAP.GroupBaseDN = "ou=groups," + cfg.LDAP.BaseDN
		}
	}

	// Load roles: CLI --roles > ROLES_FILE > ROLES_YAML > config.yaml roles_file / inline roles > env ROLE_*_GROUPS.
	if rolesFile == "" {
		rolesFile = os.Getenv("ROLES_FILE")
	}
	if rolesFile == "" {
		rolesFile = cfg.RolesFile
	}
	if rolesFile != "" {
		raw, err := os.ReadFile(rolesFile)
		if err != nil {
			return nil, fmt.Errorf("read roles file %q: %w", rolesFile, err)
		}
		rc, err := ParseRolesYAML(raw)
		if err != nil {
			return nil, fmt.Errorf("roles file %q: %w", rolesFile, err)
		}
		cfg.Roles = rc.Roles
	} else if inlineYAML := os.Getenv("ROLES_YAML"); strings.TrimSpace(inlineYAML) != "" {
		rc, err := ParseRolesYAML([]byte(inlineYAML))
		if err != nil {
			return nil, fmt.Errorf("ROLES_YAML: %w", err)
		}
		cfg.Roles = rc.Roles
	} else if len(cfg.Roles) == 0 {
		adminGroups := splitCSV(os.Getenv("ROLE_ADMIN_GROUPS"))
		helpdeskGroups := splitCSV(os.Getenv("ROLE_HELPDESK_GROUPS"))
		readonlyGroups := splitCSV(os.Getenv("ROLE_READONLY_GROUPS"))
		cfg.Roles = DefaultRoles(adminGroups, helpdeskGroups, readonlyGroups, cfg.LDAP.UserBaseDN, cfg.LDAP.GroupBaseDN)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

func defaults() *Config {
	return &Config{
		Server: ServerConfig{
			Addr:         ":8080",
			ReadTimeout:  15 * time.Second,
			WriteTimeout: 30 * time.Second,
			IdleTimeout:  60 * time.Second,
		},
		Metrics: MetricsConfig{
			Enabled: false,
			Addr:    ":9090",
		},
		Log: LogConfig{
			Level:  "info",
			Format: "json",
		},
		LDAP: LDAPConfig{
			Driver:             DriverSambaAD,
			FailoverMode:       FailoverModePriority,
			DefaultCN:          DefaultCNDisplayName,
			Timeout:            10 * time.Second,
			PageSize:           500,
			OpenLDAPGroupClass: "groupOfNames",
		},
		POSIX: POSIXConfig{
			AutoAllocate:    true,
			UIDMin:          10000,
			UIDMax:          60000,
			GIDMin:          10000,
			GIDMax:          60000,
			DefaultShell:    "/bin/bash",
			HomeDirTemplate: "/home/{{.Username}}",
		},
		Avatar: AvatarConfig{
			MaxSizePx: 290,
			MaxBytes:  102400, // 100 KiB — Samba AD / Active Directory thumbnailPhoto limit
		},
		Guardrails: GuardrailsConfig{
			PasswordMinLength: 14,
		},
		Auth: AuthConfig{
			SessionTTL:   8 * time.Hour,
			CookieSecure: true,
			CookieName:   "ldapforge_session",
			LDAPEnabled:  true,
			OIDCEnabled:  false,
			OIDC: OIDCConfig{
				Scopes:        []string{"openid", "profile", "email", "groups"},
				GroupsClaim:   "groups",
				UsernameClaim: "preferred_username",
				DisplayName:   "SSO (OIDC)",
			},
			RateLimit: RateLimitConfig{
				RequestsPerMinute: 10,
				Burst:             5,
			},
		},
	}
}

func applyEnvOverrides(cfg *Config) error {
	var err error
	setStr(&cfg.Server.Addr, "SERVER_ADDR")
	setStr(&cfg.Server.ExternalURL, "SERVER_EXTERNAL_URL")
	setCSV(&cfg.Server.TrustedProxies, "TRUSTED_PROXIES")
	if err = setDur(&cfg.Server.ReadTimeout, "SERVER_READ_TIMEOUT"); err != nil {
		return err
	}
	if err = setDur(&cfg.Server.WriteTimeout, "SERVER_WRITE_TIMEOUT"); err != nil {
		return err
	}

	if err = setBool(&cfg.Metrics.Enabled, "METRICS_ENABLED"); err != nil {
		return err
	}
	setStr(&cfg.Metrics.Addr, "METRICS_ADDR")

	setStr(&cfg.Log.Level, "LOG_LEVEL")
	setStr(&cfg.Log.Format, "LOG_FORMAT")

	setStr(&cfg.LDAP.Driver, "LDAP_DRIVER")
	setCSV(&cfg.LDAP.URLs, "LDAP_URLS")
	setStr(&cfg.LDAP.FailoverMode, "LDAP_FAILOVER_MODE")
	if err = setBool(&cfg.LDAP.StartTLS, "LDAP_STARTTLS"); err != nil {
		return err
	}
	if err = setBool(&cfg.LDAP.AllowInsecure, "LDAP_ALLOW_INSECURE"); err != nil {
		return err
	}
	if err = setBool(&cfg.LDAP.InsecureSkipVerify, "LDAP_TLS_INSECURE_SKIP_VERIFY"); err != nil {
		return err
	}
	setStr(&cfg.LDAP.CACertFile, "LDAP_CA_CERT_FILE")
	setStr(&cfg.LDAP.CACertPEM, "LDAP_CA_CERT_PEM")
	setStr(&cfg.LDAP.BaseDN, "LDAP_BASE_DN")
	setStr(&cfg.LDAP.BindDN, "LDAP_BIND_DN")
	if err = setSecret(&cfg.LDAP.BindPassword, "LDAP_BIND_PASSWORD", "LDAP_BIND_PASSWORD_FILE"); err != nil {
		return err
	}
	if err = setDur(&cfg.LDAP.Timeout, "LDAP_TIMEOUT"); err != nil {
		return err
	}
	if v, ok := os.LookupEnv("LDAP_PAGE_SIZE"); ok && v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fmt.Errorf("invalid LDAP_PAGE_SIZE: %w", err)
		}
		cfg.LDAP.PageSize = uint32(n)
	}
	setStr(&cfg.LDAP.UserBaseDN, "LDAP_USER_BASE_DN")
	setStr(&cfg.LDAP.GroupBaseDN, "LDAP_GROUP_BASE_DN")
	setStr(&cfg.LDAP.DefaultCN, "LDAP_DEFAULT_CN")
	setStr(&cfg.LDAP.UserSearchFilter, "LDAP_USER_SEARCH_FILTER")
	setStr(&cfg.LDAP.UPNDomain, "LDAP_UPN_DOMAIN")
	setStr(&cfg.LDAP.OpenLDAPGroupClass, "OPENLDAP_GROUP_CLASS")

	setStr(&cfg.POSIX.Mode, "POSIX_MODE")
	if err = setBool(&cfg.POSIX.AutoAllocate, "POSIX_AUTO_ALLOCATE"); err != nil {
		return err
	}
	if err = setBool(&cfg.POSIX.UserPrivateGroup, "POSIX_USER_PRIVATE_GROUP"); err != nil {
		return err
	}
	if err = setInt64(&cfg.POSIX.UIDMin, "POSIX_UID_MIN"); err != nil {
		return err
	}
	if err = setInt64(&cfg.POSIX.UIDMax, "POSIX_UID_MAX"); err != nil {
		return err
	}
	if err = setInt64(&cfg.POSIX.GIDMin, "POSIX_GID_MIN"); err != nil {
		return err
	}
	if err = setInt64(&cfg.POSIX.GIDMax, "POSIX_GID_MAX"); err != nil {
		return err
	}
	if err = setInt64(&cfg.POSIX.DefaultGID, "POSIX_DEFAULT_GID"); err != nil {
		return err
	}
	setStr(&cfg.POSIX.DefaultShell, "POSIX_DEFAULT_SHELL")
	setStr(&cfg.POSIX.HomeDirTemplate, "POSIX_HOME_DIR_TEMPLATE")
	setStr(&cfg.POSIX.NISDomain, "POSIX_NIS_DOMAIN")

	if v, ok := os.LookupEnv("AVATAR_MAX_SIZE_PX"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid AVATAR_MAX_SIZE_PX: %w", err)
		}
		cfg.Avatar.MaxSizePx = n
	}
	if v, ok := os.LookupEnv("AVATAR_MAX_BYTES"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid AVATAR_MAX_BYTES: %w", err)
		}
		cfg.Avatar.MaxBytes = n
	}

	if v, ok := os.LookupEnv("UI_OTHER_MAILBOX_LABEL"); ok {
		if err := cfg.UI.Fields.OtherMailbox.Label.SetFromEnv(v); err != nil {
			return fmt.Errorf("invalid UI_OTHER_MAILBOX_LABEL: %w", err)
		}
	}
	if p := strings.TrimSpace(os.Getenv("UI_USER_CREATE_FILE")); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read UI_USER_CREATE_FILE %q: %w", p, err)
		}
		uc, err := ParseUserCreateYAML(raw)
		if err != nil {
			return fmt.Errorf("UI_USER_CREATE_FILE %q: %w", p, err)
		}
		cfg.UI.UserCreate = uc
	} else if inline := strings.TrimSpace(os.Getenv("UI_USER_CREATE_YAML")); inline != "" {
		uc, err := ParseUserCreateYAML([]byte(inline))
		if err != nil {
			return fmt.Errorf("UI_USER_CREATE_YAML: %w", err)
		}
		cfg.UI.UserCreate = uc
	}

	setCSV(&cfg.Guardrails.ProtectedObjects, "PROTECTED_OBJECTS")
	setStr(&cfg.Guardrails.ArchiveOU, "ARCHIVE_OU")
	if v, ok := os.LookupEnv("PASSWORD_MIN_LENGTH"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid PASSWORD_MIN_LENGTH: %w", err)
		}
		cfg.Guardrails.PasswordMinLength = n
	}

	if err = setSecret(&cfg.Auth.SessionSecret, "SESSION_SECRET", "SESSION_SECRET_FILE"); err != nil {
		return err
	}
	if err = setDur(&cfg.Auth.SessionTTL, "SESSION_TTL"); err != nil {
		return err
	}
	if err = setBool(&cfg.Auth.CookieSecure, "COOKIE_SECURE"); err != nil {
		return err
	}
	setStr(&cfg.Auth.CookieName, "COOKIE_NAME")
	if err = setBool(&cfg.Auth.LDAPEnabled, "AUTH_LDAP_ENABLED"); err != nil {
		return err
	}
	if err = setBool(&cfg.Auth.OIDCEnabled, "AUTH_OIDC_ENABLED"); err != nil {
		return err
	}

	setStr(&cfg.Auth.OIDC.IssuerURL, "OIDC_ISSUER_URL")
	setStr(&cfg.Auth.OIDC.ClientID, "OIDC_CLIENT_ID")
	if err = setSecret(&cfg.Auth.OIDC.ClientSecret, "OIDC_CLIENT_SECRET", "OIDC_CLIENT_SECRET_FILE"); err != nil {
		return err
	}
	setStr(&cfg.Auth.OIDC.RedirectURL, "OIDC_REDIRECT_URL")
	setCSV(&cfg.Auth.OIDC.Scopes, "OIDC_SCOPES")
	setStr(&cfg.Auth.OIDC.GroupsClaim, "OIDC_GROUPS_CLAIM")
	setStr(&cfg.Auth.OIDC.UsernameClaim, "OIDC_USERNAME_CLAIM")
	setStr(&cfg.Auth.OIDC.DisplayName, "OIDC_DISPLAY_NAME")
	setStr(&cfg.Auth.OIDC.CACertFile, "OIDC_CA_CERT_FILE")

	if v, ok := os.LookupEnv("AUTH_RATE_LIMIT_RPM"); ok && v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return fmt.Errorf("invalid AUTH_RATE_LIMIT_RPM: %w", err)
		}
		cfg.Auth.RateLimit.RequestsPerMinute = f
	}
	if v, ok := os.LookupEnv("AUTH_RATE_LIMIT_BURST"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid AUTH_RATE_LIMIT_BURST: %w", err)
		}
		cfg.Auth.RateLimit.Burst = n
	}

	return nil
}

// Validate performs fail-fast validation and aggregates all errors cleanly.
func (c *Config) Validate() error {
	var errs []string

	// Driver
	switch strings.ToLower(strings.TrimSpace(c.LDAP.Driver)) {
	case DriverSambaAD, DriverOpenLDAP:
		c.LDAP.Driver = strings.ToLower(strings.TrimSpace(c.LDAP.Driver))
	default:
		errs = append(errs, fmt.Sprintf("ldap.driver must be %q or %q, got %q", DriverSambaAD, DriverOpenLDAP, c.LDAP.Driver))
	}

	// LDAP URLs, failover mode, and TLS enforcement
	if strings.TrimSpace(c.LDAP.FailoverMode) == "" {
		c.LDAP.FailoverMode = FailoverModePriority
	}
	switch strings.ToLower(strings.TrimSpace(c.LDAP.FailoverMode)) {
	case FailoverModePriority, FailoverModeRoundRobin:
		c.LDAP.FailoverMode = strings.ToLower(strings.TrimSpace(c.LDAP.FailoverMode))
	default:
		errs = append(errs, fmt.Sprintf("ldap.failover_mode must be %q or %q, got %q", FailoverModePriority, FailoverModeRoundRobin, c.LDAP.FailoverMode))
	}

	if strings.TrimSpace(c.LDAP.DefaultCN) == "" {
		c.LDAP.DefaultCN = DefaultCNDisplayName
	}
	switch strings.ToLower(strings.TrimSpace(c.LDAP.DefaultCN)) {
	case DefaultCNDisplayName, DefaultCNUsername:
		c.LDAP.DefaultCN = strings.ToLower(strings.TrimSpace(c.LDAP.DefaultCN))
	default:
		errs = append(errs, fmt.Sprintf("ldap.default_cn must be %q or %q, got %q", DefaultCNDisplayName, DefaultCNUsername, c.LDAP.DefaultCN))
	}

	if len(c.LDAP.URLs) == 0 {
		errs = append(errs, "ldap.urls (LDAP_URLS) must contain at least one directory URL")
	}
	for _, rawURL := range c.LDAP.URLs {
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			errs = append(errs, fmt.Sprintf("ldap.urls: invalid URL %q", rawURL))
			continue
		}
		switch strings.ToLower(u.Scheme) {
		case "ldaps":
			// always TLS
		case "ldap":
			if !c.LDAP.StartTLS && !c.LDAP.AllowInsecure {
				errs = append(errs, fmt.Sprintf("ldap.urls: plain %q requires ldap.starttls=true (or explicit ldap.allow_insecure=true for dev)", rawURL))
			}
		default:
			errs = append(errs, fmt.Sprintf("ldap.urls: unsupported scheme %q in %q (use ldaps:// or ldap://)", u.Scheme, rawURL))
		}
	}

	// CA certificate loading & PEM verification
	if c.LDAP.CACertFile != "" {
		pemBytes, err := os.ReadFile(c.LDAP.CACertFile)
		if err != nil {
			errs = append(errs, fmt.Sprintf("ldap.ca_cert_file: %v", err))
		} else {
			c.LDAP.LoadedCAPEM = pemBytes
		}
	} else if strings.TrimSpace(c.LDAP.CACertPEM) != "" {
		c.LDAP.LoadedCAPEM = []byte(c.LDAP.CACertPEM)
	}
	if len(c.LDAP.LoadedCAPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(c.LDAP.LoadedCAPEM) {
			errs = append(errs, "ldap CA certificate does not contain any valid PEM certificates")
		}
	}

	if strings.TrimSpace(c.LDAP.BaseDN) == "" {
		errs = append(errs, "ldap.base_dn (LDAP_BASE_DN) is required")
	}
	if strings.TrimSpace(c.LDAP.BindDN) == "" {
		errs = append(errs, "ldap.bind_dn (LDAP_BIND_DN) is required")
	}
	if c.LDAP.BindPassword == "" {
		errs = append(errs, "ldap.bind_password (LDAP_BIND_PASSWORD or LDAP_BIND_PASSWORD_FILE) is required")
	}
	if c.LDAP.PageSize == 0 {
		errs = append(errs, "ldap.page_size must be > 0")
	}

	// POSIX
	c.POSIX.NISDomain = strings.TrimSpace(c.POSIX.NISDomain)
	switch c.POSIX.Mode {
	case POSIXModeDisabled, POSIXModeRFC2307:
	default:
		errs = append(errs, fmt.Sprintf("posix.mode must be %q or %q, got %q", POSIXModeDisabled, POSIXModeRFC2307, c.POSIX.Mode))
	}
	if c.POSIX.Mode == POSIXModeRFC2307 {
		if c.POSIX.UIDMin <= 0 || c.POSIX.UIDMin >= c.POSIX.UIDMax {
			errs = append(errs, fmt.Sprintf("posix uid range invalid: min=%d max=%d", c.POSIX.UIDMin, c.POSIX.UIDMax))
		}
		if c.POSIX.GIDMin <= 0 || c.POSIX.GIDMin >= c.POSIX.GIDMax {
			errs = append(errs, fmt.Sprintf("posix gid range invalid: min=%d max=%d", c.POSIX.GIDMin, c.POSIX.GIDMax))
		}
	}

	// Avatar
	if c.Avatar.MaxSizePx < 32 || c.Avatar.MaxSizePx > 1024 {
		errs = append(errs, fmt.Sprintf("avatar.max_size_px must be between 32 and 1024, got %d", c.Avatar.MaxSizePx))
	}
	if c.Avatar.MaxBytes < 8192 || c.Avatar.MaxBytes > 2*1024*1024 {
		errs = append(errs, fmt.Sprintf("avatar.max_bytes must be between 8192 and 2097152, got %d", c.Avatar.MaxBytes))
	}

	// UI customization
	if err := c.UI.Fields.OtherMailbox.Label.Validate(); err != nil {
		errs = append(errs, "ui.fields.other_mailbox.label: "+err.Error())
	}
	if err := c.UI.UserCreate.Validate(); err != nil {
		errs = append(errs, "ui.user_create: "+err.Error())
	}

	// Auth
	if len(c.Auth.SessionSecret) < 32 {
		errs = append(errs, "auth.session_secret (SESSION_SECRET) must be at least 32 characters")
	}
	if c.Auth.SessionTTL <= 0 {
		errs = append(errs, "auth.session_ttl must be positive")
	}
	if !c.Auth.LDAPEnabled && !c.Auth.OIDCEnabled {
		errs = append(errs, "at least one authentication method (auth.ldap_enabled or auth.oidc_enabled) must be enabled")
	}
	if c.Auth.OIDCEnabled {
		if c.Auth.OIDC.IssuerURL == "" {
			errs = append(errs, "auth.oidc.issuer_url (OIDC_ISSUER_URL) is required when OIDC is enabled")
		}
		if c.Auth.OIDC.ClientID == "" {
			errs = append(errs, "auth.oidc.client_id (OIDC_CLIENT_ID) is required when OIDC is enabled")
		}
		if c.Auth.OIDC.RedirectURL == "" {
			if c.Server.ExternalURL != "" {
				c.Auth.OIDC.RedirectURL = strings.TrimRight(c.Server.ExternalURL, "/") + "/api/v1/auth/oidc/callback"
			} else {
				errs = append(errs, "auth.oidc.redirect_url (OIDC_REDIRECT_URL) or server.external_url is required when OIDC is enabled")
			}
		}
	}

	// Trusted proxies
	c.Server.ParsedTrustedProxies = nil
	for _, raw := range c.Server.TrustedProxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				errs = append(errs, fmt.Sprintf("server.trusted_proxies: invalid CIDR %q: %v", raw, err))
				continue
			}
			c.Server.ParsedTrustedProxies = append(c.Server.ParsedTrustedProxies, p)
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				errs = append(errs, fmt.Sprintf("server.trusted_proxies: invalid IP %q: %v", raw, err))
				continue
			}
			c.Server.ParsedTrustedProxies = append(c.Server.ParsedTrustedProxies, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}

	// Guardrails
	if c.Guardrails.PasswordMinLength < 8 {
		errs = append(errs, "guardrails.password_min_length must be >= 8")
	}

	// Roles
	rc := RolesConfig{Roles: c.Roles}
	if err := rc.Validate(); err != nil {
		errs = append(errs, err.Error()+" (provide roles.yaml, ROLES_YAML, or ROLE_ADMIN_GROUPS)")
	}

	if len(errs) > 0 {
		return fmt.Errorf("configuration validation failed:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

// DeriveDomainFromBaseDN turns "DC=lab,DC=local" into "lab.local".
func DeriveDomainFromBaseDN(baseDN string) string {
	var parts []string
	for seg := range strings.SplitSeq(baseDN, ",") {
		seg = strings.TrimSpace(seg)
		if len(seg) > 3 && strings.EqualFold(seg[:3], "dc=") {
			parts = append(parts, strings.TrimSpace(seg[3:]))
		}
	}
	return strings.Join(parts, ".")
}

func setStr(dst *string, envKey string) {
	if v, ok := os.LookupEnv(envKey); ok {
		*dst = v
	}
}

func setCSV(dst *[]string, envKey string) {
	if v, ok := os.LookupEnv(envKey); ok {
		*dst = splitCSV(v)
	}
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func setBool(dst *bool, envKey string) error {
	if v, ok := os.LookupEnv(envKey); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
		}
		*dst = b
	}
	return nil
}

func setInt64(dst *int64, envKey string) error {
	if v, ok := os.LookupEnv(envKey); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
		}
		*dst = n
	}
	return nil
}

func setDur(dst *time.Duration, envKey string) error {
	if v, ok := os.LookupEnv(envKey); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %s=%q: %w", envKey, v, err)
		}
		*dst = d
	}
	return nil
}

func setSecret(dst *string, envKey, fileEnvKey string) error {
	if filePath, ok := os.LookupEnv(fileEnvKey); ok && strings.TrimSpace(filePath) != "" {
		data, err := os.ReadFile(strings.TrimSpace(filePath))
		if err != nil {
			return fmt.Errorf("read secret file %s (%q): %w", fileEnvKey, filePath, err)
		}
		*dst = strings.TrimRight(string(data), "\r\n")
		return nil
	}
	if v, ok := os.LookupEnv(envKey); ok {
		*dst = v
	}
	return nil
}
