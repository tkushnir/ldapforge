package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUserCreateConfigYAMLAndEnv(t *testing.T) {
	dir := t.TempDir()
	rolesPath := filepath.Join(dir, "roles.yaml")
	rolesYAML := `
roles:
  - name: admin
    display_name: "Admin"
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
posix:
  mode: rfc2307
  default_shell: "/bin/zsh"
auth:
  session_secret: "0123456789abcdef0123456789abcdef"
`

	t.Run("default mode returns nil ToAPI", func(t *testing.T) {
		p := filepath.Join(dir, "default.yaml")
		if err := os.WriteFile(p, []byte(baseYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if cfg.UI.UserCreate.Mode != UserCreateModeStandard {
			t.Fatalf("expected default mode %q, got %q", UserCreateModeStandard, cfg.UI.UserCreate.Mode)
		}
		if cfg.UI.UserCreate.IsEnabled() || cfg.UI.UserCreate.ToAPI() != nil {
			t.Fatal("expected disabled UserCreateConfig and nil ToAPI in standard mode")
		}
		if cfg.POSIX.DefaultShell != "/bin/zsh" {
			t.Fatalf("expected posix.default_shell=/bin/zsh, got %q", cfg.POSIX.DefaultShell)
		}
	})

	t.Run("full simplified YAML normalizes keys and serializes ToAPI", func(t *testing.T) {
		p := filepath.Join(dir, "simplified.yaml")
		body := baseYAML + `
ui:
  user_create:
    mode: simplified
    allow_mode_switch: true
    layout: single_column
    sections:
      avatar: true
      target_ou: false
      groups: true
      account_flags: false
      posix: toggle
      preview: true
    defaults:
      enabled: true
      must_change_password: false
      password_never_expires: false
      enable_posix: false
      login_shell: "/usr/bin/fish"
    fields:
      - key: givenName
        label: { en: "First Name (RU)", ru: "Имя (по-русски)" }
        required: true
      - key: first_name_en
        label: "First Name (EN)"
        required: true
        ascii_only: true
      - key: last_name_en
        label: "Last Name (EN)"
        required: true
        ascii_only: true
      - key: samaccountname
        required: true
      - key: office
        label: { en: "Room", ru: "Комната" }
      - key: roomnumber
    autofill:
      uid: "{{first_name_en | initial | lower}}.{{last_name_en | lower}}"
      name: "{{username}}"
      displayname: "{{givenName}}"
      mail: "{{username}}@corp.local"
      gecos: "{{first_name_en}} {{last_name_en}}"
`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load simplified config failed: %v", err)
		}
		uc := &cfg.UI.UserCreate
		if !uc.IsEnabled() {
			t.Fatal("expected UserCreateConfig enabled")
		}
		if uc.Fields[3].Key != "username" || uc.Fields[4].Key != "physicalDeliveryOfficeName" || uc.Fields[5].Key != "roomNumber" {
			t.Fatalf("unexpected canonical field keys: %+v", uc.Fields)
		}
		if uc.Autofill["username"] == "" || uc.Autofill["cn"] != "{{username}}" || uc.Autofill["displayName"] != "{{givenName}}" {
			t.Fatalf("unexpected canonical autofill map: %+v", uc.Autofill)
		}
		apiMap := uc.ToAPI()
		if apiMap == nil || apiMap["mode"] != UserCreateModeSimplified || apiMap["allow_mode_switch"] != true {
			t.Fatalf("unexpected ToAPI output: %+v", apiMap)
		}
		defs, _ := apiMap["defaults"].(map[string]any)
		if defs["login_shell"] != "/usr/bin/fish" || defs["must_change_password"] != false {
			t.Fatalf("unexpected ToAPI defaults: %+v", defs)
		}
	})

	t.Run("UI_USER_CREATE_YAML and UI_USER_CREATE_FILE env overrides", func(t *testing.T) {
		p := filepath.Join(dir, "env_base.yaml")
		if err := os.WriteFile(p, []byte(baseYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		t.Setenv("UI_USER_CREATE_YAML", "mode: operator_only\nautofill:\n  cn: \"{{username}}\"\n")
		cfg, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load with UI_USER_CREATE_YAML failed: %v", err)
		}
		if cfg.UI.UserCreate.Mode != UserCreateModeOperatorOnly {
			t.Fatalf("expected operator_only mode, got %q", cfg.UI.UserCreate.Mode)
		}
		apiMap := cfg.UI.UserCreate.ToAPI()
		fields, _ := apiMap["fields"].([]map[string]any)
		if len(fields) == 0 {
			t.Fatal("expected default simplified fields when fields omitted")
		}

		ucFile := filepath.Join(dir, "user_create.yaml")
		if err := os.WriteFile(ucFile, []byte("mode: simplified\nlayout: two_column\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("UI_USER_CREATE_FILE", ucFile)
		cfg2, err := Load(p, rolesPath)
		if err != nil {
			t.Fatalf("Load with UI_USER_CREATE_FILE failed: %v", err)
		}
		if cfg2.UI.UserCreate.Mode != UserCreateModeSimplified || cfg2.UI.UserCreate.Layout != UserCreateLayoutTwoColumn {
			t.Fatalf("unexpected UI_USER_CREATE_FILE result: %+v", cfg2.UI.UserCreate)
		}
	})

	t.Run("validation rejects invalid modes, keys, and templates", func(t *testing.T) {
		uc := UserCreateConfig{
			Mode:   "bogus",
			Layout: "three_column",
			Sections: UserCreateSectionsConfig{
				POSIX: "maybe",
			},
			Defaults: UserCreateDefaultsConfig{
				LoginShell: "/bin/sh\n",
			},
			Fields: []UserCreateFieldConfig{
				{Key: "1bad"},
				{Key: "office"},
				{Key: "physicalDeliveryOfficeName", InputType: "date"},
			},
			Autofill: map[string]string{
				"unknownAttr": "{{username}}",
				"cn":          "{{username | badfilter}}",
				"mail":        "{{unclosed",
				"gecos":       "bad}}brace",
				"displayName": "{{}}",
			},
		}
		err := uc.Validate()
		if err == nil {
			t.Fatal("expected UserCreateConfig.Validate to fail")
		}
		msg := err.Error()
		for _, want := range []string{
			"mode must be",
			"layout must be",
			"sections.posix must be",
			"defaults.login_shell",
			"fields[0].key",
			"is duplicated",
			"input_type",
			"unsupported target user attribute",
			"unsupported template filter",
			"unclosed '{{'",
			"unmatched '}}'",
			"empty placeholder",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("expected %q in validation error:\n%s", want, msg)
			}
		}
	})
}
