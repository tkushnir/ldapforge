package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// UserCreateConfig configures the optional simplified user-creation form
// and declarative attribute auto-fill templates in the web UI.
type UserCreateConfig struct {
	Mode            string                   `yaml:"mode"`
	AllowModeSwitch *bool                    `yaml:"allow_mode_switch"`
	Layout          string                   `yaml:"layout"`
	Sections        UserCreateSectionsConfig `yaml:"sections"`
	Defaults        UserCreateDefaultsConfig `yaml:"defaults"`
	Fields          []UserCreateFieldConfig  `yaml:"fields"`
	Autofill        map[string]string        `yaml:"autofill"`
}

// UserCreateSectionsConfig controls visibility of optional sections on the simplified Create User page.
type UserCreateSectionsConfig struct {
	Avatar       *bool  `yaml:"avatar"`
	TargetOU     *bool  `yaml:"target_ou"`
	Groups       *bool  `yaml:"groups"`
	AccountFlags *bool  `yaml:"account_flags"`
	POSIX        string `yaml:"posix"`
	Preview      *bool  `yaml:"preview"`
}

// UserCreateDefaultsConfig sets default account options used by the simplified Create User page.
type UserCreateDefaultsConfig struct {
	Enabled            *bool  `yaml:"enabled"`
	MustChangePassword *bool  `yaml:"must_change_password"`
	PasswordNeverExp   *bool  `yaml:"password_never_expires"`
	EnablePOSIX        *bool  `yaml:"enable_posix"`
	LoginShell         string `yaml:"login_shell"`
}

// UserCreateFieldConfig defines one input row rendered in the simplified Create User form.
type UserCreateFieldConfig struct {
	Key         string          `yaml:"key"`
	Label       LocalizedString `yaml:"label"`
	Placeholder LocalizedString `yaml:"placeholder"`
	Required    bool            `yaml:"required"`
	InputType   string          `yaml:"input_type"`
	ASCIIOnly   bool            `yaml:"ascii_only"`
}

const (
	UserCreateModeStandard     = "standard"
	UserCreateModeSimplified   = "simplified"
	UserCreateModeOperatorOnly = "operator_only"

	UserCreateLayoutSingleColumn = "single_column"
	UserCreateLayoutTwoColumn    = "two_column"

	UserCreatePOSIXToggle = "toggle"
	UserCreatePOSIXAlways = "always"
	UserCreatePOSIXHidden = "hidden"
)

var (
	canonicalUserCreateAttrs = map[string]string{
		"username":                   "username",
		"samaccountname":             "username",
		"uid":                        "username",
		"cn":                         "cn",
		"name":                       "cn",
		"displayname":                "displayName",
		"givenname":                  "givenName",
		"middlename":                 "middleName",
		"sn":                         "sn",
		"mail":                       "mail",
		"othermailbox":               "otherMailbox",
		"telephonenumber":            "telephoneNumber",
		"mobile":                     "mobile",
		"title":                      "title",
		"department":                 "department",
		"physicaldeliveryofficename": "physicalDeliveryOfficeName",
		"office":                     "physicalDeliveryOfficeName",
		"roomnumber":                 "roomNumber",
		"company":                    "company",
		"l":                          "l",
		"locality":                   "l",
		"telegram":                   "telegram",
		"description":                "description",
		"gecos":                      "gecos",
		"userprincipalname":          "userPrincipalName",
	}

	validAutofillFilters = map[string]bool{
		"lower":   true,
		"upper":   true,
		"initial": true,
		"trim":    true,
		"slug":    true,
	}

	validFieldInputTypes = map[string]bool{
		"":      true,
		"text":  true,
		"email": true,
		"tel":   true,
	}
)

// ParseUserCreateYAML decodes a standalone YAML snippet defining UserCreateConfig.
func ParseUserCreateYAML(data []byte) (UserCreateConfig, error) {
	var uc UserCreateConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&uc); err != nil {
		return UserCreateConfig{}, fmt.Errorf("parse user_create YAML: %w", err)
	}
	return uc, nil
}

// IsEnabled reports whether simplified user creation mode is active for any role.
func (u *UserCreateConfig) IsEnabled() bool {
	if u == nil {
		return false
	}
	return u.Mode == UserCreateModeSimplified || u.Mode == UserCreateModeOperatorOnly
}

// Validate normalizes defaults and verifies all fields, sections, and autofill templates.
func (u *UserCreateConfig) Validate() error {
	if u == nil {
		return nil
	}
	var errs []string

	mode := strings.ToLower(strings.TrimSpace(u.Mode))
	if mode == "" {
		mode = UserCreateModeStandard
	}
	switch mode {
	case UserCreateModeStandard, UserCreateModeSimplified, UserCreateModeOperatorOnly:
		u.Mode = mode
	default:
		errs = append(errs, fmt.Sprintf("mode must be %q, %q, or %q, got %q", UserCreateModeStandard, UserCreateModeSimplified, UserCreateModeOperatorOnly, u.Mode))
	}

	layout := strings.ToLower(strings.TrimSpace(u.Layout))
	if layout == "" {
		layout = UserCreateLayoutSingleColumn
	}
	switch layout {
	case UserCreateLayoutSingleColumn, UserCreateLayoutTwoColumn:
		u.Layout = layout
	default:
		errs = append(errs, fmt.Sprintf("layout must be %q or %q, got %q", UserCreateLayoutSingleColumn, UserCreateLayoutTwoColumn, u.Layout))
	}

	posixSection := strings.ToLower(strings.TrimSpace(u.Sections.POSIX))
	if posixSection == "" {
		posixSection = UserCreatePOSIXToggle
	}
	switch posixSection {
	case UserCreatePOSIXToggle, UserCreatePOSIXAlways, UserCreatePOSIXHidden:
		u.Sections.POSIX = posixSection
	default:
		errs = append(errs, fmt.Sprintf("sections.posix must be %q, %q, or %q, got %q", UserCreatePOSIXToggle, UserCreatePOSIXAlways, UserCreatePOSIXHidden, u.Sections.POSIX))
	}

	if u.Defaults.LoginShell != "" {
		if err := validateLabelText(u.Defaults.LoginShell); err != nil {
			errs = append(errs, "defaults.login_shell: "+err.Error())
		}
		u.Defaults.LoginShell = strings.TrimSpace(u.Defaults.LoginShell)
	}

	seenFields := make(map[string]bool, len(u.Fields))
	for i := range u.Fields {
		f := &u.Fields[i]
		rawKey := strings.TrimSpace(f.Key)
		if !isValidFieldKey(rawKey) {
			errs = append(errs, fmt.Sprintf("fields[%d].key %q must start with a letter and contain only ASCII letters, digits, '_' or '-'", i, f.Key))
			continue
		}
		if canon, ok := canonicalUserCreateAttrs[strings.ToLower(rawKey)]; ok {
			f.Key = canon
		} else {
			f.Key = rawKey
		}
		lowerKey := strings.ToLower(f.Key)
		if seenFields[lowerKey] {
			errs = append(errs, fmt.Sprintf("fields[%d].key %q is duplicated", i, f.Key))
		}
		seenFields[lowerKey] = true

		if err := f.Label.Validate(); err != nil {
			errs = append(errs, fmt.Sprintf("fields[%d].label: %v", i, err))
		}
		if err := f.Placeholder.Validate(); err != nil {
			errs = append(errs, fmt.Sprintf("fields[%d].placeholder: %v", i, err))
		}
		f.InputType = strings.ToLower(strings.TrimSpace(f.InputType))
		if !validFieldInputTypes[f.InputType] {
			errs = append(errs, fmt.Sprintf("fields[%d].input_type must be one of text, email, tel, got %q", i, f.InputType))
		}
	}

	if len(u.Autofill) > 0 {
		normalized := make(map[string]string, len(u.Autofill))
		for rawTarget, rawTmpl := range u.Autofill {
			canon, ok := canonicalUserCreateAttrs[strings.ToLower(strings.TrimSpace(rawTarget))]
			if !ok {
				errs = append(errs, "autofill."+rawTarget+": unsupported target user attribute")
				continue
			}
			if _, dup := normalized[canon]; dup {
				errs = append(errs, fmt.Sprintf("autofill.%s: duplicate target attribute (canonical %q)", rawTarget, canon))
				continue
			}
			if err := validateAutofillTemplate(rawTmpl); err != nil {
				errs = append(errs, "autofill."+canon+": "+err.Error())
				continue
			}
			normalized[canon] = strings.TrimSpace(rawTmpl)
		}
		if len(errs) == 0 {
			u.Autofill = normalized
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ToAPI returns the JSON-ready representation for GET /api/v1/me, or nil when standard mode is active.
func (u *UserCreateConfig) ToAPI() map[string]any {
	if u == nil || !u.IsEnabled() {
		return nil
	}

	fieldsSrc := u.Fields
	if len(fieldsSrc) == 0 {
		fieldsSrc = defaultSimplifiedFields()
	}

	fields := make([]map[string]any, 0, len(fieldsSrc))
	for _, f := range fieldsSrc {
		item := map[string]any{
			"key":        f.Key,
			"required":   f.Required,
			"ascii_only": f.ASCIIOnly,
		}
		if f.InputType != "" {
			item["input_type"] = f.InputType
		}
		if lbl := f.Label.ToMap(); len(lbl) > 0 {
			item["label"] = lbl
		}
		if ph := f.Placeholder.ToMap(); len(ph) > 0 {
			item["placeholder"] = ph
		}
		fields = append(fields, item)
	}

	autofill := make(map[string]string, len(u.Autofill))
	maps.Copy(autofill, u.Autofill)

	defaultsMap := map[string]any{
		"enabled":                boolOrDefault(u.Defaults.Enabled, true),
		"must_change_password":   boolOrDefault(u.Defaults.MustChangePassword, true),
		"password_never_expires": boolOrDefault(u.Defaults.PasswordNeverExp, false),
		"enable_posix":           boolOrDefault(u.Defaults.EnablePOSIX, false),
	}
	if u.Defaults.LoginShell != "" {
		defaultsMap["login_shell"] = u.Defaults.LoginShell
	}

	return map[string]any{
		"mode":              u.Mode,
		"allow_mode_switch": boolOrDefault(u.AllowModeSwitch, true),
		"layout":            u.Layout,
		"sections": map[string]any{
			"avatar":        boolOrDefault(u.Sections.Avatar, true),
			"target_ou":     boolOrDefault(u.Sections.TargetOU, false),
			"groups":        boolOrDefault(u.Sections.Groups, true),
			"account_flags": boolOrDefault(u.Sections.AccountFlags, false),
			"posix":         u.Sections.POSIX,
			"preview":       boolOrDefault(u.Sections.Preview, true),
		},
		"defaults": defaultsMap,
		"fields":   fields,
		"autofill": autofill,
	}
}

func defaultSimplifiedFields() []UserCreateFieldConfig {
	return []UserCreateFieldConfig{
		{Key: "givenName", Required: true},
		{Key: "middleName"},
		{Key: "sn", Required: true},
		{Key: "username", Required: true, ASCIIOnly: true},
		{Key: "displayName"},
		{Key: "mail", InputType: "email"},
		{Key: "department"},
		{Key: "physicalDeliveryOfficeName"},
		{Key: "telephoneNumber", InputType: "tel"},
		{Key: "mobile", InputType: "tel"},
		{Key: "otherMailbox", InputType: "email"},
	}
}

func boolOrDefault(ptr *bool, def bool) bool {
	if ptr == nil {
		return def
	}
	return *ptr
}

func isValidFieldKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for i := range len(k) {
		ch := k[i]
		isLetter := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit && ch != '_' && ch != '-' {
			return false
		}
	}
	return true
}

func validateAutofillTemplate(raw string) error {
	if utf8.RuneCountInString(raw) > 512 {
		return errors.New("template must be at most 512 characters")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("template must not contain control characters")
		}
	}

	rest := raw
	for {
		openIdx := strings.Index(rest, "{{")
		closeIdx := strings.Index(rest, "}}")
		if closeIdx != -1 && (openIdx == -1 || closeIdx < openIdx) {
			return errors.New("unmatched '}}' in template")
		}
		if openIdx == -1 {
			return nil
		}
		afterOpen := rest[openIdx+2:]
		beforeEnd, afterEnd, ok := strings.Cut(afterOpen, "}}")
		if !ok {
			return errors.New("unclosed '{{' in template")
		}
		expr := strings.TrimSpace(beforeEnd)
		if strings.Contains(expr, "{{") {
			return errors.New("nested '{{' is not allowed in template")
		}
		if expr == "" {
			return errors.New("empty placeholder '{{}}' in template")
		}
		parts := strings.Split(expr, "|")
		varName := strings.TrimSpace(parts[0])
		varName = strings.TrimPrefix(varName, ".")
		if !isValidFieldKey(varName) {
			return fmt.Errorf("invalid placeholder variable %q", varName)
		}
		for _, rawFilter := range parts[1:] {
			flt := strings.ToLower(strings.TrimSpace(rawFilter))
			if !validAutofillFilters[flt] {
				return fmt.Errorf("unsupported template filter %q (allowed: lower, upper, initial, trim, slug)", flt)
			}
		}
		rest = afterEnd
	}
}
