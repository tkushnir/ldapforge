package directory

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/tkushnir/ldapforge/internal/config"
)

func TestDNHelpersAndEscapedCommas(t *testing.T) {
	dn := `CN=Doe\, John,OU=Employees,DC=lab,DC=local`
	enc := EncodeDN(dn)
	dec, err := DecodeDN(enc)
	if err != nil || dec != dn {
		t.Fatalf("EncodeDN/DecodeDN roundtrip failed: dec=%q err=%v", dec, err)
	}
	if _, err := DecodeDN("!!!invalid-base64!!!"); err == nil {
		t.Fatal("expected DecodeDN error for invalid base64")
	}
	if _, err := DecodeDN(EncodeDN("   ")); err == nil {
		t.Fatal("expected DecodeDN error for empty DN")
	}

	if got := ParentDN(dn); got != "OU=Employees,DC=lab,DC=local" {
		t.Fatalf("ParentDN(%q) = %q", dn, got)
	}
	if got := ParentDN("DC=local"); got != "" {
		t.Fatalf("expected empty ParentDN for single-component DN, got %q", got)
	}
	if got := FirstRDN(dn); got != `CN=Doe\, John` {
		t.Fatalf("FirstRDN(%q) = %q", dn, got)
	}
	if got := FirstRDN("DC=local"); got != "DC=local" {
		t.Fatalf("FirstRDN(DC=local) = %q", got)
	}
	if got := FirstRDNValue(dn); got != `Doe\, John` {
		t.Fatalf("FirstRDNValue(%q) = %q", dn, got)
	}
	if got := FirstRDNValue("plain-name"); got != "plain-name" {
		t.Fatalf("FirstRDNValue(plain-name) = %q", got)
	}
}

func TestPaginateEdgeCases(t *testing.T) {
	empty := Paginate([]string{}, 0, 0)
	if empty.Page != 1 || empty.PageSize != 25 || empty.Total != 0 || empty.TotalPages != 1 || len(empty.Items) != 0 {
		t.Fatalf("unexpected empty Paginate result: %+v", empty)
	}

	items := make([]int, 250)
	for i := range items {
		items[i] = i
	}
	capped := Paginate(items, 1, 999)
	if capped.PageSize != 200 || len(capped.Items) != 200 || capped.TotalPages != 2 {
		t.Fatalf("expected page_size capped at 200, got %+v", capped)
	}

	beyond := Paginate(items, 99, 50)
	if len(beyond.Items) != 0 || beyond.Total != 250 || beyond.TotalPages != 5 {
		t.Fatalf("unexpected out-of-range page result: %+v", beyond)
	}
}

func TestExtractLDAPDiagnosticAndFormatAlreadyExistsCases(t *testing.T) {
	if got := ExtractLDAPDiagnostic(errors.New("plain error")); got != "" {
		t.Fatalf("expected empty diagnostic for non-LDAP error, got %q", got)
	}
	if got := ExtractLDAPDiagnostic(&ldap.Error{ResultCode: ldap.LDAPResultEntryAlreadyExists}); got != "" {
		t.Fatalf("expected empty diagnostic for nil inner error, got %q", got)
	}

	diagOnly := FormatAlreadyExistsError("", ldap.NewError(ldap.LDAPResultEntryAlreadyExists, errors.New("custom detail")))
	if !errors.Is(diagOnly, ErrAlreadyExists) || !strings.Contains(diagOnly.Error(), "custom detail") {
		t.Fatalf("unexpected diag-only error: %v", diagOnly)
	}

	bare := FormatAlreadyExistsError("", errors.New("non-ldap"))
	if !errors.Is(bare, ErrAlreadyExists) || bare.Error() != ErrAlreadyExists.Error() {
		t.Fatalf("expected bare ErrAlreadyExists, got %v", bare)
	}
}

func TestRenderHomeDirAndPickNextFreePOSIXID(t *testing.T) {
	if got := RenderHomeDir("", "alice"); got != "/home/alice" {
		t.Fatalf("RenderHomeDir default = %q", got)
	}
	if got := RenderHomeDir("/data/users/{{.Username}}", ` ../evil/a\b `); got != "/data/users/__evil_a_b" {
		t.Fatalf("RenderHomeDir sanitized = %q", got)
	}

	// Gap fallback when highest == maxID.
	used := map[int64]bool{10000: true, 10002: true}
	next, err := pickNextFreePOSIXID("uidNumber", used, 10002, 10000, 10002)
	if err != nil || next != 10001 {
		t.Fatalf("expected gap fallback 10001, got %d (err=%v)", next, err)
	}

	// Exhausted range returns an error.
	full := map[int64]bool{10000: true, 10001: true}
	if _, err := pickNextFreePOSIXID("uidNumber", full, 10001, 10000, 10001); err == nil {
		t.Fatal("expected error for exhausted POSIX ID range")
	}
}

func TestDriverRegistryAndNewDriver(t *testing.T) {
	errStubInvoked := errors.New("stub factory invoked")
	Register("test-stub-driver", func(*config.Config, *ConnManager, *Guardrails) (DirectoryDriver, error) {
		return nil, errStubInvoked
	})
	t.Cleanup(func() {
		regMu.Lock()
		delete(factories, "test-stub-driver")
		regMu.Unlock()
	})

	if _, err := NewDriver(&config.Config{LDAP: config.LDAPConfig{Driver: "nonexistent-driver"}}); err == nil {
		t.Fatal("expected error for unregistered driver")
	}
	if _, err := NewDriver(&config.Config{LDAP: config.LDAPConfig{Driver: "test-stub-driver", LoadedCAPEM: []byte("bad-pem")}}); err == nil {
		t.Fatal("expected error for invalid CA PEM in NewDriver")
	}
	if _, err := NewDriver(&config.Config{LDAP: config.LDAPConfig{Driver: "TEST-STUB-DRIVER"}}); !errors.Is(err, errStubInvoked) {
		t.Fatalf("expected registered driver factory invoked, got err=%v", err)
	}
}

func TestObjectScopeNormalizationAndMatching(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"all", ""},
		{"ALL", ""},
		{"organization", ObjectScopeOrganization},
		{" org ", ObjectScopeOrganization},
		{"system", ObjectScopeSystem},
		{"BUILTIN", ObjectScopeSystem},
		{"unknown", ""},
	}
	for _, tc := range cases {
		if got := NormalizeObjectScope(tc.raw); got != tc.want {
			t.Fatalf("NormalizeObjectScope(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	if !MatchesObjectScope("organization", false) || MatchesObjectScope("organization", true) {
		t.Fatal("organization scope must match only non-system objects")
	}
	if !MatchesObjectScope("system", true) || MatchesObjectScope("system", false) {
		t.Fatal("system scope must match only system objects")
	}
	if !MatchesObjectScope("", false) || !MatchesObjectScope("", true) || !MatchesObjectScope("all", true) {
		t.Fatal("all/empty scope must match both system and non-system objects")
	}
}

func TestValidateEmail(t *testing.T) {
	valid := []string{
		"",
		"   ",
		"alice@example.com",
		"alice.smith+alerts@sub.corp-domain.co.uk",
		"user_1-2@lab.local",
		"a@b.io",
		"admin@xn--80ahd1agd.xn--p1ai",
	}
	for _, tc := range valid {
		if err := ValidateEmail(tc); err != nil {
			t.Errorf("ValidateEmail(%q) unexpectedly failed: %v", tc, err)
		}
	}

	invalid := []string{
		"not-an-email",
		"alice@localhost",
		"Alice <alice@example.com>",
		"alice@example.c",
		"alice@example.123",
		".alice@example.com",
		"alice.@example.com",
		"alice..bob@example.com",
		"alice@-example.com",
		"alice@example-.com",
		"alice@sub..example.com",
		"alice bob@example.com",
		"alice@example.com\n",
		"иван@example.com",
		`alice"@example.com`,
		"alice@a@b.com",
		strings.Repeat("a", 65) + "@example.com",
		strings.Repeat("a", 60) + "@" + strings.Repeat("b.", 100) + "com",
	}
	for _, tc := range invalid {
		err := ValidateEmail(tc)
		if !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("ValidateEmail(%q) = %v, want ErrInvalidEmail", tc, err)
		}
	}
}

func TestResolveDefaultCN(t *testing.T) {
	cases := []struct {
		name        string
		defaultCN   string
		cn          string
		aliasName   string
		displayName string
		username    string
		want        string
	}{
		{"explicit cn wins under display_name", config.DefaultCNDisplayName, "Custom CN", "Alias", "John Doe", "jdoe", "Custom CN"},
		{"explicit cn wins under username", config.DefaultCNUsername, "  Custom CN  ", "Alias", "John Doe", "jdoe", "Custom CN"},
		{"explicit alias name wins under username", config.DefaultCNUsername, "", "Alias Name", "John Doe", "jdoe", "Alias Name"},
		{"default display_name uses displayName", config.DefaultCNDisplayName, "", "", "John Doe", "jdoe", "John Doe"},
		{"empty strategy defaults to displayName", "", "", "", "John Doe", "jdoe", "John Doe"},
		{"display_name falls back to username when empty", config.DefaultCNDisplayName, "", "", "   ", "jdoe", "jdoe"},
		{"username strategy picks username over displayName", config.DefaultCNUsername, "", "", "John Doe", "jdoe", "jdoe"},
		{"username strategy trims whitespace", "USERNAME", "", "", "John Doe", "  jdoe  ", "jdoe"},
	}
	for _, tc := range cases {
		if got := ResolveDefaultCN(tc.defaultCN, tc.cn, tc.aliasName, tc.displayName, tc.username); got != tc.want {
			t.Errorf("%s: ResolveDefaultCN = %q, want %q", tc.name, got, tc.want)
		}
	}
}
