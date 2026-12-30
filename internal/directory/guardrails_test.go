package directory

import "testing"

func TestGuardrails(t *testing.T) {
	g := NewGuardrails("DC=lab,DC=local", "CN=svc-ldapforge,CN=Users,DC=lab,DC=local", []string{
		"CN=BreakGlass,OU=Admins,DC=lab,DC=local",
		"ceo-account",
		"-1001",
	})

	cases := []struct {
		name      string
		dn        string
		objName   string
		sid       string
		protected bool
	}{
		{"built-in Administrator by name", "CN=Administrator,CN=Users,DC=lab,DC=local", "Administrator", "S-1-5-21-123-456-500", true},
		{"krbtgt by SID", "CN=krbtgt,CN=Users,DC=lab,DC=local", "krbtgt", "S-1-5-21-123-456-502", true},
		{"Domain Admins", "CN=Domain Admins,CN=Users,DC=lab,DC=local", "Domain Admins", "S-1-5-21-123-456-512", true},
		{"service bind DN", "CN=svc-ldapforge,CN=Users,DC=lab,DC=local", "svc-ldapforge", "", true},
		{"Builtin subtree", "CN=SomeGroup,CN=Builtin,DC=lab,DC=local", "SomeGroup", "", true},
		{"custom DN", "CN=BreakGlass,OU=Admins,DC=lab,DC=local", "BreakGlass", "", true},
		{"custom name", "CN=CEO,OU=Exec,DC=lab,DC=local", "ceo-account", "", true},
		{"custom SID suffix", "CN=Special,OU=IT,DC=lab,DC=local", "special", "S-1-5-21-123-456-1001", true},
		{"normal employee", "CN=Alice Smith,OU=Employees,DC=lab,DC=local", "asmith", "S-1-5-21-123-456-2045", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := g.IsProtected(tc.dn, tc.objName, tc.sid)
			if got != tc.protected {
				t.Errorf("IsProtected(%q, %q, %q) = %v, want %v", tc.dn, tc.objName, tc.sid, got, tc.protected)
			}
		})
	}
}

func TestEncodeDecodeDN(t *testing.T) {
	dn := `CN=Smith\, Alice,OU=R&D/Core,DC=lab,DC=local`
	id := EncodeDN(dn)
	decoded, err := DecodeDN(id)
	if err != nil {
		t.Fatalf("DecodeDN error: %v", err)
	}
	if decoded != dn {
		t.Fatalf("got %q, want %q", decoded, dn)
	}
	if got := ParentDN(dn); got != "OU=R&D/Core,DC=lab,DC=local" {
		t.Fatalf("ParentDN = %q", got)
	}
	if got := FirstRDN(dn); got != `CN=Smith\, Alice` {
		t.Fatalf("FirstRDN = %q", got)
	}
}
