package directory

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/tkushnir/ldapforge/internal/config"
)

func TestConnManagerPriorityFailover(t *testing.T) {
	cm, err := NewConnManager(config.LDAPConfig{
		URLs:         []string{"ldaps://dc1.lab.local:636", "ldaps://dc2.lab.local:636", "ldaps://dc3.lab.local:636"},
		FailoverMode: config.FailoverModePriority,
	})
	if err != nil {
		t.Fatalf("NewConnManager: %v", err)
	}

	down := map[string]bool{}
	var tried []string
	cm.dialFn = func(_ context.Context, rawURL string) (*Conn, error) {
		tried = append(tried, rawURL)
		if down[rawURL] {
			return nil, errors.New("connection refused")
		}
		return &Conn{URL: rawURL, IsTLS: true}, nil
	}

	// All healthy calls must consistently hit the primary URL (dc1).
	for range 4 {
		c, err := cm.Dial(context.Background())
		if err != nil {
			t.Fatalf("Dial failed: %v", err)
		}
		if c.URL != "ldaps://dc1.lab.local:636" {
			t.Fatalf("priority mode selected %q, want dc1", c.URL)
		}
	}

	// When dc1 is unavailable, failover moves to dc2.
	down["ldaps://dc1.lab.local:636"] = true
	c, err := cm.Dial(context.Background())
	if err != nil {
		t.Fatalf("Dial failover failed: %v", err)
	}
	if c.URL != "ldaps://dc2.lab.local:636" {
		t.Fatalf("expected failover to dc2, got %q", c.URL)
	}

	// When dc1 recovers, priority mode returns to dc1.
	down["ldaps://dc1.lab.local:636"] = false
	c, err = cm.Dial(context.Background())
	if err != nil {
		t.Fatalf("Dial after recovery failed: %v", err)
	}
	if c.URL != "ldaps://dc1.lab.local:636" {
		t.Fatalf("expected return to dc1 after recovery, got %q", c.URL)
	}
	if len(tried) != 7 {
		t.Fatalf("expected 7 total dial attempts (4 dc1 + 1 failed dc1 + 1 dc2 + 1 dc1), got %d: %v", len(tried), tried)
	}
}

func TestConnManagerRoundRobinFailover(t *testing.T) {
	cm, err := NewConnManager(config.LDAPConfig{
		URLs:         []string{"ldaps://dc1.lab.local:636", "ldaps://dc2.lab.local:636", "ldaps://dc3.lab.local:636"},
		FailoverMode: config.FailoverModeRoundRobin,
	})
	if err != nil {
		t.Fatalf("NewConnManager: %v", err)
	}
	cm.dialFn = func(_ context.Context, rawURL string) (*Conn, error) {
		return &Conn{URL: rawURL, IsTLS: true}, nil
	}

	want := []string{
		"ldaps://dc1.lab.local:636",
		"ldaps://dc2.lab.local:636",
		"ldaps://dc3.lab.local:636",
		"ldaps://dc1.lab.local:636",
	}
	for i, w := range want {
		c, err := cm.Dial(context.Background())
		if err != nil {
			t.Fatalf("Dial[%d]: %v", i, err)
		}
		if c.URL != w {
			t.Fatalf("Dial[%d] = %q, want %q", i, c.URL, w)
		}
	}

	// dialPreferred must still pin to the requested controller even in round_robin mode.
	c, err := cm.dialPreferred(context.Background(), "ldaps://dc2.lab.local:636")
	if err != nil {
		t.Fatalf("dialPreferred: %v", err)
	}
	if c.URL != "ldaps://dc2.lab.local:636" {
		t.Fatalf("dialPreferred = %q, want dc2", c.URL)
	}
}

func TestBuildPOSIXFilterCompiles(t *testing.T) {
	cases := []struct {
		name         string
		objectFilter string
		attr         string
		value        string
		want         string
	}{
		{
			name:         "samba group gidNumber exact",
			objectFilter: "(objectClass=group)",
			attr:         "gidNumber",
			value:        "10000",
			want:         "(&(objectClass=group)(gidNumber=10000))",
		},
		{
			name:         "samba user uidNumber wildcard",
			objectFilter: "(&(objectClass=user)(!(objectClass=computer)))",
			attr:         "uidNumber",
			value:        "*",
			want:         "(&(&(objectClass=user)(!(objectClass=computer)))(uidNumber=*))",
		},
		{
			name:         "openldap group gidNumber exact",
			objectFilter: "(|(objectClass=posixGroup)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))",
			attr:         "gidNumber",
			value:        "10000",
			want:         "(&(|(objectClass=posixGroup)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))(gidNumber=10000))",
		},
		{
			name:         "empty objectFilter fallback",
			objectFilter: "",
			attr:         "uidNumber",
			value:        "10001",
			want:         "(uidNumber=10001)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildPOSIXFilter(tc.objectFilter, tc.attr, tc.value)
			if got != tc.want {
				t.Fatalf("BuildPOSIXFilter() = %q, want %q", got, tc.want)
			}
			if _, err := ldap.CompileFilter(got); err != nil {
				t.Fatalf("generated filter %q failed RFC 4515 compilation: %v", got, err)
			}
		})
	}
}

func TestFormatAlreadyExistsError(t *testing.T) {
	ldapErr := ldap.NewError(ldap.LDAPResultEntryAlreadyExists, errors.New("00002071: UpdErr: DSID-03050328, problem 6005 (ENTRY_EXISTS)\x00\n"))
	err := FormatAlreadyExistsError("CN=it,OU=Groups,DC=lab,DC=local", ldapErr)
	if !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected errors.Is(ErrAlreadyExists), got %v", err)
	}
	if !strings.Contains(err.Error(), "CN=it,OU=Groups,DC=lab,DC=local") || !strings.Contains(err.Error(), "ENTRY_EXISTS") {
		t.Fatalf("expected DN and diagnostic detail in error, got %q", err.Error())
	}
	if strings.Contains(err.Error(), "\x00") || strings.Contains(err.Error(), "\n") {
		t.Fatalf("expected cleaned diagnostic without NUL/newline, got %q", err.Error())
	}

	genericErr := ldap.NewError(ldap.LDAPResultEntryAlreadyExists, errors.New("Entry Already Exists"))
	err2 := FormatAlreadyExistsError("ou=dev,dc=lab,dc=local", genericErr)
	if !errors.Is(err2, ErrAlreadyExists) || err2.Error() != "directory object already exists: ou=dev,dc=lab,dc=local" {
		t.Fatalf("unexpected generic already exists error: %q", err2.Error())
	}
}

func TestPaginateBeyond200(t *testing.T) {
	items := make([]int, 260)
	for i := range items {
		items[i] = i + 1
	}
	p := Paginate(items, 11, 25)
	if p.Total != 260 || p.TotalPages != 11 || p.Page != 11 || len(p.Items) != 10 {
		t.Fatalf("unexpected page 11 result: %+v", p)
	}
	if p.Items[0] != 251 || p.Items[9] != 260 {
		t.Fatalf("unexpected page 11 bounds: %v", p.Items)
	}
}
