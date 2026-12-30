package directory

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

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

func startTinyBindSearchLDAPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	readTLV := func(r io.Reader) (byte, []byte, error) {
		var hdr [2]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		l := int(hdr[1])
		if hdr[1]&0x80 != 0 {
			n := int(hdr[1] & 0x7f)
			lb := make([]byte, n)
			if _, err := io.ReadFull(r, lb); err != nil {
				return 0, nil, err
			}
			l = 0
			for _, b := range lb {
				l = (l << 8) | int(b)
			}
		}
		body := make([]byte, l)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, nil, err
		}
		return hdr[0], body, nil
	}
	encodeTLV := func(tag byte, payload []byte) []byte {
		var out bytes.Buffer
		out.WriteByte(tag)
		l := len(payload)
		switch {
		case l < 0x80:
			out.WriteByte(byte(l))
		case l < 0x100:
			out.WriteByte(0x81)
			out.WriteByte(byte(l))
		default:
			out.WriteByte(0x82)
			var b [2]byte
			binary.BigEndian.PutUint16(b[:], uint16(l))
			out.Write(b[:])
		}
		out.Write(payload)
		return out.Bytes()
	}
	encodeResult := func(msgID int, opTag, code byte) []byte {
		var op bytes.Buffer
		op.Write(encodeTLV(0x0a, []byte{code}))
		op.Write(encodeTLV(0x04, nil))
		op.Write(encodeTLV(0x04, nil))
		var msg bytes.Buffer
		msg.Write(encodeTLV(0x02, []byte{byte(msgID)}))
		msg.Write(encodeTLV(opTag, op.Bytes()))
		return encodeTLV(0x30, msg.Bytes())
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				for {
					tag, body, err := readTLV(c)
					if err != nil || tag != 0x30 {
						return
					}
					r := bytes.NewReader(body)
					_, idBytes, err := readTLV(r)
					if err != nil || len(idBytes) == 0 {
						return
					}
					msgID := int(idBytes[len(idBytes)-1])
					opTag, opBody, err := readTLV(r)
					if err != nil {
						return
					}
					switch opTag {
					case 0x60: // BindRequest
						br := bytes.NewReader(opBody)
						if _, _, err := readTLV(br); err != nil {
							return
						}
						if _, _, err := readTLV(br); err != nil {
							return
						}
						_, pw, _ := readTLV(br)
						code := byte(0)
						if string(pw) == "wrong-pass" {
							code = byte(ldap.LDAPResultInvalidCredentials)
						}
						_, _ = c.Write(encodeResult(msgID, 0x61, code))
					case 0x63: // SearchRequest
						var pair bytes.Buffer
						pair.Write(encodeTLV(0x04, []byte("cn")))
						pair.Write(encodeTLV(0x31, encodeTLV(0x04, []byte("alice"))))
						var op bytes.Buffer
						op.Write(encodeTLV(0x04, []byte("CN=alice,DC=lab,DC=local")))
						op.Write(encodeTLV(0x30, encodeTLV(0x30, pair.Bytes())))
						var msg bytes.Buffer
						msg.Write(encodeTLV(0x02, []byte{byte(msgID)}))
						msg.Write(encodeTLV(0x64, op.Bytes()))
						_, _ = c.Write(encodeTLV(0x30, msg.Bytes()))
						_, _ = c.Write(encodeResult(msgID, 0x65, 0))
					case 0x42: // Unbind
						return
					default:
						_, _ = c.Write(encodeResult(msgID, 0x65, 0))
					}
				}
			}(conn)
		}
	}()
	return "ldap://" + ln.Addr().String()
}

func TestConnManagerTLSGuardBindVerifyAndSearchPaged(t *testing.T) {
	if _, err := NewConnManager(config.LDAPConfig{LoadedCAPEM: []byte("invalid-pem")}); err == nil {
		t.Fatal("expected invalid CA PEM error")
	}
	if err := RequireTLS(nil); !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired for nil Conn, got %v", err)
	}
	if err := RequireTLS(&Conn{IsTLS: false}); !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired for non-TLS Conn, got %v", err)
	}
	if err := RequireTLS(&Conn{IsTLS: true}); err != nil {
		t.Fatalf("expected nil for TLS Conn, got %v", err)
	}
	// Nil Conn.Close must be safe.
	var nilConn *Conn
	nilConn.Close()

	// No URLs configured -> Dial error.
	emptyCM, err := NewConnManager(config.LDAPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := emptyCM.Dial(t.Context()); err == nil {
		t.Fatal("expected error when no LDAP URLs configured")
	}

	// dialPreferred falls back to remaining configured URLs when preferred fails.
	fallbackCM, _ := NewConnManager(config.LDAPConfig{URLs: []string{"ldaps://dc1:636", "ldaps://dc2:636"}})
	fallbackCM.dialFn = func(_ context.Context, rawURL string) (*Conn, error) {
		if rawURL == "ldaps://dc1:636" {
			return nil, errors.New("down")
		}
		return &Conn{URL: rawURL, IsTLS: true}, nil
	}
	c, err := fallbackCM.dialPreferred(t.Context(), "ldaps://dc1:636")
	if err != nil || c.URL != "ldaps://dc2:636" {
		t.Fatalf("expected fallback to dc2, got c=%+v err=%v", c, err)
	}

	// Real TCP mock server: DialService, DialServiceTLS refusal, VerifyUserBind, SearchPaged.
	ldapURL := startTinyBindSearchLDAPServer(t)

	// Plain ldap:// without AllowInsecure must refuse at dialOne.
	strictCM, _ := NewConnManager(config.LDAPConfig{URLs: []string{ldapURL}, Timeout: 2 * time.Second})
	if _, err := strictCM.Dial(t.Context()); !errors.Is(err, ErrTLSRequired) && (err == nil || !strings.Contains(err.Error(), "TLS")) {
		t.Fatalf("expected TLS refusal on plain ldap:// without AllowInsecure, got %v", err)
	}

	cm, err := NewConnManager(config.LDAPConfig{
		URLs:          []string{ldapURL},
		AllowInsecure: true,
		BindDN:        "CN=svc,DC=lab,DC=local",
		BindPassword:  "svc-pass",
		Timeout:       2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// DialServiceTLS must refuse plain connection before binding.
	if _, err := cm.DialServiceTLS(t.Context()); !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired from DialServiceTLS over plain ldap://, got %v", err)
	}

	// DialService succeeds and SearchPaged returns the mocked entry.
	svcConn, err := cm.DialService(t.Context())
	if err != nil {
		t.Fatalf("DialService: %v", err)
	}
	defer svcConn.Close()

	entries, err := cm.SearchPaged(svcConn, ldap.NewSearchRequest("DC=lab,DC=local", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 5, false, "(objectClass=*)", []string{"cn"}, nil))
	if err != nil || len(entries) != 1 || entries[0].GetAttributeValue("cn") != "alice" {
		t.Fatalf("unexpected SearchPaged result: entries=%+v err=%v", entries, err)
	}

	// VerifyUserBind: empty password, invalid credentials, valid credentials.
	if err := cm.VerifyUserBind(t.Context(), "CN=alice,DC=lab,DC=local", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for empty password, got %v", err)
	}
	if err := cm.VerifyUserBindOnURL(t.Context(), ldapURL, "CN=alice,DC=lab,DC=local", "wrong-pass"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}
	if err := cm.VerifyUserBindOnURL(t.Context(), ldapURL, "CN=alice,DC=lab,DC=local", "good-pass"); err != nil {
		t.Fatalf("VerifyUserBindOnURL valid password failed: %v", err)
	}
}
