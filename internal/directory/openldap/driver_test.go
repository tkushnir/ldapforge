package openldap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
)

type mockEntry struct {
	DN    string
	Attrs map[string][]string
}

type mockOpenLDAPServer struct {
	ln           net.Listener
	connCount    atomic.Int64
	mu           sync.Mutex
	entries      map[string]mockEntry
	forceNoEntry bool
}

func newMockOpenLDAPServer(t *testing.T) *mockOpenLDAPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock openldap: %v", err)
	}
	s := &mockOpenLDAPServer{
		ln:      ln,
		entries: make(map[string]mockEntry),
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockOpenLDAPServer) URL() string {
	return "ldap://" + s.ln.Addr().String()
}

func (s *mockOpenLDAPServer) seed(dn string, attrs map[string][]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[strings.ToLower(dn)] = mockEntry{DN: dn, Attrs: attrs}
}

func (s *mockOpenLDAPServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.connCount.Add(1)
		go s.handleConn(conn)
	}
}

func (s *mockOpenLDAPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	for {
		tag, body, err := readTLV(conn)
		if err != nil || tag != 0x30 {
			return
		}
		r := bytes.NewReader(body)
		idTag, idBytes, err := readTLV(r)
		if err != nil || idTag != 0x02 {
			return
		}
		msgID := decodeBERInt(idBytes)
		opTag, opBody, err := readTLV(r)
		if err != nil {
			return
		}

		switch opTag {
		case 0x60: // BindRequest
			br := bytes.NewReader(opBody)
			skipTLV(br) // version
			skipTLV(br) // name
			_, pwBytes, _ := readTLV(br)
			code := byte(0)
			if string(pwBytes) == "wrong-pass" {
				code = byte(ldap.LDAPResultInvalidCredentials)
			}
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x61, code, ""))
		case 0x42: // UnbindRequest
			return
		case 0x68: // AddRequest
			s.handleAdd(conn, msgID, opBody)
		case 0x66: // ModifyRequest
			s.handleModify(conn, msgID, opBody)
		case 0x4a: // DelRequest
			s.handleDel(conn, msgID, string(opBody))
		case 0x6c: // ModifyDNRequest
			s.handleModifyDN(conn, msgID, opBody)
		case 0x63: // SearchRequest
			s.handleSearch(conn, msgID, opBody)
		default:
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x65, 0, ""))
		}
	}
}

func (s *mockOpenLDAPServer) handleAdd(conn net.Conn, msgID int, opBody []byte) {
	r := bytes.NewReader(opBody)
	_, dnBytes, err := readTLV(r)
	if err != nil {
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x69, 2, "bad dn"))
		return
	}
	dn := string(dnBytes)
	attrs := make(map[string][]string)
	if seqTag, seqBody, err := readTLV(r); err == nil && seqTag == 0x30 {
		ar := bytes.NewReader(seqBody)
		for ar.Len() > 0 {
			atTag, atBody, err := readTLV(ar)
			if err != nil || atTag != 0x30 {
				break
			}
			tr := bytes.NewReader(atBody)
			_, nameBytes, err := readTLV(tr)
			if err != nil {
				break
			}
			_, setBody, err := readTLV(tr)
			if err != nil {
				break
			}
			vr := bytes.NewReader(setBody)
			var vals []string
			for vr.Len() > 0 {
				_, vb, err := readTLV(vr)
				if err != nil {
					break
				}
				vals = append(vals, string(vb))
			}
			attrs[string(nameBytes)] = vals
		}
	}

	s.mu.Lock()
	if _, exists := s.entries[strings.ToLower(dn)]; exists {
		s.mu.Unlock()
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x69, byte(ldap.LDAPResultEntryAlreadyExists), "entry already exists"))
		return
	}
	s.entries[strings.ToLower(dn)] = mockEntry{DN: dn, Attrs: attrs}
	s.mu.Unlock()
	_, _ = conn.Write(encodeLDAPResult(msgID, 0x69, 0, ""))
}

func (s *mockOpenLDAPServer) handleModify(conn net.Conn, msgID int, opBody []byte) {
	r := bytes.NewReader(opBody)
	_, dnBytes, err := readTLV(r)
	if err != nil {
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x67, 2, "bad modify"))
		return
	}
	dnKey := strings.ToLower(string(dnBytes))
	_, changesBody, err := readTLV(r)
	if err != nil {
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x67, 2, "bad changes"))
		return
	}

	s.mu.Lock()
	entry, ok := s.entries[dnKey]
	if !ok {
		s.mu.Unlock()
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x67, byte(ldap.LDAPResultNoSuchObject), "no such object"))
		return
	}
	cr := bytes.NewReader(changesBody)
	for cr.Len() > 0 {
		_, chBody, err := readTLV(cr)
		if err != nil {
			break
		}
		mr := bytes.NewReader(chBody)
		_, opEnumBytes, err := readTLV(mr)
		if err != nil {
			break
		}
		op := decodeBERInt(opEnumBytes) // 0=add, 1=delete, 2=replace
		_, partialBody, err := readTLV(mr)
		if err != nil {
			break
		}
		pr := bytes.NewReader(partialBody)
		_, attrNameBytes, err := readTLV(pr)
		if err != nil {
			break
		}
		_, valSetBody, err := readTLV(pr)
		if err != nil {
			break
		}
		attrName := string(attrNameBytes)
		var vals []string
		vr := bytes.NewReader(valSetBody)
		for vr.Len() > 0 {
			_, vb, err := readTLV(vr)
			if err != nil {
				break
			}
			vals = append(vals, string(vb))
		}
		switch op {
		case 0: // add
			entry.Attrs[attrName] = append(entry.Attrs[attrName], vals...)
		case 1: // delete
			if len(vals) == 0 {
				delete(entry.Attrs, attrName)
			} else {
				var kept []string
				for _, cur := range entry.Attrs[attrName] {
					if !slices.Contains(vals, cur) {
						kept = append(kept, cur)
					}
				}
				if len(kept) == 0 {
					delete(entry.Attrs, attrName)
				} else {
					entry.Attrs[attrName] = kept
				}
			}
		case 2: // replace
			if len(vals) == 0 {
				delete(entry.Attrs, attrName)
			} else {
				entry.Attrs[attrName] = vals
			}
		}
	}
	s.entries[dnKey] = entry
	s.mu.Unlock()
	_, _ = conn.Write(encodeLDAPResult(msgID, 0x67, 0, ""))
}

func (s *mockOpenLDAPServer) handleDel(conn net.Conn, msgID int, dn string) {
	dnKey := strings.ToLower(dn)
	s.mu.Lock()
	if _, ok := s.entries[dnKey]; !ok {
		s.mu.Unlock()
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x6b, byte(ldap.LDAPResultNoSuchObject), "no such object"))
		return
	}
	suffix := "," + dnKey
	for k := range s.entries {
		if strings.HasSuffix(k, suffix) {
			s.mu.Unlock()
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x6b, byte(ldap.LDAPResultNotAllowedOnNonLeaf), "not empty"))
			return
		}
	}
	delete(s.entries, dnKey)
	s.mu.Unlock()
	_, _ = conn.Write(encodeLDAPResult(msgID, 0x6b, 0, ""))
}

func (s *mockOpenLDAPServer) handleModifyDN(conn net.Conn, msgID int, opBody []byte) {
	r := bytes.NewReader(opBody)
	_, oldDNBytes, err := readTLV(r)
	if err != nil {
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x6d, 2, "bad modifyDN"))
		return
	}
	_, newRDNBytes, _ := readTLV(r)
	skipTLV(r) // deleteOldRDN
	newSup := ""
	if r.Len() > 0 {
		tag, supBytes, err := readTLV(r)
		if err == nil && tag == 0x80 {
			newSup = string(supBytes)
		}
	}
	oldDN := string(oldDNBytes)
	newDN := string(newRDNBytes) + "," + directory.ParentDN(oldDN)
	if newSup != "" {
		newDN = string(newRDNBytes) + "," + newSup
	}
	s.mu.Lock()
	e, ok := s.entries[strings.ToLower(oldDN)]
	if !ok {
		s.mu.Unlock()
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x6d, byte(ldap.LDAPResultNoSuchObject), "no such object"))
		return
	}
	if _, exists := s.entries[strings.ToLower(newDN)]; exists {
		s.mu.Unlock()
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x6d, byte(ldap.LDAPResultEntryAlreadyExists), "target exists"))
		return
	}
	delete(s.entries, strings.ToLower(oldDN))
	e.DN = newDN
	s.entries[strings.ToLower(newDN)] = e
	s.mu.Unlock()
	_, _ = conn.Write(encodeLDAPResult(msgID, 0x6d, 0, ""))
}

func (s *mockOpenLDAPServer) handleSearch(conn net.Conn, msgID int, opBody []byte) {
	r := bytes.NewReader(opBody)
	_, baseBytes, err := readTLV(r)
	if err != nil {
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x65, 2, "bad search"))
		return
	}
	_, scopeBytes, _ := readTLV(r)
	skipTLV(r) // derefAliases
	skipTLV(r) // sizeLimit
	skipTLV(r) // timeLimit
	skipTLV(r) // typesOnly
	filterTag, filterBody, _ := readTLV(r)
	scope := decodeBERInt(scopeBytes)
	baseDN := strings.ToLower(string(baseBytes))

	s.mu.Lock()
	if s.forceNoEntry {
		s.mu.Unlock()
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x65, byte(ldap.LDAPResultNoSuchObject), "not replicated yet"))
		return
	}
	var matched []mockEntry
	if scope == ldap.ScopeBaseObject {
		e, ok := s.entries[baseDN]
		s.mu.Unlock()
		if !ok {
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x65, byte(ldap.LDAPResultNoSuchObject), "no such object"))
			return
		}
		if matchBERFilter(filterTag, filterBody, e) {
			matched = append(matched, e)
		}
	} else {
		for k, e := range s.entries {
			if baseDN != "" && k != baseDN && !strings.HasSuffix(k, ","+baseDN) {
				continue
			}
			if matchBERFilter(filterTag, filterBody, e) {
				matched = append(matched, e)
			}
		}
		s.mu.Unlock()
	}

	for _, e := range matched {
		_, _ = conn.Write(encodeSearchEntry(msgID, e))
	}
	_, _ = conn.Write(encodeLDAPResult(msgID, 0x65, 0, ""))
}

func matchBERFilter(tag byte, body []byte, e mockEntry) bool {
	switch tag {
	case 0xa0: // AND
		r := bytes.NewReader(body)
		for r.Len() > 0 {
			ct, cb, err := readTLV(r)
			if err != nil || !matchBERFilter(ct, cb, e) {
				return false
			}
		}
		return true
	case 0xa1: // OR
		r := bytes.NewReader(body)
		for r.Len() > 0 {
			ct, cb, err := readTLV(r)
			if err != nil {
				return false
			}
			if matchBERFilter(ct, cb, e) {
				return true
			}
		}
		return false
	case 0xa2: // NOT
		r := bytes.NewReader(body)
		ct, cb, err := readTLV(r)
		if err != nil {
			return false
		}
		return !matchBERFilter(ct, cb, e)
	case 0xa3: // equalityMatch
		r := bytes.NewReader(body)
		_, attrBytes, err1 := readTLV(r)
		_, valBytes, err2 := readTLV(r)
		if err1 != nil || err2 != nil {
			return false
		}
		attr, want := string(attrBytes), string(valBytes)
		for k, vals := range e.Attrs {
			if strings.EqualFold(k, attr) {
				for _, v := range vals {
					if strings.EqualFold(v, want) {
						return true
					}
				}
			}
		}
		return false
	case 0xa4: // substrings
		r := bytes.NewReader(body)
		_, attrBytes, err1 := readTLV(r)
		_, subSeq, err2 := readTLV(r)
		if err1 != nil || err2 != nil {
			return false
		}
		attr := string(attrBytes)
		var needle string
		sr := bytes.NewReader(subSeq)
		for sr.Len() > 0 {
			_, part, err := readTLV(sr)
			if err != nil {
				break
			}
			needle = strings.ToLower(string(part))
		}
		for k, vals := range e.Attrs {
			if strings.EqualFold(k, attr) {
				for _, v := range vals {
					if strings.Contains(strings.ToLower(v), needle) {
						return true
					}
				}
			}
		}
		return false
	case 0x87: // present
		attr := string(body)
		for k, vals := range e.Attrs {
			if strings.EqualFold(k, attr) && len(vals) > 0 {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func skipTLV(r io.Reader) {
	if _, _, err := readTLV(r); err != nil {
		return
	}
}

func readTLV(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	tag := hdr[0]
	var length int
	if hdr[1]&0x80 == 0 {
		length = int(hdr[1])
	} else {
		n := int(hdr[1] & 0x7f)
		lb := make([]byte, n)
		if _, err := io.ReadFull(r, lb); err != nil {
			return 0, nil, err
		}
		for _, b := range lb {
			length = (length << 8) | int(b)
		}
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return tag, body, nil
}

func decodeBERInt(b []byte) int {
	v := 0
	for _, x := range b {
		v = (v << 8) | int(x)
	}
	return v
}

func encodeTLV(tag byte, payload []byte) []byte {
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

func encodeBERInt(v int) []byte {
	if v < 0x80 {
		return encodeTLV(0x02, []byte{byte(v)})
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(v))
	i := 0
	for i < 3 && b[i] == 0 {
		i++
	}
	return encodeTLV(0x02, b[i:])
}

func encodeLDAPResult(msgID int, opTag, resultCode byte, diag string) []byte {
	var op bytes.Buffer
	op.Write(encodeTLV(0x0a, []byte{resultCode}))
	op.Write(encodeTLV(0x04, nil))
	op.Write(encodeTLV(0x04, []byte(diag)))

	var msg bytes.Buffer
	msg.Write(encodeBERInt(msgID))
	msg.Write(encodeTLV(opTag, op.Bytes()))
	return encodeTLV(0x30, msg.Bytes())
}

func encodeSearchEntry(msgID int, e mockEntry) []byte {
	var attrSeq bytes.Buffer
	for k, vals := range e.Attrs {
		var valSet bytes.Buffer
		for _, v := range vals {
			valSet.Write(encodeTLV(0x04, []byte(v)))
		}
		var pair bytes.Buffer
		pair.Write(encodeTLV(0x04, []byte(k)))
		pair.Write(encodeTLV(0x31, valSet.Bytes()))
		attrSeq.Write(encodeTLV(0x30, pair.Bytes()))
	}
	var op bytes.Buffer
	op.Write(encodeTLV(0x04, []byte(e.DN)))
	op.Write(encodeTLV(0x30, attrSeq.Bytes()))

	var msg bytes.Buffer
	msg.Write(encodeBERInt(msgID))
	msg.Write(encodeTLV(0x64, op.Bytes()))
	return encodeTLV(0x30, msg.Bytes())
}

func newMockOpenLDAPDriver(t *testing.T, urls []string, failoverMode string) *Driver {
	t.Helper()
	cfg := &config.Config{
		LDAP: config.LDAPConfig{
			Driver:             config.DriverOpenLDAP,
			URLs:               urls,
			FailoverMode:       failoverMode,
			AllowInsecure:      true,
			BaseDN:             "dc=lab,dc=local",
			BindDN:             "cn=admin,dc=lab,dc=local",
			BindPassword:       "secret",
			UserBaseDN:         "ou=users,dc=lab,dc=local",
			GroupBaseDN:        "ou=groups,dc=lab,dc=local",
			OpenLDAPGroupClass: GroupKindGroupOfNames,
			Timeout:            5 * time.Second,
			PageSize:           500,
		},
		POSIX: config.POSIXConfig{
			Mode:            config.POSIXModeRFC2307,
			AutoAllocate:    true,
			UIDMin:          10000,
			UIDMax:          60000,
			GIDMin:          10000,
			GIDMax:          60000,
			DefaultGID:      10000,
			DefaultShell:    "/bin/bash",
			HomeDirTemplate: "/home/{{.Username}}",
		},
		Guardrails: config.GuardrailsConfig{
			ArchiveOU: "ou=disabled,dc=lab,dc=local",
		},
	}
	cm, err := directory.NewConnManager(cfg.LDAP)
	if err != nil {
		t.Fatalf("NewConnManager: %v", err)
	}
	guard := directory.NewGuardrails(cfg.LDAP.BaseDN, cfg.LDAP.BindDN, cfg.Guardrails.ProtectedObjects)
	drv, err := New(cfg, cm, guard)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	d, ok := drv.(*Driver)
	if !ok {
		t.Fatalf("unexpected driver type %T", drv)
	}
	return d
}

func TestOpenLDAPSingleConnCRUDAuthAndMembership(t *testing.T) {
	dc1 := newMockOpenLDAPServer(t)
	dc2 := newMockOpenLDAPServer(t)
	dc2.forceNoEntry = true

	dc1.seed("dc=lab,dc=local", map[string][]string{"objectClass": {"top", "domain"}, "dc": {"lab"}})
	dc1.seed("ou=users,dc=lab,dc=local", map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"users"}})
	dc1.seed("ou=groups,dc=lab,dc=local", map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"groups"}})
	dc1.seed("ou=disabled,dc=lab,dc=local", map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"disabled"}})

	// Even in round_robin mode with lagging replica dc2, compound write+readback must use 1 connection.
	drvRR := newMockOpenLDAPDriver(t, []string{dc1.URL(), dc2.URL()}, config.FailoverModeRoundRobin)
	if drvRR.Name() != config.DriverOpenLDAP || !drvRR.Capabilities().POSIXEnabled || len(drvRR.Capabilities().GroupKinds) != 2 {
		t.Fatalf("unexpected OpenLDAP metadata/capabilities: %+v", drvRR.Capabilities())
	}

	ctx := t.Context()
	alice, err := drvRR.CreateUser(ctx, directory.CreateUserInput{
		Username:          "alice",
		DisplayName:       "Alice Smith",
		GivenName:         "Alice",
		Surname:           "Smith",
		Email:             "alice@lab.local",
		AutoAllocatePOSIX: true,
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if alice.Username != "alice" || alice.POSIX == nil || *alice.POSIX.UIDNumber != 10000 || *alice.POSIX.GIDNumber != 10000 {
		t.Fatalf("unexpected created user: %+v", alice)
	}
	if dc1.connCount.Load() != 1 || dc2.connCount.Load() != 0 {
		t.Fatalf("CreateUser must reuse single connection (dc1=1, dc2=0), got dc1=%d dc2=%d", dc1.connCount.Load(), dc2.connCount.Load())
	}

	// Switch to priority mode for deterministic remaining checks against dc1.
	drv := newMockOpenLDAPDriver(t, []string{dc1.URL(), dc2.URL()}, config.FailoverModePriority)
	if err := drv.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Duplicate user DN returns ErrAlreadyExists.
	if _, err := drv.CreateUser(ctx, directory.CreateUserInput{Username: "alice", AutoAllocatePOSIX: true}); !errors.Is(err, directory.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists creating duplicate user, got %v", err)
	}

	// SetPassword over plain ldap:// must be refused with ErrTLSRequired.
	if err := drv.SetPassword(ctx, alice.DN, "NewPass123!", false); !errors.Is(err, directory.ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired on plain ldap SetPassword, got %v", err)
	}

	// UpdateUser (profile + POSIX).
	newTitle := "Lead Engineer"
	newUID := int64(10050)
	updated, err := drv.UpdateUser(ctx, alice.DN, directory.UpdateUserInput{
		Title: &newTitle,
		POSIX: &directory.POSIXUser{UIDNumber: &newUID, HomeDirectory: "/srv/alice", LoginShell: "/bin/zsh"},
	})
	if err != nil || updated.Title != newTitle || updated.POSIX == nil || *updated.POSIX.UIDNumber != 10050 {
		t.Fatalf("UpdateUser failed: u=%+v err=%v", updated, err)
	}

	// Create both groupOfNames and posixGroup, manage membership, and verify AuthenticateUser resolves both.
	gNames, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:        "admins",
		Kind:        GroupKindGroupOfNames,
		Description: "Admin group",
	})
	if err != nil || gNames.Kind != GroupKindGroupOfNames {
		t.Fatalf("CreateGroup(groupOfNames) failed: g=%+v err=%v", gNames, err)
	}
	gPosix, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:              "devs",
		Kind:              GroupKindPosixGroup,
		AutoAllocatePOSIX: true,
	})
	if err != nil || gPosix.Kind != GroupKindPosixGroup || gPosix.GIDNumber == nil {
		t.Fatalf("CreateGroup(posixGroup) failed: g=%+v err=%v", gPosix, err)
	}

	// Add & remove membership on both group kinds.
	if err := drv.AddGroupMember(ctx, gNames.DN, alice.DN); err != nil {
		t.Fatalf("AddGroupMember(groupOfNames): %v", err)
	}
	if err := drv.AddGroupMember(ctx, gPosix.DN, alice.DN); err != nil {
		t.Fatalf("AddGroupMember(posixGroup): %v", err)
	}

	// AuthenticateUser (valid & wrong password) resolves both groups.
	ident, err := drv.AuthenticateUser(ctx, "alice", "good-pass")
	if err != nil || ident.Username != "alice" || len(ident.Groups) != 2 {
		t.Fatalf("AuthenticateUser failed: ident=%+v err=%v", ident, err)
	}
	if _, err := drv.AuthenticateUser(ctx, "alice", "wrong-pass"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// GetGroup enriches members for both kinds.
	gNamesFull, err := drv.GetGroup(ctx, gNames.DN)
	if err != nil || gNamesFull.MemberCount != 1 {
		t.Fatalf("GetGroup(groupOfNames) expected 1 member, got %+v (err=%v)", gNamesFull, err)
	}
	gPosixFull, err := drv.GetGroup(ctx, gPosix.DN)
	if err != nil || gPosixFull.MemberCount != 1 {
		t.Fatalf("GetGroup(posixGroup) expected 1 member, got %+v (err=%v)", gPosixFull, err)
	}

	// ListUsers & ListGroups filters.
	allUsers, err := drv.ListUsers(ctx, directory.UserQuery{Search: "ali", Status: "enabled", POSIX: "with", All: true})
	if err != nil || allUsers.Total != 1 {
		t.Fatalf("ListUsers filtered failed: res=%+v err=%v", allUsers, err)
	}
	posixGroups, err := drv.ListGroups(ctx, directory.GroupQuery{Kind: GroupKindPosixGroup, Search: "dev", All: true})
	if err != nil || posixGroups.Total != 1 {
		t.Fatalf("ListGroups filtered failed: res=%+v err=%v", posixGroups, err)
	}

	// UpdateGroup description and GID.
	newDesc := "Developers"
	newGID := int64(10200)
	ug, err := drv.UpdateGroup(ctx, gPosix.DN, directory.UpdateGroupInput{Description: &newDesc, GIDNumber: &newGID})
	if err != nil || ug.Description != newDesc || ug.GIDNumber == nil || *ug.GIDNumber != 10200 {
		t.Fatalf("UpdateGroup failed: g=%+v err=%v", ug, err)
	}

	// Remove members & delete groups.
	if err := drv.RemoveGroupMember(ctx, gNames.DN, alice.DN); err != nil {
		t.Fatalf("RemoveGroupMember(groupOfNames): %v", err)
	}
	if err := drv.RemoveGroupMember(ctx, gPosix.DN, alice.DN); err != nil {
		t.Fatalf("RemoveGroupMember(posixGroup): %v", err)
	}
	if err := drv.DeleteGroup(ctx, gNames.DN); err != nil {
		t.Fatalf("DeleteGroup(groupOfNames): %v", err)
	}
	if err := drv.DeleteGroup(ctx, gPosix.DN); err != nil {
		t.Fatalf("DeleteGroup(posixGroup): %v", err)
	}

	// DisableUser with Archive OU, SetUserFlags, UnlockUser, MoveObject, DeleteUser.
	if err := drv.DisableUser(ctx, alice.DN, "ou=disabled,dc=lab,dc=local"); err != nil {
		t.Fatalf("DisableUser: %v", err)
	}
	archivedDN := "uid=alice,ou=disabled,dc=lab,dc=local"
	disUser, err := drv.GetUser(ctx, archivedDN)
	if err != nil || disUser.Enabled {
		t.Fatalf("expected disabled user at archive DN, got %+v (err=%v)", disUser, err)
	}
	enabledTrue := true
	if err := drv.SetUserFlags(ctx, archivedDN, directory.UACUpdate{Enabled: &enabledTrue}); err != nil {
		t.Fatalf("SetUserFlags(enable): %v", err)
	}
	if err := drv.UnlockUser(ctx, archivedDN); err != nil {
		t.Fatalf("UnlockUser: %v", err)
	}
	movedDN, err := drv.MoveObject(ctx, archivedDN, "ou=users,dc=lab,dc=local")
	if err != nil || movedDN != alice.DN {
		t.Fatalf("MoveObject back to users failed: dn=%q err=%v", movedDN, err)
	}
	if err := drv.DeleteUser(ctx, movedDN); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := drv.GetUser(ctx, movedDN); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestOpenLDAPOUTreeAndUPGMode(t *testing.T) {
	dc1 := newMockOpenLDAPServer(t)
	dc1.seed("dc=lab,dc=local", map[string][]string{"objectClass": {"top", "domain"}, "dc": {"lab"}})
	dc1.seed("ou=users,dc=lab,dc=local", map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"users"}})
	dc1.seed("ou=groups,dc=lab,dc=local", map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"groups"}})
	dc1.seed("cn=staff,ou=groups,dc=lab,dc=local", map[string][]string{
		"objectClass": {"top", "posixGroup"},
		"cn":          {"staff"},
		"gidNumber":   {"10000"},
	})

	drv := newMockOpenLDAPDriver(t, []string{dc1.URL()}, config.FailoverModePriority)
	drv.cfg.POSIX.UserPrivateGroup = true
	ctx := t.Context()

	// OU CRUD + tree + non-empty deletion error.
	ou, err := drv.CreateOU(ctx, "ou=users,dc=lab,dc=local", "dept", "Dept OU")
	if err != nil {
		t.Fatalf("CreateOU: %v", err)
	}
	renamedDN, err := drv.RenameOU(ctx, ou.DN, "dept2")
	if err != nil {
		t.Fatalf("RenameOU: %v", err)
	}
	tree, err := drv.ListOUTree(ctx, "")
	if err != nil || len(tree) != 1 || len(tree[0].Children) < 2 {
		t.Fatalf("unexpected OU tree: %+v (err=%v)", tree, err)
	}

	// UPG user skips group GID 10000 -> gets uidNumber=10001, gidNumber=10001.
	u, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "upguser",
		TargetOU:          renamedDN,
		AutoAllocatePOSIX: true,
	})
	if err != nil || u.POSIX == nil || *u.POSIX.UIDNumber != 10001 || *u.POSIX.GIDNumber != 10001 {
		t.Fatalf("expected UPG user uid=10001 gid=10001, got %+v (err=%v)", u, err)
	}

	// Non-empty OU deletion must return ErrNotEmpty.
	if err := drv.DeleteOU(ctx, renamedDN); !errors.Is(err, directory.ErrNotEmpty) {
		t.Fatalf("expected ErrNotEmpty deleting non-empty OU, got %v", err)
	}

	// NextFreePOSIXID and CheckPOSIXIDUnique respect UPG exclusions.
	nextUID, err := drv.NextFreePOSIXID(ctx, directory.POSIXIDUID)
	if err != nil || nextUID != 10002 {
		t.Fatalf("expected NextFreePOSIXID(uid)=10002, got %d (err=%v)", nextUID, err)
	}
	nextGID, err := drv.NextFreePOSIXID(ctx, directory.POSIXIDGID)
	if err != nil || nextGID != 10002 {
		t.Fatalf("expected NextFreePOSIXID(gid)=10002, got %d (err=%v)", nextGID, err)
	}
	ok, err := drv.CheckPOSIXIDUnique(ctx, directory.POSIXIDGID, 10000, "")
	if err != nil || ok {
		t.Fatalf("expected group gid 10000 not unique, got ok=%v err=%v", ok, err)
	}

	// Cleanup user -> DeleteOU succeeds.
	if err := drv.DeleteUser(ctx, u.DN); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if err := drv.DeleteOU(ctx, renamedDN); err != nil {
		t.Fatalf("DeleteOU: %v", err)
	}
}

func TestOpenLDAPProfileFieldsAndTelegramAuxClass(t *testing.T) {
	dc := newMockOpenLDAPServer(t)
	dc.seed("dc=lab,dc=local", map[string][]string{"objectClass": {"top", "domain"}, "dc": {"lab"}})
	dc.seed("ou=users,dc=lab,dc=local", map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"users"}})
	dc.seed("", map[string][]string{"subschemaSubentry": {"cn=Subschema"}})
	dc.seed("cn=Subschema", map[string][]string{
		"objectClass": {"top", "subschema"},
		"attributeTypes": {
			`( 0.9.2342.19200300.100.1.41 NAME 'mobile' SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )`,
			`( 2.5.4.7 NAME 'l' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )`,
		},
		"objectClasses": {
			`( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )`,
			`( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP top STRUCTURAL MUST ( cn $ sn ) MAY ( uid $ mail $ mobile $ o $ l ) )`,
		},
	})

	ctx := t.Context()
	drv := newMockOpenLDAPDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drv.RefreshSchema(ctx)
	if drv.Capabilities().SupportsTelegram || drv.Capabilities().SupportsMiddleName || drv.Capabilities().SupportsOtherMailbox {
		t.Fatalf("expected SupportsTelegram=false, SupportsMiddleName=false, SupportsOtherMailbox=false on stock OpenLDAP schema, got %+v", drv.Capabilities())
	}

	u, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "jdoe",
		CN:                "John Doe",
		Mobile:            "+49-170-1234567",
		Company:           "OpenLab",
		Locality:          "Hamburg",
		AutoAllocatePOSIX: true,
		POSIX:             &directory.POSIXUser{Gecos: "John Doe"},
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if u.CN != "John Doe" || u.Mobile != "+49-170-1234567" || u.Company != "OpenLab" || u.Locality != "Hamburg" || u.POSIX == nil || u.POSIX.Gecos != "John Doe" {
		t.Fatalf("unexpected profile fields: %+v", u)
	}

	// Updating CN in OpenLDAP mutates cn in place without changing uid RDN, and ClearGecos clears gecos.
	newCN := "John M. Doe"
	updCN, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{
		CN:    &newCN,
		POSIX: &directory.POSIXUser{ClearGecos: true},
	})
	if err != nil || updCN.CN != newCN || updCN.DN != u.DN || updCN.POSIX == nil || updCN.POSIX.Gecos != "" {
		t.Fatalf("unexpected CN/ClearGecos update: %+v (err=%v)", updCN, err)
	}

	// Non-ASCII gecos is rejected.
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{
		POSIX: &directory.POSIXUser{Gecos: "Иван"},
	}); err == nil {
		t.Fatal("expected error for non-ASCII gecos")
	}

	badTg := "@jdoe"
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{Telegram: &badTg}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported updating telegram when unsupported, got %v", err)
	}
	badMN := "Petrovich"
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{MiddleName: &badMN}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported updating middleName when unsupported, got %v", err)
	}
	badOM := "alt@example.com"
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{OtherMailbox: &badOM}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported updating otherMailbox when unsupported, got %v", err)
	}
	invalidOM := "bad@localhost"
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{OtherMailbox: &invalidOM}); !errors.Is(err, directory.ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail for invalid otherMailbox, got %v", err)
	}

	// Add telegram, middleName, and otherMailbox via a shared AUXILIARY objectClass telegramAccount.
	dc.seed("cn=Subschema", map[string][]string{
		"objectClass": {"top", "subschema"},
		"attributeTypes": {
			`( 0.9.2342.19200300.100.1.41 NAME 'mobile' SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )`,
			`( 2.5.4.7 NAME 'l' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )`,
			`( 1.3.6.1.4.1.99999.1.1 NAME 'telegram' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )`,
			`( 2.16.840.1.113730.3.1.34 NAME 'middleName' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )`,
			`( 1.2.840.113556.1.4.651 NAME 'otherMailbox' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )`,
		},
		"objectClasses": {
			`( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )`,
			`( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP top STRUCTURAL MUST ( cn $ sn ) MAY ( uid $ mail $ mobile $ o $ l ) )`,
			`( 1.3.6.1.4.1.99999.2.1 NAME 'telegramAccount' SUP top AUXILIARY MAY ( telegram $ middleName $ otherMailbox ) )`,
		},
	})

	drv2 := newMockOpenLDAPDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drv2.RefreshSchema(ctx)
	if !drv2.Capabilities().SupportsTelegram || !drv2.Capabilities().SupportsMiddleName || !drv2.Capabilities().SupportsOtherMailbox {
		t.Fatalf("expected SupportsTelegram, SupportsMiddleName, and SupportsOtherMailbox true, got %+v", drv2.Capabilities())
	}

	// Update existing user with telegram, middleName, and otherMailbox -> attaches shared auxiliary objectClass ONCE.
	tgHandle := "@jdoe_tg"
	mnVal := "Michael"
	omVal := "jdoe.personal@example.com"
	newCity := "Berlin"
	upd, err := drv2.UpdateUser(ctx, u.DN, directory.UpdateUserInput{
		Locality:     &newCity,
		MiddleName:   &mnVal,
		OtherMailbox: &omVal,
		Telegram:     &tgHandle,
	})
	if err != nil {
		t.Fatalf("UpdateUser with telegram, middleName, and otherMailbox failed: %v", err)
	}
	if upd.Locality != "Berlin" || upd.Telegram != "@jdoe_tg" || upd.MiddleName != "Michael" || upd.OtherMailbox != "jdoe.personal@example.com" {
		t.Fatalf("unexpected updated user: %+v", upd)
	}
	found, err := drv2.ListUsers(ctx, directory.UserQuery{Search: "jdoe.personal", All: true})
	if err != nil || found.Total != 1 || found.Items[0].OtherMailbox != "jdoe.personal@example.com" {
		t.Fatalf("expected ListUsers search by otherMailbox to find user, got %+v (err=%v)", found, err)
	}
	dc.mu.Lock()
	entry := dc.entries[strings.ToLower(u.DN)]
	dc.mu.Unlock()
	auxCount := 0
	for _, oc := range entry.Attrs["objectClass"] {
		if oc == "telegramAccount" {
			auxCount++
		}
	}
	if auxCount != 1 {
		t.Fatalf("expected telegramAccount auxiliary objectClass attached exactly once, got %v", entry.Attrs["objectClass"])
	}

	// Create new user with telegram and otherMailbox attaches auxiliary class on Add.
	u2, err := drv2.CreateUser(ctx, directory.CreateUserInput{
		Username:     "jane",
		Mobile:       "+49-170-9999999",
		Company:      "OpenLab",
		Locality:     "Cologne",
		OtherMailbox: "jane.alt@example.com",
		Telegram:     "@jane_tg",
	})
	if err != nil {
		t.Fatalf("CreateUser with telegram and otherMailbox failed: %v", err)
	}
	if u2.Telegram != "@jane_tg" || u2.OtherMailbox != "jane.alt@example.com" || u2.Locality != "Cologne" || u2.Mobile != "+49-170-9999999" {
		t.Fatalf("unexpected created user with telegram/otherMailbox: %+v", u2)
	}

	// Clear telegram and otherMailbox cleanly.
	empty := ""
	cleared, err := drv2.UpdateUser(ctx, u2.DN, directory.UpdateUserInput{Telegram: &empty, OtherMailbox: &empty})
	if err != nil || cleared.Telegram != "" || cleared.OtherMailbox != "" {
		t.Fatalf("expected telegram and otherMailbox cleared, got %+v (err=%v)", cleared, err)
	}
}

func TestDefaultCNUsernameAndOverride(t *testing.T) {
	ctx := t.Context()
	dc := newMockOpenLDAPServer(t)

	// 1. Default mode ("display_name"): CN defaults to DisplayName when omitted.
	drvDisplay := newMockOpenLDAPDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	uDisplay, err := drvDisplay.CreateUser(ctx, directory.CreateUserInput{
		Username:    "asmith",
		DisplayName: "Alice Smith",
	})
	if err != nil {
		t.Fatalf("CreateUser(display_name mode) failed: %v", err)
	}
	if uDisplay.CN != "Alice Smith" || uDisplay.DisplayName != "Alice Smith" {
		t.Fatalf("expected CN from DisplayName, got %+v", uDisplay)
	}

	// 2. Username mode ("username"): CN defaults to uid while preserving DisplayName.
	drvUser := newMockOpenLDAPDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drvUser.cfg.LDAP.DefaultCN = config.DefaultCNUsername

	uAuto, err := drvUser.CreateUser(ctx, directory.CreateUserInput{
		Username:    "jdoe",
		DisplayName: "John Doe",
	})
	if err != nil {
		t.Fatalf("CreateUser(username mode) failed: %v", err)
	}
	if uAuto.CN != "jdoe" || uAuto.DisplayName != "John Doe" || uAuto.DN != "uid=jdoe,ou=users,dc=lab,dc=local" {
		t.Fatalf("expected CN=jdoe with DisplayName=John Doe, got %+v", uAuto)
	}

	// 3. Explicit CN still overrides default_cn=username.
	uOverride, err := drvUser.CreateUser(ctx, directory.CreateUserInput{
		Username:    "mbrown",
		CN:          "Max Brown Custom",
		DisplayName: "Max Brown",
	})
	if err != nil {
		t.Fatalf("CreateUser(explicit override) failed: %v", err)
	}
	if uOverride.CN != "Max Brown Custom" || uOverride.DisplayName != "Max Brown" {
		t.Fatalf("expected explicit CN override, got %+v", uOverride)
	}
}

func TestOfficeRoomNumberAndPOSIXOptOut(t *testing.T) {
	ctx := t.Context()
	dc := newMockOpenLDAPServer(t)
	drv := newMockOpenLDAPDriver(t, []string{dc.URL()}, config.FailoverModePriority)

	if !drv.Capabilities().SupportsRoomNumber {
		t.Fatal("expected OpenLDAP inetOrgPerson to report SupportsRoomNumber=true")
	}

	// AutoAllocatePOSIX=false with no POSIX identity fields creates inetOrgPerson without posixAccount.
	u, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "nopoix",
		DisplayName:       "No POSIX User",
		Office:            "HQ-2",
		RoomNumber:        "205",
		AutoAllocatePOSIX: false,
	})
	if err != nil {
		t.Fatalf("CreateUser without POSIX failed: %v", err)
	}
	if u.Office != "HQ-2" || u.RoomNumber != "205" || u.POSIX != nil {
		t.Fatalf("expected Office=HQ-2 RoomNumber=205 POSIX=nil, got %+v", u)
	}

	foundOffice, err := drv.ListUsers(ctx, directory.UserQuery{Search: "HQ-2", POSIX: "without", All: true})
	if err != nil || foundOffice.Total != 1 {
		t.Fatalf("expected search by office under POSIX=without, got %+v (err=%v)", foundOffice, err)
	}
	foundRoom, err := drv.ListUsers(ctx, directory.UserQuery{Search: "205", All: true})
	if err != nil || foundRoom.Total != 1 {
		t.Fatalf("expected search by roomNumber, got %+v (err=%v)", foundRoom, err)
	}

	newOffice := "HQ-3"
	newRoom := "308"
	upd, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{Office: &newOffice, RoomNumber: &newRoom})
	if err != nil || upd.Office != "HQ-3" || upd.RoomNumber != "308" {
		t.Fatalf("UpdateUser(office, roomNumber) failed: u=%+v err=%v", upd, err)
	}
}

func TestOpenLDAPRejectsADOnlyGroupOperations(t *testing.T) {
	ctx := t.Context()
	dc := newMockOpenLDAPServer(t)
	drv := newMockOpenLDAPDriver(t, []string{dc.URL()}, config.FailoverModePriority)

	caps := drv.Capabilities()
	if caps.SupportsADGroupTypes || caps.SupportsNestedGroups || caps.SupportsPrimaryGroup || caps.SupportsGroupMail {
		t.Fatalf("expected AD-only group capabilities false on OpenLDAP, got %+v", caps)
	}
	if err := drv.SetUserPrimaryGroup(ctx, "uid=alice,ou=users,dc=lab,dc=local", "cn=devs,ou=groups,dc=lab,dc=local"); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported on SetUserPrimaryGroup, got %v", err)
	}
	if _, err := drv.ListEffectiveGroupMembers(ctx, "cn=devs,ou=groups,dc=lab,dc=local", 1, 25); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported on ListEffectiveGroupMembers, got %v", err)
	}
	if _, err := drv.CreateGroup(ctx, directory.CreateGroupInput{Name: "adonly", GroupCategory: directory.GroupCategoryDistribution}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported creating AD-typed group on OpenLDAP, got %v", err)
	}
	cat := directory.GroupCategorySecurity
	if _, err := drv.UpdateGroup(ctx, "cn=devs,ou=groups,dc=lab,dc=local", directory.UpdateGroupInput{GroupCategory: &cat}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported updating AD group category on OpenLDAP, got %v", err)
	}
}

func TestOpenLDAPListUsersTelephoneSearchAndFieldFilters(t *testing.T) {
	ctx := t.Context()
	dc := newMockOpenLDAPServer(t)
	dc.seed("uid=alice,ou=users,dc=lab,dc=local", map[string][]string{
		"objectClass":      {"top", "person", "organizationalPerson", "inetOrgPerson"},
		"uid":              {"alice"},
		"cn":               {"Alice"},
		"sn":               {"Smith"},
		"departmentNumber": {"Engineering"},
		"telephoneNumber":  {"+49-30-123456"},
		"mobile":           {"+49-170-123456"},
	})
	dc.seed("uid=bob,ou=users,dc=lab,dc=local", map[string][]string{
		"objectClass":      {"top", "person", "organizationalPerson", "inetOrgPerson"},
		"uid":              {"bob"},
		"cn":               {"Bob"},
		"sn":               {"Jones"},
		"departmentNumber": {"Engineering"},
	})

	drv := newMockOpenLDAPDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	byPhone, err := drv.ListUsers(ctx, directory.UserQuery{Search: "123456", All: true})
	if err != nil || byPhone.Total != 1 || byPhone.Items[0].Username != "alice" {
		t.Fatalf("expected OpenLDAP search by telephoneNumber to find alice, got %+v (err=%v)", byPhone, err)
	}
	noPhone, err := drv.ListUsers(ctx, directory.UserQuery{
		FieldFilters: []directory.UserFieldFilter{
			{Field: "department", Op: directory.FilterOpEquals, Value: "engineering"},
			{Field: "telephoneNumber", Op: directory.FilterOpEmpty},
		},
		All: true,
	})
	if err != nil || noPhone.Total != 1 || noPhone.Items[0].Username != "bob" {
		t.Fatalf("expected OpenLDAP filter department=engineering + telephoneNumber:empty to find bob, got %+v (err=%v)", noPhone, err)
	}
}
