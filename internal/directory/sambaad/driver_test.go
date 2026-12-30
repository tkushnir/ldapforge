package sambaad

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
)

// Minimal pure-Go BER LDAP responder for deterministic driver unit tests.
type mockLDAPEntry struct {
	DN    string
	Attrs map[string][]string
}

type mockLDAPServer struct {
	ln           net.Listener
	connCount    atomic.Int64
	mu           sync.Mutex
	entries      map[string]mockLDAPEntry
	lastAddAttrs map[string][]string
	forceAddCode byte
	forceNoEntry bool
}

func newMockLDAPServer(t *testing.T) *mockLDAPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ldap: %v", err)
	}
	s := &mockLDAPServer{
		ln:      ln,
		entries: make(map[string]mockLDAPEntry),
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockLDAPServer) URL() string {
	return "ldap://" + s.ln.Addr().String()
}

func (s *mockLDAPServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.connCount.Add(1)
		go s.handleConn(conn)
	}
}

func (s *mockLDAPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	for {
		tag, body, err := readTLV(conn)
		if err != nil {
			return
		}
		if tag != 0x30 {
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
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x61, 0, ""))
		case 0x42: // UnbindRequest
			return
		case 0x68: // AddRequest
			s.handleAdd(conn, msgID, opBody)
		case 0x66: // ModifyRequest
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x67, 0, ""))
		case 0x4a: // DelRequest (APPLICATION 10, primitive)
			dn := string(opBody)
			s.mu.Lock()
			delete(s.entries, strings.ToLower(dn))
			s.mu.Unlock()
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x6b, 0, ""))
		case 0x6c: // ModifyDNRequest
			s.handleModifyDN(conn, msgID, opBody)
		case 0x63: // SearchRequest
			s.handleSearch(conn, msgID, opBody)
		default:
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x65, 0, ""))
		}
	}
}

func (s *mockLDAPServer) handleAdd(conn net.Conn, msgID int, opBody []byte) {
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
	s.lastAddAttrs = attrs
	if s.forceAddCode != 0 {
		code := s.forceAddCode
		s.mu.Unlock()
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x69, code, "00002071: problem 6005 (ENTRY_EXISTS)"))
		return
	}
	s.entries[strings.ToLower(dn)] = mockLDAPEntry{DN: dn, Attrs: attrs}
	s.mu.Unlock()
	_, _ = conn.Write(encodeLDAPResult(msgID, 0x69, 0, ""))
}

func (s *mockLDAPServer) handleModifyDN(conn net.Conn, msgID int, opBody []byte) {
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
	if e, ok := s.entries[strings.ToLower(oldDN)]; ok {
		delete(s.entries, strings.ToLower(oldDN))
		e.DN = newDN
		s.entries[strings.ToLower(newDN)] = e
	}
	s.mu.Unlock()
	_, _ = conn.Write(encodeLDAPResult(msgID, 0x6d, 0, ""))
}

func (s *mockLDAPServer) handleSearch(conn net.Conn, msgID int, opBody []byte) {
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
	baseDN := string(baseBytes)

	s.mu.Lock()
	if s.forceNoEntry {
		s.mu.Unlock()
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x65, byte(ldap.LDAPResultNoSuchObject), "not replicated yet"))
		return
	}
	var matched []mockLDAPEntry
	if scope == ldap.ScopeBaseObject {
		e, ok := s.entries[strings.ToLower(baseDN)]
		s.mu.Unlock()
		if !ok {
			_, _ = conn.Write(encodeLDAPResult(msgID, 0x65, byte(ldap.LDAPResultNoSuchObject), "no such object"))
			return
		}
		matched = append(matched, e)
	} else {
		for _, e := range s.entries {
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

func matchBERFilter(tag byte, body []byte, e mockLDAPEntry) bool {
	switch tag {
	case 0xa0: // AND
		r := bytes.NewReader(body)
		for r.Len() > 0 {
			ct, cb, err := readTLV(r)
			if err != nil {
				return false
			}
			if !matchBERFilter(ct, cb, e) {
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

func encodeSearchEntry(msgID int, e mockLDAPEntry) []byte {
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

func newMockDriver(t *testing.T, urls []string, failoverMode string) *Driver {
	t.Helper()
	cfg := &config.Config{
		LDAP: config.LDAPConfig{
			Driver:        config.DriverSambaAD,
			URLs:          urls,
			FailoverMode:  failoverMode,
			AllowInsecure: true,
			BaseDN:        "DC=lab,DC=local",
			BindDN:        "CN=svc,CN=Users,DC=lab,DC=local",
			BindPassword:  "secret",
			UserBaseDN:    "OU=Users,DC=lab,DC=local",
			GroupBaseDN:   "OU=Groups,DC=lab,DC=local",
			UPNDomain:     "lab.local",
			Timeout:       5 * time.Second,
			PageSize:      500,
		},
		POSIX: config.POSIXConfig{
			Mode:            config.POSIXModeRFC2307,
			AutoAllocate:    true,
			UIDMin:          10000,
			UIDMax:          60000,
			GIDMin:          10000,
			GIDMax:          60000,
			DefaultShell:    "/bin/bash",
			HomeDirTemplate: "/home/{{.Username}}",
			NISDomain:       "lab",
		},
	}
	cm, err := directory.NewConnManager(cfg.LDAP)
	if err != nil {
		t.Fatalf("NewConnManager: %v", err)
	}
	guard := directory.NewGuardrails(cfg.LDAP.BaseDN, cfg.LDAP.BindDN, cfg.Guardrails.ProtectedObjects)
	return &Driver{cfg: cfg, cm: cm, guard: guard}
}

func TestSingleConnectionReadYourOwnWritesAndNISDomain(t *testing.T) {
	dc1 := newMockLDAPServer(t)
	dc2 := newMockLDAPServer(t)
	dc2.forceNoEntry = true // simulates lagging replica returning 404 NoSuchObject

	// Even with round_robin enabled, a write operation must read back on the SAME DC connection.
	drv := newMockDriver(t, []string{dc1.URL(), dc2.URL()}, config.FailoverModeRoundRobin)
	ctx := context.Background()

	// Seed a user that already uses gidNumber=10000 (must NOT block group creation with gidNumber=10000!).
	dc1.mu.Lock()
	dc1.entries[strings.ToLower("CN=alice,OU=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=alice,OU=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":    {"top", "person", "organizationalPerson", "user"},
			"cn":             {"alice"},
			"sAMAccountName": {"alice"},
			"uidNumber":      {"10001"},
			"gidNumber":      {"10000"},
		},
	}
	dc1.mu.Unlock()

	gid := int64(10000)
	grp, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:        "engineering",
		Description: "Eng team",
		TargetOU:    "OU=Groups,DC=lab,DC=local",
		GIDNumber:   &gid,
	})
	if err != nil {
		t.Fatalf("CreateGroup failed despite single-conn read-back and user-only gidNumber: %v", err)
	}
	if grp.Name != "engineering" || grp.GIDNumber == nil || *grp.GIDNumber != 10000 {
		t.Fatalf("unexpected created group: %+v", grp)
	}
	if dc1.connCount.Load() != 1 || dc2.connCount.Load() != 0 {
		t.Fatalf("CreateGroup must dial exactly once (dc1=1, dc2=0), got dc1=%d dc2=%d", dc1.connCount.Load(), dc2.connCount.Load())
	}
	dc1.mu.Lock()
	nisVals := dc1.lastAddAttrs["msSFU30NisDomain"]
	dc1.mu.Unlock()
	if len(nisVals) != 1 || nisVals[0] != "lab" {
		t.Fatalf("expected msSFU30NisDomain=[lab] in AddRequest, got %v", nisVals)
	}

	// Switch to priority mode for subsequent single-connection checks (always hits dc1, never dc2).
	drvPrio := newMockDriver(t, []string{dc1.URL(), dc2.URL()}, config.FailoverModePriority)
	before := dc1.connCount.Load()
	desc := "Updated"
	if _, err := drvPrio.UpdateGroup(ctx, grp.DN, directory.UpdateGroupInput{Description: &desc}); err != nil {
		t.Fatalf("UpdateGroup failed: %v", err)
	}
	if got := dc1.connCount.Load() - before; got != 1 {
		t.Fatalf("UpdateGroup dialed %d connections, want 1", got)
	}

	before = dc1.connCount.Load()
	user, err := drvPrio.CreateUser(ctx, directory.CreateUserInput{
		Username:          "bob",
		DisplayName:       "Bob",
		TargetOU:          "OU=Users,DC=lab,DC=local",
		AutoAllocatePOSIX: true,
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if got := dc1.connCount.Load() - before; got != 1 {
		t.Fatalf("CreateUser dialed %d connections, want 1", got)
	}

	before = dc1.connCount.Load()
	title := "Engineer"
	if _, err := drvPrio.UpdateUser(ctx, user.DN, directory.UpdateUserInput{Title: &title}); err != nil {
		t.Fatalf("UpdateUser failed: %v", err)
	}
	if got := dc1.connCount.Load() - before; got != 1 {
		t.Fatalf("UpdateUser dialed %d connections, want 1", got)
	}

	before = dc1.connCount.Load()
	if err := drvPrio.DisableUser(ctx, user.DN, "OU=Disabled,DC=lab,DC=local"); err != nil {
		t.Fatalf("DisableUser failed: %v", err)
	}
	if got := dc1.connCount.Load() - before; got != 1 {
		t.Fatalf("DisableUser dialed %d connections, want 1", got)
	}

	before = dc1.connCount.Load()
	archivedDN := "CN=Bob,OU=Disabled,DC=lab,DC=local"
	if err := drvPrio.DeleteUser(ctx, archivedDN); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
	if got := dc1.connCount.Load() - before; got != 1 {
		t.Fatalf("DeleteUser dialed %d connections, want 1", got)
	}

	before = dc1.connCount.Load()
	if err := drvPrio.DeleteGroup(ctx, grp.DN); err != nil {
		t.Fatalf("DeleteGroup failed: %v", err)
	}
	if got := dc1.connCount.Load() - before; got != 1 {
		t.Fatalf("DeleteGroup dialed %d connections, want 1", got)
	}
	if dc2.connCount.Load() != 0 {
		t.Fatalf("expected priority mode to never hit lagging dc2, got %d conns", dc2.connCount.Load())
	}
}

func TestAlreadyExistsDiagnosticReportsConflictingSAMAccountName(t *testing.T) {
	dc1 := newMockLDAPServer(t)
	dc1.forceAddCode = byte(ldap.LDAPResultEntryAlreadyExists)
	dc1.mu.Lock()
	dc1.entries[strings.ToLower("CN=it,OU=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=it,OU=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":    {"top", "person", "organizationalPerson", "user"},
			"cn":             {"it"},
			"sAMAccountName": {"it"},
		},
	}
	dc1.mu.Unlock()

	drv := newMockDriver(t, []string{dc1.URL()}, config.FailoverModePriority)
	_, err := drv.CreateGroup(context.Background(), directory.CreateGroupInput{
		Name:     "it",
		TargetOU: "OU=Groups,DC=lab,DC=local",
	})
	if !errors.Is(err, directory.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, `sAMAccountName "it"`) || !strings.Contains(msg, "by user") || !strings.Contains(msg, "CN=it,OU=Users,DC=lab,DC=local") {
		t.Fatalf("expected detailed sAMAccountName user conflict diagnostic, got %q", msg)
	}
	if dc1.connCount.Load() != 1 {
		t.Fatalf("expected conflict diagnostic lookup to reuse the same connection, got %d conns", dc1.connCount.Load())
	}
}

func TestPOSIXGIDAllocationIgnoresUserOnlyGIDNumber(t *testing.T) {
	dc1 := newMockLDAPServer(t)
	dc1.mu.Lock()
	// User carries primary gidNumber=10000, but NO group exists with gidNumber=10000.
	dc1.entries[strings.ToLower("CN=alice,OU=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=alice,OU=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass": {"top", "person", "organizationalPerson", "user"},
			"cn":          {"alice"},
			"uidNumber":   {"10000"},
			"gidNumber":   {"10000"},
		},
	}
	dc1.mu.Unlock()

	drv := newMockDriver(t, []string{dc1.URL()}, config.FailoverModePriority)
	ctx := context.Background()

	nextGID, err := drv.NextFreePOSIXID(ctx, directory.POSIXIDGID)
	if err != nil {
		t.Fatalf("NextFreePOSIXID(gid): %v", err)
	}
	if nextGID != 10000 {
		t.Fatalf("expected NextFreePOSIXID(gid)=10000 when gidNumber 10000 is only on a user, got %d", nextGID)
	}

	unique, err := drv.CheckPOSIXIDUnique(ctx, directory.POSIXIDGID, 10000, "")
	if err != nil || !unique {
		t.Fatalf("expected CheckPOSIXIDUnique(gid, 10000)=true, got unique=%v err=%v", unique, err)
	}

	// Once a group takes gidNumber=10000, both uniqueness and next allocation must see it.
	gid := int64(10000)
	if _, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:      "staff",
		TargetOU:  "OU=Groups,DC=lab,DC=local",
		GIDNumber: &gid,
	}); err != nil {
		t.Fatalf("CreateGroup(staff, gid=10000): %v", err)
	}
	if _, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:      "staff-dup",
		TargetOU:  "OU=Groups,DC=lab,DC=local",
		GIDNumber: &gid,
	}); !errors.Is(err, directory.ErrDuplicatePOSIXID) {
		t.Fatalf("expected ErrDuplicatePOSIXID for second group with gid 10000, got %v", err)
	}
	nextGID2, err := drv.NextFreePOSIXID(ctx, directory.POSIXIDGID)
	if err != nil || nextGID2 != 10001 {
		t.Fatalf("expected NextFreePOSIXID(gid)=10001 after group took 10000, got %d (err=%v)", nextGID2, err)
	}
}

func TestPOSIXUserPrivateGroupMode(t *testing.T) {
	dc1 := newMockLDAPServer(t)
	dc1.mu.Lock()
	// Existing group occupies gidNumber=10000 inside overlapping range [10000..60000].
	dc1.entries[strings.ToLower("CN=staff,OU=Groups,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=staff,OU=Groups,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":    {"top", "group"},
			"cn":             {"staff"},
			"sAMAccountName": {"staff"},
			"gidNumber":      {"10000"},
		},
	}
	dc1.mu.Unlock()

	drv := newMockDriver(t, []string{dc1.URL()}, config.FailoverModePriority)
	drv.cfg.POSIX.UserPrivateGroup = true
	drv.cfg.POSIX.DefaultGID = 10000
	ctx := context.Background()

	// 1. Default UPG mode: auto-allocated user skips group GID 10000 and sets gidNumber == uidNumber == 10001.
	alice, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "alice",
		DisplayName:       "Alice",
		TargetOU:          "OU=Users,DC=lab,DC=local",
		AutoAllocatePOSIX: true,
	})
	if err != nil {
		t.Fatalf("CreateUser(alice UPG): %v", err)
	}
	if alice.POSIX == nil || alice.POSIX.UIDNumber == nil || alice.POSIX.GIDNumber == nil {
		t.Fatalf("expected POSIX UID and GID on UPG user, got %+v", alice.POSIX)
	}
	if *alice.POSIX.UIDNumber != 10001 || *alice.POSIX.GIDNumber != 10001 {
		t.Fatalf("expected alice uidNumber=10001 gidNumber=10001, got uid=%d gid=%d", *alice.POSIX.UIDNumber, *alice.POSIX.GIDNumber)
	}

	// 2. Per-user opt-out: UserPrivateGroup=false falls back to DefaultGID=10000.
	upgFalse := false
	bob, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "bob",
		DisplayName:       "Bob",
		TargetOU:          "OU=Users,DC=lab,DC=local",
		AutoAllocatePOSIX: true,
		UserPrivateGroup:  &upgFalse,
	})
	if err != nil {
		t.Fatalf("CreateUser(bob non-UPG): %v", err)
	}
	if bob.POSIX == nil || bob.POSIX.UIDNumber == nil || bob.POSIX.GIDNumber == nil {
		t.Fatalf("expected POSIX UID and GID on bob, got %+v", bob.POSIX)
	}
	if *bob.POSIX.UIDNumber != 10002 || *bob.POSIX.GIDNumber != 10000 {
		t.Fatalf("expected bob uidNumber=10002 gidNumber=10000 (DefaultGID), got uid=%d gid=%d", *bob.POSIX.UIDNumber, *bob.POSIX.GIDNumber)
	}

	// 3. Manual UPG UID colliding with existing group GID 10000 must fail with ErrDuplicatePOSIXID.
	upgTrue := true
	collidingUID := int64(10000)
	_, err = drv.CreateUser(ctx, directory.CreateUserInput{
		Username:         "carol",
		DisplayName:      "Carol",
		TargetOU:         "OU=Users,DC=lab,DC=local",
		UserPrivateGroup: &upgTrue,
		POSIX:            &directory.POSIXUser{UIDNumber: &collidingUID},
	})
	if !errors.Is(err, directory.ErrDuplicatePOSIXID) || !strings.Contains(err.Error(), "existing group") {
		t.Fatalf("expected ErrDuplicatePOSIXID mentioning existing group, got %v", err)
	}

	// 4. Auto-allocating a new group in UPG mode must skip user UIDs 10001 and 10002 -> allocate 10003.
	eng, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:              "eng",
		TargetOU:          "OU=Groups,DC=lab,DC=local",
		AutoAllocatePOSIX: true,
	})
	if err != nil {
		t.Fatalf("CreateGroup(eng auto): %v", err)
	}
	if eng.GIDNumber == nil || *eng.GIDNumber != 10003 {
		t.Fatalf("expected eng gidNumber=10003 (skipping user UIDs 10001/10002), got %+v", eng.GIDNumber)
	}

	// 5. NextFreePOSIXID respects UPG exclusion in both directions.
	nextUID, err := drv.NextFreePOSIXID(ctx, directory.POSIXIDUID)
	if err != nil || nextUID != 10004 {
		t.Fatalf("expected NextFreePOSIXID(uid)=10004 (skipping group 10003), got %d (err=%v)", nextUID, err)
	}
	nextGID, err := drv.NextFreePOSIXID(ctx, directory.POSIXIDGID)
	if err != nil || nextGID != 10004 {
		t.Fatalf("expected NextFreePOSIXID(gid)=10004, got %d (err=%v)", nextGID, err)
	}

	// 6. Per-user opt-in when server UserPrivateGroup=false still sets gidNumber == uidNumber.
	drv.cfg.POSIX.UserPrivateGroup = false
	dave, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "dave",
		DisplayName:       "Dave",
		TargetOU:          "OU=Users,DC=lab,DC=local",
		AutoAllocatePOSIX: true,
		UserPrivateGroup:  &upgTrue,
	})
	if err != nil {
		t.Fatalf("CreateUser(dave per-user UPG opt-in): %v", err)
	}
	if dave.POSIX == nil || dave.POSIX.UIDNumber == nil || dave.POSIX.GIDNumber == nil {
		t.Fatalf("expected POSIX UID and GID on dave, got %+v", dave.POSIX)
	}
	if *dave.POSIX.UIDNumber != 10004 || *dave.POSIX.GIDNumber != 10004 {
		t.Fatalf("expected dave uidNumber=10004 gidNumber=10004, got uid=%d gid=%d", *dave.POSIX.UIDNumber, *dave.POSIX.GIDNumber)
	}
}
