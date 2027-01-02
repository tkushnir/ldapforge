package sambaad

import (
	"bytes"
	"context"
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
		case 0x4a: // DelRequest (APPLICATION 10, primitive)
			dnKey := strings.ToLower(string(opBody))
			s.mu.Lock()
			if _, ok := s.entries[dnKey]; !ok {
				s.mu.Unlock()
				_, _ = conn.Write(encodeLDAPResult(msgID, 0x6b, byte(ldap.LDAPResultNoSuchObject), "no such object"))
				continue
			}
			hasChild := false
			suffix := "," + dnKey
			for k := range s.entries {
				if strings.HasSuffix(k, suffix) {
					hasChild = true
					break
				}
			}
			if hasChild {
				s.mu.Unlock()
				_, _ = conn.Write(encodeLDAPResult(msgID, 0x6b, byte(ldap.LDAPResultNotAllowedOnNonLeaf), "not empty"))
				continue
			}
			delete(s.entries, dnKey)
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

func (s *mockLDAPServer) handleModify(conn net.Conn, msgID int, opBody []byte) {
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
		_, _ = conn.Write(encodeLDAPResult(msgID, 0x67, 0, ""))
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
				rem := make([]string, 0, len(entry.Attrs[attrName]))
				for _, cur := range entry.Attrs[attrName] {
					if !slices.ContainsFunc(vals, func(dv string) bool { return strings.EqualFold(cur, dv) }) {
						rem = append(rem, cur)
					}
				}
				entry.Attrs[attrName] = rem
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
		if strings.HasPrefix(strings.ToUpper(string(newRDNBytes)), "CN=") {
			e.Attrs["cn"] = []string{directory.UnescapeFirstRDNValue(newDN)}
		}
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
					if strings.EqualFold(attr, "objectSid") && strings.EqualFold(DecodeObjectSID([]byte(v)), want) {
						return true
					}
				}
			}
		}
		return false
	case 0xa9: // extensibleMatch (supports memberOf:1.2.840.113556.1.4.1941:=<dn>)
		r := bytes.NewReader(body)
		var attr, want string
		for r.Len() > 0 {
			ct, cb, err := readTLV(r)
			if err != nil {
				return false
			}
			switch ct {
			case 0x82:
				attr = string(cb)
			case 0x83:
				want = string(cb)
			}
		}
		if attr == "" || want == "" {
			return false
		}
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

func TestSambaADAuthListingsOUTreeAndGuardrails(t *testing.T) {
	dc1 := newMockLDAPServer(t)
	dc1.mu.Lock()
	dc1.entries[""] = mockLDAPEntry{
		DN: "",
		Attrs: map[string][]string{
			"objectClass":          {"top"},
			"defaultNamingContext": {"DC=lab,DC=local"},
		},
	}
	dc1.entries[strings.ToLower("OU=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN:    "OU=Users,DC=lab,DC=local",
		Attrs: map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"Users"}},
	}
	dc1.entries[strings.ToLower("CN=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN:    "CN=Users,DC=lab,DC=local",
		Attrs: map[string][]string{"objectClass": {"top", "container"}, "cn": {"Users"}},
	}
	dc1.entries[strings.ToLower("CN=Hidden,CN=System,DC=lab,DC=local")] = mockLDAPEntry{
		DN:    "CN=Hidden,CN=System,DC=lab,DC=local",
		Attrs: map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"Hidden"}},
	}
	dc1.entries[strings.ToLower("CN=alice,OU=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=alice,OU=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":        {"top", "person", "organizationalPerson", "user"},
			"objectCategory":     {"person"},
			"cn":                 {"alice"},
			"sAMAccountName":     {"alice"},
			"displayName":        {"Alice Active"},
			"mail":               {"alice@lab.local"},
			"userAccountControl": {"512"},
			"uidNumber":          {"10001"},
			"gidNumber":          {"10001"},
			"memberOf":           {"CN=Admins,OU=Groups,DC=lab,DC=local"},
		},
	}
	dc1.entries[strings.ToLower("CN=bob,OU=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=bob,OU=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":                        {"top", "person", "organizationalPerson", "user"},
			"objectCategory":                     {"person"},
			"cn":                                 {"bob"},
			"sAMAccountName":                     {"bob"},
			"userAccountControl":                 {"514"}, // disabled
			"msDS-User-Account-Control-Computed": {"16"},  // locked
		},
	}
	dc1.entries[strings.ToLower("CN=Administrator,CN=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=Administrator,CN=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":        {"top", "person", "organizationalPerson", "user"},
			"cn":                 {"Administrator"},
			"sAMAccountName":     {"Administrator"},
			"userAccountControl": {"512"},
		},
	}
	dc1.entries[strings.ToLower("CN=Admins,OU=Groups,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=Admins,OU=Groups,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":    {"top", "group"},
			"cn":             {"Admins"},
			"sAMAccountName": {"Admins"},
			"description":    {"Admin group"},
			"member":         {"CN=alice,OU=Users,DC=lab,DC=local"},
		},
	}
	dc1.mu.Unlock()

	drv := newMockDriver(t, []string{dc1.URL()}, config.FailoverModePriority)
	ctx := t.Context()

	// Metadata, New, Ping.
	iface, err := New(drv.cfg, drv.cm, drv.guard)
	if err != nil || iface.Name() != config.DriverSambaAD || !iface.Capabilities().SupportsUAC {
		t.Fatalf("unexpected New/Capabilities: err=%v caps=%+v", err, iface.Capabilities())
	}
	if err := drv.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// AuthenticateUser (valid & invalid credentials).
	ident, err := drv.AuthenticateUser(ctx, "alice", "good-pass")
	if err != nil || ident.Username != "alice" || len(ident.Groups) == 0 {
		t.Fatalf("AuthenticateUser(alice) failed: ident=%+v err=%v", ident, err)
	}
	if _, err := drv.AuthenticateUser(ctx, "alice", "wrong-pass"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	if _, err := drv.AuthenticateUser(ctx, "ghost", "good-pass"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for unknown user, got %v", err)
	}

	// ListUsers filters: enabled, disabled, locked, POSIX with/without, search, All.
	enabledRes, err := drv.ListUsers(ctx, directory.UserQuery{Status: "enabled", POSIX: "with", Search: "ali", All: true})
	if err != nil || enabledRes.Total != 1 || enabledRes.Items[0].Username != "alice" {
		t.Fatalf("ListUsers(enabled+with) unexpected: %+v (err=%v)", enabledRes, err)
	}
	disabledRes, err := drv.ListUsers(ctx, directory.UserQuery{Status: "disabled", POSIX: "without"})
	if err != nil || disabledRes.Total != 1 || disabledRes.Items[0].Username != "bob" {
		t.Fatalf("ListUsers(disabled+without) unexpected: %+v (err=%v)", disabledRes, err)
	}
	lockedRes, err := drv.ListUsers(ctx, directory.UserQuery{Status: "locked"})
	if err != nil || lockedRes.Total != 1 || lockedRes.Items[0].Username != "bob" {
		t.Fatalf("ListUsers(locked) unexpected: %+v (err=%v)", lockedRes, err)
	}

	// GetUser found & ErrNotFound.
	if u, err := drv.GetUser(ctx, "CN=alice,OU=Users,DC=lab,DC=local"); err != nil || u.Username != "alice" {
		t.Fatalf("GetUser(alice): u=%+v err=%v", u, err)
	}
	if _, err := drv.GetUser(ctx, "CN=missing,OU=Users,DC=lab,DC=local"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// SetPassword over plain ldap:// must refuse with ErrTLSRequired.
	if err := drv.SetPassword(ctx, "CN=alice,OU=Users,DC=lab,DC=local", "Str0ngPass!", false); !errors.Is(err, directory.ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired on plain SetPassword, got %v", err)
	}

	// SetUserFlags disabling protected Administrator -> ErrProtectedObject; normal user Unlock & Move work.
	disabled := false
	if err := drv.SetUserFlags(ctx, "CN=Administrator,CN=Users,DC=lab,DC=local", directory.UACUpdate{Enabled: &disabled}); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject disabling Administrator, got %v", err)
	}
	if err := drv.UnlockUser(ctx, "CN=bob,OU=Users,DC=lab,DC=local"); err != nil {
		t.Fatalf("UnlockUser: %v", err)
	}
	if _, err := drv.MoveObject(ctx, "CN=Administrator,CN=Users,DC=lab,DC=local", "OU=Users,DC=lab,DC=local"); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject moving Administrator, got %v", err)
	}
	if newDN, err := drv.MoveObject(ctx, "CN=bob,OU=Users,DC=lab,DC=local", "CN=Users,DC=lab,DC=local"); err != nil || newDN != "CN=bob,CN=Users,DC=lab,DC=local" {
		t.Fatalf("MoveObject(bob): dn=%q err=%v", newDN, err)
	}

	// ListGroups, GetGroup (with member enrichment), AddGroupMember, RemoveGroupMember.
	grps, err := drv.ListGroups(ctx, directory.GroupQuery{Search: "adm", All: true})
	if err != nil || grps.Total != 1 {
		t.Fatalf("ListGroups unexpected: %+v (err=%v)", grps, err)
	}
	gFull, err := drv.GetGroup(ctx, "CN=Admins,OU=Groups,DC=lab,DC=local")
	if err != nil || gFull.MemberCount != 1 || gFull.Members[0].Username != "alice" || gFull.Members[0].Email != "alice@lab.local" {
		t.Fatalf("GetGroup member enrichment unexpected: %+v (err=%v)", gFull, err)
	}
	if err := drv.AddGroupMember(ctx, gFull.DN, "CN=bob,CN=Users,DC=lab,DC=local"); err != nil {
		t.Fatalf("AddGroupMember: %v", err)
	}
	if err := drv.RemoveGroupMember(ctx, gFull.DN, "CN=bob,CN=Users,DC=lab,DC=local"); err != nil {
		t.Fatalf("RemoveGroupMember: %v", err)
	}

	// ListOUTree skips CN=System and orders OUs before containers; CreateOU / RenameOU / DeleteOU + ErrNotEmpty.
	tree, err := drv.ListOUTree(ctx, "")
	if err != nil || len(tree) != 1 || len(tree[0].Children) != 2 {
		t.Fatalf("unexpected OU tree: %+v (err=%v)", tree, err)
	}
	if tree[0].Children[0].IsContainer || !tree[0].Children[1].IsContainer {
		t.Fatalf("expected OUs sorted before containers: %+v", tree[0].Children)
	}
	ou, err := drv.CreateOU(ctx, "OU=Users,DC=lab,DC=local", "SubTeam", "Sub")
	if err != nil {
		t.Fatalf("CreateOU: %v", err)
	}
	renamedOU, err := drv.RenameOU(ctx, ou.DN, "SubTeam2")
	if err != nil || renamedOU != "OU=SubTeam2,OU=Users,DC=lab,DC=local" {
		t.Fatalf("RenameOU: dn=%q err=%v", renamedOU, err)
	}
	// OU=Users has child OU=SubTeam2 and CN=alice -> DeleteOU returns ErrNotEmpty.
	if err := drv.DeleteOU(ctx, "OU=Users,DC=lab,DC=local"); !errors.Is(err, directory.ErrNotEmpty) {
		t.Fatalf("expected ErrNotEmpty deleting OU=Users, got %v", err)
	}
	if err := drv.DeleteOU(ctx, renamedOU); err != nil {
		t.Fatalf("DeleteOU(SubTeam2): %v", err)
	}

	// describeADObjectKind coverage for all AD objectClass types.
	if got := describeADObjectKind([]string{"top", "person", "user", "computer"}); got != "computer" {
		t.Errorf("expected computer, got %q", got)
	}
	if got := describeADObjectKind([]string{"top", "group"}); got != "group" {
		t.Errorf("expected group, got %q", got)
	}
	if got := describeADObjectKind([]string{"top", "organizationalUnit"}); got != "OU" {
		t.Errorf("expected OU, got %q", got)
	}
	if got := describeADObjectKind([]string{"top"}); got != "object" {
		t.Errorf("expected object, got %q", got)
	}
}

func TestSambaADProfileFieldsAndTelegramSchema(t *testing.T) {
	dc := newMockLDAPServer(t)
	ctx := t.Context()

	// 1. Without telegram in schema: mobile/company/l work, non-empty telegram returns ErrUnsupported.
	dc.mu.Lock()
	dc.entries[""] = mockLDAPEntry{
		DN: "",
		Attrs: map[string][]string{
			"subschemaSubentry":   {"CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=local"},
			"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=lab,DC=local"},
		},
	}
	dc.entries[strings.ToLower("CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":    {"top", "subSchema"},
			"attributeTypes": {`( 0.9.2342.19200300.100.1.41 NAME 'mobile' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' )`},
			"objectClasses":  {`( 1.2.840.113556.1.5.9 NAME 'user' SUP organizationalPerson STRUCTURAL MAY ( mobile $ company $ l ) )`},
		},
	}
	dc.mu.Unlock()

	drv := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drv.RefreshSchema(ctx)
	if drv.Capabilities().SupportsTelegram || !drv.Capabilities().SupportsMiddleName || !drv.Capabilities().SupportsOtherMailbox {
		t.Fatalf("unexpected capabilities: %+v", drv.Capabilities())
	}

	u, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:     "profile1",
		Name:         "Profile One CN",
		DisplayName:  "Profile One",
		MiddleName:   "Ivanovich",
		Email:        "profile1@lab.local",
		OtherMailbox: "personal.profile1@example.com",
		Mobile:       "+1-555-0100",
		Company:      "Acme Corp",
		Locality:     "Berlin",
		POSIX:        &directory.POSIXUser{Gecos: "Profile One"},
	})
	if err != nil {
		t.Fatalf("CreateUser without telegram failed: %v", err)
	}
	if u.CN != "Profile One CN" || u.MiddleName != "Ivanovich" || u.OtherMailbox != "personal.profile1@example.com" || u.Mobile != "+1-555-0100" || u.Company != "Acme Corp" || u.Locality != "Berlin" || u.POSIX == nil || u.POSIX.Gecos != "Profile One" {
		t.Fatalf("expected cn/middleName/otherMailbox/mobile/company/l/gecos persisted, got %+v", u)
	}

	// Search by otherMailbox substring finds the created user.
	dc.mu.Lock()
	if e, ok := dc.entries[strings.ToLower(u.DN)]; ok {
		e.Attrs["objectCategory"] = []string{"person"}
		dc.entries[strings.ToLower(u.DN)] = e
	}
	dc.mu.Unlock()
	found, err := drv.ListUsers(ctx, directory.UserQuery{Search: "personal.profile1", All: true})
	if err != nil || found.Total != 1 || found.Items[0].OtherMailbox != "personal.profile1@example.com" {
		t.Fatalf("expected ListUsers search by otherMailbox to find user, got %+v (err=%v)", found, err)
	}

	// Invalid email for otherMailbox is rejected on CreateUser and UpdateUser.
	if _, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:     "badmailbox",
		OtherMailbox: "not-valid@localhost",
	}); !errors.Is(err, directory.ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail on CreateUser, got %v", err)
	}
	badMail := "invalid-email"
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{OtherMailbox: &badMail}); !errors.Is(err, directory.ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail on UpdateUser, got %v", err)
	}

	// Non-ASCII gecos must be rejected before writing to LDAP.
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{
		POSIX: &directory.POSIXUser{Gecos: "Иван Иванов"},
	}); err == nil {
		t.Fatal("expected error for non-ASCII gecos")
	}

	// Renaming CN (name) performs ModifyDN and returns updated DN/ID/CN.
	renamedCN := "Profile One Renamed"
	renamedUser, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{Name: &renamedCN})
	if err != nil {
		t.Fatalf("UpdateUser(name rename) failed: %v", err)
	}
	if renamedUser.CN != renamedCN || renamedUser.DN == u.DN {
		t.Fatalf("expected renamed DN and CN=%q, got %+v", renamedCN, renamedUser)
	}
	u = renamedUser

	// Protected object cannot have CN renamed.
	dc.mu.Lock()
	dc.entries[strings.ToLower("CN=Administrator,CN=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=Administrator,CN=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":    {"top", "person", "organizationalPerson", "user"},
			"cn":             {"Administrator"},
			"sAMAccountName": {"Administrator"},
		},
	}
	dc.mu.Unlock()
	if _, err := drv.UpdateUser(ctx, "CN=Administrator,CN=Users,DC=lab,DC=local", directory.UpdateUserInput{CN: &renamedCN}); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject renaming Administrator CN, got %v", err)
	}

	if _, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username: "profile_tg_err",
		Telegram: "@unsupported",
	}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported writing telegram when absent from schema, got %v", err)
	}

	tgVal := "@unsupported"
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{Telegram: &tgVal}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported updating telegram when absent from schema, got %v", err)
	}
	// Empty telegram update when absent from schema is a safe no-op.
	emptyVal := ""
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{Telegram: &emptyVal}); err != nil {
		t.Fatalf("expected empty telegram update to be ignored when unsupported, got %v", err)
	}

	// 2. With telegram added to AD subschemaSubentry: SupportsTelegram=true and writes succeed.
	dc.mu.Lock()
	dc.entries[strings.ToLower("CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass": {"top", "subSchema"},
			"attributeTypes": {
				`( 0.9.2342.19200300.100.1.41 NAME 'mobile' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' )`,
				`( 1.3.6.1.4.1.99999.1.1 NAME 'telegram' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )`,
			},
			"objectClasses": {
				`( 1.2.840.113556.1.5.9 NAME 'user' SUP organizationalPerson STRUCTURAL MAY ( mobile $ company $ l $ telegram ) )`,
			},
		},
	}
	dc.mu.Unlock()

	drv2 := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drv2.RefreshSchema(ctx)
	if !drv2.Capabilities().SupportsTelegram {
		t.Fatal("expected SupportsTelegram=true when telegram is present in AD schema")
	}

	u2, err := drv2.CreateUser(ctx, directory.CreateUserInput{
		Username:    "profile2",
		DisplayName: "Profile Two",
		Mobile:      "+1-555-0200",
		Company:     "Acme Corp",
		Locality:    "Munich",
		Telegram:    "@profile2",
	})
	if err != nil {
		t.Fatalf("CreateUser with telegram failed: %v", err)
	}
	if u2.Mobile != "+1-555-0200" || u2.Company != "Acme Corp" || u2.Locality != "Munich" || u2.Telegram != "@profile2" {
		t.Fatalf("expected all profile fields including telegram, got %+v", u2)
	}
}

func TestDefaultCNUsernameAndOverride(t *testing.T) {
	ctx := t.Context()
	dc := newMockLDAPServer(t)

	// 1. Default mode ("display_name"): CN defaults to DisplayName when omitted.
	drvDisplay := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	uDisplay, err := drvDisplay.CreateUser(ctx, directory.CreateUserInput{
		Username:    "asmith",
		DisplayName: "Alice Smith",
	})
	if err != nil {
		t.Fatalf("CreateUser(display_name mode) failed: %v", err)
	}
	if uDisplay.CN != "Alice Smith" || uDisplay.DN != "CN=Alice Smith,OU=Users,DC=lab,DC=local" {
		t.Fatalf("expected CN and DN from DisplayName, got cn=%q dn=%q", uDisplay.CN, uDisplay.DN)
	}

	// 2. Username mode ("username"): CN defaults to sAMAccountName while preserving DisplayName.
	drvUser := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drvUser.cfg.LDAP.DefaultCN = config.DefaultCNUsername

	uAuto, err := drvUser.CreateUser(ctx, directory.CreateUserInput{
		Username:    "jdoe",
		DisplayName: "John Doe",
	})
	if err != nil {
		t.Fatalf("CreateUser(username mode) failed: %v", err)
	}
	if uAuto.CN != "jdoe" || uAuto.DN != "CN=jdoe,OU=Users,DC=lab,DC=local" || uAuto.DisplayName != "John Doe" {
		t.Fatalf("expected CN=jdoe DN=CN=jdoe,... DisplayName=John Doe, got %+v", uAuto)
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
	if uOverride.CN != "Max Brown Custom" || uOverride.DN != "CN=Max Brown Custom,OU=Users,DC=lab,DC=local" {
		t.Fatalf("expected explicit CN override, got cn=%q dn=%q", uOverride.CN, uOverride.DN)
	}
}

func TestOfficeRoomNumberAndStandaloneGecos(t *testing.T) {
	ctx := t.Context()
	dc := newMockLDAPServer(t)

	// 1. Stock AD schema: physicalDeliveryOfficeName built-in, roomNumber absent, standalone gecos without POSIX UID/GID.
	drv := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drv.RefreshSchema(ctx)
	if drv.Capabilities().SupportsRoomNumber {
		t.Fatal("expected SupportsRoomNumber=false on stock AD user schema")
	}

	uGecosOnly, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "gecosonly",
		DisplayName:       "Иван Иванов",
		Office:            "Room 402",
		AutoAllocatePOSIX: false,
		POSIX:             &directory.POSIXUser{Gecos: "Ivan Ivanov"},
	})
	if err != nil {
		t.Fatalf("CreateUser(gecos-only without POSIX) failed: %v", err)
	}
	if uGecosOnly.Office != "Room 402" {
		t.Fatalf("expected Office='Room 402', got %q", uGecosOnly.Office)
	}
	if uGecosOnly.POSIX == nil || uGecosOnly.POSIX.Gecos != "Ivan Ivanov" {
		t.Fatalf("expected standalone gecos persisted, got %+v", uGecosOnly.POSIX)
	}
	if uGecosOnly.POSIX.HasAccount() || uGecosOnly.POSIX.UIDNumber != nil || uGecosOnly.POSIX.GIDNumber != nil || uGecosOnly.POSIX.HomeDirectory != "" || uGecosOnly.POSIX.LoginShell != "" || uGecosOnly.POSIX.NISDomain != "" {
		t.Fatalf("expected no POSIX UID/GID/home/shell/nisDomain when AutoAllocatePOSIX=false, got %+v", uGecosOnly.POSIX)
	}

	// ListUsers POSIX filters treat gecos-only users as "without" POSIX account.
	dc.mu.Lock()
	if e, ok := dc.entries[strings.ToLower(uGecosOnly.DN)]; ok {
		e.Attrs["objectCategory"] = []string{"person"}
		dc.entries[strings.ToLower(uGecosOnly.DN)] = e
	}
	dc.mu.Unlock()
	withRes, err := drv.ListUsers(ctx, directory.UserQuery{POSIX: "with", All: true})
	if err != nil || withRes.Total != 0 {
		t.Fatalf("expected 0 users with POSIX account, got %+v (err=%v)", withRes, err)
	}
	withoutRes, err := drv.ListUsers(ctx, directory.UserQuery{POSIX: "without", Search: "Room 402", All: true})
	if err != nil || withoutRes.Total != 1 || withoutRes.Items[0].Office != "Room 402" {
		t.Fatalf("expected search by physicalDeliveryOfficeName under POSIX=without, got %+v (err=%v)", withoutRes, err)
	}

	// Writing roomNumber when absent from schema returns ErrUnsupported.
	if _, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:   "room_err",
		RoomNumber: "402",
	}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported writing roomNumber without schema support, got %v", err)
	}

	// Standalone gecos works even when posix.mode=disabled (create, update, clear).
	drvDisabled := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drvDisabled.cfg.POSIX.Mode = config.POSIXModeDisabled
	uDis, err := drvDisabled.CreateUser(ctx, directory.CreateUserInput{
		Username: "gecosdisabled",
		POSIX:    &directory.POSIXUser{Gecos: "Petr Petrov"},
	})
	if err != nil {
		t.Fatalf("CreateUser(posix.mode=disabled with gecos) failed: %v", err)
	}
	if uDis.POSIX == nil || uDis.POSIX.Gecos != "Petr Petrov" {
		t.Fatalf("expected gecos read back in posix.mode=disabled, got %+v", uDis.POSIX)
	}
	newOffice := "Room 505"
	uDisUpd, err := drvDisabled.UpdateUser(ctx, uDis.DN, directory.UpdateUserInput{
		Office: &newOffice,
		POSIX:  &directory.POSIXUser{Gecos: "Petr S. Petrov"},
	})
	if err != nil || uDisUpd.Office != "Room 505" || uDisUpd.POSIX == nil || uDisUpd.POSIX.Gecos != "Petr S. Petrov" {
		t.Fatalf("UpdateUser(office + standalone gecos) failed: u=%+v err=%v", uDisUpd, err)
	}
	uDisClr, err := drvDisabled.UpdateUser(ctx, uDis.DN, directory.UpdateUserInput{
		POSIX: &directory.POSIXUser{ClearGecos: true},
	})
	if err != nil || uDisClr.POSIX != nil {
		t.Fatalf("UpdateUser(clear standalone gecos) failed: u=%+v err=%v", uDisClr, err)
	}

	// 2. When roomNumber is present in AD subschemaSubentry: SupportsRoomNumber=true and writes succeed.
	dc.mu.Lock()
	dc.entries[""] = mockLDAPEntry{
		DN: "",
		Attrs: map[string][]string{
			"subschemaSubentry":   {"CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=local"},
			"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=lab,DC=local"},
		},
	}
	dc.entries[strings.ToLower("CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=Aggregate,CN=Schema,CN=Configuration,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass": {"top", "subSchema"},
			"attributeTypes": {
				`( 0.9.2342.19200300.100.1.6 NAME 'roomNumber' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' )`,
			},
			"objectClasses": {
				`( 1.2.840.113556.1.5.9 NAME 'user' SUP organizationalPerson STRUCTURAL MAY ( roomNumber ) )`,
			},
		},
	}
	dc.mu.Unlock()

	drvRoom := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)
	drvRoom.RefreshSchema(ctx)
	if !drvRoom.Capabilities().SupportsRoomNumber {
		t.Fatal("expected SupportsRoomNumber=true when roomNumber is present in AD schema")
	}
	uRoom, err := drvRoom.CreateUser(ctx, directory.CreateUserInput{
		Username:   "roomuser",
		Office:     "Bldg A",
		RoomNumber: "312B",
	})
	if err != nil || uRoom.Office != "Bldg A" || uRoom.RoomNumber != "312B" {
		t.Fatalf("CreateUser with roomNumber failed: u=%+v err=%v", uRoom, err)
	}
	newRoom := "314C"
	uRoomUpd, err := drvRoom.UpdateUser(ctx, uRoom.DN, directory.UpdateUserInput{RoomNumber: &newRoom})
	if err != nil || uRoomUpd.RoomNumber != "314C" {
		t.Fatalf("UpdateUser(roomNumber) failed: u=%+v err=%v", uRoomUpd, err)
	}
}

func makeBinarySID(subAuths ...uint32) string {
	buf := []byte{1, byte(len(subAuths)), 0, 0, 0, 0, 0, 5}
	for _, s := range subAuths {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], s)
		buf = append(buf, tmp[:]...)
	}
	return string(buf)
}

func TestAdvancedADGroupsTypesNestingAndPrimaryGroup(t *testing.T) {
	ctx := t.Context()
	dc := newMockLDAPServer(t)
	drv := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)

	domainUsersSID := makeBinarySID(21, 100, 200, 300, 513)
	devsSID := makeBinarySID(21, 100, 200, 300, 1201)
	dlSID := makeBinarySID(21, 100, 200, 300, 1202)
	distSID := makeBinarySID(21, 100, 200, 300, 1203)
	aliceSID := makeBinarySID(21, 100, 200, 300, 1101)
	bobSID := makeBinarySID(21, 100, 200, 300, 1102)
	adminSID := makeBinarySID(21, 100, 200, 300, 500)

	domUsersDN := "CN=Domain Users,CN=Users,DC=lab,DC=local"
	aliceDN := "CN=alice,OU=Users,DC=lab,DC=local"
	bobDN := "CN=bob,OU=Users,DC=lab,DC=local"
	pcDN := "CN=WS01,CN=Computers,DC=lab,DC=local"
	adminDN := "CN=Administrator,CN=Users,DC=lab,DC=local"
	builtinDN := "CN=Backup Operators,CN=Builtin,DC=lab,DC=local"

	// 1. Create Global Security, Domain Local Security, and Universal Distribution groups with mail.
	devsGrp, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:          "Devs",
		Description:   "Engineering",
		Mail:          "devs@lab.local",
		TargetOU:      "OU=Groups,DC=lab,DC=local",
		GroupCategory: directory.GroupCategorySecurity,
		GroupScope:    directory.GroupScopeGlobal,
	})
	if err != nil {
		t.Fatalf("CreateGroup(Devs): %v", err)
	}
	if devsGrp.GroupCategory != directory.GroupCategorySecurity || devsGrp.GroupScope != directory.GroupScopeGlobal || devsGrp.Mail != "devs@lab.local" {
		t.Fatalf("unexpected Devs group: %+v", devsGrp)
	}

	dlGrp, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:          "FileShare-RW",
		TargetOU:      "OU=Groups,DC=lab,DC=local",
		GroupCategory: directory.GroupCategorySecurity,
		GroupScope:    directory.GroupScopeDomainLocal,
	})
	if err != nil {
		t.Fatalf("CreateGroup(FileShare-RW): %v", err)
	}

	distGrp, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:          "Announcements",
		Mail:          "announce@lab.local",
		TargetOU:      "OU=Groups,DC=lab,DC=local",
		GroupCategory: directory.GroupCategoryDistribution,
		GroupScope:    directory.GroupScopeUniversal,
	})
	if err != nil {
		t.Fatalf("CreateGroup(Announcements): %v", err)
	}

	// Reject invalid mail and invalid groupType values on create.
	if _, err := drv.CreateGroup(ctx, directory.CreateGroupInput{Name: "BadMail", Mail: "not-an-email"}); !errors.Is(err, directory.ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail, got %v", err)
	}
	if _, err := drv.CreateGroup(ctx, directory.CreateGroupInput{Name: "BadScope", GroupScope: "builtin_local"}); !errors.Is(err, directory.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for builtin_local, got %v", err)
	}

	// ListGroups filters by category, group_scope, and mail search.
	distOnly, err := drv.ListGroups(ctx, directory.GroupQuery{GroupCategory: directory.GroupCategoryDistribution, All: true})
	if err != nil || distOnly.Total != 1 || distOnly.Items[0].Name != "Announcements" {
		t.Fatalf("ListGroups(distribution) unexpected: %+v (err=%v)", distOnly, err)
	}
	dlOnly, err := drv.ListGroups(ctx, directory.GroupQuery{GroupScope: directory.GroupScopeDomainLocal, All: true})
	if err != nil || dlOnly.Total != 1 || dlOnly.Items[0].Name != "FileShare-RW" {
		t.Fatalf("ListGroups(domain_local) unexpected: %+v (err=%v)", dlOnly, err)
	}
	byMail, err := drv.ListGroups(ctx, directory.GroupQuery{Search: "announce@lab", All: true})
	if err != nil || byMail.Total != 1 || byMail.Items[0].Name != "Announcements" {
		t.Fatalf("ListGroups(search mail) unexpected: %+v (err=%v)", byMail, err)
	}

	// 2. UpdateGroup: block direct Global -> Domain Local, allow Universal -> Global + Security, allow clearing mail.
	dlScope := directory.GroupScopeDomainLocal
	if _, err := drv.UpdateGroup(ctx, devsGrp.DN, directory.UpdateGroupInput{GroupScope: &dlScope}); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation converting Global -> Domain Local, got %v", err)
	}
	secCat := directory.GroupCategorySecurity
	globalScope := directory.GroupScopeGlobal
	emptyMail := ""
	updDist, err := drv.UpdateGroup(ctx, distGrp.DN, directory.UpdateGroupInput{
		GroupCategory: &secCat,
		GroupScope:    &globalScope,
		Mail:          &emptyMail,
	})
	if err != nil || updDist.GroupCategory != directory.GroupCategorySecurity || updDist.GroupScope != directory.GroupScopeGlobal || updDist.Mail != "" {
		t.Fatalf("UpdateGroup(two-step scope+category + clear mail) unexpected: g=%+v err=%v", updDist, err)
	}
	// Restore Announcements back to Universal Distribution for primaryGroupID rejection test below.
	distCat := directory.GroupCategoryDistribution
	univScope := directory.GroupScopeUniversal
	if _, err := drv.UpdateGroup(ctx, distGrp.DN, directory.UpdateGroupInput{GroupCategory: &distCat, GroupScope: &univScope}); err != nil {
		t.Fatalf("restore Announcements groupType: %v", err)
	}

	// Seed SIDs, Domain Users, users, computer, and protected built-in group on mock DC.
	dc.mu.Lock()
	dc.entries[strings.ToLower(devsGrp.DN)].Attrs["objectSid"] = []string{devsSID}
	dc.entries[strings.ToLower(dlGrp.DN)].Attrs["objectSid"] = []string{dlSID}
	dc.entries[strings.ToLower(distGrp.DN)].Attrs["objectSid"] = []string{distSID}
	dc.entries[strings.ToLower(domUsersDN)] = mockLDAPEntry{
		DN: domUsersDN,
		Attrs: map[string][]string{
			"objectClass":    {"top", "group"},
			"cn":             {"Domain Users"},
			"sAMAccountName": {"Domain Users"},
			"groupType":      {"-2147483646"},
			"objectSid":      {domainUsersSID},
		},
	}
	dc.entries[strings.ToLower(builtinDN)] = mockLDAPEntry{
		DN: builtinDN,
		Attrs: map[string][]string{
			"objectClass":    {"top", "group"},
			"cn":             {"Backup Operators"},
			"sAMAccountName": {"Backup Operators"},
			"groupType":      {"-2147483643"},
		},
	}
	dc.entries[strings.ToLower(aliceDN)] = mockLDAPEntry{
		DN: aliceDN,
		Attrs: map[string][]string{
			"objectClass":    {"top", "person", "organizationalPerson", "user"},
			"cn":             {"alice"},
			"sAMAccountName": {"alice"},
			"displayName":    {"Alice Smith"},
			"mail":           {"alice@lab.local"},
			"objectSid":      {aliceSID},
			"primaryGroupID": {"513"},
			"memberOf":       {devsGrp.DN},
		},
	}
	dc.entries[strings.ToLower(bobDN)] = mockLDAPEntry{
		DN: bobDN,
		Attrs: map[string][]string{
			"objectClass":    {"top", "person", "organizationalPerson", "user"},
			"cn":             {"bob"},
			"sAMAccountName": {"bob"},
			"displayName":    {"Bob Jones"},
			"objectSid":      {bobSID},
			"primaryGroupID": {"513"},
			"memberOf":       {dlGrp.DN},
		},
	}
	dc.entries[strings.ToLower(pcDN)] = mockLDAPEntry{
		DN: pcDN,
		Attrs: map[string][]string{
			"objectClass":    {"top", "person", "organizationalPerson", "user", "computer"},
			"cn":             {"WS01"},
			"sAMAccountName": {"WS01$"},
			"primaryGroupID": {"515"},
		},
	}
	dc.entries[strings.ToLower(adminDN)] = mockLDAPEntry{
		DN: adminDN,
		Attrs: map[string][]string{
			"objectClass":    {"top", "person", "organizationalPerson", "user"},
			"cn":             {"Administrator"},
			"sAMAccountName": {"Administrator"},
			"objectSid":      {adminSID},
			"primaryGroupID": {"513"},
		},
	}
	dc.mu.Unlock()

	// Protected built-in group cannot be updated.
	newDesc := "Hacked"
	if _, err := drv.UpdateGroup(ctx, builtinDN, directory.UpdateGroupInput{Description: &newDesc}); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject updating built-in group, got %v", err)
	}

	// 3. Nested groups: valid Global inside Domain Local, invalid Domain Local inside Global, self-nesting, cycle detection.
	if err := drv.AddGroupMember(ctx, devsGrp.DN, devsGrp.DN); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation on self-membership, got %v", err)
	}
	if err := drv.AddGroupMember(ctx, devsGrp.DN, dlGrp.DN); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation nesting Domain Local inside Global, got %v", err)
	}
	if err := drv.AddGroupMember(ctx, dlGrp.DN, devsGrp.DN); err != nil {
		t.Fatalf("AddGroupMember(Devs into FileShare-RW): %v", err)
	}
	if err := drv.AddGroupMember(ctx, dlGrp.DN, bobDN); err != nil {
		t.Fatalf("AddGroupMember(bob into FileShare-RW): %v", err)
	}
	if err := drv.AddGroupMember(ctx, dlGrp.DN, pcDN); err != nil {
		t.Fatalf("AddGroupMember(WS01 into FileShare-RW): %v", err)
	}
	// Simulate AD back-link memberOf on Devs -> FileShare-RW and alice transitive memberOf -> FileShare-RW.
	dc.mu.Lock()
	dc.entries[strings.ToLower(devsGrp.DN)].Attrs["memberOf"] = []string{dlGrp.DN}
	dc.entries[strings.ToLower(aliceDN)].Attrs["memberOf"] = []string{devsGrp.DN, dlGrp.DN}
	dc.mu.Unlock()

	// Cycle check: FileShare-RW is already an ancestor of Devs; simulate another Domain Local parent to test cycle check.
	if err := drv.AddGroupMember(ctx, dlGrp.DN, builtinDN); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation nesting BuiltinLocal inside DomainLocal, got %v", err)
	}
	cycleGrp, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:          "CycleParent",
		TargetOU:      "OU=Groups,DC=lab,DC=local",
		GroupCategory: directory.GroupCategorySecurity,
		GroupScope:    directory.GroupScopeGlobal,
	})
	if err != nil {
		t.Fatalf("CreateGroup(CycleParent): %v", err)
	}
	dc.mu.Lock()
	dc.entries[strings.ToLower(devsGrp.DN)].Attrs["memberOf"] = []string{dlGrp.DN, cycleGrp.DN}
	dc.mu.Unlock()
	if err := drv.AddGroupMember(ctx, devsGrp.DN, cycleGrp.DN); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation on circular nesting, got %v", err)
	}

	// Verify GetGroup member ObjectType enrichment + MemberOf + PrimaryMembers.
	dlFull, err := drv.GetGroup(ctx, dlGrp.DN)
	if err != nil {
		t.Fatalf("GetGroup(FileShare-RW): %v", err)
	}
	if dlFull.MemberCount != 3 || len(dlFull.Members) != 3 {
		t.Fatalf("expected 3 typed direct members, got %+v", dlFull.Members)
	}
	if dlFull.Members[0].ObjectType != directory.MemberTypeGroup || dlFull.Members[0].GroupScope != directory.GroupScopeGlobal ||
		dlFull.Members[1].ObjectType != directory.MemberTypeUser ||
		dlFull.Members[2].ObjectType != directory.MemberTypeComputer {
		t.Fatalf("unexpected member ordering/types: %+v", dlFull.Members)
	}
	devsFull, err := drv.GetGroup(ctx, devsGrp.DN)
	if err != nil || len(devsFull.MemberOf) != 2 {
		t.Fatalf("expected Devs MemberOf populated with 2 parent groups, got %+v (err=%v)", devsFull, err)
	}
	domUsersFull, err := drv.GetGroup(ctx, domUsersDN)
	if err != nil || domUsersFull.PrimaryMemberCount != 3 {
		t.Fatalf("expected 3 primary members on Domain Users (alice, bob, Administrator), got count=%d err=%v", domUsersFull.PrimaryMemberCount, err)
	}

	// Verify ListEffectiveGroupMembers marks direct vs inherited users.
	eff, err := drv.ListEffectiveGroupMembers(ctx, dlGrp.DN, 1, 25)
	if err != nil || eff.Total != 2 {
		t.Fatalf("expected 2 effective users in FileShare-RW (alice inherited + bob direct), got %+v (err=%v)", eff, err)
	}
	if eff.Items[0].Username != "alice" || !eff.Items[0].IsInherited || eff.Items[1].Username != "bob" || eff.Items[1].IsInherited {
		t.Fatalf("unexpected effective members direct/inherited flags: %+v", eff.Items)
	}

	// 4. Primary Group resolution on GetUser + SetUserPrimaryGroup validation & happy path.
	aliceGot, err := drv.GetUser(ctx, aliceDN)
	if err != nil || aliceGot.PrimaryGroupID != 513 || aliceGot.PrimaryGroup == nil || aliceGot.PrimaryGroup.Name != "Domain Users" {
		t.Fatalf("expected GetUser(alice) to resolve PrimaryGroup=Domain Users, got %+v (err=%v)", aliceGot, err)
	}
	if err := drv.SetUserPrimaryGroup(ctx, adminDN, devsGrp.DN); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject changing primary group of Administrator, got %v", err)
	}
	if err := drv.SetUserPrimaryGroup(ctx, aliceDN, dlGrp.DN); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation setting Domain Local as primary group, got %v", err)
	}
	if err := drv.SetUserPrimaryGroup(ctx, aliceDN, distGrp.DN); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation setting Distribution group as primary group, got %v", err)
	}
	if err := drv.SetUserPrimaryGroup(ctx, aliceDN, devsGrp.DN); err != nil {
		t.Fatalf("SetUserPrimaryGroup(alice -> Devs): %v", err)
	}
	aliceAfter, err := drv.GetUser(ctx, aliceDN)
	if err != nil || aliceAfter.PrimaryGroupID != 1201 || aliceAfter.PrimaryGroup == nil || aliceAfter.PrimaryGroup.Name != "Devs" {
		t.Fatalf("expected alice PrimaryGroup updated to Devs (1201), got %+v (err=%v)", aliceAfter, err)
	}
}

func TestSambaADListUsersTelephoneSearchAndFieldFilters(t *testing.T) {
	ctx := t.Context()
	dc := newMockLDAPServer(t)
	drv := newMockDriver(t, []string{dc.URL()}, config.FailoverModePriority)

	dc.mu.Lock()
	dc.entries[strings.ToLower("CN=alice,OU=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=alice,OU=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":     {"top", "person", "organizationalPerson", "user"},
			"objectCategory":  {"person"},
			"cn":              {"alice"},
			"sAMAccountName":  {"alice"},
			"department":      {"IT Operations"},
			"telephoneNumber": {"+7-495-555-0101"},
			"mobile":          {"+7-999-555-0101"},
			"otherMailbox":    {"alice.alt@example.com"},
			"thumbnailPhoto":  {"binary-photo-bytes"},
		},
	}
	dc.entries[strings.ToLower("CN=bob,OU=Users,DC=lab,DC=local")] = mockLDAPEntry{
		DN: "CN=bob,OU=Users,DC=lab,DC=local",
		Attrs: map[string][]string{
			"objectClass":    {"top", "person", "organizationalPerson", "user"},
			"objectCategory": {"person"},
			"cn":             {"bob"},
			"sAMAccountName": {"bob"},
			"department":     {"IT Support"},
		},
	}
	dc.mu.Unlock()

	// Global search matches telephoneNumber.
	byPhone, err := drv.ListUsers(ctx, directory.UserQuery{Search: "555-0101", All: true})
	if err != nil || byPhone.Total != 1 || byPhone.Items[0].Username != "alice" {
		t.Fatalf("expected global search by telephoneNumber to find alice, got %+v (err=%v)", byPhone, err)
	}

	// Field filters combine department + missing mobile + missing avatar.
	missingContact, err := drv.ListUsers(ctx, directory.UserQuery{
		FieldFilters: []directory.UserFieldFilter{
			{Field: "department", Op: directory.FilterOpContains, Value: "it"},
			{Field: "mobile", Op: directory.FilterOpEmpty},
			{Field: "otherMailbox", Op: directory.FilterOpEmpty},
			{Field: "avatar", Op: directory.FilterOpEmpty},
		},
		All: true,
	})
	if err != nil || missingContact.Total != 1 || missingContact.Items[0].Username != "bob" {
		t.Fatalf("expected bob for missing mobile/otherMailbox/avatar in IT, got %+v (err=%v)", missingContact, err)
	}

	// Avatar present filter works after HasAvatar enrichment.
	withAvatar, err := drv.ListUsers(ctx, directory.UserQuery{
		FieldFilters: []directory.UserFieldFilter{
			{Field: "avatar", Op: directory.FilterOpPresent},
			{Field: "telephoneNumber", Op: directory.FilterOpPresent},
		},
		All: true,
	})
	if err != nil || withAvatar.Total != 1 || withAvatar.Items[0].Username != "alice" {
		t.Fatalf("expected alice for avatar:present + telephoneNumber:present, got %+v (err=%v)", withAvatar, err)
	}
}
