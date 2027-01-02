package sambaad

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/tkushnir/ldapforge/internal/directory"
)

func TestEncodeUnicodePwd(t *testing.T) {
	got, err := EncodeUnicodePwd("P@ss1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Expected UTF-16LE for `"P@ss1"` (7 chars = 14 bytes, no BOM)
	want := []byte{
		'"', 0,
		'P', 0,
		'@', 0,
		's', 0,
		's', 0,
		'1', 0,
		'"', 0,
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeUnicodePwd = %x, want %x", got, want)
	}
}

func TestFiletimeConversions(t *testing.T) {
	if got := FiletimeToTime("0"); got != nil {
		t.Fatalf("expected nil for 0, got %v", got)
	}
	if got := FiletimeToTime("9223372036854775807"); got != nil {
		t.Fatalf("expected nil for max int64, got %v", got)
	}

	ts := time.Date(2027, 6, 15, 12, 30, 0, 0, time.UTC)
	ft := TimeToFiletime(ts)
	back := FiletimeToTime(ft)
	if back == nil || !back.Equal(ts) {
		t.Fatalf("round-trip mismatch: got %v, want %v (ft=%s)", back, ts, ft)
	}
}

func TestDecodeObjectSID(t *testing.T) {
	// S-1-5-21-1000-2000-3000-500
	buf := []byte{1, 5, 0, 0, 0, 0, 0, 5}
	for _, sub := range []uint32{21, 1000, 2000, 3000, 500} {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], sub)
		buf = append(buf, tmp[:]...)
	}
	got := DecodeObjectSID(buf)
	want := "S-1-5-21-1000-2000-3000-500"
	if got != want {
		t.Fatalf("DecodeObjectSID = %q, want %q", got, want)
	}
}

func TestIsLockedOut(t *testing.T) {
	if !IsLockedOut("16", "0") {
		t.Error("expected locked when computed UAC bit 0x10 is set")
	}
	if IsLockedOut("0", "133500000000000000") {
		t.Error("expected unlocked when computed UAC is explicitly 0 (auto-unlock window expired)")
	}
	if !IsLockedOut("", "133500000000000000") {
		t.Error("expected locked via lockoutTime fallback when computed UAC absent")
	}
	if IsLockedOut("", "0") {
		t.Error("expected unlocked when lockoutTime is 0")
	}
}

func TestSIDRIDAndSystemObjectClassification(t *testing.T) {
	const baseDN = "DC=lab,DC=local"

	if rid, ok := SIDRID("S-1-5-21-100-200-300-512"); !ok || rid != 512 {
		t.Fatalf("SIDRID = (%d, %v), want (512, true)", rid, ok)
	}
	if _, ok := SIDRID("invalid"); ok {
		t.Fatal("expected SIDRID to fail on invalid SID")
	}

	// Built-in / system AD users.
	if !IsSystemADUser("CN=Administrator,CN=Users,DC=lab,DC=local", "Administrator", "S-1-5-21-1-2-3-500", "TRUE", nil, baseDN) {
		t.Fatal("expected Administrator to be classified as system")
	}
	if !IsSystemADUser("CN=Guest,CN=Users,DC=lab,DC=local", "Guest", "S-1-5-21-1-2-3-501", "", nil, baseDN) {
		t.Fatal("expected Guest (RID 501) to be classified as system")
	}
	if !IsSystemADUser("CN=krbtgt,CN=Users,DC=lab,DC=local", "krbtgt", "S-1-5-21-1-2-3-502", "TRUE", nil, baseDN) {
		t.Fatal("expected krbtgt to be classified as system")
	}
	if !IsSystemADUser("CN=dns-dc1,CN=Users,DC=lab,DC=local", "dns-dc1", "S-1-5-21-1-2-3-1103", "", []string{"DNS/dc1.lab.local"}, baseDN) {
		t.Fatal("expected Samba AD dns-dc1 account to be classified as system")
	}

	// Ordinary organization users (even inside CN=Users) must remain non-system.
	if IsSystemADUser("CN=jdoe,CN=Users,DC=lab,DC=local", "jdoe", "S-1-5-21-1-2-3-1105", "", nil, baseDN) {
		t.Fatal("ordinary user in CN=Users must not be classified as system")
	}
	if IsSystemADUser("CN=dns-operator,OU=IT,DC=lab,DC=local", "dns-operator", "S-1-5-21-1-2-3-1106", "", nil, baseDN) {
		t.Fatal("ordinary user named dns-operator in custom OU without DNS SPN must not be classified as system")
	}

	// Built-in / system AD groups.
	if !IsSystemADGroup("CN=Backup Operators,CN=Builtin,DC=lab,DC=local", "Backup Operators", "Backup Operators", "S-1-5-32-551", "TRUE", "-2147483643", baseDN) {
		t.Fatal("expected CN=Builtin group to be classified as system")
	}
	if !IsSystemADGroup("CN=Domain Users,CN=Users,DC=lab,DC=local", "Domain Users", "Domain Users", "S-1-5-21-1-2-3-513", "TRUE", "-2147483646", baseDN) {
		t.Fatal("expected Domain Users (RID 513) to be classified as system")
	}
	if !IsSystemADGroup("CN=DnsAdmins,CN=Users,DC=lab,DC=local", "DnsAdmins", "DnsAdmins", "S-1-5-21-1-2-3-1101", "", "-2147483644", baseDN) {
		t.Fatal("expected DnsAdmins to be classified as system")
	}
	if !IsSystemADGroup("CN=DnsUpdateProxy,CN=Users,DC=lab,DC=local", "DnsUpdateProxy", "DnsUpdateProxy", "S-1-5-21-1-2-3-1102", "", "-2147483646", baseDN) {
		t.Fatal("expected DnsUpdateProxy to be classified as system")
	}

	// Ordinary organization groups (in OU=Groups or CN=Users) must remain non-system.
	if IsSystemADGroup("CN=it,CN=Users,DC=lab,DC=local", "it", "it", "S-1-5-21-1-2-3-1110", "", "-2147483646", baseDN) {
		t.Fatal("ordinary org group in CN=Users must not be classified as system")
	}
	if IsSystemADGroup("CN=Users,OU=Groups,DC=lab,DC=local", "Users", "Users", "S-1-5-21-1-2-3-1111", "", "-2147483646", baseDN) {
		t.Fatal("ordinary org group in OU=Groups must not be classified as system")
	}
}

func TestGroupTypeEncodingDecodingTransitionsAndNesting(t *testing.T) {
	if got := DomainSIDPrefix("S-1-5-21-100-200-300-513"); got != "S-1-5-21-100-200-300" {
		t.Fatalf("DomainSIDPrefix = %q", got)
	}
	if got := DomainSIDPrefix("invalid"); got != "" {
		t.Fatalf("expected empty prefix for invalid SID, got %q", got)
	}

	cases := []struct {
		cat   string
		scope string
		want  int32
	}{
		{"", "", -2147483646},
		{directory.GroupCategorySecurity, directory.GroupScopeGlobal, -2147483646},
		{directory.GroupCategorySecurity, directory.GroupScopeDomainLocal, -2147483644},
		{directory.GroupCategorySecurity, directory.GroupScopeUniversal, -2147483640},
		{directory.GroupCategoryDistribution, directory.GroupScopeGlobal, 2},
		{directory.GroupCategoryDistribution, directory.GroupScopeDomainLocal, 4},
		{directory.GroupCategoryDistribution, directory.GroupScopeUniversal, 8},
	}
	for _, tc := range cases {
		got, err := EncodeGroupType(tc.cat, tc.scope)
		if err != nil || got != tc.want {
			t.Fatalf("EncodeGroupType(%q, %q) = (%d, %v), want (%d, nil)", tc.cat, tc.scope, got, err, tc.want)
		}
		wantCat := tc.cat
		if wantCat == "" {
			wantCat = directory.GroupCategorySecurity
		}
		wantScope := tc.scope
		if wantScope == "" {
			wantScope = directory.GroupScopeGlobal
		}
		decCat, decScope, decRaw := DecodeGroupType(strconv.FormatInt(int64(got), 10))
		if decCat != wantCat || decScope != wantScope || decRaw != got {
			t.Fatalf("DecodeGroupType(%d) = (%q, %q, %d), want (%q, %q, %d)", got, decCat, decScope, decRaw, wantCat, wantScope, got)
		}
	}

	// Built-in Local Security group (-2147483643 = 0x80000005).
	bCat, bScope, _ := DecodeGroupType("-2147483643")
	if bCat != directory.GroupCategorySecurity || bScope != directory.GroupScopeBuiltinLocal {
		t.Fatalf("unexpected builtin local decode: cat=%q scope=%q", bCat, bScope)
	}

	if _, err := EncodeGroupType("invalid", "global"); !errors.Is(err, directory.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad category, got %v", err)
	}
	if _, err := EncodeGroupType("security", "builtin_local"); !errors.Is(err, directory.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for builtin_local scope, got %v", err)
	}

	// Scope transitions.
	if err := ValidateGroupScopeTransition(directory.GroupScopeGlobal, directory.GroupScopeDomainLocal); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation for global -> domain_local, got %v", err)
	}
	if err := ValidateGroupScopeTransition(directory.GroupScopeDomainLocal, directory.GroupScopeGlobal); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation for domain_local -> global, got %v", err)
	}
	if err := ValidateGroupScopeTransition(directory.GroupScopeBuiltinLocal, directory.GroupScopeUniversal); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject for builtin_local transition, got %v", err)
	}
	for _, pair := range [][2]string{
		{directory.GroupScopeGlobal, directory.GroupScopeUniversal},
		{directory.GroupScopeUniversal, directory.GroupScopeDomainLocal},
		{directory.GroupScopeDomainLocal, directory.GroupScopeUniversal},
		{directory.GroupScopeUniversal, directory.GroupScopeGlobal},
	} {
		if err := ValidateGroupScopeTransition(pair[0], pair[1]); err != nil {
			t.Fatalf("expected valid transition %s -> %s, got %v", pair[0], pair[1], err)
		}
	}

	// Nesting rules.
	if err := ValidateGroupNesting(directory.GroupScopeGlobal, directory.GroupScopeGlobal); err != nil {
		t.Fatalf("Global in Global should succeed: %v", err)
	}
	if err := ValidateGroupNesting(directory.GroupScopeGlobal, directory.GroupScopeUniversal); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation nesting Universal into Global, got %v", err)
	}
	if err := ValidateGroupNesting(directory.GroupScopeUniversal, directory.GroupScopeDomainLocal); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation nesting DomainLocal into Universal, got %v", err)
	}
	if err := ValidateGroupNesting(directory.GroupScopeDomainLocal, directory.GroupScopeDomainLocal); err != nil {
		t.Fatalf("DomainLocal in DomainLocal should succeed: %v", err)
	}
	if err := ValidateGroupNesting(directory.GroupScopeDomainLocal, directory.GroupScopeBuiltinLocal); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation nesting BuiltinLocal into DomainLocal, got %v", err)
	}
}
