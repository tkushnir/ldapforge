package sambaad

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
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
