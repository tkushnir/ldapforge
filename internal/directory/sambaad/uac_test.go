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
