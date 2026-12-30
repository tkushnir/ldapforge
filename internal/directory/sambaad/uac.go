package sambaad

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/encoding/unicode"
)

const (
	UACAccountDisable   = 0x0002
	UACLockout          = 0x0010
	UACPasswdNotReqd    = 0x0020
	UACNormalAccount    = 0x0200
	UACDontExpirePasswd = 0x10000
	UACPasswordExpired  = 0x800000

	// Seconds between 1601-01-01T00:00:00Z and 1970-01-01T00:00:00Z.
	windowsEpochOffsetSec int64 = 11644473600
	ticksPerSecond        int64 = 10_000_000
)

// EncodeUnicodePwd encodes a plaintext password as UTF-16LE wrapped in ASCII double quotes
// as required by Samba AD / Active Directory for the unicodePwd attribute.
func EncodeUnicodePwd(password string) ([]byte, error) {
	enc := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder()
	return enc.Bytes([]byte(`"` + password + `"`))
}

// FiletimeToTime converts a Windows FILETIME string (accountExpires / lockoutTime) into UTC time.
// Returns nil when the value represents "never" (0 or math.MaxInt64).
func FiletimeToTime(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0" {
		return nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 || v == math.MaxInt64 {
		return nil
	}
	unixSec := (v / ticksPerSecond) - windowsEpochOffsetSec
	nsec := (v % ticksPerSecond) * 100
	if unixSec < 0 {
		return nil
	}
	t := time.Unix(unixSec, nsec).UTC()
	return &t
}

// TimeToFiletime converts a UTC time into Windows FILETIME string.
func TimeToFiletime(t time.Time) string {
	ft := (t.UTC().Unix() + windowsEpochOffsetSec) * ticksPerSecond
	if ft < 0 {
		return "0"
	}
	return strconv.FormatInt(ft, 10)
}

// DecodeObjectSID converts a binary Active Directory objectSid into standard S-1-... string format.
func DecodeObjectSID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	rev := b[0]
	subCount := int(b[1])
	if len(b) < 8+subCount*4 {
		return ""
	}
	var auth uint64
	for i := 2; i < 8; i++ {
		auth = (auth << 8) | uint64(b[i])
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", rev, auth)
	for i := range subCount {
		off := 8 + i*4
		sub := binary.LittleEndian.Uint32(b[off : off+4])
		fmt.Fprintf(&sb, "-%d", sub)
	}
	return sb.String()
}

// IsLockedOut checks msDS-User-Account-Control-Computed (preferred) and lockoutTime.
func IsLockedOut(uacComputedRaw, lockoutTimeRaw string) bool {
	if uacComputedRaw != "" {
		if v, err := strconv.ParseInt(uacComputedRaw, 10, 64); err == nil {
			return (v & UACLockout) != 0
		}
	}
	if lockoutTimeRaw != "" && lockoutTimeRaw != "0" {
		if v, err := strconv.ParseInt(lockoutTimeRaw, 10, 64); err == nil && v > 0 {
			return true
		}
	}
	return false
}
