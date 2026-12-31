package sambaad

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/encoding/unicode"

	"github.com/tkushnir/ldapforge/internal/directory"
)

const (
	UACAccountDisable   = 0x0002
	UACLockout          = 0x0010
	UACPasswdNotReqd    = 0x0020
	UACNormalAccount    = 0x0200
	UACDontExpirePasswd = 0x10000
	UACPasswordExpired  = 0x800000

	// GroupTypeBuiltinLocal marks Active Directory built-in local groups (ADS_GROUP_TYPE_SYSTEM_CREATED).
	GroupTypeBuiltinLocal = 0x00000001

	// Active Directory reserves RIDs below 1000 for built-in accounts and groups.
	adWellKnownRIDLimit int64 = 1000

	// Seconds between 1601-01-01T00:00:00Z and 1970-01-01T00:00:00Z.
	windowsEpochOffsetSec int64 = 11644473600
	ticksPerSecond        int64 = 10_000_000
)

var builtinADUserNames = map[string]bool{
	"administrator": true,
	"guest":         true,
	"krbtgt":        true,
}

var builtinADGroupNames = map[string]bool{
	"domain admins":                           true,
	"domain users":                            true,
	"domain guests":                           true,
	"domain computers":                        true,
	"domain controllers":                      true,
	"schema admins":                           true,
	"enterprise admins":                       true,
	"cert publishers":                         true,
	"group policy creator owners":             true,
	"read-only domain controllers":            true,
	"enterprise read-only domain controllers": true,
	"cloneable domain controllers":            true,
	"protected users":                         true,
	"key admins":                              true,
	"enterprise key admins":                   true,
	"ras and ias servers":                     true,
	"allowed rodc password replication group": true,
	"denied rodc password replication group":  true,
	"dnsadmins":                               true,
	"dnsupdateproxy":                          true,
	"winrmremotewmiusers__":                   true,
	"account operators":                       true,
	"backup operators":                        true,
	"server operators":                        true,
	"print operators":                         true,
	"replicator":                              true,
	"remote desktop users":                    true,
	"network configuration operators":         true,
	"performance monitor users":               true,
	"performance log users":                   true,
	"distributed com users":                   true,
	"iis_iusrs":                               true,
	"cryptographic operators":                 true,
	"event log readers":                       true,
	"certificate service dcom access":         true,
	"rds remote access servers":               true,
	"rds endpoint servers":                    true,
	"rds management servers":                  true,
	"hyper-v administrators":                  true,
	"access control assistance operators":     true,
	"remote management users":                 true,
	"pre-windows 2000 compatible access":      true,
	"incoming forest trust builders":          true,
	"windows authorization access group":      true,
	"terminal server license servers":         true,
	"storage replica administrators":          true,
}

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

// SIDRID extracts the final Relative Identifier (RID) from a decoded AD SID string.
func SIDRID(sid string) (int64, bool) {
	idx := strings.LastIndexByte(sid, '-')
	if idx < 0 || idx+1 >= len(sid) {
		return 0, false
	}
	rid, err := strconv.ParseInt(sid[idx+1:], 10, 64)
	if err != nil {
		return 0, false
	}
	return rid, true
}

func isWellKnownSystemSID(sid string) bool {
	if sid == "" {
		return false
	}
	if strings.HasPrefix(sid, "S-1-5-32-") {
		return true
	}
	if rid, ok := SIDRID(sid); ok && rid < adWellKnownRIDLimit {
		return true
	}
	return false
}

func normalizeADDN(dn string) string {
	parts := strings.Split(dn, ",")
	for i := range parts {
		parts[i] = strings.ToLower(strings.TrimSpace(parts[i]))
	}
	return strings.Join(parts, ",")
}

func isSystemADContainer(dn, baseDN string) bool {
	normDN := normalizeADDN(dn)
	normBase := normalizeADDN(baseDN)
	if normDN == "" || normBase == "" {
		return false
	}
	for _, container := range []string{
		",cn=builtin,",
		",cn=system,",
		",ou=domain controllers,",
		",cn=program data,",
		",cn=foreignsecurityprincipals,",
		",cn=configuration,",
		",cn=managed service accounts,",
	} {
		if strings.HasSuffix(normDN, container+normBase) {
			return true
		}
	}
	return false
}

// IsSystemADUser reports whether an AD user object is a built-in/system account
// (Administrator, Guest, krbtgt, dns-<dc>, critical system objects, RID < 1000, or system containers).
// Ordinary organization accounts stored in CN=Users remain non-system.
func IsSystemADUser(dn, username, sid, criticalRaw string, spns []string, baseDN string) bool {
	if strings.EqualFold(strings.TrimSpace(criticalRaw), "TRUE") {
		return true
	}
	if isSystemADContainer(dn, baseDN) || isWellKnownSystemSID(sid) {
		return true
	}
	lowerUser := strings.ToLower(strings.TrimSpace(username))
	if lowerUser == "" {
		lowerUser = strings.ToLower(directory.FirstRDNValue(dn))
	}
	if builtinADUserNames[lowerUser] || builtinADUserNames[strings.ToLower(directory.FirstRDNValue(dn))] {
		return true
	}
	// Samba AD creates per-DC DNS service accounts (dns-<hostname>) in CN=Users with DNS/... SPNs.
	if strings.HasPrefix(lowerUser, "dns-") {
		normDN := normalizeADDN(dn)
		normBase := normalizeADDN(baseDN)
		if normBase != "" && strings.HasSuffix(normDN, ",cn=users,"+normBase) {
			return true
		}
		for _, spn := range spns {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(spn)), "dns/") {
				return true
			}
		}
	}
	return false
}

// IsSystemADGroup reports whether an AD group is a built-in/system group
// (CN=Builtin, groupType built-in flag, isCriticalSystemObject, RID < 1000, DnsAdmins/DnsUpdateProxy, etc.).
// Ordinary organization groups stored in CN=Users or custom OUs remain non-system.
func IsSystemADGroup(dn, name, sam, sid, criticalRaw, groupTypeRaw, baseDN string) bool {
	if strings.EqualFold(strings.TrimSpace(criticalRaw), "TRUE") {
		return true
	}
	if raw := strings.TrimSpace(groupTypeRaw); raw != "" {
		if gt, err := strconv.ParseInt(raw, 10, 64); err == nil && (gt&GroupTypeBuiltinLocal) != 0 {
			return true
		}
	}
	if isSystemADContainer(dn, baseDN) || isWellKnownSystemSID(sid) {
		return true
	}
	if builtinADGroupNames[strings.ToLower(strings.TrimSpace(name))] ||
		builtinADGroupNames[strings.ToLower(strings.TrimSpace(sam))] ||
		builtinADGroupNames[strings.ToLower(directory.FirstRDNValue(dn))] {
		return true
	}
	return false
}
