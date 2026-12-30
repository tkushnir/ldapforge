package directory

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// BuildPOSIXFilter combines an optional objectClass filter with a POSIX attribute assertion.
// Scoping gidNumber checks to groups (and uidNumber checks to users) prevents RFC2307 users
// carrying a primary gidNumber from falsely colliding with POSIX group gidNumber allocation.
func BuildPOSIXFilter(objectFilter, attr, value string) string {
	attrExpr := "(" + attr + "=" + value + ")"
	objectFilter = strings.TrimSpace(objectFilter)
	if objectFilter == "" {
		return attrExpr
	}
	return "(&" + objectFilter + attrExpr + ")"
}

// CheckPOSIXIDUnique verifies whether uidNumber or gidNumber is unused across baseDN
// among entries matching objectFilter (optionally excluding excludeDN when updating an existing entry).
func CheckPOSIXIDUnique(cm *ConnManager, c *Conn, baseDN, objectFilter string, kind POSIXIDKind, id int64, excludeDN string) (bool, error) {
	attr := "uidNumber"
	if kind == POSIXIDGID {
		attr = "gidNumber"
	}
	filter := BuildPOSIXFilter(objectFilter, attr, strconv.FormatInt(id, 10))
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter,
		[]string{"dn", attr},
		nil,
	)
	entries, err := cm.SearchPaged(c, req)
	if err != nil {
		return false, fmt.Errorf("check POSIX %s uniqueness: %w", attr, err)
	}
	normExclude := normalizeDN(excludeDN)
	for _, e := range entries {
		if normExclude != "" && normalizeDN(e.DN) == normExclude {
			continue
		}
		return false, nil
	}
	return true, nil
}

// AllocateNextPOSIXID finds the next free uidNumber or gidNumber within [minID, maxID]
// among entries matching objectFilter.
func AllocateNextPOSIXID(cm *ConnManager, c *Conn, baseDN, objectFilter string, kind POSIXIDKind, minID, maxID int64) (int64, error) {
	attr := "uidNumber"
	if kind == POSIXIDGID {
		attr = "gidNumber"
	}
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		BuildPOSIXFilter(objectFilter, attr, "*"),
		[]string{attr},
		nil,
	)
	entries, err := cm.SearchPaged(c, req)
	if err != nil {
		return 0, fmt.Errorf("scan existing %s values: %w", attr, err)
	}

	used := make(map[int64]bool, len(entries))
	highest := minID - 1
	for _, e := range entries {
		raw := e.GetAttributeValue(attr)
		if raw == "" {
			continue
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			continue
		}
		if v >= minID && v <= maxID {
			used[v] = true
			if v > highest {
				highest = v
			}
		}
	}

	// Prefer max+1 inside the range to avoid immediate ID reuse; fall back to first free gap.
	if highest+1 <= maxID && !used[highest+1] {
		return highest + 1, nil
	}
	for cand := minID; cand <= maxID; cand++ {
		if !used[cand] {
			return cand, nil
		}
	}
	return 0, fmt.Errorf("no free %s available in range [%d, %d]", attr, minID, maxID)
}

// RenderHomeDir renders a home directory template like "/home/{{.Username}}".
func RenderHomeDir(tpl, username string) string {
	clean := strings.TrimSpace(username)
	clean = strings.ReplaceAll(clean, "/", "_")
	clean = strings.ReplaceAll(clean, "\\", "_")
	clean = strings.ReplaceAll(clean, "..", "_")
	if tpl == "" {
		tpl = "/home/{{.Username}}"
	}
	return strings.ReplaceAll(tpl, "{{.Username}}", clean)
}
