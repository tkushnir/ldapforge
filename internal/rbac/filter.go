package rbac

import (
	"slices"
	"strings"
)

func ouAllowed(allowedOUs []string, targetDN string) bool {
	normTarget := normalizeDN(targetDN)
	if normTarget == "" {
		return false
	}
	for _, ou := range allowedOUs {
		ou = strings.TrimSpace(ou)
		if ou == "*" {
			return true
		}
		normOU := normalizeDN(ou)
		if normOU == "" {
			continue
		}
		if normTarget == normOU || strings.HasSuffix(normTarget, ","+normOU) {
			return true
		}
	}
	return false
}

func groupPermitted(allowed, denied, allowedOUs []string, groupDN, groupName string) bool {
	if matchesGroupList(denied, groupDN, groupName) {
		return false
	}
	explicit, wildcard := matchGroupPatterns(allowed, groupDN, groupName)
	if explicit {
		return true
	}
	if !wildcard {
		return false
	}
	return groupDN == "" || ouAllowed(allowedOUs, groupDN)
}

func matchesGroupList(patterns []string, groupDN, groupName string) bool {
	explicit, wildcard := matchGroupPatterns(patterns, groupDN, groupName)
	return explicit || wildcard
}

func matchGroupPatterns(patterns []string, groupDN, groupName string) (bool, bool) {
	normDN := normalizeDN(groupDN)
	normName := strings.ToLower(strings.TrimSpace(groupName))
	if normName == "" && normDN != "" {
		normName = strings.ToLower(extractFirstRDNValue(groupDN))
	}
	wildcard := false
	for _, pat := range patterns {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if pat == "*" {
			wildcard = true
			continue
		}
		if strings.Contains(pat, "=") {
			normPat := normalizeDN(pat)
			if normPat == "" {
				continue
			}
			if normDN != "" {
				if normPat == normDN || strings.HasSuffix(normDN, ","+normPat) {
					return true, wildcard
				}
				continue
			}
			// Fallback when only groupName is supplied without a DN:
			// only match CN=... patterns, never OU=/DC= container prefixes.
			if normName != "" && strings.HasPrefix(normPat, "cn=") {
				if patCN := strings.ToLower(extractFirstRDNValue(pat)); patCN != "" && patCN == normName {
					return true, wildcard
				}
			}
			continue
		}
		if normName != "" && strings.ToLower(pat) == normName {
			return true, wildcard
		}
	}
	return false, wildcard
}

func fieldMatched(fields []string, fieldName string) bool {
	lower := strings.ToLower(strings.TrimSpace(fieldName))
	for _, f := range fields {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "*" || f == lower {
			return true
		}
	}
	return false
}

func normalizeDN(dn string) string {
	parts := strings.Split(dn, ",")
	for i := range parts {
		parts[i] = strings.ToLower(strings.TrimSpace(parts[i]))
	}
	return strings.Join(parts, ",")
}

func extractFirstRDNValue(dn string) string {
	first := strings.TrimSpace(strings.SplitN(dn, ",", 2)[0])
	_, after, ok := strings.Cut(first, "=")
	if !ok {
		return first
	}
	return strings.TrimSpace(after)
}

func containsStr(slice []string, v string) bool {
	return slices.Contains(slice, v)
}

func collapseWildcard(vals []string) []string {
	if slices.Contains(vals, "*") {
		return []string{"*"}
	}
	return vals
}

type orderedSet struct {
	seen  map[string]bool
	items []string
}

func newSet() *orderedSet {
	return &orderedSet{seen: make(map[string]bool)}
}

func (s *orderedSet) addAll(vals []string) {
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" || s.seen[v] {
			continue
		}
		s.seen[v] = true
		s.items = append(s.items, v)
	}
}

func (s *orderedSet) slice() []string {
	if s.items == nil {
		return []string{}
	}
	return s.items
}
