package directory

import "strings"

var builtinProtectedNames = map[string]bool{
	"administrator":                true,
	"guest":                        true,
	"krbtgt":                       true,
	"domain admins":                true,
	"enterprise admins":            true,
	"schema admins":                true,
	"domain controllers":           true,
	"read-only domain controllers": true,
	"group policy creator owners":  true,
	"administrators":               true,
	"account operators":            true,
	"backup operators":             true,
	"server operators":             true,
	"print operators":              true,
	"dnsadmins":                    true,
	"cert publishers":              true,
	"domain users":                 true,
	"domain computers":             true,
	"domain guests":                true,
}

var builtinProtectedRIDSuffixes = []string{
	"-500", // Administrator
	"-501", // Guest
	"-502", // krbtgt
	"-512", // Domain Admins
	"-513", // Domain Users
	"-514", // Domain Guests
	"-515", // Domain Computers
	"-516", // Domain Controllers
	"-518", // Schema Admins
	"-519", // Enterprise Admins
	"-544", // Builtin Administrators
}

// Guardrails determines whether a directory object is protected from deletion or destructive actions.
type Guardrails struct {
	baseDN         string
	bindDN         string
	customDNMap    map[string]bool
	customNames    map[string]bool
	customSIDSuffs []string
}

func NewGuardrails(baseDN, bindDN string, extra []string) *Guardrails {
	g := &Guardrails{
		baseDN:      normalizeDN(baseDN),
		bindDN:      normalizeDN(bindDN),
		customDNMap: make(map[string]bool),
		customNames: make(map[string]bool),
	}
	if g.baseDN != "" {
		g.customDNMap[g.baseDN] = true
		g.customDNMap["cn=builtin,"+g.baseDN] = true
		g.customDNMap["ou=domain controllers,"+g.baseDN] = true
		g.customDNMap["cn=system,"+g.baseDN] = true
		g.customDNMap["cn=configuration,"+g.baseDN] = true
		g.customDNMap["cn=users,"+g.baseDN] = true
		g.customDNMap["cn=computers,"+g.baseDN] = true
	}
	if g.bindDN != "" {
		g.customDNMap[g.bindDN] = true
	}
	for _, item := range extra {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		switch {
		case strings.HasPrefix(item, "-"):
			g.customSIDSuffs = append(g.customSIDSuffs, item)
		case strings.Contains(item, "="):
			g.customDNMap[normalizeDN(item)] = true
		default:
			g.customNames[strings.ToLower(item)] = true
		}
	}
	return g
}

// IsProtected reports whether the given object (by DN, username/CN, or SID) is protected.
func (g *Guardrails) IsProtected(dn, name, sid string) bool {
	if g == nil {
		return false
	}
	normDN := normalizeDN(dn)
	if normDN != "" {
		if g.customDNMap[normDN] {
			return true
		}
		if g.baseDN != "" {
			if strings.HasSuffix(normDN, ",cn=builtin,"+g.baseDN) ||
				strings.HasSuffix(normDN, ",cn=system,"+g.baseDN) ||
				strings.HasSuffix(normDN, ",ou=domain controllers,"+g.baseDN) {
				return true
			}
		}
		rdnVal := strings.ToLower(FirstRDNValue(dn))
		if builtinProtectedNames[rdnVal] || g.customNames[rdnVal] {
			return true
		}
	}
	if lower := strings.ToLower(strings.TrimSpace(name)); lower != "" {
		if builtinProtectedNames[lower] || g.customNames[lower] {
			return true
		}
	}
	if sid != "" {
		for _, suf := range builtinProtectedRIDSuffixes {
			if strings.HasSuffix(sid, suf) {
				return true
			}
		}
		for _, suf := range g.customSIDSuffs {
			if strings.HasSuffix(sid, suf) {
				return true
			}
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
