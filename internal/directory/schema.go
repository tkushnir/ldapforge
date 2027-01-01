package directory

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// SchemaRefresher is an optional interface implemented by drivers that cache
// dynamic directory schema capabilities (such as custom user attributes).
type SchemaRefresher interface {
	RefreshSchema(ctx context.Context)
}

// SchemaAttrSupport describes whether a directory schema defines a custom
// attribute and whether writing it to user entries requires an auxiliary class.
type SchemaAttrSupport struct {
	Supported      bool
	AttrName       string
	AuxObjectClass string
}

// SchemaObjectClass represents a parsed RFC 4512 ObjectClassDescription.
type SchemaObjectClass struct {
	Names []string
	Sup   []string
	Kind  string // "STRUCTURAL", "AUXILIARY", or "ABSTRACT"
	Must  []string
	May   []string
}

// SchemaCache caches a probed SchemaAttrSupport value with a TTL.
type SchemaCache struct {
	mu        sync.RWMutex
	ttl       time.Duration
	checkedAt time.Time
	value     SchemaAttrSupport
}

type schemaToken struct {
	text   string
	quoted bool
}

const (
	// DefaultSchemaCacheTTL is how long probed LDAP schema metadata is cached.
	DefaultSchemaCacheTTL = 5 * time.Minute

	// TelegramAttribute is the LDAP attribute name for user Telegram handles.
	TelegramAttribute = "telegram"

	// MiddleNameAttribute is the LDAP attribute name for user middle names.
	MiddleNameAttribute = "middleName"

	// OtherMailboxAttribute is the LDAP attribute name for secondary user email addresses.
	OtherMailboxAttribute = "otherMailbox"

	// RoomNumberAttribute is the LDAP attribute name for user room numbers.
	RoomNumberAttribute = "roomNumber"
)

// NewSchemaCache creates a TTL-bounded cache for a probed schema attribute.
func NewSchemaCache(ttl time.Duration) *SchemaCache {
	if ttl <= 0 {
		ttl = DefaultSchemaCacheTTL
	}
	return &SchemaCache{ttl: ttl}
}

// Get returns the most recently cached schema support without performing I/O.
func (sc *SchemaCache) Get() SchemaAttrSupport {
	if sc == nil {
		return SchemaAttrSupport{}
	}
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.value
}

// Fresh returns the cached value and true if the cache entry is still within TTL.
func (sc *SchemaCache) Fresh() (SchemaAttrSupport, bool) {
	if sc == nil {
		return SchemaAttrSupport{}, false
	}
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	if sc.checkedAt.IsZero() || time.Since(sc.checkedAt) >= sc.ttl {
		return sc.value, false
	}
	return sc.value, true
}

// Set stores a newly probed value and resets the TTL timestamp.
func (sc *SchemaCache) Set(v SchemaAttrSupport) {
	if sc == nil {
		return
	}
	sc.mu.Lock()
	sc.value = v
	sc.checkedAt = time.Now()
	sc.mu.Unlock()
}

// Invalidate clears the TTL timestamp so the next Ensure call re-probes the schema.
func (sc *SchemaCache) Invalidate() {
	if sc == nil {
		return
	}
	sc.mu.Lock()
	sc.checkedAt = time.Time{}
	sc.mu.Unlock()
}

// Ensure returns a fresh cached value or invokes probe to refresh it.
func (sc *SchemaCache) Ensure(probe func() (SchemaAttrSupport, error)) SchemaAttrSupport {
	if v, ok := sc.Fresh(); ok {
		return v
	}
	v, err := probe()
	if err != nil {
		return sc.Get()
	}
	sc.Set(v)
	return v
}

// ProbeSchemaAttribute checks whether attrName is defined in the LDAP schema
// and usable on entries with baseClasses (e.g. user or inetOrgPerson).
func ProbeSchemaAttribute(c *Conn, attrName string, baseClasses []string, checkADSchema bool) (SchemaAttrSupport, error) {
	results, err := ProbeSchemaAttributes(c, []string{attrName}, baseClasses, checkADSchema)
	if err != nil {
		return SchemaAttrSupport{}, err
	}
	return results[strings.ToLower(strings.TrimSpace(attrName))], nil
}

// ProbeSchemaAttributes checks multiple optional attributes against the LDAP
// schema in a single RootDSE + subschemaSubentry lookup.
func ProbeSchemaAttributes(c *Conn, attrNames, baseClasses []string, checkADSchema bool) (map[string]SchemaAttrSupport, error) {
	out := make(map[string]SchemaAttrSupport, len(attrNames))
	if len(attrNames) == 0 {
		return out, nil
	}

	rootReq := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(objectClass=*)",
		[]string{"subschemaSubentry", "schemaNamingContext"},
		nil,
	)
	var subschemaDN, schemaNC string
	rootRes, err := c.Search(rootReq)
	if err != nil {
		if !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) && !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
			return nil, fmt.Errorf("probe RootDSE schema: %w", err)
		}
	} else if len(rootRes.Entries) > 0 {
		subschemaDN = strings.TrimSpace(rootRes.Entries[0].GetAttributeValue("subschemaSubentry"))
		schemaNC = strings.TrimSpace(rootRes.Entries[0].GetAttributeValue("schemaNamingContext"))
	}
	if subschemaDN == "" && !checkADSchema {
		subschemaDN = "cn=Subschema"
	}

	var attrTypes, objectClasses []string
	if subschemaDN != "" {
		subReq := ldap.NewSearchRequest(
			subschemaDN,
			ldap.ScopeBaseObject,
			ldap.NeverDerefAliases,
			1, 10, false,
			"(objectClass=subschema)",
			[]string{"attributeTypes", "objectClasses"},
			nil,
		)
		if subRes, err := c.Search(subReq); err == nil && len(subRes.Entries) > 0 {
			attrTypes = subRes.Entries[0].GetAttributeValues("attributeTypes")
			objectClasses = subRes.Entries[0].GetAttributeValues("objectClasses")
		}
	}

	for _, attrName := range attrNames {
		key := strings.ToLower(strings.TrimSpace(attrName))
		if key == "" {
			continue
		}
		var subRes SchemaAttrSupport
		if len(attrTypes) > 0 {
			subRes = ResolveAttributeSupport(attrName, attrTypes, objectClasses, baseClasses)
			if subRes.Supported && (!checkADSchema || subRes.AuxObjectClass == "") {
				out[key] = subRes
				continue
			}
		}
		if checkADSchema && schemaNC != "" {
			if adRes, ok := probeADSchemaNamingContext(c, schemaNC, attrName, baseClasses); ok {
				out[key] = adRes
				continue
			}
		}
		out[key] = subRes
	}
	return out, nil
}

func probeADSchemaNamingContext(c *Conn, schemaNC, attrName string, baseClasses []string) (SchemaAttrSupport, bool) {
	escAttr := ldap.EscapeFilter(attrName)
	attrReq := ldap.NewSearchRequest(
		schemaNC,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(&(objectClass=attributeSchema)(lDAPDisplayName="+escAttr+"))",
		[]string{"lDAPDisplayName"},
		nil,
	)
	attrRes, err := c.Search(attrReq)
	if err != nil || len(attrRes.Entries) == 0 {
		return SchemaAttrSupport{}, false
	}
	canonical := strings.TrimSpace(attrRes.Entries[0].GetAttributeValue("lDAPDisplayName"))
	if canonical == "" {
		canonical = attrName
	}

	// Inspect base user classes in AD schema for direct mayContain or statically attached auxiliaryClass.
	staticAux := make(map[string]bool)
	if len(baseClasses) > 0 {
		parts := make([]string, 0, len(baseClasses))
		for _, bc := range baseClasses {
			parts = append(parts, "(lDAPDisplayName="+ldap.EscapeFilter(bc)+")")
		}
		clsReq := ldap.NewSearchRequest(
			schemaNC,
			ldap.ScopeSingleLevel,
			ldap.NeverDerefAliases,
			0, 5, false,
			"(&(objectClass=classSchema)(|"+strings.Join(parts, "")+"))",
			[]string{"lDAPDisplayName", "mayContain", "systemMayContain", "mustContain", "systemMustContain", "auxiliaryClass", "systemAuxiliaryClass"},
			nil,
		)
		if clsRes, err := c.Search(clsReq); err == nil {
			for _, e := range clsRes.Entries {
				if adClassAllowsAttr(e, canonical) {
					return SchemaAttrSupport{Supported: true, AttrName: canonical}, true
				}
				for _, aux := range e.GetAttributeValues("auxiliaryClass") {
					staticAux[strings.ToLower(aux)] = true
				}
				for _, aux := range e.GetAttributeValues("systemAuxiliaryClass") {
					staticAux[strings.ToLower(aux)] = true
				}
			}
		}
	}

	// Look for auxiliary classes containing this attribute.
	auxReq := ldap.NewSearchRequest(
		schemaNC,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		0, 5, false,
		fmt.Sprintf("(&(objectClass=classSchema)(|(mayContain=%s)(systemMayContain=%s)(mustContain=%s)(systemMustContain=%s)))",
			escAttr, escAttr, escAttr, escAttr),
		[]string{"lDAPDisplayName", "objectClassCategory", "mustContain", "systemMustContain"},
		nil,
	)
	if auxRes, err := c.Search(auxReq); err == nil {
		var dynamicAux []string
		for _, e := range auxRes.Entries {
			name := strings.TrimSpace(e.GetAttributeValue("lDAPDisplayName"))
			if name == "" {
				continue
			}
			if staticAux[strings.ToLower(name)] {
				return SchemaAttrSupport{Supported: true, AttrName: canonical}, true
			}
			if e.GetAttributeValue("objectClassCategory") == "3" && !hasExtraRequiredAttrs(e, canonical) {
				dynamicAux = append(dynamicAux, name)
			}
		}
		if len(dynamicAux) > 0 {
			sort.Strings(dynamicAux)
			return SchemaAttrSupport{Supported: true, AttrName: canonical, AuxObjectClass: dynamicAux[0]}, true
		}
	}
	return SchemaAttrSupport{}, false
}

func adClassAllowsAttr(e *ldap.Entry, target string) bool {
	for _, a := range []string{"mayContain", "systemMayContain", "mustContain", "systemMustContain"} {
		for _, v := range e.GetAttributeValues(a) {
			if strings.EqualFold(v, target) {
				return true
			}
		}
	}
	return false
}

func hasExtraRequiredAttrs(e *ldap.Entry, allowedAttr string) bool {
	for _, attr := range []string{"mustContain", "systemMustContain"} {
		for _, req := range e.GetAttributeValues(attr) {
			if !strings.EqualFold(req, allowedAttr) {
				return true
			}
		}
	}
	return false
}

// ResolveAttributeSupport evaluates RFC 4512 attributeTypes and objectClasses
// values to determine whether attrName is defined and writable on baseClasses.
func ResolveAttributeSupport(attrName string, attrTypes, objectClasses, baseClasses []string) SchemaAttrSupport {
	parsedAttrs := ParseAttributeTypes(attrTypes)
	canonical, exists := parsedAttrs[strings.ToLower(strings.TrimSpace(attrName))]
	if !exists {
		return SchemaAttrSupport{}
	}
	if len(objectClasses) == 0 {
		return SchemaAttrSupport{Supported: true, AttrName: canonical}
	}

	parsedClasses := ParseObjectClasses(objectClasses)
	if len(parsedClasses) == 0 {
		return SchemaAttrSupport{Supported: true, AttrName: canonical}
	}

	baseAllowed, matchedAnyBase := collectAllowedAttrs(parsedClasses, baseClasses)
	if !matchedAnyBase {
		return SchemaAttrSupport{Supported: true, AttrName: canonical}
	}
	targetLower := strings.ToLower(canonical)
	if baseAllowed[targetLower] {
		return SchemaAttrSupport{Supported: true, AttrName: canonical}
	}

	// Look for a compatible AUXILIARY objectClass allowing this attribute.
	var preferredAux, fallbackAux []string
	seen := make(map[string]bool)
	for _, oc := range parsedClasses {
		if oc.Kind != "AUXILIARY" || len(oc.Names) == 0 {
			continue
		}
		primary := oc.Names[0]
		if seen[strings.ToLower(primary)] {
			continue
		}
		seen[strings.ToLower(primary)] = true

		inMay := containsFold(oc.May, canonical)
		inMust := containsFold(oc.Must, canonical)
		if !inMay && !inMust {
			continue
		}
		if hasUnsatisfiedMust(oc.Must, baseAllowed, targetLower) {
			continue
		}
		if inMay {
			preferredAux = append(preferredAux, primary)
		} else {
			fallbackAux = append(fallbackAux, primary)
		}
	}

	if len(preferredAux) > 0 {
		sort.Strings(preferredAux)
		return SchemaAttrSupport{Supported: true, AttrName: canonical, AuxObjectClass: preferredAux[0]}
	}
	if len(fallbackAux) > 0 {
		sort.Strings(fallbackAux)
		return SchemaAttrSupport{Supported: true, AttrName: canonical, AuxObjectClass: fallbackAux[0]}
	}
	return SchemaAttrSupport{}
}

func collectAllowedAttrs(classes map[string]SchemaObjectClass, roots []string) (map[string]bool, bool) {
	allowed := make(map[string]bool)
	visited := make(map[string]bool)
	matchedAny := false

	var walk func(name string)
	walk = func(name string) {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" || visited[key] {
			return
		}
		visited[key] = true
		oc, ok := classes[key]
		if !ok {
			return
		}
		matchedAny = true
		for _, a := range oc.Must {
			allowed[strings.ToLower(a)] = true
		}
		for _, a := range oc.May {
			allowed[strings.ToLower(a)] = true
		}
		for _, sup := range oc.Sup {
			walk(sup)
		}
	}

	for _, r := range roots {
		walk(r)
	}
	return allowed, matchedAny
}

func hasUnsatisfiedMust(must []string, baseAllowed map[string]bool, targetLower string) bool {
	for _, m := range must {
		ml := strings.ToLower(m)
		if ml != targetLower && !baseAllowed[ml] {
			return true
		}
	}
	return false
}

func containsFold(list []string, target string) bool {
	return slices.ContainsFunc(list, func(s string) bool {
		return strings.EqualFold(s, target)
	})
}

// ParseAttributeTypes extracts attribute names from RFC 4512 attributeTypes
// descriptions, mapping lowercase name to canonical casing.
func ParseAttributeTypes(values []string) map[string]string {
	out := make(map[string]string, len(values))
	for _, raw := range values {
		toks := tokenizeSchema(raw)
		for i := 0; i < len(toks); i++ {
			if !toks[i].quoted && strings.EqualFold(toks[i].text, "NAME") {
				names, next := parseSchemaList(toks, i+1)
				for _, n := range names {
					out[strings.ToLower(n)] = n
				}
				i = next - 1
			}
		}
	}
	return out
}

// ParseObjectClasses parses RFC 4512 objectClasses descriptions into a map
// keyed by lowercase objectClass name.
func ParseObjectClasses(values []string) map[string]SchemaObjectClass {
	out := make(map[string]SchemaObjectClass, len(values))
	for _, raw := range values {
		oc := parseSingleObjectClass(raw)
		for _, n := range oc.Names {
			out[strings.ToLower(n)] = oc
		}
	}
	return out
}

func parseSingleObjectClass(raw string) SchemaObjectClass {
	toks := tokenizeSchema(raw)
	oc := SchemaObjectClass{Kind: "STRUCTURAL"}
	for i := 0; i < len(toks); i++ {
		if toks[i].quoted {
			continue
		}
		switch strings.ToUpper(toks[i].text) {
		case "NAME":
			names, next := parseSchemaList(toks, i+1)
			oc.Names = append(oc.Names, names...)
			i = next - 1
		case "SUP":
			sups, next := parseSchemaList(toks, i+1)
			oc.Sup = append(oc.Sup, sups...)
			i = next - 1
		case "MUST":
			must, next := parseSchemaList(toks, i+1)
			oc.Must = append(oc.Must, must...)
			i = next - 1
		case "MAY":
			may, next := parseSchemaList(toks, i+1)
			oc.May = append(oc.May, may...)
			i = next - 1
		case "AUXILIARY":
			oc.Kind = "AUXILIARY"
		case "ABSTRACT":
			oc.Kind = "ABSTRACT"
		case "STRUCTURAL":
			oc.Kind = "STRUCTURAL"
		}
	}
	return oc
}

func parseSchemaList(toks []schemaToken, start int) ([]string, int) {
	if start >= len(toks) {
		return nil, start
	}
	if !toks[start].quoted && toks[start].text == "(" {
		var items []string
		i := start + 1
		for i < len(toks) {
			if !toks[i].quoted && toks[i].text == ")" {
				return items, i + 1
			}
			if !toks[i].quoted && toks[i].text == "$" {
				i++
				continue
			}
			items = append(items, toks[i].text)
			i++
		}
		return items, i
	}
	return []string{toks[start].text}, start + 1
}

func tokenizeSchema(raw string) []schemaToken {
	var toks []schemaToken
	n := len(raw)
	for i := 0; i < n; {
		ch := raw[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		if ch == '(' || ch == ')' || ch == '$' {
			toks = append(toks, schemaToken{text: string(ch)})
			i++
			continue
		}
		if ch == '\'' {
			i++
			var sb strings.Builder
			for i < n && raw[i] != '\'' {
				if raw[i] == '\\' && i+1 < n {
					i++
				}
				sb.WriteByte(raw[i])
				i++
			}
			if i < n && raw[i] == '\'' {
				i++
			}
			toks = append(toks, schemaToken{text: sb.String(), quoted: true})
			continue
		}
		start := i
		for i < n && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' &&
			raw[i] != '(' && raw[i] != ')' && raw[i] != '$' && raw[i] != '\'' {
			i++
		}
		toks = append(toks, schemaToken{text: raw[start:i]})
	}
	return toks
}

// ApplyOptionalSchemaAttrUpdate applies an update to an optional schema-detected
// attribute (such as telegram), attaching a required auxiliary objectClass when
// needed and returning ErrUnsupported when writing a non-empty value for an
// attribute absent from the directory schema.
func ApplyOptionalSchemaAttrUpdate(
	c *Conn,
	dn string,
	attrLabel string,
	support SchemaAttrSupport,
	rawVal string,
	mod *ldap.ModifyRequest,
) (bool, error) {
	val := strings.TrimSpace(rawVal)
	if !support.Supported {
		if val != "" {
			return false, fmt.Errorf("%w: attribute %q is not defined in the directory schema", ErrUnsupported, attrLabel)
		}
		return false, nil
	}

	attr := support.AttrName
	if attr == "" {
		attr = attrLabel
	}

	if support.AuxObjectClass == "" {
		if val == "" {
			mod.Replace(attr, []string{})
		} else {
			mod.Replace(attr, []string{val})
		}
		return true, nil
	}

	req := ldap.NewSearchRequest(
		dn,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(objectClass=*)",
		[]string{"objectClass", attr},
		nil,
	)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return false, ErrNotFound
		}
		return false, fmt.Errorf("inspect objectClass for %q: %w", dn, err)
	}
	if len(res.Entries) == 0 {
		return false, ErrNotFound
	}
	entry := res.Entries[0]
	hasAux := containsFold(entry.GetAttributeValues("objectClass"), support.AuxObjectClass)
	hasAttr := entry.GetAttributeValue(attr) != ""

	if val == "" {
		if !hasAttr {
			return false, nil
		}
		mod.Replace(attr, []string{})
		return true, nil
	}
	if !hasAux && !hasQueuedAddObjectClass(mod, support.AuxObjectClass) {
		mod.Add("objectClass", []string{support.AuxObjectClass})
	}
	mod.Replace(attr, []string{val})
	return true, nil
}

func hasQueuedAddObjectClass(mod *ldap.ModifyRequest, auxClass string) bool {
	for _, ch := range mod.Changes {
		if ch.Operation == ldap.AddAttribute && strings.EqualFold(ch.Modification.Type, "objectClass") {
			if containsFold(ch.Modification.Vals, auxClass) {
				return true
			}
		}
	}
	return false
}
