package directory

import (
	"testing"
	"time"
)

func TestParseAndResolveAttributeSupport(t *testing.T) {
	openLDAPAttrs := []string{
		`( 2.5.4.7 NAME ( 'l' 'localityName' ) DESC 'RFC2256: locality which this object resides in' SUP name )`,
		`( 0.9.2342.19200300.100.1.41 NAME 'mobile' DESC 'RFC1274: mobile telephone number' EQUALITY telephoneNumberMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.50 )`,
		`( 1.3.6.1.4.1.99999.1.1 NAME 'telegram' DESC 'An AUXILIARY MAY quote test' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )`,
		`( 1.3.6.1.4.1.99999.1.2 NAME 'orphanAttr' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )`,
	}
	openLDAPClasses := []string{
		`( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )`,
		`( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ telephoneNumber $ description ) )`,
		`( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL MAY ( title $ l ) )`,
		`( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP organizationalPerson STRUCTURAL MAY ( mail $ mobile $ o $ uid ) )`,
		`( 1.3.6.1.4.1.99999.2.1 NAME 'telegramAccount' DESC 'Telegram auxiliary class' SUP top AUXILIARY MAY telegram )`,
		`( 1.3.6.1.4.1.99999.2.2 NAME 'strictAux' SUP top AUXILIARY MUST ( telegram $ requiredOther ) )`,
	}

	parsedAttrs := ParseAttributeTypes(openLDAPAttrs)
	if parsedAttrs["l"] != "l" || parsedAttrs["localityname"] != "localityName" || parsedAttrs["telegram"] != "telegram" {
		t.Fatalf("unexpected parsed attributeTypes: %+v", parsedAttrs)
	}

	// Standard attribute directly on inetOrgPerson chain.
	res := ResolveAttributeSupport("mobile", openLDAPAttrs, openLDAPClasses, []string{"inetOrgPerson"})
	if !res.Supported || res.AttrName != "mobile" || res.AuxObjectClass != "" {
		t.Fatalf("expected direct mobile support, got %+v", res)
	}

	// Inherited attribute on organizationalPerson (SUP of inetOrgPerson).
	res = ResolveAttributeSupport("l", openLDAPAttrs, openLDAPClasses, []string{"inetOrgPerson"})
	if !res.Supported || res.AttrName != "l" || res.AuxObjectClass != "" {
		t.Fatalf("expected inherited l support, got %+v", res)
	}

	// Custom attribute via compatible AUXILIARY objectClass (ignoring strictAux with extra MUST).
	res = ResolveAttributeSupport("telegram", openLDAPAttrs, openLDAPClasses, []string{"inetOrgPerson"})
	if !res.Supported || res.AttrName != "telegram" || res.AuxObjectClass != "telegramAccount" {
		t.Fatalf("expected telegram via telegramAccount aux class, got %+v", res)
	}

	// Orphaned attribute present in attributeTypes but not in any user or auxiliary class.
	res = ResolveAttributeSupport("orphanAttr", openLDAPAttrs, openLDAPClasses, []string{"inetOrgPerson"})
	if res.Supported {
		t.Fatalf("expected orphanAttr unsupported, got %+v", res)
	}

	// Missing attribute not in attributeTypes at all.
	res = ResolveAttributeSupport("nonexistent", openLDAPAttrs, openLDAPClasses, []string{"inetOrgPerson"})
	if res.Supported {
		t.Fatalf("expected nonexistent unsupported, got %+v", res)
	}

	// Samba AD style attributeTypes with quoted SYNTAX and direct MAY on user.
	adAttrs := []string{
		`( 1.3.6.1.4.1.99999.1.1 NAME 'Telegram' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )`,
	}
	adClasses := []string{
		`( 1.2.840.113556.1.5.9 NAME 'user' SUP organizationalPerson STRUCTURAL MAY ( company $ mobile $ l $ Telegram ) )`,
	}
	res = ResolveAttributeSupport("telegram", adAttrs, adClasses, []string{"user"})
	if !res.Supported || res.AttrName != "Telegram" || res.AuxObjectClass != "" {
		t.Fatalf("expected direct Samba AD Telegram support preserving canonical case, got %+v", res)
	}

	// Fallback when server omits objectClasses list completely.
	res = ResolveAttributeSupport("telegram", adAttrs, nil, []string{"user"})
	if !res.Supported || res.AttrName != "Telegram" || res.AuxObjectClass != "" {
		t.Fatalf("expected support when objectClasses omitted, got %+v", res)
	}
}

func TestSchemaCacheTTLAndInvalidate(t *testing.T) {
	sc := NewSchemaCache(50 * time.Millisecond)
	if sc.Get().Supported {
		t.Fatal("expected initial cache Supported=false")
	}
	if _, ok := sc.Fresh(); ok {
		t.Fatal("expected initial cache not fresh")
	}

	calls := 0
	got := sc.Ensure(func() (SchemaAttrSupport, error) {
		calls++
		return SchemaAttrSupport{Supported: true, AttrName: "telegram"}, nil
	})
	if !got.Supported || calls != 1 {
		t.Fatalf("expected probe once with Supported=true, got %+v calls=%d", got, calls)
	}

	// Cached hit does not re-probe.
	got2 := sc.Ensure(func() (SchemaAttrSupport, error) {
		calls++
		return SchemaAttrSupport{}, nil
	})
	if !got2.Supported || calls != 1 {
		t.Fatalf("expected cached hit, got %+v calls=%d", got2, calls)
	}

	// Invalidate forces re-probe.
	sc.Invalidate()
	got3 := sc.Ensure(func() (SchemaAttrSupport, error) {
		calls++
		return SchemaAttrSupport{Supported: false}, nil
	})
	if got3.Supported || calls != 2 {
		t.Fatalf("expected re-probe after Invalidate, got %+v calls=%d", got3, calls)
	}

	// Nil receiver safety.
	var nilCache *SchemaCache
	if nilCache.Get().Supported {
		t.Fatal("nil cache Get should return zero value")
	}
	if _, ok := nilCache.Fresh(); ok {
		t.Fatal("nil cache Fresh should return false")
	}
	nilCache.Set(SchemaAttrSupport{Supported: true})
	nilCache.Invalidate()
}
