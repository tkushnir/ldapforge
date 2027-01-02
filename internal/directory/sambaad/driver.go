package sambaad

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
)

type Driver struct {
	cfg              *config.Config
	cm               *directory.ConnManager
	guard            *directory.Guardrails
	telegramSchema   *directory.SchemaCache
	roomNumberSchema *directory.SchemaCache
}

type optionalUserSchemas struct {
	telegram   directory.SchemaAttrSupport
	roomNumber directory.SchemaAttrSupport
}

const maxInlinePrimaryMembers = 100

var adUserBaseClasses = []string{"user", "organizationalPerson", "person", "top"}

func init() {
	directory.Register(config.DriverSambaAD, New)
}

func New(cfg *config.Config, cm *directory.ConnManager, guard *directory.Guardrails) (directory.DirectoryDriver, error) {
	return &Driver{
		cfg:              cfg,
		cm:               cm,
		guard:            guard,
		telegramSchema:   directory.NewSchemaCache(directory.DefaultSchemaCacheTTL),
		roomNumberSchema: directory.NewSchemaCache(directory.DefaultSchemaCacheTTL),
	}, nil
}

func (d *Driver) Name() string { return config.DriverSambaAD }

func (d *Driver) Capabilities() directory.Capabilities {
	return directory.Capabilities{
		DriverName:           config.DriverSambaAD,
		SupportsUAC:          true,
		SupportsLockout:      true,
		SupportsAccountExp:   true,
		SupportsMustChangePw: true,
		SupportsPOSIX:        true,
		POSIXEnabled:         d.cfg.POSIX.Mode == config.POSIXModeRFC2307,
		POSIXAutoAllocate:    d.cfg.POSIX.Mode == config.POSIXModeRFC2307 && d.cfg.POSIX.AutoAllocate,
		GroupKinds:           []string{"ad_group"},
		SupportsOUTree:       true,
		SupportsArchiveOU:    d.cfg.Guardrails.ArchiveOU != "",
		SupportsAvatar:       true,
		SupportsTelegram:     d.telegramSchema.Get().Supported,
		SupportsMiddleName:   true,
		SupportsOtherMailbox: true,
		SupportsRoomNumber:   d.roomNumberSchema.Get().Supported,
		SupportsADGroupTypes: true,
		SupportsNestedGroups: true,
		SupportsPrimaryGroup: true,
		SupportsGroupMail:    true,
	}
}

func (d *Driver) ensureSchemas(c *directory.Conn) optionalUserSchemas {
	tg, tgOK := d.telegramSchema.Fresh()
	rn, rnOK := d.roomNumberSchema.Fresh()
	if tgOK && rnOK {
		return optionalUserSchemas{telegram: tg, roomNumber: rn}
	}
	res, err := directory.ProbeSchemaAttributes(
		c,
		[]string{directory.TelegramAttribute, directory.RoomNumberAttribute},
		adUserBaseClasses,
		true,
	)
	if err != nil {
		return optionalUserSchemas{
			telegram:   d.telegramSchema.Get(),
			roomNumber: d.roomNumberSchema.Get(),
		}
	}
	tg = res[strings.ToLower(directory.TelegramAttribute)]
	rn = res[strings.ToLower(directory.RoomNumberAttribute)]
	d.telegramSchema.Set(tg)
	d.roomNumberSchema.Set(rn)
	return optionalUserSchemas{telegram: tg, roomNumber: rn}
}

func (d *Driver) RefreshSchema(ctx context.Context) {
	_, tgOK := d.telegramSchema.Fresh()
	_, rnOK := d.roomNumberSchema.Fresh()
	if tgOK && rnOK {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := d.cm.DialService(probeCtx)
	if err != nil {
		return
	}
	defer c.Close()
	d.ensureSchemas(c)
}

func (d *Driver) Ping(ctx context.Context) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	req := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(objectClass=*)",
		[]string{"defaultNamingContext", "dnsHostName"},
		nil,
	)
	if _, err := c.Search(req); err != nil {
		return err
	}
	d.ensureSchemas(c)
	return nil
}

func posixObjectFilter(kind directory.POSIXIDKind) string {
	if kind == directory.POSIXIDGID {
		return "(objectClass=group)"
	}
	return "(&(objectClass=user)(!(objectClass=computer)))"
}

func describeADObjectKind(classes []string) string {
	hasGroup := false
	hasUser := false
	hasOU := false
	for _, oc := range classes {
		switch strings.ToLower(oc) {
		case "computer":
			return "computer"
		case "group":
			hasGroup = true
		case "user", "person":
			hasUser = true
		case "organizationalunit":
			hasOU = true
		}
	}
	switch {
	case hasGroup:
		return "group"
	case hasUser:
		return "user"
	case hasOU:
		return "OU"
	default:
		return "object"
	}
}

func (d *Driver) alreadyExistsError(c *directory.Conn, targetDN, samName, cn string, origErr error) error {
	var parts []string
	if s := strings.TrimSpace(samName); s != "" {
		parts = append(parts, "(sAMAccountName="+ldap.EscapeFilter(s)+")")
	}
	if s := strings.TrimSpace(cn); s != "" {
		parts = append(parts, "(cn="+ldap.EscapeFilter(s)+")")
	}
	if len(parts) > 0 {
		filter := parts[0]
		if len(parts) > 1 {
			filter = "(|" + strings.Join(parts, "") + ")"
		}
		req := ldap.NewSearchRequest(
			d.cfg.LDAP.BaseDN,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			10, 5, false,
			filter,
			[]string{"dn", "objectClass", "sAMAccountName", "cn"},
			nil,
		)
		if res, err := c.Search(req); err == nil && len(res.Entries) > 0 {
			for _, e := range res.Entries {
				if strings.EqualFold(e.DN, targetDN) {
					kind := describeADObjectKind(e.GetAttributeValues("objectClass"))
					return fmt.Errorf("%w: %s already exists at %s", directory.ErrAlreadyExists, kind, e.DN)
				}
			}
			if s := strings.TrimSpace(samName); s != "" {
				for _, e := range res.Entries {
					if strings.EqualFold(e.GetAttributeValue("sAMAccountName"), s) {
						kind := describeADObjectKind(e.GetAttributeValues("objectClass"))
						return fmt.Errorf("%w: sAMAccountName %q is already in use by %s (%s)", directory.ErrAlreadyExists, s, kind, e.DN)
					}
				}
			}
			if s := strings.TrimSpace(cn); s != "" {
				targetParent := directory.ParentDN(targetDN)
				for _, e := range res.Entries {
					if strings.EqualFold(e.GetAttributeValue("cn"), s) && strings.EqualFold(directory.ParentDN(e.DN), targetParent) {
						kind := describeADObjectKind(e.GetAttributeValues("objectClass"))
						return fmt.Errorf("%w: CN %q is already in use by %s (%s)", directory.ErrAlreadyExists, s, kind, e.DN)
					}
				}
			}
		}
	}
	return directory.FormatAlreadyExistsError(targetDN, origErr)
}

func (d *Driver) AuthenticateUser(ctx context.Context, username, password string) (*directory.AuthIdentity, error) {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	esc := ldap.EscapeFilter(strings.TrimSpace(username))
	filter := d.cfg.LDAP.UserSearchFilter
	if filter == "" {
		filter = fmt.Sprintf("(&(objectClass=user)(objectCategory=person)(!(objectClass=computer))(|(sAMAccountName=%s)(userPrincipalName=%s)))", esc, esc)
	} else {
		filter = fmt.Sprintf(filter, esc)
	}

	req := ldap.NewSearchRequest(
		d.cfg.LDAP.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2, 10, false,
		filter,
		[]string{"dn", "sAMAccountName", "displayName", "cn", "mail", "memberOf", "userAccountControl"},
		nil,
	)
	res, err := c.Search(req)
	if err != nil {
		return nil, fmt.Errorf("lookup user %q: %w", username, err)
	}
	if len(res.Entries) != 1 {
		return nil, directory.ErrInvalidCredentials
	}
	entry := res.Entries[0]

	if err := d.cm.VerifyUserBindOnURL(ctx, c.URL, entry.DN, password); err != nil {
		return nil, err
	}

	groups := d.resolveUserGroups(c, entry.DN, entry.GetAttributeValues("memberOf"))
	displayName := entry.GetAttributeValue("displayName")
	if displayName == "" {
		displayName = entry.GetAttributeValue("cn")
	}

	return &directory.AuthIdentity{
		DN:          entry.DN,
		Username:    entry.GetAttributeValue("sAMAccountName"),
		DisplayName: displayName,
		Email:       entry.GetAttributeValue("mail"),
		Groups:      groups,
	}, nil
}

func (d *Driver) resolveUserGroups(c *directory.Conn, userDN string, directMemberOf []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(dn string) {
		if dn == "" {
			return
		}
		key := strings.ToLower(dn)
		if !seen[key] {
			seen[key] = true
			out = append(out, dn)
		}
	}
	for _, g := range directMemberOf {
		add(g)
	}

	// Use AD LDAP_MATCHING_RULE_IN_CHAIN to resolve nested admin/role groups cleanly.
	req := ldap.NewSearchRequest(
		d.cfg.LDAP.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 10, false,
		fmt.Sprintf("(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=%s))", ldap.EscapeFilter(userDN)),
		[]string{"dn"},
		nil,
	)
	if entries, err := d.cm.SearchPaged(c, req); err == nil {
		for _, e := range entries {
			add(e.DN)
		}
	}
	return out
}

func (d *Driver) userAttrs(schemas optionalUserSchemas) []string {
	attrs := []string{
		"dn", "cn", "sAMAccountName", "userPrincipalName", "displayName",
		"givenName", "middleName", "sn", "mail", "otherMailbox", "telephoneNumber", "mobile", "title", "department",
		"physicalDeliveryOfficeName", "company", "l", "gecos", "description", "userAccountControl", "msDS-User-Account-Control-Computed",
		"lockoutTime", "pwdLastSet", "accountExpires", "objectSid", "primaryGroupID", "memberOf",
		"isCriticalSystemObject", "servicePrincipalName",
	}
	if schemas.roomNumber.Supported {
		attr := schemas.roomNumber.AttrName
		if attr == "" {
			attr = directory.RoomNumberAttribute
		}
		attrs = append(attrs, attr)
	}
	if schemas.telegram.Supported {
		attr := schemas.telegram.AttrName
		if attr == "" {
			attr = directory.TelegramAttribute
		}
		attrs = append(attrs, attr)
	}
	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 {
		attrs = append(attrs, "uidNumber", "gidNumber", "unixHomeDirectory", "loginShell", "msSFU30NisDomain")
	}
	return attrs
}

func (d *Driver) groupAttrs() []string {
	attrs := []string{"dn", "cn", "sAMAccountName", "description", "mail", "member", "memberOf", "objectSid", "isCriticalSystemObject", "groupType"}
	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 {
		attrs = append(attrs, "gidNumber", "msSFU30NisDomain")
	}
	return attrs
}

func (d *Driver) ListUsers(ctx context.Context, q directory.UserQuery) (*directory.PageResult[directory.User], error) {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	base := q.BaseOU
	if base == "" {
		base = d.cfg.LDAP.BaseDN
	}

	schemas := d.ensureSchemas(c)

	filter := "(&(objectClass=user)(objectCategory=person)(!(objectClass=computer))"
	if s := strings.TrimSpace(q.Search); s != "" {
		esc := ldap.EscapeFilter(s)
		var extraClauses strings.Builder
		if schemas.roomNumber.Supported {
			attr := schemas.roomNumber.AttrName
			if attr == "" {
				attr = directory.RoomNumberAttribute
			}
			extraClauses.WriteString("(" + attr + "=*" + esc + "*)")
		}
		if schemas.telegram.Supported {
			attr := schemas.telegram.AttrName
			if attr == "" {
				attr = directory.TelegramAttribute
			}
			extraClauses.WriteString("(" + attr + "=*" + esc + "*)")
		}
		filter += fmt.Sprintf("(|(sAMAccountName=*%s*)(cn=*%s*)(displayName=*%s*)(mail=*%s*)(otherMailbox=*%s*)(givenName=*%s*)(middleName=*%s*)(sn=*%s*)(telephoneNumber=*%s*)(mobile=*%s*)(department=*%s*)(physicalDeliveryOfficeName=*%s*)(company=*%s*)(l=*%s*)(title=*%s*)%s)",
			esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, extraClauses.String())
	}
	filter += ")"

	req := ldap.NewSearchRequest(
		base,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter,
		d.userAttrs(schemas),
		nil,
	)
	entries, err := d.cm.SearchPaged(c, req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.Paginate([]directory.User{}, q.Page, q.PageSize), nil
		}
		return nil, fmt.Errorf("list users: %w", err)
	}

	users := make([]directory.User, 0, len(entries))
	for _, e := range entries {
		u := d.entryToUser(e)
		switch strings.ToLower(q.Status) {
		case "enabled":
			if !u.Enabled {
				continue
			}
		case "disabled":
			if u.Enabled {
				continue
			}
		case "locked":
			if !u.Locked {
				continue
			}
		}
		switch strings.ToLower(q.POSIX) {
		case "with":
			if !u.POSIX.HasAccount() {
				continue
			}
		case "without":
			if u.POSIX.HasAccount() {
				continue
			}
		}
		if !directory.MatchesObjectScope(q.Scope, u.System) {
			continue
		}
		users = append(users, u)
	}

	if len(users) > 0 {
		withAvatar := d.listAvatarObjects(c, base)
		for i := range users {
			if withAvatar[strings.ToLower(users[i].DN)] {
				users[i].HasAvatar = true
			}
		}
	}

	if len(q.FieldFilters) > 0 {
		filtered := make([]directory.User, 0, len(users))
		for _, u := range users {
			if directory.MatchesUserFieldFilters(u, q.FieldFilters) {
				filtered = append(filtered, u)
			}
		}
		users = filtered
	}

	sort.Slice(users, func(i, j int) bool {
		return strings.ToLower(users[i].Username) < strings.ToLower(users[j].Username)
	})

	if q.All {
		return &directory.PageResult[directory.User]{
			Items:      users,
			Total:      len(users),
			Page:       1,
			PageSize:   len(users),
			TotalPages: 1,
		}, nil
	}
	return directory.Paginate(users, q.Page, q.PageSize), nil
}

func (d *Driver) GetUser(ctx context.Context, dn string) (*directory.User, error) {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return d.getUserOnConn(c, dn)
}

func (d *Driver) listAvatarObjects(c *directory.Conn, base string) map[string]bool {
	req := ldap.NewSearchRequest(
		base,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 10, false,
		"(&(objectClass=user)(objectCategory=person)(!(objectClass=computer))(thumbnailPhoto=*))",
		[]string{"1.1"},
		nil,
	)
	entries, err := d.cm.SearchPaged(c, req)
	if err != nil {
		return nil
	}
	out := make(map[string]bool, len(entries))
	for _, e := range entries {
		out[strings.ToLower(e.DN)] = true
	}
	return out
}

func (d *Driver) getUserOnConn(c *directory.Conn, dn string) (*directory.User, error) {
	schemas := d.ensureSchemas(c)
	attrs := append(d.userAttrs(schemas), "thumbnailPhoto")
	req := ldap.NewSearchRequest(
		dn,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 10, false,
		"(objectClass=user)",
		attrs,
		nil,
	)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, directory.ErrNotFound
		}
		return nil, fmt.Errorf("get user %q: %w", dn, err)
	}
	if len(res.Entries) == 0 {
		return nil, directory.ErrNotFound
	}
	u := d.entryToUser(res.Entries[0])
	if u.PrimaryGroupID > 0 && u.ObjectSID != "" {
		u.PrimaryGroup = d.resolvePrimaryGroupOnConn(c, u.ObjectSID, u.PrimaryGroupID)
	}
	if len(u.Groups) > 0 && len(u.Groups) <= 50 {
		for i := range u.Groups {
			d.enrichGroupRefOnConn(c, &u.Groups[i])
		}
	}
	return &u, nil
}

func (d *Driver) resolvePrimaryGroupOnConn(c *directory.Conn, userSID string, primaryGroupID int64) *directory.GroupRef {
	prefix := DomainSIDPrefix(userSID)
	if prefix == "" || primaryGroupID <= 0 {
		return nil
	}
	groupSID := prefix + "-" + strconv.FormatInt(primaryGroupID, 10)
	req := ldap.NewSearchRequest(
		d.cfg.LDAP.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(&(objectClass=group)(objectSid="+ldap.EscapeFilter(groupSID)+"))",
		[]string{"dn", "cn", "sAMAccountName", "groupType"},
		nil,
	)
	res, err := c.Search(req)
	if err != nil || len(res.Entries) == 0 {
		return nil
	}
	e := res.Entries[0]
	name := e.GetAttributeValue("cn")
	if name == "" {
		name = e.GetAttributeValue("sAMAccountName")
	}
	if name == "" {
		name = directory.UnescapeFirstRDNValue(e.DN)
	}
	cat, scope, _ := DecodeGroupType(e.GetAttributeValue("groupType"))
	return &directory.GroupRef{
		DN:            e.DN,
		ID:            directory.EncodeDN(e.DN),
		Name:          name,
		Kind:          "ad_group",
		GroupCategory: cat,
		GroupScope:    scope,
		IsPrimary:     true,
	}
}

func (d *Driver) enrichGroupRefOnConn(c *directory.Conn, ref *directory.GroupRef) {
	req := ldap.NewSearchRequest(
		ref.DN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(objectClass=group)",
		[]string{"cn", "sAMAccountName", "groupType"},
		nil,
	)
	res, err := c.Search(req)
	if err != nil || len(res.Entries) != 1 {
		return
	}
	e := res.Entries[0]
	if cn := e.GetAttributeValue("cn"); cn != "" {
		ref.Name = cn
	} else if sam := e.GetAttributeValue("sAMAccountName"); sam != "" {
		ref.Name = sam
	}
	ref.GroupCategory, ref.GroupScope, _ = DecodeGroupType(e.GetAttributeValue("groupType"))
}

func (d *Driver) CreateUser(ctx context.Context, in directory.CreateUserInput) (*directory.User, error) {
	username := strings.TrimSpace(in.Username)
	if username == "" {
		return nil, errors.New("username (sAMAccountName) is required")
	}
	if err := directory.ValidateEmail(in.OtherMailbox); err != nil {
		return nil, err
	}
	cn := directory.ResolveDefaultCN(d.cfg.LDAP.DefaultCN, in.CN, in.Name, in.DisplayName, username)
	targetOU := strings.TrimSpace(in.TargetOU)
	if targetOU == "" {
		targetOU = d.cfg.LDAP.UserBaseDN
	}

	var c *directory.Conn
	var err error
	if in.Password != "" {
		c, err = d.cm.DialServiceTLS(ctx)
	} else {
		c, err = d.cm.DialService(ctx)
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()

	// Validate optional standalone gecos (supported on Samba AD even when POSIX UID/GID are not set).
	var gecos string
	if in.POSIX != nil {
		gecos = strings.TrimSpace(in.POSIX.Gecos)
		if gecos != "" {
			if err := directory.ValidateGecos(gecos); err != nil {
				return nil, err
			}
		}
	}

	// Prepare optional RFC2307 POSIX attributes with strict uniqueness verification.
	// Only allocate/write UID/GID/homeDir/shell when POSIX account fields are requested,
	// so standalone gecos never triggers unwanted POSIX UID/GID allocation.
	var posixUID, posixGID *int64
	var homeDir, loginShell string
	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 && (in.AutoAllocatePOSIX || in.POSIX.HasAccount()) {
		wantUPG := d.cfg.POSIX.UserPrivateGroup
		if in.UserPrivateGroup != nil {
			wantUPG = *in.UserPrivateGroup
		}
		if in.POSIX != nil {
			posixUID = in.POSIX.UIDNumber
			posixGID = in.POSIX.GIDNumber
			homeDir = strings.TrimSpace(in.POSIX.HomeDirectory)
			loginShell = strings.TrimSpace(in.POSIX.LoginShell)
		}
		useUPG := wantUPG && posixGID == nil
		if posixUID == nil && (in.AutoAllocatePOSIX || d.cfg.POSIX.AutoAllocate) {
			var next int64
			if useUPG {
				next, err = directory.AllocateNextPOSIXIDExcluding(
					d.cm, c, d.cfg.LDAP.BaseDN,
					posixObjectFilter(directory.POSIXIDUID), directory.POSIXIDUID,
					posixObjectFilter(directory.POSIXIDGID), directory.POSIXIDGID,
					d.cfg.POSIX.UIDMin, d.cfg.POSIX.UIDMax,
				)
			} else {
				next, err = directory.AllocateNextPOSIXID(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDUID), directory.POSIXIDUID, d.cfg.POSIX.UIDMin, d.cfg.POSIX.UIDMax)
			}
			if err != nil {
				return nil, err
			}
			posixUID = &next
		}
		if posixUID != nil {
			ok, err := directory.CheckPOSIXIDUnique(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDUID), directory.POSIXIDUID, *posixUID, "")
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("%w: uidNumber %d", directory.ErrDuplicatePOSIXID, *posixUID)
			}
			if useUPG {
				ok, err := directory.CheckPOSIXIDUnique(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDGID), directory.POSIXIDGID, *posixUID, "")
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, fmt.Errorf("%w: gidNumber %d is already used by an existing group", directory.ErrDuplicatePOSIXID, *posixUID)
				}
				g := *posixUID
				posixGID = &g
			}
		}
		if posixGID == nil && d.cfg.POSIX.DefaultGID > 0 {
			g := d.cfg.POSIX.DefaultGID
			posixGID = &g
		}
		if homeDir == "" && posixUID != nil {
			homeDir = directory.RenderHomeDir(d.cfg.POSIX.HomeDirTemplate, username)
		}
		if loginShell == "" && posixUID != nil {
			loginShell = d.cfg.POSIX.DefaultShell
		}
	}

	tgVal := strings.TrimSpace(in.Telegram)
	rnVal := strings.TrimSpace(in.RoomNumber)
	var schemas optionalUserSchemas
	if tgVal != "" || rnVal != "" {
		schemas = d.ensureSchemas(c)
		if tgVal != "" && !schemas.telegram.Supported {
			return nil, fmt.Errorf("%w: attribute %q is not defined in the directory schema", directory.ErrUnsupported, directory.TelegramAttribute)
		}
		if rnVal != "" && !schemas.roomNumber.Supported {
			return nil, fmt.Errorf("%w: attribute %q is not defined in the directory schema", directory.ErrUnsupported, directory.RoomNumberAttribute)
		}
	}

	dn := fmt.Sprintf("CN=%s,%s", ldap.EscapeDN(cn), targetOU)
	upn := strings.TrimSpace(in.UserPrincipalName)
	if upn == "" && d.cfg.LDAP.UPNDomain != "" {
		upn = fmt.Sprintf("%s@%s", username, d.cfg.LDAP.UPNDomain)
	}

	objectClasses := []string{"top", "person", "organizationalPerson", "user"}
	if tgVal != "" && schemas.telegram.AuxObjectClass != "" {
		objectClasses = append(objectClasses, schemas.telegram.AuxObjectClass)
	}
	if rnVal != "" && schemas.roomNumber.AuxObjectClass != "" && !strings.EqualFold(schemas.roomNumber.AuxObjectClass, schemas.telegram.AuxObjectClass) {
		objectClasses = append(objectClasses, schemas.roomNumber.AuxObjectClass)
	}

	addReq := ldap.NewAddRequest(dn, nil)
	addReq.Attribute("objectClass", objectClasses)
	addReq.Attribute("cn", []string{cn})
	addReq.Attribute("sAMAccountName", []string{username})
	if upn != "" {
		addReq.Attribute("userPrincipalName", []string{upn})
	}
	// Create initially disabled so AD permits setting unicodePwd before enabling.
	addReq.Attribute("userAccountControl", []string{strconv.Itoa(UACNormalAccount | UACAccountDisable)})

	addOpt := func(attr, val string) {
		if v := strings.TrimSpace(val); v != "" {
			addReq.Attribute(attr, []string{v})
		}
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = cn
	}
	addOpt("displayName", displayName)
	addOpt("givenName", in.GivenName)
	addOpt("middleName", in.MiddleName)
	addOpt("sn", in.Surname)
	addOpt("mail", in.Email)
	addOpt("otherMailbox", in.OtherMailbox)
	addOpt("telephoneNumber", in.TelephoneNumber)
	addOpt("mobile", in.Mobile)
	addOpt("title", in.Title)
	addOpt("department", in.Department)
	addOpt("physicalDeliveryOfficeName", in.Office)
	addOpt("company", in.Company)
	addOpt("l", in.Locality)
	addOpt("description", in.Description)
	if rnVal != "" {
		attr := schemas.roomNumber.AttrName
		if attr == "" {
			attr = directory.RoomNumberAttribute
		}
		addReq.Attribute(attr, []string{rnVal})
	}
	if tgVal != "" {
		attr := schemas.telegram.AttrName
		if attr == "" {
			attr = directory.TelegramAttribute
		}
		addReq.Attribute(attr, []string{tgVal})
	}

	if posixUID != nil {
		addReq.Attribute("uidNumber", []string{strconv.FormatInt(*posixUID, 10)})
	}
	if posixGID != nil {
		addReq.Attribute("gidNumber", []string{strconv.FormatInt(*posixGID, 10)})
	}
	addOpt("unixHomeDirectory", homeDir)
	addOpt("loginShell", loginShell)
	addOpt("gecos", gecos)
	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 && d.cfg.POSIX.NISDomain != "" &&
		(posixUID != nil || posixGID != nil || homeDir != "" || loginShell != "") {
		addReq.Attribute("msSFU30NisDomain", []string{d.cfg.POSIX.NISDomain})
	}

	if err := c.Add(addReq); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return nil, d.alreadyExistsError(c, dn, username, cn, err)
		}
		return nil, fmt.Errorf("create AD user: %w", err)
	}

	rollback := func() {
		_ = c.Del(ldap.NewDelRequest(dn, nil))
	}

	if in.Password != "" {
		if err := setUnicodePwdOnConn(c, dn, in.Password, in.MustChangePassword); err != nil {
			rollback()
			return nil, err
		}
	}

	// Set final UAC flags & account expiration.
	wantEnabled := in.Enabled == nil || *in.Enabled
	if in.Password == "" {
		// Samba AD does not permit enabling a user with no password set.
		wantEnabled = false
	}
	uacVal := UACNormalAccount
	if !wantEnabled {
		uacVal |= UACAccountDisable
	}
	if in.PasswordNeverExp {
		uacVal |= UACDontExpirePasswd
	}

	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("userAccountControl", []string{strconv.Itoa(uacVal)})
	if in.AccountExpires != nil {
		mod.Replace("accountExpires", []string{TimeToFiletime(*in.AccountExpires)})
	}
	if err := c.Modify(mod); err != nil {
		rollback()
		return nil, fmt.Errorf("finalize AD user flags: %w", err)
	}

	for _, groupDN := range in.Groups {
		groupDN = strings.TrimSpace(groupDN)
		if groupDN == "" {
			continue
		}
		gmod := ldap.NewModifyRequest(groupDN, nil)
		gmod.Add("member", []string{dn})
		if err := c.Modify(gmod); err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) {
			return nil, fmt.Errorf("user created (%s) but failed adding to group %q: %w", dn, groupDN, err)
		}
	}

	return d.getUserOnConn(c, dn)
}

func (d *Driver) UpdateUser(ctx context.Context, dn string, in directory.UpdateUserInput) (*directory.User, error) {
	cnPtr := in.CN
	if cnPtr == nil {
		cnPtr = in.Name
	}
	var newCN string
	wantRename := false
	if cnPtr != nil {
		newCN = strings.TrimSpace(*cnPtr)
		if newCN == "" {
			return nil, errors.New("cn (name) cannot be empty")
		}
		if newCN != directory.UnescapeFirstRDNValue(dn) {
			if d.guard.IsProtected(dn, "", "") {
				return nil, directory.ErrProtectedObject
			}
			wantRename = true
		}
	}
	if in.OtherMailbox != nil {
		if err := directory.ValidateEmail(*in.OtherMailbox); err != nil {
			return nil, err
		}
	}

	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	if wantRename {
		if err := d.ensureNotProtectedOnConn(c, dn); err != nil {
			return nil, err
		}
	}

	mod := ldap.NewModifyRequest(dn, nil)
	changes := 0
	apply := func(attr string, ptr *string) {
		if ptr == nil {
			return
		}
		changes++
		val := strings.TrimSpace(*ptr)
		if val == "" {
			mod.Replace(attr, []string{})
		} else {
			mod.Replace(attr, []string{val})
		}
	}

	apply("displayName", in.DisplayName)
	apply("givenName", in.GivenName)
	apply("middleName", in.MiddleName)
	apply("sn", in.Surname)
	apply("mail", in.Email)
	apply("otherMailbox", in.OtherMailbox)
	apply("telephoneNumber", in.TelephoneNumber)
	apply("mobile", in.Mobile)
	apply("title", in.Title)
	apply("department", in.Department)
	apply("physicalDeliveryOfficeName", in.Office)
	apply("company", in.Company)
	apply("l", in.Locality)
	apply("description", in.Description)

	if in.Telegram != nil || in.RoomNumber != nil {
		schemas := d.ensureSchemas(c)
		if in.RoomNumber != nil {
			ok, err := directory.ApplyOptionalSchemaAttrUpdate(c, dn, directory.RoomNumberAttribute, schemas.roomNumber, *in.RoomNumber, mod)
			if err != nil {
				return nil, err
			}
			if ok {
				changes++
			}
		}
		if in.Telegram != nil {
			ok, err := directory.ApplyOptionalSchemaAttrUpdate(c, dn, directory.TelegramAttribute, schemas.telegram, *in.Telegram, mod)
			if err != nil {
				return nil, err
			}
			if ok {
				changes++
			}
		}
	}

	if in.POSIX != nil {
		posixChanged := false
		if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 {
			if in.POSIX.UIDNumber != nil {
				ok, err := directory.CheckPOSIXIDUnique(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDUID), directory.POSIXIDUID, *in.POSIX.UIDNumber, dn)
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, fmt.Errorf("%w: uidNumber %d", directory.ErrDuplicatePOSIXID, *in.POSIX.UIDNumber)
				}
				mod.Replace("uidNumber", []string{strconv.FormatInt(*in.POSIX.UIDNumber, 10)})
				changes++
				posixChanged = true
			}
			if in.POSIX.GIDNumber != nil {
				mod.Replace("gidNumber", []string{strconv.FormatInt(*in.POSIX.GIDNumber, 10)})
				changes++
				posixChanged = true
			}
			if in.POSIX.HomeDirectory != "" {
				mod.Replace("unixHomeDirectory", []string{strings.TrimSpace(in.POSIX.HomeDirectory)})
				changes++
				posixChanged = true
			}
			if in.POSIX.LoginShell != "" {
				mod.Replace("loginShell", []string{strings.TrimSpace(in.POSIX.LoginShell)})
				changes++
				posixChanged = true
			}
		}
		if gecos := strings.TrimSpace(in.POSIX.Gecos); gecos != "" {
			if err := directory.ValidateGecos(gecos); err != nil {
				return nil, err
			}
			mod.Replace("gecos", []string{gecos})
			changes++
		} else if in.POSIX.ClearGecos {
			mod.Replace("gecos", []string{})
			changes++
		}
		if posixChanged && d.cfg.POSIX.NISDomain != "" {
			mod.Replace("msSFU30NisDomain", []string{d.cfg.POSIX.NISDomain})
			changes++
		}
	}

	if changes > 0 {
		if err := c.Modify(mod); err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				return nil, directory.ErrNotFound
			}
			return nil, fmt.Errorf("update user %q: %w", dn, err)
		}
	}
	if wantRename {
		newRDN := "CN=" + ldap.EscapeDN(newCN)
		newDN := newRDN + "," + directory.ParentDN(dn)
		if err := c.ModifyDN(ldap.NewModifyDNRequest(dn, newRDN, true, "")); err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				return nil, directory.ErrNotFound
			}
			if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
				return nil, d.alreadyExistsError(c, newDN, "", newCN, err)
			}
			return nil, fmt.Errorf("rename user %q to %q: %w", dn, newCN, err)
		}
		dn = newDN
	}
	return d.getUserOnConn(c, dn)
}

func (d *Driver) ensureNotProtectedOnConn(c *directory.Conn, dn string) error {
	req := ldap.NewSearchRequest(
		dn,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(objectClass=*)",
		[]string{"sAMAccountName", "objectSid"},
		nil,
	)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		return fmt.Errorf("check protected status for %q: %w", dn, err)
	}
	if len(res.Entries) == 0 {
		return directory.ErrNotFound
	}
	e := res.Entries[0]
	sid := DecodeObjectSID(e.GetRawAttributeValue("objectSid"))
	if d.guard.IsProtected(dn, e.GetAttributeValue("sAMAccountName"), sid) {
		return directory.ErrProtectedObject
	}
	return nil
}

func (d *Driver) SetPassword(ctx context.Context, dn, password string, mustChange bool) error {
	c, err := d.cm.DialServiceTLS(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return setUnicodePwdOnConn(c, dn, password, mustChange)
}

func setUnicodePwdOnConn(c *directory.Conn, dn, password string, mustChange bool) error {
	if err := directory.RequireTLS(c); err != nil {
		return err
	}
	encoded, err := EncodeUnicodePwd(password)
	if err != nil {
		return fmt.Errorf("encode unicodePwd: %w", err)
	}
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("unicodePwd", []string{string(encoded)})
	if mustChange {
		mod.Replace("pwdLastSet", []string{"0"})
	}
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultConstraintViolation) || ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
			return fmt.Errorf("%w: %w", directory.ErrPasswordPolicy, err)
		}
		return fmt.Errorf("set unicodePwd: %w", err)
	}
	return nil
}

func (d *Driver) SetUserFlags(ctx context.Context, dn string, flags directory.UACUpdate) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return d.setUserFlagsOnConn(c, dn, flags)
}

func (d *Driver) setUserFlagsOnConn(c *directory.Conn, dn string, flags directory.UACUpdate) error {
	req := ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false,
		"(objectClass=user)",
		[]string{"userAccountControl", "sAMAccountName", "objectSid"},
		nil,
	)
	res, err := c.Search(req)
	if err != nil || len(res.Entries) == 0 {
		if err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		return directory.ErrNotFound
	}
	entry := res.Entries[0]
	sid := DecodeObjectSID(entry.GetRawAttributeValue("objectSid"))
	if flags.Enabled != nil && !*flags.Enabled && d.guard.IsProtected(dn, entry.GetAttributeValue("sAMAccountName"), sid) {
		return directory.ErrProtectedObject
	}

	curUAC, _ := strconv.Atoi(entry.GetAttributeValue("userAccountControl"))
	if curUAC == 0 {
		curUAC = UACNormalAccount
	}
	newUAC := curUAC

	if flags.Enabled != nil {
		if *flags.Enabled {
			newUAC &^= UACAccountDisable
		} else {
			newUAC |= UACAccountDisable
		}
	}
	if flags.PasswordNeverExp != nil {
		if *flags.PasswordNeverExp {
			newUAC |= UACDontExpirePasswd
		} else {
			newUAC &^= UACDontExpirePasswd
		}
	}

	mod := ldap.NewModifyRequest(dn, nil)
	changes := 0
	if newUAC != curUAC {
		mod.Replace("userAccountControl", []string{strconv.Itoa(newUAC)})
		changes++
	}
	if flags.MustChangePassword != nil {
		if *flags.MustChangePassword {
			mod.Replace("pwdLastSet", []string{"0"})
		} else {
			mod.Replace("pwdLastSet", []string{"-1"})
		}
		changes++
	}
	if flags.ClearAccountExpires {
		mod.Replace("accountExpires", []string{"0"})
		changes++
	} else if flags.AccountExpires != nil {
		mod.Replace("accountExpires", []string{TimeToFiletime(*flags.AccountExpires)})
		changes++
	}

	if changes == 0 {
		return nil
	}
	return c.Modify(mod)
}

func (d *Driver) UnlockUser(ctx context.Context, dn string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("lockoutTime", []string{"0"})
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		return fmt.Errorf("unlock user: %w", err)
	}
	return nil
}

func (d *Driver) DisableUser(ctx context.Context, dn, archiveOU string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	u, err := d.getUserOnConn(c, dn)
	if err != nil {
		return err
	}
	if u.Protected {
		return directory.ErrProtectedObject
	}
	disabled := false
	if err := d.setUserFlagsOnConn(c, dn, directory.UACUpdate{Enabled: &disabled}); err != nil {
		return err
	}
	if archiveOU != "" && !strings.EqualFold(directory.ParentDN(dn), archiveOU) {
		if _, err := d.moveObjectOnConn(c, dn, archiveOU); err != nil {
			return fmt.Errorf("account disabled but failed moving to archive OU %q: %w", archiveOU, err)
		}
	}
	return nil
}

func (d *Driver) DeleteUser(ctx context.Context, dn string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	u, err := d.getUserOnConn(c, dn)
	if err != nil {
		return err
	}
	if u.Protected {
		return directory.ErrProtectedObject
	}

	if err := c.Del(ldap.NewDelRequest(dn, nil)); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		return fmt.Errorf("delete user: %w", err)
	}
	return nil
}

func (d *Driver) MoveObject(ctx context.Context, dn, targetOUDN string) (string, error) {
	if d.guard.IsProtected(dn, "", "") {
		return "", directory.ErrProtectedObject
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return "", err
	}
	defer c.Close()
	return d.moveObjectOnConn(c, dn, targetOUDN)
}

func (d *Driver) moveObjectOnConn(c *directory.Conn, dn, targetOUDN string) (string, error) {
	rdn := directory.FirstRDN(dn)
	newDN := rdn + "," + targetOUDN
	req := ldap.NewModifyDNRequest(dn, rdn, true, targetOUDN)
	if err := c.ModifyDN(req); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return "", directory.ErrNotFound
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return "", directory.FormatAlreadyExistsError(newDN, err)
		}
		return "", fmt.Errorf("move object %q to %q: %w", dn, targetOUDN, err)
	}
	return newDN, nil
}

func (d *Driver) GetUserAvatar(ctx context.Context, dn string) ([]byte, string, error) {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, "", err
	}
	defer c.Close()

	req := ldap.NewSearchRequest(
		dn,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 10, false,
		"(objectClass=user)",
		[]string{"thumbnailPhoto"},
		nil,
	)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, "", directory.ErrNotFound
		}
		return nil, "", fmt.Errorf("get user avatar %q: %w", dn, err)
	}
	if len(res.Entries) == 0 {
		return nil, "", directory.ErrNotFound
	}
	raw := res.Entries[0].GetRawAttributeValue("thumbnailPhoto")
	if len(raw) == 0 {
		return nil, "", directory.ErrNotFound
	}
	return raw, directory.DetectAvatarContentType(raw), nil
}

func (d *Driver) SetUserAvatar(ctx context.Context, dn string, data []byte) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	u, err := d.getUserOnConn(c, dn)
	if err != nil {
		return err
	}
	if d.guard.IsProtected(u.DN, u.Username, u.ObjectSID) {
		return directory.ErrProtectedObject
	}

	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("thumbnailPhoto", []string{string(data)})
	if err := c.Modify(mod); err != nil {
		return fmt.Errorf("set user avatar %q: %w", dn, err)
	}
	return nil
}

func (d *Driver) DeleteUserAvatar(ctx context.Context, dn string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	u, err := d.getUserOnConn(c, dn)
	if err != nil {
		return err
	}
	if d.guard.IsProtected(u.DN, u.Username, u.ObjectSID) {
		return directory.ErrProtectedObject
	}

	mod := ldap.NewModifyRequest(dn, nil)
	mod.Delete("thumbnailPhoto", nil)
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) {
			return nil
		}
		return fmt.Errorf("delete user avatar %q: %w", dn, err)
	}
	return nil
}

func (d *Driver) SetUserPrimaryGroup(ctx context.Context, userDN, groupDN string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	ureq := ldap.NewSearchRequest(
		userDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 10, false,
		"(objectClass=user)",
		[]string{"sAMAccountName", "objectSid", "primaryGroupID"},
		nil,
	)
	ures, err := c.Search(ureq)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		return fmt.Errorf("lookup user %q: %w", userDN, err)
	}
	if len(ures.Entries) == 0 {
		return directory.ErrNotFound
	}
	ue := ures.Entries[0]
	userSID := DecodeObjectSID(ue.GetRawAttributeValue("objectSid"))
	if d.guard.IsProtected(userDN, ue.GetAttributeValue("sAMAccountName"), userSID) {
		return directory.ErrProtectedObject
	}
	curPrimaryID, _ := strconv.ParseInt(ue.GetAttributeValue("primaryGroupID"), 10, 64)

	greq := ldap.NewSearchRequest(
		groupDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 10, false,
		"(objectClass=group)",
		[]string{"cn", "sAMAccountName", "objectSid", "groupType", "member"},
		nil,
	)
	gres, err := c.Search(greq)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		return fmt.Errorf("lookup target primary group %q: %w", groupDN, err)
	}
	if len(gres.Entries) == 0 {
		return directory.ErrNotFound
	}
	ge := gres.Entries[0]
	cat, scope, _ := DecodeGroupType(ge.GetAttributeValue("groupType"))
	if cat != directory.GroupCategorySecurity || (scope != directory.GroupScopeGlobal && scope != directory.GroupScopeUniversal) {
		return fmt.Errorf("%w: primary group must be a Global or Universal Security group", directory.ErrConstraintViolation)
	}

	groupSID := DecodeObjectSID(ge.GetRawAttributeValue("objectSid"))
	targetRID, ok := SIDRID(groupSID)
	if !ok || targetRID <= 0 {
		return fmt.Errorf("%w: target group does not have a valid domain SID", directory.ErrConstraintViolation)
	}
	if userPrefix, groupPrefix := DomainSIDPrefix(userSID), DomainSIDPrefix(groupSID); userPrefix != "" && groupPrefix != "" && !strings.EqualFold(userPrefix, groupPrefix) {
		return fmt.Errorf("%w: target primary group must belong to the same domain as the user", directory.ErrConstraintViolation)
	}
	if curPrimaryID == targetRID {
		return nil
	}

	alreadyMember := slices.ContainsFunc(ge.GetAttributeValues("member"), func(m string) bool {
		return strings.EqualFold(m, userDN)
	})
	addedMember := false
	if !alreadyMember {
		addMod := ldap.NewModifyRequest(groupDN, nil)
		addMod.Add("member", []string{userDN})
		if err := c.Modify(addMod); err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) {
			return wrapADConstraintError("add user to target primary group", err)
		}
		addedMember = true
	}

	pgMod := ldap.NewModifyRequest(userDN, nil)
	pgMod.Replace("primaryGroupID", []string{strconv.FormatInt(targetRID, 10)})
	if err := c.Modify(pgMod); err != nil {
		if addedMember {
			rbMod := ldap.NewModifyRequest(groupDN, nil)
			rbMod.Delete("member", []string{userDN})
			_ = c.Modify(rbMod)
		}
		return wrapADConstraintError("update primaryGroupID", err)
	}
	return nil
}

func wrapADConstraintError(op string, err error) error {
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return directory.ErrNotFound
	}
	if ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) || ldap.IsErrorWithCode(err, ldap.LDAPResultConstraintViolation) {
		if detail := directory.ExtractLDAPDiagnostic(err); detail != "" {
			return fmt.Errorf("%w: %s (%s)", directory.ErrConstraintViolation, op, detail)
		}
		return fmt.Errorf("%w: %s", directory.ErrConstraintViolation, op)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func classifyADMemberType(classes []string) string {
	hasGroup := false
	hasUser := false
	for _, oc := range classes {
		switch strings.ToLower(oc) {
		case "computer":
			return directory.MemberTypeComputer
		case "group":
			hasGroup = true
		case "user", "person":
			hasUser = true
		}
	}
	switch {
	case hasGroup:
		return directory.MemberTypeGroup
	case hasUser:
		return directory.MemberTypeUser
	default:
		return directory.MemberTypeOther
	}
}

func memberTypeSortOrder(objectType string) int {
	switch objectType {
	case directory.MemberTypeGroup:
		return 0
	case directory.MemberTypeUser:
		return 1
	case directory.MemberTypeComputer:
		return 2
	default:
		return 3
	}
}

func (d *Driver) ListGroups(ctx context.Context, q directory.GroupQuery) (*directory.PageResult[directory.Group], error) {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	base := q.BaseOU
	if base == "" {
		base = d.cfg.LDAP.BaseDN
	}

	filter := "(&(objectClass=group)"
	if s := strings.TrimSpace(q.Search); s != "" {
		esc := ldap.EscapeFilter(s)
		filter += fmt.Sprintf("(|(cn=*%s*)(sAMAccountName=*%s*)(description=*%s*)(mail=*%s*))", esc, esc, esc, esc)
	}
	filter += ")"

	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, d.groupAttrs(), nil)
	entries, err := d.cm.SearchPaged(c, req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.Paginate([]directory.Group{}, q.Page, q.PageSize), nil
		}
		return nil, fmt.Errorf("list groups: %w", err)
	}

	wantCat := directory.NormalizeGroupCategory(q.GroupCategory)
	wantScope := directory.NormalizeGroupScope(q.GroupScope)

	groups := make([]directory.Group, 0, len(entries))
	for _, e := range entries {
		g := d.entryToGroup(e, false)
		if !directory.MatchesObjectScope(q.Scope, g.System) {
			continue
		}
		if wantCat != "" && g.GroupCategory != wantCat {
			continue
		}
		if wantScope != "" && g.GroupScope != wantScope {
			continue
		}
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool {
		return strings.ToLower(groups[i].Name) < strings.ToLower(groups[j].Name)
	})
	if q.All {
		return &directory.PageResult[directory.Group]{
			Items:      groups,
			Total:      len(groups),
			Page:       1,
			PageSize:   len(groups),
			TotalPages: 1,
		}, nil
	}
	return directory.Paginate(groups, q.Page, q.PageSize), nil
}

func (d *Driver) GetGroup(ctx context.Context, dn string) (*directory.Group, error) {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return d.getGroupOnConn(c, dn, true)
}

func (d *Driver) getGroupOnConn(c *directory.Conn, dn string, enrichMembers bool) (*directory.Group, error) {
	req := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=group)", d.groupAttrs(), nil)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, directory.ErrNotFound
		}
		return nil, fmt.Errorf("get group %q: %w", dn, err)
	}
	if len(res.Entries) == 0 {
		return nil, directory.ErrNotFound
	}
	g := d.entryToGroup(res.Entries[0], enrichMembers)
	if !enrichMembers {
		return &g, nil
	}

	// Enrich member references with objectClass, sAMAccountName, displayName, mail, and groupType.
	memberList := res.Entries[0].GetAttributeValues("member")
	g.Members = make([]directory.MemberRef, 0, len(memberList))
	for _, mdn := range memberList {
		ref := directory.MemberRef{
			DN:          mdn,
			ID:          directory.EncodeDN(mdn),
			Username:    directory.UnescapeFirstRDNValue(mdn),
			DisplayName: directory.UnescapeFirstRDNValue(mdn),
			ObjectType:  directory.MemberTypeUser,
		}
		mreq := ldap.NewSearchRequest(mdn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false, "(objectClass=*)", []string{"objectClass", "sAMAccountName", "displayName", "cn", "mail", "groupType"}, nil)
		if mres, err := c.Search(mreq); err == nil && len(mres.Entries) == 1 {
			me := mres.Entries[0]
			if classes := me.GetAttributeValues("objectClass"); len(classes) > 0 {
				ref.ObjectType = classifyADMemberType(classes)
			}
			if sam := me.GetAttributeValue("sAMAccountName"); sam != "" {
				ref.Username = sam
			}
			if disp := me.GetAttributeValue("displayName"); disp != "" {
				ref.DisplayName = disp
			} else if cn := me.GetAttributeValue("cn"); cn != "" {
				ref.DisplayName = cn
			}
			ref.Email = me.GetAttributeValue("mail")
			if ref.ObjectType == directory.MemberTypeGroup {
				ref.GroupCategory, ref.GroupScope, _ = DecodeGroupType(me.GetAttributeValue("groupType"))
			}
		}
		g.Members = append(g.Members, ref)
	}
	sort.Slice(g.Members, func(i, j int) bool {
		oi, oj := memberTypeSortOrder(g.Members[i].ObjectType), memberTypeSortOrder(g.Members[j].ObjectType)
		if oi != oj {
			return oi < oj
		}
		return strings.ToLower(g.Members[i].Username) < strings.ToLower(g.Members[j].Username)
	})
	g.MemberCount = len(g.Members)

	// Enrich primary-group members (accounts whose primaryGroupID == this group's RID).
	if g.ObjectSID != "" && g.GroupCategory == directory.GroupCategorySecurity &&
		g.GroupScope != directory.GroupScopeDomainLocal && g.GroupScope != directory.GroupScopeBuiltinLocal {
		if rid, ok := SIDRID(g.ObjectSID); ok && rid > 0 {
			preq := ldap.NewSearchRequest(
				d.cfg.LDAP.BaseDN,
				ldap.ScopeWholeSubtree,
				ldap.NeverDerefAliases,
				0, 10, false,
				"(&(objectClass=user)(primaryGroupID="+strconv.FormatInt(rid, 10)+"))",
				[]string{"dn", "objectClass", "sAMAccountName", "displayName", "cn", "mail"},
				nil,
			)
			if pentries, err := d.cm.SearchPaged(c, preq); err == nil && len(pentries) > 0 {
				primaries := make([]directory.MemberRef, 0, len(pentries))
				for _, pe := range pentries {
					uname := pe.GetAttributeValue("sAMAccountName")
					if uname == "" {
						uname = directory.UnescapeFirstRDNValue(pe.DN)
					}
					disp := pe.GetAttributeValue("displayName")
					if disp == "" {
						disp = pe.GetAttributeValue("cn")
					}
					if disp == "" {
						disp = uname
					}
					objType := classifyADMemberType(pe.GetAttributeValues("objectClass"))
					if objType == directory.MemberTypeOther {
						objType = directory.MemberTypeUser
					}
					primaries = append(primaries, directory.MemberRef{
						DN:          pe.DN,
						ID:          directory.EncodeDN(pe.DN),
						Username:    uname,
						DisplayName: disp,
						Email:       pe.GetAttributeValue("mail"),
						ObjectType:  objType,
						IsPrimary:   true,
					})
				}
				sort.Slice(primaries, func(i, j int) bool {
					return strings.ToLower(primaries[i].Username) < strings.ToLower(primaries[j].Username)
				})
				g.PrimaryMemberCount = len(primaries)
				if len(primaries) > maxInlinePrimaryMembers {
					g.PrimaryMembers = primaries[:maxInlinePrimaryMembers]
					g.PrimaryMembersTruncated = true
				} else {
					g.PrimaryMembers = primaries
				}
			}
		}
	}

	// Enrich parent groups (AD memberOf).
	parentList := res.Entries[0].GetAttributeValues("memberOf")
	if len(parentList) > 0 {
		g.MemberOf = make([]directory.GroupRef, 0, len(parentList))
		for _, pdn := range parentList {
			pref := directory.GroupRef{
				DN:   pdn,
				ID:   directory.EncodeDN(pdn),
				Name: directory.UnescapeFirstRDNValue(pdn),
				Kind: "ad_group",
			}
			d.enrichGroupRefOnConn(c, &pref)
			g.MemberOf = append(g.MemberOf, pref)
		}
		sort.Slice(g.MemberOf, func(i, j int) bool {
			return strings.ToLower(g.MemberOf[i].Name) < strings.ToLower(g.MemberOf[j].Name)
		})
	}
	return &g, nil
}

func (d *Driver) CreateGroup(ctx context.Context, in directory.CreateGroupInput) (*directory.Group, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New("group name is required")
	}
	if err := directory.ValidateEmail(in.Mail); err != nil {
		return nil, err
	}
	groupTypeVal, err := EncodeGroupType(in.GroupCategory, in.GroupScope)
	if err != nil {
		return nil, err
	}
	targetOU := strings.TrimSpace(in.TargetOU)
	if targetOU == "" {
		targetOU = d.cfg.LDAP.GroupBaseDN
	}

	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	var gidNumber *int64
	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 && (in.GIDNumber != nil || in.AutoAllocatePOSIX) {
		gidNumber = in.GIDNumber
		if gidNumber == nil && (in.AutoAllocatePOSIX || d.cfg.POSIX.AutoAllocate) {
			var next int64
			if d.cfg.POSIX.UserPrivateGroup {
				next, err = directory.AllocateNextPOSIXIDExcluding(
					d.cm, c, d.cfg.LDAP.BaseDN,
					posixObjectFilter(directory.POSIXIDGID), directory.POSIXIDGID,
					posixObjectFilter(directory.POSIXIDUID), directory.POSIXIDUID,
					d.cfg.POSIX.GIDMin, d.cfg.POSIX.GIDMax,
				)
			} else {
				next, err = directory.AllocateNextPOSIXID(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDGID), directory.POSIXIDGID, d.cfg.POSIX.GIDMin, d.cfg.POSIX.GIDMax)
			}
			if err != nil {
				return nil, err
			}
			gidNumber = &next
		}
		if gidNumber != nil {
			ok, err := directory.CheckPOSIXIDUnique(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDGID), directory.POSIXIDGID, *gidNumber, "")
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("%w: gidNumber %d", directory.ErrDuplicatePOSIXID, *gidNumber)
			}
		}
	}

	dn := fmt.Sprintf("CN=%s,%s", ldap.EscapeDN(name), targetOU)
	addReq := ldap.NewAddRequest(dn, nil)
	addReq.Attribute("objectClass", []string{"top", "group"})
	addReq.Attribute("cn", []string{name})
	addReq.Attribute("sAMAccountName", []string{name})
	addReq.Attribute("groupType", []string{strconv.FormatInt(int64(groupTypeVal), 10)})
	if desc := strings.TrimSpace(in.Description); desc != "" {
		addReq.Attribute("description", []string{desc})
	}
	if mailAddr := strings.TrimSpace(in.Mail); mailAddr != "" {
		addReq.Attribute("mail", []string{mailAddr})
	}
	if gidNumber != nil {
		addReq.Attribute("gidNumber", []string{strconv.FormatInt(*gidNumber, 10)})
		if d.cfg.POSIX.NISDomain != "" {
			addReq.Attribute("msSFU30NisDomain", []string{d.cfg.POSIX.NISDomain})
		}
	}

	if err := c.Add(addReq); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return nil, d.alreadyExistsError(c, dn, name, name, err)
		}
		return nil, fmt.Errorf("create group: %w", err)
	}
	return d.getGroupOnConn(c, dn, true)
}

func (d *Driver) UpdateGroup(ctx context.Context, dn string, in directory.UpdateGroupInput) (*directory.Group, error) {
	if in.Mail != nil {
		if err := directory.ValidateEmail(*in.Mail); err != nil {
			return nil, err
		}
	}

	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	curGroup, err := d.getGroupOnConn(c, dn, false)
	if err != nil {
		return nil, err
	}
	if curGroup.Protected {
		return nil, directory.ErrProtectedObject
	}

	var groupTypeSteps []int32
	if in.GroupCategory != nil || in.GroupScope != nil {
		if (curGroup.GroupTypeRaw & GroupTypeBuiltinLocal) != 0 {
			return nil, directory.ErrProtectedObject
		}
		curCat := curGroup.GroupCategory
		if curCat == "" {
			curCat = directory.GroupCategorySecurity
		}
		curScope := curGroup.GroupScope
		if curScope == "" {
			curScope = directory.GroupScopeGlobal
		}
		newCat := curCat
		if in.GroupCategory != nil {
			newCat = *in.GroupCategory
		}
		newScope := curScope
		if in.GroupScope != nil {
			newScope = *in.GroupScope
		}

		finalGT, err := EncodeGroupType(newCat, newScope)
		if err != nil {
			return nil, err
		}
		normNewCat := directory.NormalizeGroupCategory(newCat)
		if normNewCat == "" {
			normNewCat = directory.GroupCategorySecurity
		}
		normNewScope := directory.NormalizeGroupScope(newScope)
		if normNewScope == "" {
			normNewScope = directory.GroupScopeGlobal
		}
		if err := ValidateGroupScopeTransition(curScope, normNewScope); err != nil {
			return nil, err
		}

		scopeChanged := normNewScope != curScope
		catChanged := normNewCat != curCat
		switch {
		case scopeChanged && catChanged:
			// Active Directory / Samba AD may reject changing scope and category in one Modify call.
			step1GT, err := EncodeGroupType(curCat, normNewScope)
			if err != nil {
				return nil, err
			}
			groupTypeSteps = []int32{step1GT, finalGT}
		case scopeChanged || catChanged:
			groupTypeSteps = []int32{finalGT}
		}
	}

	mod := ldap.NewModifyRequest(dn, nil)
	changes := 0
	if in.Description != nil {
		changes++
		if v := strings.TrimSpace(*in.Description); v == "" {
			mod.Replace("description", []string{})
		} else {
			mod.Replace("description", []string{v})
		}
	}
	if in.Mail != nil {
		changes++
		if v := strings.TrimSpace(*in.Mail); v == "" {
			mod.Replace("mail", []string{})
		} else {
			mod.Replace("mail", []string{v})
		}
	}
	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 && in.GIDNumber != nil {
		ok, err := directory.CheckPOSIXIDUnique(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDGID), directory.POSIXIDGID, *in.GIDNumber, dn)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: gidNumber %d", directory.ErrDuplicatePOSIXID, *in.GIDNumber)
		}
		mod.Replace("gidNumber", []string{strconv.FormatInt(*in.GIDNumber, 10)})
		changes++
		if d.cfg.POSIX.NISDomain != "" {
			mod.Replace("msSFU30NisDomain", []string{d.cfg.POSIX.NISDomain})
			changes++
		}
	}
	if changes > 0 {
		if err := c.Modify(mod); err != nil {
			return nil, wrapADConstraintError("update group", err)
		}
	}
	for _, gt := range groupTypeSteps {
		gtMod := ldap.NewModifyRequest(dn, nil)
		gtMod.Replace("groupType", []string{strconv.FormatInt(int64(gt), 10)})
		if err := c.Modify(gtMod); err != nil {
			return nil, wrapADConstraintError("update groupType", err)
		}
	}
	return d.getGroupOnConn(c, dn, true)
}

func (d *Driver) DeleteGroup(ctx context.Context, dn string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	g, err := d.getGroupOnConn(c, dn, false)
	if err != nil {
		return err
	}
	if g.Protected {
		return directory.ErrProtectedObject
	}
	if err := c.Del(ldap.NewDelRequest(dn, nil)); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) || ldap.IsErrorWithCode(err, ldap.LDAPResultConstraintViolation) {
			if rid, ok := SIDRID(g.ObjectSID); ok && rid > 0 {
				preq := ldap.NewSearchRequest(
					d.cfg.LDAP.BaseDN,
					ldap.ScopeWholeSubtree,
					ldap.NeverDerefAliases,
					1, 5, false,
					"(&(objectClass=user)(primaryGroupID="+strconv.FormatInt(rid, 10)+"))",
					[]string{"dn"},
					nil,
				)
				if pres, perr := c.Search(preq); perr == nil && len(pres.Entries) > 0 {
					return fmt.Errorf("%w: cannot delete group because one or more accounts use it as their primary group", directory.ErrConstraintViolation)
				}
			}
			return wrapADConstraintError("delete group", err)
		}
		return fmt.Errorf("delete group: %w", err)
	}
	return nil
}

func (d *Driver) AddGroupMember(ctx context.Context, groupDN, userDN string) error {
	if strings.EqualFold(strings.TrimSpace(groupDN), strings.TrimSpace(userDN)) {
		return fmt.Errorf("%w: a group cannot be a member of itself", directory.ErrConstraintViolation)
	}

	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	// When adding a nested group, verify AD scope compatibility and guard against circular nesting.
	mreq := ldap.NewSearchRequest(
		userDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(objectClass=*)",
		[]string{"objectClass", "groupType"},
		nil,
	)
	if mres, merr := c.Search(mreq); merr == nil && len(mres.Entries) == 1 &&
		classifyADMemberType(mres.Entries[0].GetAttributeValues("objectClass")) == directory.MemberTypeGroup {
		_, childScope, _ := DecodeGroupType(mres.Entries[0].GetAttributeValue("groupType"))
		if parent, gerr := d.getGroupOnConn(c, groupDN, false); gerr == nil {
			if err := ValidateGroupNesting(parent.GroupScope, childScope); err != nil {
				return err
			}
		}
		if d.hasGroupAncestorOnConn(c, groupDN, userDN) {
			return fmt.Errorf("%w: circular group nesting detected", directory.ErrConstraintViolation)
		}
	}

	mod := ldap.NewModifyRequest(groupDN, nil)
	mod.Add("member", []string{userDN})
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) {
			return nil
		}
		return wrapADConstraintError("add member", err)
	}
	return nil
}

// hasGroupAncestorOnConn checks via bounded BFS over memberOf whether targetAncestorDN
// is already an ancestor of startGroupDN (meaning adding targetAncestorDN into startGroupDN
// would form a cycle).
func (d *Driver) hasGroupAncestorOnConn(c *directory.Conn, startGroupDN, targetAncestorDN string) bool {
	targetLower := strings.ToLower(strings.TrimSpace(targetAncestorDN))
	visited := map[string]bool{strings.ToLower(strings.TrimSpace(startGroupDN)): true}
	queue := []string{startGroupDN}
	const maxVisited = 64

	for len(queue) > 0 && len(visited) <= maxVisited {
		cur := queue[0]
		queue = queue[1:]

		req := ldap.NewSearchRequest(
			cur,
			ldap.ScopeBaseObject,
			ldap.NeverDerefAliases,
			1, 5, false,
			"(objectClass=group)",
			[]string{"memberOf"},
			nil,
		)
		res, err := c.Search(req)
		if err != nil || len(res.Entries) == 0 {
			continue
		}
		for _, parentDN := range res.Entries[0].GetAttributeValues("memberOf") {
			pl := strings.ToLower(strings.TrimSpace(parentDN))
			if pl == targetLower {
				return true
			}
			if !visited[pl] {
				visited[pl] = true
				queue = append(queue, parentDN)
			}
		}
	}
	return false
}

func (d *Driver) RemoveGroupMember(ctx context.Context, groupDN, userDN string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	mod := ldap.NewModifyRequest(groupDN, nil)
	mod.Delete("member", []string{userDN})
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) {
			return nil
		}
		return wrapADConstraintError("remove member", err)
	}
	return nil
}

func (d *Driver) ListEffectiveGroupMembers(ctx context.Context, groupDN string, page, pageSize int) (*directory.PageResult[directory.MemberRef], error) {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	greq := ldap.NewSearchRequest(
		groupDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 10, false,
		"(objectClass=group)",
		[]string{"dn", "objectSid", "groupType", "member"},
		nil,
	)
	gres, err := c.Search(greq)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, directory.ErrNotFound
		}
		return nil, fmt.Errorf("get group %q: %w", groupDN, err)
	}
	if len(gres.Entries) == 0 {
		return nil, directory.ErrNotFound
	}
	ge := gres.Entries[0]

	directMembers := make(map[string]bool)
	for _, m := range ge.GetAttributeValues("member") {
		directMembers[strings.ToLower(m)] = true
	}

	var targetRID int64
	ridSet := make(map[int64]bool)
	addGroupRID := func(rawSID []byte, groupTypeRaw string) int64 {
		cat, scope, _ := DecodeGroupType(groupTypeRaw)
		if cat != directory.GroupCategorySecurity ||
			scope == directory.GroupScopeDomainLocal || scope == directory.GroupScopeBuiltinLocal {
			return 0
		}
		rid, ok := SIDRID(DecodeObjectSID(rawSID))
		if !ok || rid <= 0 {
			return 0
		}
		ridSet[rid] = true
		return rid
	}
	targetRID = addGroupRID(ge.GetRawAttributeValue("objectSid"), ge.GetAttributeValue("groupType"))

	// Collect nested child groups so users whose primaryGroupID points to a nested child group are also included.
	escGroupDN := ldap.EscapeFilter(groupDN)
	childReq := ldap.NewSearchRequest(
		d.cfg.LDAP.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 15, false,
		"(&(objectClass=group)(memberOf:1.2.840.113556.1.4.1941:="+escGroupDN+"))",
		[]string{"dn", "objectSid", "groupType"},
		nil,
	)
	if childGroups, cerr := d.cm.SearchPaged(c, childReq); cerr == nil {
		for _, cg := range childGroups {
			addGroupRID(cg.GetRawAttributeValue("objectSid"), cg.GetAttributeValue("groupType"))
		}
	}

	var orClauses strings.Builder
	orClauses.WriteString("(memberOf:1.2.840.113556.1.4.1941:=")
	orClauses.WriteString(escGroupDN)
	orClauses.WriteByte(')')
	if len(ridSet) > 0 {
		rids := make([]int64, 0, len(ridSet))
		for rid := range ridSet {
			rids = append(rids, rid)
		}
		slices.Sort(rids)
		for _, rid := range rids {
			orClauses.WriteString("(primaryGroupID=")
			orClauses.WriteString(strconv.FormatInt(rid, 10))
			orClauses.WriteByte(')')
		}
	}

	filter := "(&(objectClass=user)(!(objectClass=computer))(|" + orClauses.String() + "))"
	ureq := ldap.NewSearchRequest(
		d.cfg.LDAP.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 20, false,
		filter,
		[]string{"dn", "sAMAccountName", "displayName", "cn", "mail", "primaryGroupID"},
		nil,
	)
	entries, err := d.cm.SearchPaged(c, ureq)
	if err != nil {
		return nil, fmt.Errorf("list effective group members: %w", err)
	}

	seen := make(map[string]bool, len(entries))
	members := make([]directory.MemberRef, 0, len(entries))
	for _, ue := range entries {
		dnKey := strings.ToLower(ue.DN)
		if seen[dnKey] {
			continue
		}
		seen[dnKey] = true

		uname := ue.GetAttributeValue("sAMAccountName")
		if uname == "" {
			uname = directory.UnescapeFirstRDNValue(ue.DN)
		}
		disp := ue.GetAttributeValue("displayName")
		if disp == "" {
			disp = ue.GetAttributeValue("cn")
		}
		if disp == "" {
			disp = uname
		}
		uPrimaryRID, _ := strconv.ParseInt(ue.GetAttributeValue("primaryGroupID"), 10, 64)
		isPrimary := targetRID > 0 && uPrimaryRID == targetRID
		isDirect := directMembers[dnKey] || isPrimary

		members = append(members, directory.MemberRef{
			DN:          ue.DN,
			ID:          directory.EncodeDN(ue.DN),
			Username:    uname,
			DisplayName: disp,
			Email:       ue.GetAttributeValue("mail"),
			ObjectType:  directory.MemberTypeUser,
			IsPrimary:   isPrimary,
			IsInherited: !isDirect,
		})
	}
	sort.Slice(members, func(i, j int) bool {
		return strings.ToLower(members[i].Username) < strings.ToLower(members[j].Username)
	})
	return directory.Paginate(members, page, pageSize), nil
}

func (d *Driver) ListOUTree(ctx context.Context, baseDN string) ([]directory.OUNode, error) {
	if baseDN == "" {
		baseDN = d.cfg.LDAP.BaseDN
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	// Fetch all organizationalUnits plus standard top-level AD containers (CN=Users, CN=Computers).
	req := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(|(objectClass=organizationalUnit)(&(objectClass=container)(|(cn=Users)(cn=Computers))))",
		[]string{"dn", "ou", "cn", "description", "objectClass"},
		nil,
	)
	entries, err := d.cm.SearchPaged(c, req)
	if err != nil {
		return nil, fmt.Errorf("list OU tree: %w", err)
	}

	nodes := make([]directory.OUNode, 0, len(entries)+1)
	root := directory.OUNode{
		DN:          baseDN,
		ID:          directory.EncodeDN(baseDN),
		Name:        baseDN,
		IsContainer: true,
		Protected:   true,
	}
	nodes = append(nodes, root)

	for _, e := range entries {
		if strings.EqualFold(e.DN, baseDN) {
			continue
		}
		// Skip deep internal sub-containers under CN=System/CN=Program Data/CN=Builtin.
		lowerDN := strings.ToLower(e.DN)
		if strings.Contains(lowerDN, ",cn=system,") || strings.Contains(lowerDN, ",cn=program data,") || strings.Contains(lowerDN, ",cn=builtin,") {
			continue
		}
		name := e.GetAttributeValue("ou")
		isContainer := false
		if name == "" {
			name = e.GetAttributeValue("cn")
			isContainer = true
		}
		nodes = append(nodes, directory.OUNode{
			DN:          e.DN,
			ID:          directory.EncodeDN(e.DN),
			Name:        name,
			ParentDN:    directory.ParentDN(e.DN),
			Description: e.GetAttributeValue("description"),
			IsContainer: isContainer,
			Protected:   isContainer || d.guard.IsProtected(e.DN, name, ""),
		})
	}

	return buildOUTree(nodes, baseDN), nil
}

func (d *Driver) CreateOU(ctx context.Context, parentDN, name, description string) (*directory.OUNode, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("OU name is required")
	}
	if parentDN == "" {
		parentDN = d.cfg.LDAP.BaseDN
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	dn := fmt.Sprintf("OU=%s,%s", ldap.EscapeDN(name), parentDN)
	addReq := ldap.NewAddRequest(dn, nil)
	addReq.Attribute("objectClass", []string{"top", "organizationalUnit"})
	addReq.Attribute("ou", []string{name})
	if desc := strings.TrimSpace(description); desc != "" {
		addReq.Attribute("description", []string{desc})
	}
	if err := c.Add(addReq); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return nil, directory.FormatAlreadyExistsError(dn, err)
		}
		return nil, fmt.Errorf("create OU: %w", err)
	}
	return &directory.OUNode{
		DN:          dn,
		ID:          directory.EncodeDN(dn),
		Name:        name,
		ParentDN:    parentDN,
		Description: description,
	}, nil
}

func (d *Driver) RenameOU(ctx context.Context, dn, newName string) (string, error) {
	if d.guard.IsProtected(dn, "", "") {
		return "", directory.ErrProtectedObject
	}
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return "", errors.New("new OU name is required")
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return "", err
	}
	defer c.Close()

	newRDN := "OU=" + ldap.EscapeDN(newName)
	newDN := newRDN + "," + directory.ParentDN(dn)
	req := ldap.NewModifyDNRequest(dn, newRDN, true, "")
	if err := c.ModifyDN(req); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return "", directory.ErrNotFound
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return "", directory.FormatAlreadyExistsError(newDN, err)
		}
		return "", fmt.Errorf("rename OU: %w", err)
	}
	return newDN, nil
}

func (d *Driver) DeleteOU(ctx context.Context, dn string) error {
	if d.guard.IsProtected(dn, "", "") {
		return directory.ErrProtectedObject
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Del(ldap.NewDelRequest(dn, nil)); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNotAllowedOnNonLeaf) {
			return directory.ErrNotEmpty
		}
		return fmt.Errorf("delete OU: %w", err)
	}
	return nil
}

func (d *Driver) NextFreePOSIXID(ctx context.Context, kind directory.POSIXIDKind) (int64, error) {
	if d.cfg.POSIX.Mode != config.POSIXModeRFC2307 {
		return 0, directory.ErrUnsupported
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	minID, maxID := d.cfg.POSIX.UIDMin, d.cfg.POSIX.UIDMax
	excludeKind := directory.POSIXIDGID
	if kind == directory.POSIXIDGID {
		minID, maxID = d.cfg.POSIX.GIDMin, d.cfg.POSIX.GIDMax
		excludeKind = directory.POSIXIDUID
	}
	if d.cfg.POSIX.UserPrivateGroup {
		return directory.AllocateNextPOSIXIDExcluding(
			d.cm, c, d.cfg.LDAP.BaseDN,
			posixObjectFilter(kind), kind,
			posixObjectFilter(excludeKind), excludeKind,
			minID, maxID,
		)
	}
	return directory.AllocateNextPOSIXID(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(kind), kind, minID, maxID)
}

func (d *Driver) CheckPOSIXIDUnique(ctx context.Context, kind directory.POSIXIDKind, id int64, excludeDN string) (bool, error) {
	if d.cfg.POSIX.Mode != config.POSIXModeRFC2307 {
		return false, directory.ErrUnsupported
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return false, err
	}
	defer c.Close()
	return directory.CheckPOSIXIDUnique(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(kind), kind, id, excludeDN)
}

func (d *Driver) entryToUser(e *ldap.Entry) directory.User {
	uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
	sid := DecodeObjectSID(e.GetRawAttributeValue("objectSid"))
	username := e.GetAttributeValue("sAMAccountName")
	displayName := e.GetAttributeValue("displayName")
	if displayName == "" {
		displayName = e.GetAttributeValue("cn")
	}

	memberOf := e.GetAttributeValues("memberOf")
	groups := make([]directory.GroupRef, 0, len(memberOf))
	for _, gdn := range memberOf {
		groups = append(groups, directory.GroupRef{
			DN:   gdn,
			ID:   directory.EncodeDN(gdn),
			Name: directory.FirstRDNValue(gdn),
			Kind: "ad_group",
		})
	}
	sort.Slice(groups, func(i, j int) bool {
		return strings.ToLower(groups[i].Name) < strings.ToLower(groups[j].Name)
	})

	rawAvatar := e.GetRawAttributeValue("thumbnailPhoto")
	primaryGroupID, _ := strconv.ParseInt(e.GetAttributeValue("primaryGroupID"), 10, 64)
	u := directory.User{
		DN:                 e.DN,
		ID:                 directory.EncodeDN(e.DN),
		Username:           username,
		UserPrincipalName:  e.GetAttributeValue("userPrincipalName"),
		CN:                 e.GetAttributeValue("cn"),
		DisplayName:        displayName,
		GivenName:          e.GetAttributeValue("givenName"),
		MiddleName:         e.GetAttributeValue("middleName"),
		Surname:            e.GetAttributeValue("sn"),
		Email:              e.GetAttributeValue("mail"),
		OtherMailbox:       e.GetAttributeValue("otherMailbox"),
		TelephoneNumber:    e.GetAttributeValue("telephoneNumber"),
		Mobile:             e.GetAttributeValue("mobile"),
		Title:              e.GetAttributeValue("title"),
		Department:         e.GetAttributeValue("department"),
		Office:             e.GetAttributeValue("physicalDeliveryOfficeName"),
		RoomNumber:         e.GetAttributeValue(directory.RoomNumberAttribute),
		Company:            e.GetAttributeValue("company"),
		Locality:           e.GetAttributeValue("l"),
		Telegram:           e.GetAttributeValue(directory.TelegramAttribute),
		Description:        e.GetAttributeValue("description"),
		OU:                 directory.ParentDN(e.DN),
		Enabled:            (uac & UACAccountDisable) == 0,
		Locked:             IsLockedOut(e.GetAttributeValue("msDS-User-Account-Control-Computed"), e.GetAttributeValue("lockoutTime")),
		PasswordNeverExp:   (uac & UACDontExpirePasswd) != 0,
		MustChangePassword: e.GetAttributeValue("pwdLastSet") == "0",
		AccountExpires:     FiletimeToTime(e.GetAttributeValue("accountExpires")),
		ObjectSID:          sid,
		Protected:          d.guard.IsProtected(e.DN, username, sid),
		System:             IsSystemADUser(e.DN, username, sid, e.GetAttributeValue("isCriticalSystemObject"), e.GetAttributeValues("servicePrincipalName"), d.cfg.LDAP.BaseDN),
		HasAvatar:          len(rawAvatar) > 0,
		AvatarETag:         directory.AvatarETag(rawAvatar),
		PrimaryGroupID:     primaryGroupID,
		Groups:             groups,
	}

	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 {
		pu := &directory.POSIXUser{
			HomeDirectory: e.GetAttributeValue("unixHomeDirectory"),
			LoginShell:    e.GetAttributeValue("loginShell"),
			Gecos:         e.GetAttributeValue("gecos"),
			NISDomain:     e.GetAttributeValue("msSFU30NisDomain"),
		}
		if v, err := strconv.ParseInt(e.GetAttributeValue("uidNumber"), 10, 64); err == nil {
			pu.UIDNumber = &v
		}
		if v, err := strconv.ParseInt(e.GetAttributeValue("gidNumber"), 10, 64); err == nil {
			pu.GIDNumber = &v
		}
		if pu.UIDNumber != nil || pu.GIDNumber != nil || pu.HomeDirectory != "" || pu.LoginShell != "" || pu.Gecos != "" {
			u.POSIX = pu
		}
	} else if gecos := e.GetAttributeValue("gecos"); gecos != "" {
		u.POSIX = &directory.POSIXUser{Gecos: gecos}
	}
	return u
}

func (d *Driver) entryToGroup(e *ldap.Entry, _ bool) directory.Group {
	sid := DecodeObjectSID(e.GetRawAttributeValue("objectSid"))
	name := e.GetAttributeValue("cn")
	sam := e.GetAttributeValue("sAMAccountName")
	if name == "" {
		name = sam
	}
	groupTypeRawStr := e.GetAttributeValue("groupType")
	cat, scope, rawGT := DecodeGroupType(groupTypeRawStr)
	g := directory.Group{
		DN:             e.DN,
		ID:             directory.EncodeDN(e.DN),
		Name:           name,
		SAMAccountName: sam,
		Kind:           "ad_group",
		Description:    e.GetAttributeValue("description"),
		Mail:           e.GetAttributeValue("mail"),
		GroupCategory:  cat,
		GroupScope:     scope,
		GroupTypeRaw:   rawGT,
		OU:             directory.ParentDN(e.DN),
		ObjectSID:      sid,
		Protected:      d.guard.IsProtected(e.DN, name, sid) || d.guard.IsProtected(e.DN, sam, sid),
		System:         IsSystemADGroup(e.DN, name, sam, sid, e.GetAttributeValue("isCriticalSystemObject"), groupTypeRawStr, d.cfg.LDAP.BaseDN),
		MemberCount:    len(e.GetAttributeValues("member")),
	}
	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 {
		if v, err := strconv.ParseInt(e.GetAttributeValue("gidNumber"), 10, 64); err == nil {
			g.GIDNumber = &v
		}
		g.NISDomain = e.GetAttributeValue("msSFU30NisDomain")
	}
	return g
}

func buildOUTree(flat []directory.OUNode, rootDN string) []directory.OUNode {
	byDN := make(map[string]*directory.OUNode, len(flat))
	order := make([]string, 0, len(flat))
	for i := range flat {
		node := flat[i]
		key := strings.ToLower(node.DN)
		if _, exists := byDN[key]; !exists {
			byDN[key] = &node
			order = append(order, key)
		}
	}

	childrenMap := make(map[string][]string)
	rootKey := strings.ToLower(rootDN)
	for _, key := range order {
		if key == rootKey {
			continue
		}
		parentKey := strings.ToLower(byDN[key].ParentDN)
		if _, ok := byDN[parentKey]; !ok {
			parentKey = rootKey
		}
		childrenMap[parentKey] = append(childrenMap[parentKey], key)
	}

	var assemble func(key string) directory.OUNode
	assemble = func(key string) directory.OUNode {
		node := *byDN[key]
		childKeys := childrenMap[key]
		node.Children = make([]directory.OUNode, 0, len(childKeys))
		for _, ck := range childKeys {
			node.Children = append(node.Children, assemble(ck))
		}
		sort.Slice(node.Children, func(i, j int) bool {
			if node.Children[i].IsContainer != node.Children[j].IsContainer {
				return !node.Children[i].IsContainer
			}
			return strings.ToLower(node.Children[i].Name) < strings.ToLower(node.Children[j].Name)
		})
		return node
	}

	if _, ok := byDN[rootKey]; ok {
		return []directory.OUNode{assemble(rootKey)}
	}
	return flat
}
