package openldap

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
	cfg                *config.Config
	cm                 *directory.ConnManager
	guard              *directory.Guardrails
	telegramSchema     *directory.SchemaCache
	middleNameSchema   *directory.SchemaCache
	otherMailboxSchema *directory.SchemaCache
}

type optionalUserSchemas struct {
	telegram     directory.SchemaAttrSupport
	middleName   directory.SchemaAttrSupport
	otherMailbox directory.SchemaAttrSupport
}

const (
	GroupKindGroupOfNames = "groupOfNames"
	GroupKindPosixGroup   = "posixGroup"

	// OpenLDAP ppolicy permanent admin lock timestamp (RFC/slapo-ppolicy convention).
	ppolicyAdminLockTime = "000001010000Z"
)

var openLDAPUserBaseClasses = []string{"inetOrgPerson", "organizationalPerson", "person", "top"}

func init() {
	directory.Register(config.DriverOpenLDAP, New)
}

func New(cfg *config.Config, cm *directory.ConnManager, guard *directory.Guardrails) (directory.DirectoryDriver, error) {
	return &Driver{
		cfg:                cfg,
		cm:                 cm,
		guard:              guard,
		telegramSchema:     directory.NewSchemaCache(directory.DefaultSchemaCacheTTL),
		middleNameSchema:   directory.NewSchemaCache(directory.DefaultSchemaCacheTTL),
		otherMailboxSchema: directory.NewSchemaCache(directory.DefaultSchemaCacheTTL),
	}, nil
}

func (d *Driver) Name() string { return config.DriverOpenLDAP }

func (d *Driver) Capabilities() directory.Capabilities {
	return directory.Capabilities{
		DriverName:           config.DriverOpenLDAP,
		SupportsUAC:          false,
		SupportsLockout:      true,
		SupportsAccountExp:   false,
		SupportsMustChangePw: false,
		SupportsPOSIX:        true,
		POSIXEnabled:         d.cfg.POSIX.Mode == config.POSIXModeRFC2307,
		POSIXAutoAllocate:    d.cfg.POSIX.Mode == config.POSIXModeRFC2307 && d.cfg.POSIX.AutoAllocate,
		GroupKinds:           []string{GroupKindGroupOfNames, GroupKindPosixGroup},
		SupportsOUTree:       true,
		SupportsArchiveOU:    d.cfg.Guardrails.ArchiveOU != "",
		SupportsAvatar:       true,
		SupportsTelegram:     d.telegramSchema.Get().Supported,
		SupportsMiddleName:   d.middleNameSchema.Get().Supported,
		SupportsOtherMailbox: d.otherMailboxSchema.Get().Supported,
		SupportsRoomNumber:   true,
	}
}

func (d *Driver) ensureSchemas(c *directory.Conn) optionalUserSchemas {
	tg, tgOK := d.telegramSchema.Fresh()
	mn, mnOK := d.middleNameSchema.Fresh()
	om, omOK := d.otherMailboxSchema.Fresh()
	if tgOK && mnOK && omOK {
		return optionalUserSchemas{telegram: tg, middleName: mn, otherMailbox: om}
	}
	res, err := directory.ProbeSchemaAttributes(
		c,
		[]string{directory.TelegramAttribute, directory.MiddleNameAttribute, directory.OtherMailboxAttribute},
		openLDAPUserBaseClasses,
		false,
	)
	if err != nil {
		return optionalUserSchemas{
			telegram:     d.telegramSchema.Get(),
			middleName:   d.middleNameSchema.Get(),
			otherMailbox: d.otherMailboxSchema.Get(),
		}
	}
	tg = res[strings.ToLower(directory.TelegramAttribute)]
	mn = res[strings.ToLower(directory.MiddleNameAttribute)]
	om = res[strings.ToLower(directory.OtherMailboxAttribute)]
	d.telegramSchema.Set(tg)
	d.middleNameSchema.Set(mn)
	d.otherMailboxSchema.Set(om)
	return optionalUserSchemas{telegram: tg, middleName: mn, otherMailbox: om}
}

func (d *Driver) RefreshSchema(ctx context.Context) {
	_, tgOK := d.telegramSchema.Fresh()
	_, mnOK := d.middleNameSchema.Fresh()
	_, omOK := d.otherMailboxSchema.Fresh()
	if tgOK && mnOK && omOK {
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
		d.cfg.LDAP.BaseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 5, false,
		"(objectClass=*)",
		[]string{"dn"},
		nil,
	)
	if _, err := c.Search(req); err != nil {
		return err
	}
	d.ensureSchemas(c)
	return nil
}

func hasObjectClass(classes []string, target string) bool {
	return slices.ContainsFunc(classes, func(c string) bool {
		return strings.EqualFold(c, target)
	})
}

func posixObjectFilter(kind directory.POSIXIDKind) string {
	if kind == directory.POSIXIDGID {
		return "(|(objectClass=posixGroup)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))"
	}
	return "(|(objectClass=posixAccount)(objectClass=inetOrgPerson)(objectClass=account))"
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
		filter = fmt.Sprintf("(&(objectClass=inetOrgPerson)(|(uid=%s)(mail=%s)))", esc, esc)
	} else {
		filter = fmt.Sprintf(filter, esc)
	}

	req := ldap.NewSearchRequest(
		d.cfg.LDAP.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2, 10, false,
		filter,
		[]string{"dn", "uid", "cn", "displayName", "mail"},
		nil,
	)
	res, err := c.Search(req)
	if err != nil {
		return nil, fmt.Errorf("lookup OpenLDAP user %q: %w", username, err)
	}
	if len(res.Entries) != 1 {
		return nil, directory.ErrInvalidCredentials
	}
	entry := res.Entries[0]

	if err := d.cm.VerifyUserBindOnURL(ctx, c.URL, entry.DN, password); err != nil {
		return nil, err
	}

	uid := entry.GetAttributeValue("uid")
	groups := d.findUserGroups(c, entry.DN, uid)
	groupList := make([]string, 0, len(groups))
	for _, g := range groups {
		groupList = append(groupList, g.DN)
	}

	displayName := entry.GetAttributeValue("displayName")
	if displayName == "" {
		displayName = entry.GetAttributeValue("cn")
	}
	return &directory.AuthIdentity{
		DN:          entry.DN,
		Username:    uid,
		DisplayName: displayName,
		Email:       entry.GetAttributeValue("mail"),
		Groups:      groupList,
	}, nil
}

func (d *Driver) findUserGroups(c *directory.Conn, userDN, uid string) []directory.GroupRef {
	filter := fmt.Sprintf("(|(&(objectClass=groupOfNames)(member=%s))(&(objectClass=posixGroup)(memberUid=%s)))",
		ldap.EscapeFilter(userDN), ldap.EscapeFilter(uid))
	req := ldap.NewSearchRequest(
		d.cfg.LDAP.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 10, false,
		filter,
		[]string{"dn", "cn", "objectClass"},
		nil,
	)
	entries, err := d.cm.SearchPaged(c, req)
	if err != nil {
		return nil
	}
	refs := make([]directory.GroupRef, 0, len(entries))
	for _, e := range entries {
		kind := GroupKindGroupOfNames
		for _, oc := range e.GetAttributeValues("objectClass") {
			if strings.EqualFold(oc, GroupKindPosixGroup) {
				kind = GroupKindPosixGroup
				break
			}
		}
		refs = append(refs, directory.GroupRef{
			DN:   e.DN,
			ID:   directory.EncodeDN(e.DN),
			Name: e.GetAttributeValue("cn"),
			Kind: kind,
		})
	}
	sort.Slice(refs, func(i, j int) bool {
		return strings.ToLower(refs[i].Name) < strings.ToLower(refs[j].Name)
	})
	return refs
}

func (d *Driver) userAttrs(schemas optionalUserSchemas) []string {
	attrs := []string{
		"dn", "uid", "cn", "displayName", "givenName", "sn", "mail",
		"telephoneNumber", "mobile", "title", "departmentNumber", "physicalDeliveryOfficeName", "roomNumber", "o", "l", "description",
		"pwdAccountLockedTime", "shadowExpire",
	}
	if schemas.middleName.Supported {
		attr := schemas.middleName.AttrName
		if attr == "" {
			attr = directory.MiddleNameAttribute
		}
		attrs = append(attrs, attr)
	}
	if schemas.otherMailbox.Supported {
		attr := schemas.otherMailbox.AttrName
		if attr == "" {
			attr = directory.OtherMailboxAttribute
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
		attrs = append(attrs, "uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos")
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

	filter := "(&(objectClass=inetOrgPerson)"
	if s := strings.TrimSpace(q.Search); s != "" {
		esc := ldap.EscapeFilter(s)
		var extraClauses strings.Builder
		if schemas.middleName.Supported {
			attr := schemas.middleName.AttrName
			if attr == "" {
				attr = directory.MiddleNameAttribute
			}
			extraClauses.WriteString("(" + attr + "=*" + esc + "*)")
		}
		if schemas.otherMailbox.Supported {
			attr := schemas.otherMailbox.AttrName
			if attr == "" {
				attr = directory.OtherMailboxAttribute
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
		filter += fmt.Sprintf("(|(uid=*%s*)(cn=*%s*)(displayName=*%s*)(mail=*%s*)(givenName=*%s*)(sn=*%s*)(telephoneNumber=*%s*)(mobile=*%s*)(departmentNumber=*%s*)(physicalDeliveryOfficeName=*%s*)(roomNumber=*%s*)(o=*%s*)(l=*%s*)(title=*%s*)%s)",
			esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, esc, extraClauses.String())
	}
	filter += ")"

	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, d.userAttrs(schemas), nil)
	entries, err := d.cm.SearchPaged(c, req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.Paginate([]directory.User{}, q.Page, q.PageSize), nil
		}
		return nil, fmt.Errorf("list OpenLDAP users: %w", err)
	}

	users := make([]directory.User, 0, len(entries))
	for _, e := range entries {
		u := d.entryToUser(e, nil)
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
		"(&(objectClass=inetOrgPerson)(jpegPhoto=*))",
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
	attrs := append(d.userAttrs(schemas), "jpegPhoto")
	req := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=inetOrgPerson)", attrs, nil)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, directory.ErrNotFound
		}
		return nil, fmt.Errorf("get OpenLDAP user: %w", err)
	}
	if len(res.Entries) == 0 {
		return nil, directory.ErrNotFound
	}
	e := res.Entries[0]
	groups := d.findUserGroups(c, e.DN, e.GetAttributeValue("uid"))
	u := d.entryToUser(e, groups)
	return &u, nil
}

func (d *Driver) CreateUser(ctx context.Context, in directory.CreateUserInput) (*directory.User, error) {
	uid := strings.TrimSpace(in.Username)
	if uid == "" {
		return nil, errors.New("username (uid) is required")
	}
	if err := directory.ValidateEmail(in.OtherMailbox); err != nil {
		return nil, err
	}
	cn := directory.ResolveDefaultCN(d.cfg.LDAP.DefaultCN, in.CN, in.Name, in.DisplayName, uid)
	sn := strings.TrimSpace(in.Surname)
	if sn == "" {
		sn = cn
	}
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

	objectClasses := []string{"top", "person", "organizationalPerson", "inetOrgPerson"}
	var posixUID, posixGID *int64
	var homeDir, loginShell, gecos string
	if in.POSIX != nil {
		gecos = strings.TrimSpace(in.POSIX.Gecos)
		if gecos != "" {
			if err := directory.ValidateGecos(gecos); err != nil {
				return nil, err
			}
		}
	}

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
				gid := *posixUID
				posixGID = &gid
			} else if posixGID == nil {
				gid := d.cfg.POSIX.DefaultGID
				if gid == 0 {
					gid = *posixUID
				}
				posixGID = &gid
			}
			if homeDir == "" {
				homeDir = directory.RenderHomeDir(d.cfg.POSIX.HomeDirTemplate, uid)
			}
			if loginShell == "" {
				loginShell = d.cfg.POSIX.DefaultShell
			}
			objectClasses = append(objectClasses, "posixAccount", "shadowAccount")
		}
	}

	tgVal := strings.TrimSpace(in.Telegram)
	mnVal := strings.TrimSpace(in.MiddleName)
	omVal := strings.TrimSpace(in.OtherMailbox)
	var schemas optionalUserSchemas
	if tgVal != "" || mnVal != "" || omVal != "" {
		schemas = d.ensureSchemas(c)
		if tgVal != "" {
			if !schemas.telegram.Supported {
				return nil, fmt.Errorf("%w: attribute %q is not defined in the directory schema", directory.ErrUnsupported, directory.TelegramAttribute)
			}
			if schemas.telegram.AuxObjectClass != "" && !hasObjectClass(objectClasses, schemas.telegram.AuxObjectClass) {
				objectClasses = append(objectClasses, schemas.telegram.AuxObjectClass)
			}
		}
		if mnVal != "" {
			if !schemas.middleName.Supported {
				return nil, fmt.Errorf("%w: attribute %q is not defined in the directory schema", directory.ErrUnsupported, directory.MiddleNameAttribute)
			}
			if schemas.middleName.AuxObjectClass != "" && !hasObjectClass(objectClasses, schemas.middleName.AuxObjectClass) {
				objectClasses = append(objectClasses, schemas.middleName.AuxObjectClass)
			}
		}
		if omVal != "" {
			if !schemas.otherMailbox.Supported {
				return nil, fmt.Errorf("%w: attribute %q is not defined in the directory schema", directory.ErrUnsupported, directory.OtherMailboxAttribute)
			}
			if schemas.otherMailbox.AuxObjectClass != "" && !hasObjectClass(objectClasses, schemas.otherMailbox.AuxObjectClass) {
				objectClasses = append(objectClasses, schemas.otherMailbox.AuxObjectClass)
			}
		}
	}

	dn := fmt.Sprintf("uid=%s,%s", ldap.EscapeDN(uid), targetOU)
	addReq := ldap.NewAddRequest(dn, nil)
	addReq.Attribute("objectClass", objectClasses)
	addReq.Attribute("uid", []string{uid})
	addReq.Attribute("cn", []string{cn})
	addReq.Attribute("sn", []string{sn})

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
	if mnVal != "" {
		attr := schemas.middleName.AttrName
		if attr == "" {
			attr = directory.MiddleNameAttribute
		}
		addReq.Attribute(attr, []string{mnVal})
	}
	addOpt("mail", in.Email)
	if omVal != "" {
		attr := schemas.otherMailbox.AttrName
		if attr == "" {
			attr = directory.OtherMailboxAttribute
		}
		addReq.Attribute(attr, []string{omVal})
	}
	addOpt("telephoneNumber", in.TelephoneNumber)
	addOpt("mobile", in.Mobile)
	addOpt("title", in.Title)
	addOpt("departmentNumber", in.Department)
	addOpt("physicalDeliveryOfficeName", in.Office)
	addOpt("roomNumber", in.RoomNumber)
	addOpt("o", in.Company)
	addOpt("l", in.Locality)
	addOpt("description", in.Description)
	if tgVal != "" {
		attr := schemas.telegram.AttrName
		if attr == "" {
			attr = directory.TelegramAttribute
		}
		addReq.Attribute(attr, []string{tgVal})
	}

	if posixUID != nil {
		addReq.Attribute("uidNumber", []string{strconv.FormatInt(*posixUID, 10)})
		addReq.Attribute("gidNumber", []string{strconv.FormatInt(*posixGID, 10)})
		addReq.Attribute("homeDirectory", []string{homeDir})
		addOpt("loginShell", loginShell)
		addOpt("gecos", gecos)
	}

	if err := c.Add(addReq); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return nil, directory.FormatAlreadyExistsError(dn, err)
		}
		return nil, fmt.Errorf("create OpenLDAP user: %w", err)
	}

	if in.Password != "" {
		if err := setOpenLDAPPasswordOnConn(c, dn, in.Password); err != nil {
			_ = c.Del(ldap.NewDelRequest(dn, nil))
			return nil, err
		}
	}
	if in.Enabled != nil && !*in.Enabled {
		_ = d.setLockedStateOnConn(c, dn, true)
	}
	for _, groupDN := range in.Groups {
		if groupDN != "" {
			if err := d.addGroupMemberOnConn(c, groupDN, dn); err != nil {
				return nil, err
			}
		}
	}
	return d.getUserOnConn(c, dn)
}

func (d *Driver) UpdateUser(ctx context.Context, dn string, in directory.UpdateUserInput) (*directory.User, error) {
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

	cnPtr := in.CN
	if cnPtr == nil {
		cnPtr = in.Name
	}
	if cnPtr != nil {
		newCN := strings.TrimSpace(*cnPtr)
		if newCN == "" {
			return nil, errors.New("cn (name) cannot be empty")
		}
		mod.Replace("cn", []string{newCN})
		changes++
	}

	apply("displayName", in.DisplayName)
	apply("givenName", in.GivenName)
	apply("sn", in.Surname)
	apply("mail", in.Email)
	apply("telephoneNumber", in.TelephoneNumber)
	apply("mobile", in.Mobile)
	apply("title", in.Title)
	apply("departmentNumber", in.Department)
	apply("physicalDeliveryOfficeName", in.Office)
	apply("roomNumber", in.RoomNumber)
	apply("o", in.Company)
	apply("l", in.Locality)
	apply("description", in.Description)

	if in.Telegram != nil || in.MiddleName != nil || in.OtherMailbox != nil {
		schemas := d.ensureSchemas(c)
		if in.MiddleName != nil {
			ok, err := directory.ApplyOptionalSchemaAttrUpdate(c, dn, directory.MiddleNameAttribute, schemas.middleName, *in.MiddleName, mod)
			if err != nil {
				return nil, err
			}
			if ok {
				changes++
			}
		}
		if in.OtherMailbox != nil {
			ok, err := directory.ApplyOptionalSchemaAttrUpdate(c, dn, directory.OtherMailboxAttribute, schemas.otherMailbox, *in.OtherMailbox, mod)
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

	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 && in.POSIX != nil {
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
		}
		if in.POSIX.GIDNumber != nil {
			mod.Replace("gidNumber", []string{strconv.FormatInt(*in.POSIX.GIDNumber, 10)})
			changes++
		}
		if in.POSIX.HomeDirectory != "" {
			mod.Replace("homeDirectory", []string{strings.TrimSpace(in.POSIX.HomeDirectory)})
			changes++
		}
		if in.POSIX.LoginShell != "" {
			mod.Replace("loginShell", []string{strings.TrimSpace(in.POSIX.LoginShell)})
			changes++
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
	}

	if changes > 0 {
		if err := c.Modify(mod); err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				return nil, directory.ErrNotFound
			}
			return nil, fmt.Errorf("update OpenLDAP user: %w", err)
		}
	}
	return d.getUserOnConn(c, dn)
}

func (d *Driver) SetPassword(ctx context.Context, dn, password string, _ bool) error {
	c, err := d.cm.DialServiceTLS(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return setOpenLDAPPasswordOnConn(c, dn, password)
}

func setOpenLDAPPasswordOnConn(c *directory.Conn, dn, password string) error {
	if err := directory.RequireTLS(c); err != nil {
		return err
	}
	// Prefer RFC 3062 Password Modify Extended Operation so OpenLDAP hashes server-side.
	if _, err := c.PasswordModify(ldap.NewPasswordModifyRequest(dn, "", password)); err == nil {
		return nil
	}
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("userPassword", []string{password})
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultConstraintViolation) {
			return fmt.Errorf("%w: %w", directory.ErrPasswordPolicy, err)
		}
		return fmt.Errorf("set OpenLDAP password: %w", err)
	}
	return nil
}

func (d *Driver) SetUserFlags(ctx context.Context, dn string, flags directory.UACUpdate) error {
	if flags.Enabled == nil {
		return nil
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	u, err := d.getUserOnConn(c, dn)
	if err != nil {
		return err
	}
	if !*flags.Enabled && u.Protected {
		return directory.ErrProtectedObject
	}
	return d.setLockedStateOnConn(c, dn, !*flags.Enabled)
}

func (d *Driver) setLockedStateOnConn(c *directory.Conn, dn string, locked bool) error {
	mod := ldap.NewModifyRequest(dn, nil)
	if locked {
		mod.Replace("pwdAccountLockedTime", []string{ppolicyAdminLockTime})
	} else {
		mod.Delete("pwdAccountLockedTime", nil)
	}
	if err := c.Modify(mod); err == nil {
		return nil
	} else if !locked && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) {
		// Fall through to clear shadowExpire if present.
	} else {
		// Fallback to shadowExpire when ppolicy schema is not enabled on OpenLDAP.
		smod := ldap.NewModifyRequest(dn, nil)
		if locked {
			smod.Replace("shadowExpire", []string{"1"})
		} else {
			smod.Replace("shadowExpire", []string{})
		}
		if serr := c.Modify(smod); serr != nil && (locked || !ldap.IsErrorWithCode(serr, ldap.LDAPResultNoSuchAttribute)) {
			return fmt.Errorf("toggle OpenLDAP account state: %w", err)
		}
	}
	return nil
}

func (d *Driver) UnlockUser(ctx context.Context, dn string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return d.setLockedStateOnConn(c, dn, false)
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
	if err := d.setLockedStateOnConn(c, dn, true); err != nil {
		return err
	}
	if archiveOU != "" && !strings.EqualFold(directory.ParentDN(dn), archiveOU) {
		if _, err := d.moveObjectOnConn(c, dn, archiveOU); err != nil {
			return fmt.Errorf("disabled user but failed moving to archive OU: %w", err)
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
	// Remove user from all groups first (in case refint overlay is not enabled on OpenLDAP).
	for _, g := range u.Groups {
		_ = d.removeGroupMemberOnConn(c, g.DN, dn)
	}
	if err := c.Del(ldap.NewDelRequest(dn, nil)); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.ErrNotFound
		}
		return fmt.Errorf("delete OpenLDAP user: %w", err)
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
	if err := c.ModifyDN(ldap.NewModifyDNRequest(dn, rdn, true, targetOUDN)); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return "", directory.ErrNotFound
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return "", directory.FormatAlreadyExistsError(newDN, err)
		}
		return "", fmt.Errorf("move object: %w", err)
	}
	return newDN, nil
}

func (d *Driver) GetUserAvatar(ctx context.Context, dn string) ([]byte, string, error) {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, "", err
	}
	defer c.Close()

	req := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=inetOrgPerson)", []string{"jpegPhoto"}, nil)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, "", directory.ErrNotFound
		}
		return nil, "", fmt.Errorf("get OpenLDAP user avatar: %w", err)
	}
	if len(res.Entries) == 0 {
		return nil, "", directory.ErrNotFound
	}
	raw := res.Entries[0].GetRawAttributeValue("jpegPhoto")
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
	if d.guard.IsProtected(u.DN, u.Username, "") {
		return directory.ErrProtectedObject
	}

	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("jpegPhoto", []string{string(data)})
	if err := c.Modify(mod); err != nil {
		return fmt.Errorf("set OpenLDAP user avatar: %w", err)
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
	if d.guard.IsProtected(u.DN, u.Username, "") {
		return directory.ErrProtectedObject
	}

	mod := ldap.NewModifyRequest(dn, nil)
	mod.Delete("jpegPhoto", nil)
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) {
			return nil
		}
		return fmt.Errorf("delete OpenLDAP user avatar: %w", err)
	}
	return nil
}

func (d *Driver) SetUserPrimaryGroup(context.Context, string, string) error {
	return fmt.Errorf("%w: primaryGroupID is only supported on Active Directory", directory.ErrUnsupported)
}

func (d *Driver) ListEffectiveGroupMembers(context.Context, string, int, int) (*directory.PageResult[directory.MemberRef], error) {
	return nil, fmt.Errorf("%w: effective transitive group members are only supported on Active Directory", directory.ErrUnsupported)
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

	ocFilter := "(|(objectClass=groupOfNames)(objectClass=posixGroup))"
	switch q.Kind {
	case GroupKindGroupOfNames:
		ocFilter = "(objectClass=groupOfNames)"
	case GroupKindPosixGroup:
		ocFilter = "(objectClass=posixGroup)"
	}

	filter := "(&" + ocFilter
	if s := strings.TrimSpace(q.Search); s != "" {
		esc := ldap.EscapeFilter(s)
		filter += fmt.Sprintf("(|(cn=*%s*)(description=*%s*))", esc, esc)
	}
	filter += ")"

	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter,
		[]string{"dn", "cn", "description", "objectClass", "member", "memberUid", "gidNumber"}, nil)
	entries, err := d.cm.SearchPaged(c, req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return directory.Paginate([]directory.Group{}, q.Page, q.PageSize), nil
		}
		return nil, fmt.Errorf("list OpenLDAP groups: %w", err)
	}

	groups := make([]directory.Group, 0, len(entries))
	for _, e := range entries {
		g := d.entryToGroup(e)
		if !directory.MatchesObjectScope(q.Scope, g.System) {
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
	req := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false,
		"(|(objectClass=groupOfNames)(objectClass=posixGroup))",
		[]string{"dn", "cn", "description", "objectClass", "member", "memberUid", "gidNumber"}, nil)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, directory.ErrNotFound
		}
		return nil, fmt.Errorf("get OpenLDAP group: %w", err)
	}
	if len(res.Entries) == 0 {
		return nil, directory.ErrNotFound
	}
	e := res.Entries[0]
	g := d.entryToGroup(e)
	if !enrichMembers {
		return &g, nil
	}

	if g.Kind == GroupKindPosixGroup {
		uids := e.GetAttributeValues("memberUid")
		g.Members = make([]directory.MemberRef, 0, len(uids))
		for _, uid := range uids {
			ref := directory.MemberRef{Username: uid, DisplayName: uid, ObjectType: directory.MemberTypeUser}
			sreq := ldap.NewSearchRequest(d.cfg.LDAP.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 5, false,
				fmt.Sprintf("(&(objectClass=inetOrgPerson)(uid=%s))", ldap.EscapeFilter(uid)),
				[]string{"dn", "displayName", "cn", "mail"}, nil)
			if sres, err := c.Search(sreq); err == nil && len(sres.Entries) == 1 {
				me := sres.Entries[0]
				ref.DN = me.DN
				ref.ID = directory.EncodeDN(me.DN)
				if disp := me.GetAttributeValue("displayName"); disp != "" {
					ref.DisplayName = disp
				} else if cn := me.GetAttributeValue("cn"); cn != "" {
					ref.DisplayName = cn
				}
				ref.Email = me.GetAttributeValue("mail")
			}
			g.Members = append(g.Members, ref)
		}
	} else {
		memberList := e.GetAttributeValues("member")
		g.Members = make([]directory.MemberRef, 0, len(memberList))
		for _, mdn := range memberList {
			if strings.EqualFold(mdn, d.cfg.LDAP.BindDN) {
				continue
			}
			ref := directory.MemberRef{
				DN:          mdn,
				ID:          directory.EncodeDN(mdn),
				Username:    directory.UnescapeFirstRDNValue(mdn),
				DisplayName: directory.UnescapeFirstRDNValue(mdn),
				ObjectType:  directory.MemberTypeUser,
			}
			mreq := ldap.NewSearchRequest(mdn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false, "(objectClass=*)", []string{"objectClass", "uid", "displayName", "cn", "mail"}, nil)
			if mres, err := c.Search(mreq); err == nil && len(mres.Entries) == 1 {
				me := mres.Entries[0]
				classes := me.GetAttributeValues("objectClass")
				switch {
				case hasObjectClass(classes, GroupKindGroupOfNames) || hasObjectClass(classes, "groupOfUniqueNames") || hasObjectClass(classes, GroupKindPosixGroup):
					ref.ObjectType = directory.MemberTypeGroup
				case hasObjectClass(classes, "inetOrgPerson") || hasObjectClass(classes, "person") || hasObjectClass(classes, "posixAccount"):
					ref.ObjectType = directory.MemberTypeUser
				case len(classes) > 0:
					ref.ObjectType = directory.MemberTypeOther
				}
				if u := me.GetAttributeValue("uid"); u != "" {
					ref.Username = u
				}
				if disp := me.GetAttributeValue("displayName"); disp != "" {
					ref.DisplayName = disp
				} else if cn := me.GetAttributeValue("cn"); cn != "" {
					ref.DisplayName = cn
				}
				ref.Email = me.GetAttributeValue("mail")
			}
			g.Members = append(g.Members, ref)
		}
	}
	g.MemberCount = len(g.Members)
	return &g, nil
}

func (d *Driver) CreateGroup(ctx context.Context, in directory.CreateGroupInput) (*directory.Group, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New("group name is required")
	}
	if strings.TrimSpace(in.GroupCategory) != "" || strings.TrimSpace(in.GroupScope) != "" || strings.TrimSpace(in.Mail) != "" {
		return nil, fmt.Errorf("%w: AD group category, scope, and mail are not supported by OpenLDAP", directory.ErrUnsupported)
	}
	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		kind = d.cfg.LDAP.OpenLDAPGroupClass
	}
	if kind != GroupKindGroupOfNames && kind != GroupKindPosixGroup {
		return nil, fmt.Errorf("unsupported OpenLDAP group kind %q", kind)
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

	dn := fmt.Sprintf("cn=%s,%s", ldap.EscapeDN(name), targetOU)
	addReq := ldap.NewAddRequest(dn, nil)
	addReq.Attribute("cn", []string{name})
	if desc := strings.TrimSpace(in.Description); desc != "" {
		addReq.Attribute("description", []string{desc})
	}

	if kind == GroupKindPosixGroup {
		gid := in.GIDNumber
		if gid == nil {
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
			gid = &next
		} else {
			ok, err := directory.CheckPOSIXIDUnique(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDGID), directory.POSIXIDGID, *gid, "")
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("%w: gidNumber %d", directory.ErrDuplicatePOSIXID, *gid)
			}
		}
		addReq.Attribute("objectClass", []string{"top", "posixGroup"})
		addReq.Attribute("gidNumber", []string{strconv.FormatInt(*gid, 10)})
	} else {
		addReq.Attribute("objectClass", []string{"top", "groupOfNames"})
		// RFC 4519 requires at least one member on groupOfNames; use service bindDN as structural placeholder.
		addReq.Attribute("member", []string{d.cfg.LDAP.BindDN})
	}

	if err := c.Add(addReq); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return nil, directory.FormatAlreadyExistsError(dn, err)
		}
		return nil, fmt.Errorf("create OpenLDAP group: %w", err)
	}
	return d.getGroupOnConn(c, dn, true)
}

func (d *Driver) UpdateGroup(ctx context.Context, dn string, in directory.UpdateGroupInput) (*directory.Group, error) {
	if in.GroupCategory != nil || in.GroupScope != nil || (in.Mail != nil && strings.TrimSpace(*in.Mail) != "") {
		return nil, fmt.Errorf("%w: AD group category, scope, and mail are not supported by OpenLDAP", directory.ErrUnsupported)
	}
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()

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
	if in.GIDNumber != nil {
		ok, err := directory.CheckPOSIXIDUnique(d.cm, c, d.cfg.LDAP.BaseDN, posixObjectFilter(directory.POSIXIDGID), directory.POSIXIDGID, *in.GIDNumber, dn)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: gidNumber %d", directory.ErrDuplicatePOSIXID, *in.GIDNumber)
		}
		mod.Replace("gidNumber", []string{strconv.FormatInt(*in.GIDNumber, 10)})
		changes++
	}
	if changes > 0 {
		if err := c.Modify(mod); err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				return nil, directory.ErrNotFound
			}
			return nil, fmt.Errorf("update OpenLDAP group: %w", err)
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
		return fmt.Errorf("delete OpenLDAP group: %w", err)
	}
	return nil
}

func (d *Driver) AddGroupMember(ctx context.Context, groupDN, userDN string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return d.addGroupMemberOnConn(c, groupDN, userDN)
}

func (d *Driver) addGroupMemberOnConn(c *directory.Conn, groupDN, userDN string) error {
	g, err := d.getGroupOnConn(c, groupDN, false)
	if err != nil {
		return err
	}

	mod := ldap.NewModifyRequest(groupDN, nil)
	if g.Kind == GroupKindPosixGroup {
		u, err := d.getUserOnConn(c, userDN)
		if err != nil {
			return err
		}
		mod.Add("memberUid", []string{u.Username})
	} else {
		mod.Add("member", []string{userDN})
	}
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) {
			return nil
		}
		return fmt.Errorf("add member to OpenLDAP group: %w", err)
	}
	return nil
}

func (d *Driver) RemoveGroupMember(ctx context.Context, groupDN, userDN string) error {
	c, err := d.cm.DialService(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return d.removeGroupMemberOnConn(c, groupDN, userDN)
}

func (d *Driver) removeGroupMemberOnConn(c *directory.Conn, groupDN, userDN string) error {
	g, err := d.getGroupOnConn(c, groupDN, false)
	if err != nil {
		return err
	}

	mod := ldap.NewModifyRequest(groupDN, nil)
	if g.Kind == GroupKindPosixGroup {
		uid := directory.FirstRDNValue(userDN)
		if u, err := d.getUserOnConn(c, userDN); err == nil {
			uid = u.Username
		}
		mod.Delete("memberUid", []string{uid})
	} else {
		mod.Delete("member", []string{userDN})
	}
	if err := c.Modify(mod); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) {
			return nil
		}
		return fmt.Errorf("remove member from OpenLDAP group: %w", err)
	}
	return nil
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

	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=organizationalUnit)", []string{"dn", "ou", "description"}, nil)
	entries, err := d.cm.SearchPaged(c, req)
	if err != nil {
		return nil, fmt.Errorf("list OpenLDAP OUs: %w", err)
	}

	nodes := make([]directory.OUNode, 0, len(entries)+1)
	nodes = append(nodes, directory.OUNode{
		DN:          baseDN,
		ID:          directory.EncodeDN(baseDN),
		Name:        baseDN,
		IsContainer: true,
		Protected:   true,
	})
	for _, e := range entries {
		if strings.EqualFold(e.DN, baseDN) {
			continue
		}
		name := e.GetAttributeValue("ou")
		nodes = append(nodes, directory.OUNode{
			DN:          e.DN,
			ID:          directory.EncodeDN(e.DN),
			Name:        name,
			ParentDN:    directory.ParentDN(e.DN),
			Description: e.GetAttributeValue("description"),
			Protected:   d.guard.IsProtected(e.DN, name, ""),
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

	dn := fmt.Sprintf("ou=%s,%s", ldap.EscapeDN(name), parentDN)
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
		return nil, fmt.Errorf("create OpenLDAP OU: %w", err)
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

	newRDN := "ou=" + ldap.EscapeDN(newName)
	newDN := newRDN + "," + directory.ParentDN(dn)
	if err := c.ModifyDN(ldap.NewModifyDNRequest(dn, newRDN, true, "")); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return "", directory.ErrNotFound
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return "", directory.FormatAlreadyExistsError(newDN, err)
		}
		return "", fmt.Errorf("rename OpenLDAP OU: %w", err)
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
		return fmt.Errorf("delete OpenLDAP OU: %w", err)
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

func (d *Driver) entryToUser(e *ldap.Entry, groups []directory.GroupRef) directory.User {
	uid := e.GetAttributeValue("uid")
	displayName := e.GetAttributeValue("displayName")
	if displayName == "" {
		displayName = e.GetAttributeValue("cn")
	}
	lockTime := e.GetAttributeValue("pwdAccountLockedTime")
	shadowExp := e.GetAttributeValue("shadowExpire")
	disabled := lockTime == ppolicyAdminLockTime || shadowExp == "1"
	locked := lockTime != "" && lockTime != ppolicyAdminLockTime

	rawAvatar := e.GetRawAttributeValue("jpegPhoto")
	u := directory.User{
		DN:              e.DN,
		ID:              directory.EncodeDN(e.DN),
		Username:        uid,
		CN:              e.GetAttributeValue("cn"),
		DisplayName:     displayName,
		GivenName:       e.GetAttributeValue("givenName"),
		MiddleName:      e.GetAttributeValue(directory.MiddleNameAttribute),
		Surname:         e.GetAttributeValue("sn"),
		Email:           e.GetAttributeValue("mail"),
		OtherMailbox:    e.GetAttributeValue(directory.OtherMailboxAttribute),
		TelephoneNumber: e.GetAttributeValue("telephoneNumber"),
		Mobile:          e.GetAttributeValue("mobile"),
		Title:           e.GetAttributeValue("title"),
		Department:      e.GetAttributeValue("departmentNumber"),
		Office:          e.GetAttributeValue("physicalDeliveryOfficeName"),
		RoomNumber:      e.GetAttributeValue("roomNumber"),
		Company:         e.GetAttributeValue("o"),
		Locality:        e.GetAttributeValue("l"),
		Telegram:        e.GetAttributeValue(directory.TelegramAttribute),
		Description:     e.GetAttributeValue("description"),
		OU:              directory.ParentDN(e.DN),
		Enabled:         !disabled,
		Locked:          locked,
		Protected:       d.guard.IsProtected(e.DN, uid, ""),
		System:          strings.EqualFold(e.DN, d.cfg.LDAP.BindDN),
		HasAvatar:       len(rawAvatar) > 0,
		AvatarETag:      directory.AvatarETag(rawAvatar),
		Groups:          groups,
	}

	if d.cfg.POSIX.Mode == config.POSIXModeRFC2307 {
		pu := &directory.POSIXUser{
			HomeDirectory: e.GetAttributeValue("homeDirectory"),
			LoginShell:    e.GetAttributeValue("loginShell"),
			Gecos:         e.GetAttributeValue("gecos"),
		}
		if v, err := strconv.ParseInt(e.GetAttributeValue("uidNumber"), 10, 64); err == nil {
			pu.UIDNumber = &v
		}
		if v, err := strconv.ParseInt(e.GetAttributeValue("gidNumber"), 10, 64); err == nil {
			pu.GIDNumber = &v
		}
		if pu.UIDNumber != nil || pu.GIDNumber != nil || pu.HomeDirectory != "" || pu.LoginShell != "" {
			u.POSIX = pu
		}
	}
	return u
}

func (d *Driver) entryToGroup(e *ldap.Entry) directory.Group {
	name := e.GetAttributeValue("cn")
	kind := GroupKindGroupOfNames
	for _, oc := range e.GetAttributeValues("objectClass") {
		if strings.EqualFold(oc, GroupKindPosixGroup) {
			kind = GroupKindPosixGroup
			break
		}
	}
	memberCount := 0
	if kind == GroupKindPosixGroup {
		memberCount = len(e.GetAttributeValues("memberUid"))
	} else {
		for _, m := range e.GetAttributeValues("member") {
			if !strings.EqualFold(m, d.cfg.LDAP.BindDN) {
				memberCount++
			}
		}
	}
	g := directory.Group{
		DN:          e.DN,
		ID:          directory.EncodeDN(e.DN),
		Name:        name,
		Kind:        kind,
		Description: e.GetAttributeValue("description"),
		OU:          directory.ParentDN(e.DN),
		Protected:   d.guard.IsProtected(e.DN, name, ""),
		System:      strings.EqualFold(e.DN, d.cfg.LDAP.BindDN),
		MemberCount: memberCount,
	}
	if v, err := strconv.ParseInt(e.GetAttributeValue("gidNumber"), 10, 64); err == nil {
		g.GIDNumber = &v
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
			return strings.ToLower(node.Children[i].Name) < strings.ToLower(node.Children[j].Name)
		})
		return node
	}
	if _, ok := byDN[rootKey]; ok {
		return []directory.OUNode{assemble(rootKey)}
	}
	return flat
}
