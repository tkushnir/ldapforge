//go:build integration

package sambaad_test

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
	_ "github.com/tkushnir/ldapforge/internal/directory/sambaad"
)

func loadSambaDriver(t *testing.T, url string, allowInsecure bool, defaultCN string) directory.DirectoryDriver {
	t.Helper()
	caPath := os.Getenv("SAMBA_AD_CA_CERT")
	if caPath == "" {
		caPath = os.Getenv("INTEGRATION_CA_CERT")
	}
	if caPath == "" {
		caPath = filepath.Join("..", "..", "..", "deploy", "dev", "certs", "generated", "ca.crt")
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read dev CA %q: %v (run make dev-up first)", caPath, err)
	}
	cfg := &config.Config{
		LDAP: config.LDAPConfig{
			Driver:        config.DriverSambaAD,
			URLs:          []string{url},
			AllowInsecure: allowInsecure,
			LoadedCAPEM:   caPEM,
			BaseDN:        "DC=lab,DC=local",
			BindDN:        "CN=svc-ldapforge,CN=Users,DC=lab,DC=local",
			BindPassword:  "SvcPass123!",
			UserBaseDN:    "OU=Employees,DC=lab,DC=local",
			GroupBaseDN:   "OU=Groups,DC=lab,DC=local",
			DefaultCN:     defaultCN,
			UPNDomain:     "lab.local",
			Timeout:       10 * time.Second,
			PageSize:      500,
		},
		POSIX: config.POSIXConfig{
			Mode:            config.POSIXModeRFC2307,
			AutoAllocate:    true,
			UIDMin:          10000,
			UIDMax:          60000,
			GIDMin:          10000,
			GIDMax:          60000,
			DefaultGID:      10000,
			DefaultShell:    "/bin/bash",
			HomeDirTemplate: "/home/{{.Username}}",
			NISDomain:       "lab",
		},
		Guardrails: config.GuardrailsConfig{
			ArchiveOU: "OU=Disabled,DC=lab,DC=local",
		},
	}
	drv, err := directory.NewDriver(cfg)
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	return drv
}

func TestSambaADLiveIntegration(t *testing.T) {
	ctx := context.Background()
	url := os.Getenv("SAMBA_AD_LDAPS_URL")
	if url == "" {
		url = "ldaps://localhost:1636"
	}
	drv := loadSambaDriver(t, url, false, config.DefaultCNDisplayName)

	// 1. Ping over strict LDAPS with custom CA
	if err := drv.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	// 2. Direct LDAP authentication (valid & invalid)
	ident, err := drv.AuthenticateUser(ctx, "adminuser", "AdminPass123!")
	if err != nil {
		t.Fatalf("AuthenticateUser(adminuser) failed: %v", err)
	}
	if ident.Username != "adminuser" || len(ident.Groups) == 0 {
		t.Fatalf("unexpected identity: %+v", ident)
	}
	if _, err := drv.AuthenticateUser(ctx, "adminuser", "WrongPass999!"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// 3. Enforce TLS refusal on plain LDAP password reset
	plainURL := os.Getenv("SAMBA_AD_PLAIN_URL")
	if plainURL == "" {
		plainURL = "ldap://localhost:1389"
	}
	plainDrv := loadSambaDriver(t, plainURL, true, config.DefaultCNDisplayName)
	if err := plainDrv.SetPassword(ctx, "CN=alice,OU=Employees,DC=lab,DC=local", "AnotherStrongPass99!", false); !errors.Is(err, directory.ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired over plain ldap://, got %v", err)
	}

	// 4. OU Tree CRUD
	ouNode, err := drv.CreateOU(ctx, "OU=Employees,DC=lab,DC=local", "IntTestOU", "Temporary test OU")
	if err != nil {
		t.Fatalf("CreateOU failed: %v", err)
	}
	renamedDN, err := drv.RenameOU(ctx, ouNode.DN, "IntTestOU2")
	if err != nil {
		t.Fatalf("RenameOU failed: %v", err)
	}
	defer func() { _ = drv.DeleteOU(ctx, renamedDN) }()

	// 5. User CRUD + unicodePwd + RFC2307 auto UID + duplicate UID rejection
	if drv.Capabilities().SupportsTelegram || !drv.Capabilities().SupportsMiddleName || !drv.Capabilities().SupportsOtherMailbox {
		t.Fatalf("unexpected stock Samba AD capabilities: %+v", drv.Capabilities())
	}
	created, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:           "inttestuser",
		CN:                 "Integration Test CN",
		DisplayName:        "Integration Test User",
		GivenName:          "Int",
		MiddleName:         "Mid",
		Surname:            "Tester",
		Email:              "inttest@lab.local",
		OtherMailbox:       "inttest.alt@example.com",
		Mobile:             "+1-555-0199",
		Company:            "Lab Org",
		Locality:           "Testville",
		TargetOU:           renamedDN,
		Password:           "Str0ng!IntTestPass",
		MustChangePassword: false,
		AutoAllocatePOSIX:  true,
		POSIX:              &directory.POSIXUser{Gecos: "Int Mid Tester"},
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	defer func() { _ = drv.DeleteUser(ctx, created.DN) }()

	if created.CN != "Integration Test CN" || created.MiddleName != "Mid" || created.OtherMailbox != "inttest.alt@example.com" || created.Mobile != "+1-555-0199" || created.Company != "Lab Org" || created.Locality != "Testville" || created.POSIX == nil || created.POSIX.Gecos != "Int Mid Tester" {
		t.Fatalf("expected cn/middleName/otherMailbox/mobile/company/l/gecos persisted on AD user, got %+v", created)
	}
	foundByOtherMailbox, err := drv.ListUsers(ctx, directory.UserQuery{BaseOU: renamedDN, Search: "inttest.alt", All: true})
	if err != nil || foundByOtherMailbox.Total != 1 || foundByOtherMailbox.Items[0].OtherMailbox != "inttest.alt@example.com" {
		t.Fatalf("ListUsers search by otherMailbox failed: res=%+v err=%v", foundByOtherMailbox, err)
	}
	updCN := "Integration Test Renamed"
	updMid := "Middle2"
	updOtherMailbox := "inttest.personal@example.org"
	updMobile := "+1-555-0299"
	updCompany := "Lab Corp"
	updLocality := "New City"
	upd, err := drv.UpdateUser(ctx, created.DN, directory.UpdateUserInput{
		CN:           &updCN,
		MiddleName:   &updMid,
		OtherMailbox: &updOtherMailbox,
		Mobile:       &updMobile,
		Company:      &updCompany,
		Locality:     &updLocality,
		POSIX:        &directory.POSIXUser{ClearGecos: true},
	})
	if err != nil || upd.CN != updCN || upd.DN == created.DN || upd.MiddleName != updMid || upd.OtherMailbox != updOtherMailbox || upd.Mobile != updMobile || upd.Company != updCompany || upd.Locality != updLocality || upd.POSIX == nil || upd.POSIX.Gecos != "" {
		t.Fatalf("UpdateUser cn/middleName/otherMailbox/mobile/company/l/clear_gecos failed: u=%+v err=%v", upd, err)
	}
	created.DN = upd.DN
	emptyOtherMailbox := ""
	clearedOM, err := drv.UpdateUser(ctx, created.DN, directory.UpdateUserInput{OtherMailbox: &emptyOtherMailbox})
	if err != nil || clearedOM.OtherMailbox != "" {
		t.Fatalf("expected otherMailbox cleared on AD user, got %+v (err=%v)", clearedOM, err)
	}
	unsupportedTg := "@no_schema"
	if _, err := drv.UpdateUser(ctx, created.DN, directory.UpdateUserInput{Telegram: &unsupportedTg}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported writing telegram on stock Samba AD schema, got %v", err)
	}
	if _, err := drv.UpdateUser(ctx, "CN=Administrator,CN=Users,DC=lab,DC=local", directory.UpdateUserInput{CN: &updCN}); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject renaming Administrator CN, got %v", err)
	}

	if !created.Enabled || created.POSIX == nil || created.POSIX.UIDNumber == nil {
		t.Fatalf("expected enabled user with auto-allocated POSIX UID, got %+v", created)
	}
	if created.POSIX.NISDomain != "lab" {
		t.Fatalf("expected msSFU30NisDomain=lab on created user, got %q", created.POSIX.NISDomain)
	}

	// Verify the created user can actually authenticate with the unicodePwd we just set!
	if _, err := drv.AuthenticateUser(ctx, "inttestuser", "Str0ng!IntTestPass"); err != nil {
		t.Fatalf("newly created AD user failed to bind with unicodePwd: %v", err)
	}

	// Verify ListOUTree includes our renamed OU and ListUsers filters find the created user.
	tree, err := drv.ListOUTree(ctx, "")
	if err != nil || len(tree) == 0 {
		t.Fatalf("ListOUTree failed: tree=%+v err=%v", tree, err)
	}
	foundOU := false
	var walkOU func(nodes []directory.OUNode)
	walkOU = func(nodes []directory.OUNode) {
		for _, n := range nodes {
			if strings.EqualFold(n.DN, renamedDN) {
				foundOU = true
				return
			}
			walkOU(n.Children)
		}
	}
	walkOU(tree)
	if !foundOU {
		t.Fatalf("expected renamed OU %q in ListOUTree", renamedDN)
	}

	listedUsers, err := drv.ListUsers(ctx, directory.UserQuery{
		BaseOU: renamedDN,
		Search: "inttest",
		Status: "enabled",
		POSIX:  "with",
		Scope:  directory.ObjectScopeOrganization,
		All:    true,
	})
	if err != nil || listedUsers.Total != 1 || listedUsers.Items[0].Username != "inttestuser" || listedUsers.Items[0].System {
		t.Fatalf("ListUsers filtered unexpected: %+v (err=%v)", listedUsers, err)
	}

	// Verify directory-wide organization vs system scope filtering on users and groups.
	orgUsers, err := drv.ListUsers(ctx, directory.UserQuery{Scope: directory.ObjectScopeOrganization, All: true})
	if err != nil {
		t.Fatalf("ListUsers(organization) failed: %v", err)
	}
	for _, u := range orgUsers.Items {
		if u.System || strings.EqualFold(u.Username, "Administrator") || strings.EqualFold(u.Username, "Guest") || strings.EqualFold(u.Username, "krbtgt") {
			t.Fatalf("expected built-in user excluded from organization scope, got %+v", u)
		}
	}
	sysUsers, err := drv.ListUsers(ctx, directory.UserQuery{Scope: directory.ObjectScopeSystem, All: true})
	if err != nil || sysUsers.Total == 0 {
		t.Fatalf("expected built-in AD users in system scope, got total=%d err=%v", sysUsers.Total, err)
	}

	orgGroups, err := drv.ListGroups(ctx, directory.GroupQuery{Scope: directory.ObjectScopeOrganization, All: true})
	if err != nil || orgGroups.Total == 0 {
		t.Fatalf("ListGroups(organization) failed: total=%d err=%v", orgGroups.Total, err)
	}
	for _, g := range orgGroups.Items {
		if g.System || strings.EqualFold(g.Name, "Domain Users") || strings.EqualFold(g.Name, "Domain Admins") || strings.EqualFold(g.Name, "DnsAdmins") {
			t.Fatalf("expected built-in group excluded from organization scope, got %+v", g)
		}
	}
	sysGroups, err := drv.ListGroups(ctx, directory.GroupQuery{Scope: directory.ObjectScopeSystem, All: true})
	if err != nil || sysGroups.Total < 10 {
		t.Fatalf("expected many built-in AD groups in system scope, got total=%d err=%v", sysGroups.Total, err)
	}

	// Verify SetPassword over LDAPS rotates unicodePwd (note: Samba AD's default
	// "old password allowed period = 60" keeps the immediately prior password valid
	// for 60 minutes on simple binds, so verify the new password fails before rotation
	// and succeeds immediately after).
	if _, err := drv.AuthenticateUser(ctx, "inttestuser", "Rotated!IntTestPass99"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("expected new password rejected before SetPassword, got %v", err)
	}
	if err := drv.SetPassword(ctx, created.DN, "Rotated!IntTestPass99", false); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	if _, err := drv.AuthenticateUser(ctx, "inttestuser", "Rotated!IntTestPass99"); err != nil {
		t.Fatalf("expected new password accepted after SetPassword, got %v", err)
	}
	if _, err := drv.AuthenticateUser(ctx, "inttestuser", "DefinitelyWrongPass99!"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("expected wrong password rejected after SetPassword, got %v", err)
	}

	// Verify MoveObject moves user between OUs and rejects protected objects.
	if _, err := drv.MoveObject(ctx, "CN=Administrator,CN=Users,DC=lab,DC=local", renamedDN); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject moving Administrator, got %v", err)
	}
	movedDN, err := drv.MoveObject(ctx, created.DN, "OU=Employees,DC=lab,DC=local")
	if err != nil {
		t.Fatalf("MoveObject to OU=Employees failed: %v", err)
	}
	if uMoved, err := drv.GetUser(ctx, movedDN); err != nil || uMoved.Username != "inttestuser" {
		t.Fatalf("GetUser after MoveObject failed: u=%+v err=%v", uMoved, err)
	}
	backDN, err := drv.MoveObject(ctx, movedDN, renamedDN)
	if err != nil {
		t.Fatalf("MoveObject back to renamedDN failed: %v", err)
	}
	created.DN = backDN

	// Verify duplicate POSIX uidNumber is rejected
	dupUID := *created.POSIX.UIDNumber
	_, err = drv.CreateUser(ctx, directory.CreateUserInput{
		Username: "dupuiduser",
		TargetOU: renamedDN,
		Password: "Str0ng!IntTestPass",
		POSIX:    &directory.POSIXUser{UIDNumber: &dupUID},
	})
	if !errors.Is(err, directory.ErrDuplicatePOSIXID) {
		t.Fatalf("expected ErrDuplicatePOSIXID, got %v", err)
	}

	// Verify per-user UPG mode assigns gidNumber == uidNumber without creating an AD group.
	upgTrue := true
	upgUser, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "inttestupg",
		DisplayName:       "Integration UPG User",
		TargetOU:          renamedDN,
		Password:          "Str0ng!IntTestPass",
		AutoAllocatePOSIX: true,
		UserPrivateGroup:  &upgTrue,
	})
	if err != nil {
		t.Fatalf("CreateUser(UPG) failed: %v", err)
	}
	if upgUser.POSIX == nil || upgUser.POSIX.UIDNumber == nil || upgUser.POSIX.GIDNumber == nil ||
		*upgUser.POSIX.UIDNumber != *upgUser.POSIX.GIDNumber {
		_ = drv.DeleteUser(ctx, upgUser.DN)
		t.Fatalf("expected UPG user gidNumber == uidNumber, got %+v", upgUser.POSIX)
	}
	if err := drv.DeleteUser(ctx, upgUser.DN); err != nil {
		t.Fatalf("DeleteUser(UPG) failed: %v", err)
	}

	// Verify non-empty OU deletion fails with ErrNotEmpty
	if err := drv.DeleteOU(ctx, renamedDN); !errors.Is(err, directory.ErrNotEmpty) {
		t.Fatalf("expected ErrNotEmpty deleting non-empty OU, got %v", err)
	}

	// Verify thumbnailPhoto avatar set, GetUser/ListUsers presence, GetUserAvatar, idempotent delete, and guardrail.
	avatarImg := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for y := range 64 {
		for x := range 64 {
			if x < 16 && y < 16 {
				avatarImg.SetNRGBA(x, y, color.NRGBA{A: 0})
			} else {
				avatarImg.SetNRGBA(x, y, color.NRGBA{R: 16, G: 185, B: 129, A: 255})
			}
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, avatarImg); err != nil {
		t.Fatalf("encode live test png: %v", err)
	}
	processed, err := directory.ProcessAvatar(pngBuf.Bytes(), 290, 102400)
	if err != nil {
		t.Fatalf("ProcessAvatar failed: %v", err)
	}
	if err := drv.SetUserAvatar(ctx, "CN=Administrator,CN=Users,DC=lab,DC=local", processed.Data); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject setting Administrator avatar, got %v", err)
	}
	if err := drv.SetUserAvatar(ctx, created.DN, processed.Data); err != nil {
		t.Fatalf("SetUserAvatar failed: %v", err)
	}
	uWithAv, err := drv.GetUser(ctx, created.DN)
	if err != nil || !uWithAv.HasAvatar || uWithAv.AvatarETag != processed.ETag {
		t.Fatalf("expected HasAvatar=true and matching ETag after SetUserAvatar, got %+v (err=%v)", uWithAv, err)
	}
	listWithAv, err := drv.ListUsers(ctx, directory.UserQuery{BaseOU: renamedDN, Search: "inttest", All: true})
	if err != nil || listWithAv.Total != 1 || !listWithAv.Items[0].HasAvatar {
		t.Fatalf("expected ListUsers to flag HasAvatar=true via presence query, got %+v (err=%v)", listWithAv, err)
	}
	gotAv, gotCT, err := drv.GetUserAvatar(ctx, created.DN)
	if err != nil || gotCT != "image/png" || !bytes.Equal(gotAv, processed.Data) {
		t.Fatalf("GetUserAvatar mismatch: ct=%q len=%d wantLen=%d err=%v", gotCT, len(gotAv), len(processed.Data), err)
	}
	if err := drv.DeleteUserAvatar(ctx, created.DN); err != nil {
		t.Fatalf("DeleteUserAvatar failed: %v", err)
	}
	if err := drv.DeleteUserAvatar(ctx, created.DN); err != nil {
		t.Fatalf("second DeleteUserAvatar must be idempotent, got %v", err)
	}
	if _, _, err := drv.GetUserAvatar(ctx, created.DN); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteUserAvatar, got %v", err)
	}

	// 6. UAC flags, Password Reset, Unlock, Group membership, Archive Disable
	pwNever := true
	exp := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	if err := drv.SetUserFlags(ctx, created.DN, directory.UACUpdate{
		PasswordNeverExp: &pwNever,
		AccountExpires:   &exp,
	}); err != nil {
		t.Fatalf("SetUserFlags failed: %v", err)
	}
	updated, err := drv.GetUser(ctx, created.DN)
	if err != nil || !updated.PasswordNeverExp || updated.AccountExpires == nil {
		t.Fatalf("expected UAC flags persisted, got %+v (err=%v)", updated, err)
	}

	if err := drv.UnlockUser(ctx, created.DN); err != nil {
		t.Fatalf("UnlockUser failed: %v", err)
	}

	// Group CRUD + membership + msSFU30NisDomain + RFC2307 gidNumber scoping + sAMAccountName conflict diagnostics
	// 1) User with gidNumber=25555 must NOT falsely collide with group gidNumber=25555.
	userOnlyGID := int64(25555)
	if _, err := drv.UpdateUser(ctx, created.DN, directory.UpdateUserInput{
		POSIX: &directory.POSIXUser{GIDNumber: &userOnlyGID},
	}); err != nil {
		t.Fatalf("UpdateUser(gidNumber=%d) failed: %v", userOnlyGID, err)
	}
	unique, err := drv.CheckPOSIXIDUnique(ctx, directory.POSIXIDGID, userOnlyGID, "")
	if err != nil || !unique {
		t.Fatalf("expected gidNumber %d used only by a user to be available for groups (unique=%v, err=%v)", userOnlyGID, unique, err)
	}

	grp, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:        "IntTestGroup",
		Description: "Temporary group",
		TargetOU:    "OU=Groups,DC=lab,DC=local",
		GIDNumber:   &userOnlyGID,
	})
	if err != nil {
		t.Fatalf("CreateGroup with user-shared gidNumber=%d failed: %v", userOnlyGID, err)
	}
	defer func() { _ = drv.DeleteGroup(ctx, grp.DN) }()
	if grp.NISDomain != "lab" {
		t.Fatalf("expected msSFU30NisDomain=lab on created group, got %q", grp.NISDomain)
	}

	// Verify ListGroups search & UpdateGroup (description + gidNumber).
	listedGroups, err := drv.ListGroups(ctx, directory.GroupQuery{
		BaseOU: "OU=Groups,DC=lab,DC=local",
		Search: "IntTestGroup",
		All:    true,
	})
	if err != nil || listedGroups.Total != 1 || listedGroups.Items[0].Name != "IntTestGroup" {
		t.Fatalf("ListGroups filtered unexpected: %+v (err=%v)", listedGroups, err)
	}
	updatedDesc := "Updated integration group"
	if updatedGrp, err := drv.UpdateGroup(ctx, grp.DN, directory.UpdateGroupInput{Description: &updatedDesc}); err != nil || updatedGrp.Description != updatedDesc {
		t.Fatalf("UpdateGroup failed: g=%+v err=%v", updatedGrp, err)
	}

	// A second group with the same gidNumber MUST be rejected with ErrDuplicatePOSIXID.
	if _, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:      "IntTestGroupDupGID",
		TargetOU:  "OU=Groups,DC=lab,DC=local",
		GIDNumber: &userOnlyGID,
	}); !errors.Is(err, directory.ErrDuplicatePOSIXID) {
		t.Fatalf("expected ErrDuplicatePOSIXID for second group with gidNumber=%d, got %v", userOnlyGID, err)
	}

	// 2) Creating a group whose sAMAccountName collides with an existing user must explain the conflict.
	_, err = drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:     "inttestuser",
		TargetOU: "OU=Groups,DC=lab,DC=local",
	})
	if !errors.Is(err, directory.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists on sAMAccountName collision with user, got %v", err)
	}
	if !strings.Contains(err.Error(), "sAMAccountName") || !strings.Contains(err.Error(), "user") {
		t.Fatalf("expected sAMAccountName user conflict details, got %q", err.Error())
	}

	if err := drv.AddGroupMember(ctx, grp.DN, created.DN); err != nil {
		t.Fatalf("AddGroupMember failed: %v", err)
	}
	grpFetched, err := drv.GetGroup(ctx, grp.DN)
	if err != nil || grpFetched.MemberCount != 1 {
		t.Fatalf("expected 1 member in group, got %+v (err=%v)", grpFetched, err)
	}
	if err := drv.RemoveGroupMember(ctx, grp.DN, created.DN); err != nil {
		t.Fatalf("RemoveGroupMember failed: %v", err)
	}

	// Advanced AD group management: groupType (category/scope + conversions), mail, nested groups, effective members, primaryGroupID.
	distGrp, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:          "IntTestDistUniversal",
		Description:   "Universal distribution list",
		Mail:          "inttest-dist@lab.local",
		TargetOU:      "OU=Groups,DC=lab,DC=local",
		GroupCategory: directory.GroupCategoryDistribution,
		GroupScope:    directory.GroupScopeUniversal,
	})
	if err != nil {
		t.Fatalf("CreateGroup(Universal Distribution) failed: %v", err)
	}
	defer func() { _ = drv.DeleteGroup(ctx, distGrp.DN) }()
	if distGrp.GroupCategory != directory.GroupCategoryDistribution || distGrp.GroupScope != directory.GroupScopeUniversal || distGrp.Mail != "inttest-dist@lab.local" {
		t.Fatalf("expected Universal Distribution group with mail, got %+v", distGrp)
	}

	// Filter ListGroups by category and group_scope.
	distList, err := drv.ListGroups(ctx, directory.GroupQuery{
		BaseOU:        "OU=Groups,DC=lab,DC=local",
		GroupCategory: directory.GroupCategoryDistribution,
		GroupScope:    directory.GroupScopeUniversal,
		Search:        "inttest-dist",
		All:           true,
	})
	if err != nil || distList.Total != 1 || distList.Items[0].DN != distGrp.DN {
		t.Fatalf("ListGroups(distribution+universal+mail) unexpected: %+v (err=%v)", distList, err)
	}

	// Convert Universal Distribution -> Domain Local Security (two-step scope + category update on Samba AD).
	secCat := directory.GroupCategorySecurity
	dlScope := directory.GroupScopeDomainLocal
	parentDL, err := drv.UpdateGroup(ctx, distGrp.DN, directory.UpdateGroupInput{
		GroupCategory: &secCat,
		GroupScope:    &dlScope,
	})
	if err != nil || parentDL.GroupCategory != directory.GroupCategorySecurity || parentDL.GroupScope != directory.GroupScopeDomainLocal {
		t.Fatalf("UpdateGroup(Universal Dist -> Domain Local Sec) failed: g=%+v err=%v", parentDL, err)
	}

	// Direct Global -> Domain Local must be rejected with ErrConstraintViolation.
	if _, err := drv.UpdateGroup(ctx, grp.DN, directory.UpdateGroupInput{GroupScope: &dlScope}); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation converting Global -> Domain Local directly, got %v", err)
	}

	// Nested groups: Global Security (grp) inside Domain Local Security (parentDL) succeeds; reverse fails.
	if err := drv.AddGroupMember(ctx, grp.DN, parentDL.DN); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation nesting Domain Local inside Global, got %v", err)
	}
	if err := drv.AddGroupMember(ctx, grp.DN, created.DN); err != nil {
		t.Fatalf("AddGroupMember(user -> child Global group) failed: %v", err)
	}
	if err := drv.AddGroupMember(ctx, parentDL.DN, grp.DN); err != nil {
		t.Fatalf("AddGroupMember(Global -> Domain Local) failed: %v", err)
	}
	parentFull, err := drv.GetGroup(ctx, parentDL.DN)
	if err != nil || len(parentFull.Members) != 1 || parentFull.Members[0].ObjectType != directory.MemberTypeGroup || !strings.EqualFold(parentFull.Members[0].DN, grp.DN) {
		t.Fatalf("expected parentDL to list grp as nested group member, got %+v (err=%v)", parentFull, err)
	}
	childFull, err := drv.GetGroup(ctx, grp.DN)
	if err != nil || len(childFull.MemberOf) == 0 || !strings.EqualFold(childFull.MemberOf[0].DN, parentDL.DN) {
		t.Fatalf("expected child grp MemberOf to include parentDL, got %+v (err=%v)", childFull, err)
	}
	effMembers, err := drv.ListEffectiveGroupMembers(ctx, parentDL.DN, 1, 50)
	if err != nil || effMembers.Total != 1 || !strings.EqualFold(effMembers.Items[0].DN, created.DN) || !effMembers.Items[0].IsInherited {
		t.Fatalf("expected effective members of parentDL to include inherited user %s, got %+v (err=%v)", created.DN, effMembers, err)
	}

	// primaryGroupID: GetUser resolves Domain Users (513), Domain Local rejected, Global Security succeeds, then restore Domain Users.
	uWithPG, err := drv.GetUser(ctx, created.DN)
	if err != nil || uWithPG.PrimaryGroupID != 513 || uWithPG.PrimaryGroup == nil || !strings.EqualFold(uWithPG.PrimaryGroup.Name, "Domain Users") {
		t.Fatalf("expected Domain Users primary group on created user, got %+v (err=%v)", uWithPG, err)
	}
	origPrimaryDN := uWithPG.PrimaryGroup.DN
	if err := drv.SetUserPrimaryGroup(ctx, created.DN, parentDL.DN); !errors.Is(err, directory.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation setting Domain Local as primary group, got %v", err)
	}
	if err := drv.SetUserPrimaryGroup(ctx, created.DN, grp.DN); err != nil {
		t.Fatalf("SetUserPrimaryGroup(user -> Global Security grp) failed: %v", err)
	}
	uChangedPG, err := drv.GetUser(ctx, created.DN)
	if err != nil || uChangedPG.PrimaryGroup == nil || !strings.EqualFold(uChangedPG.PrimaryGroup.DN, grp.DN) {
		t.Fatalf("expected PrimaryGroup updated to %s, got %+v (err=%v)", grp.DN, uChangedPG, err)
	}
	grpPrimaryView, err := drv.GetGroup(ctx, grp.DN)
	if err != nil || grpPrimaryView.PrimaryMemberCount != 1 {
		t.Fatalf("expected PrimaryMemberCount=1 on grp after SetUserPrimaryGroup, got %+v (err=%v)", grpPrimaryView, err)
	}
	// Restore Domain Users before deferred DeleteGroup(grp.DN) runs so AD allows deleting grp!
	if err := drv.SetUserPrimaryGroup(ctx, created.DN, origPrimaryDN); err != nil {
		t.Fatalf("restore primaryGroupID to Domain Users failed: %v", err)
	}
	if err := drv.RemoveGroupMember(ctx, parentDL.DN, grp.DN); err != nil {
		t.Fatalf("RemoveGroupMember(grp from parentDL) failed: %v", err)
	}
	if err := drv.RemoveGroupMember(ctx, grp.DN, created.DN); err != nil {
		t.Fatalf("RemoveGroupMember(user from grp) failed: %v", err)
	}

	// Soft-disable + move to Archive OU
	if err := drv.DisableUser(ctx, created.DN, "OU=Disabled,DC=lab,DC=local"); err != nil {
		t.Fatalf("DisableUser to Archive OU failed: %v", err)
	}
	archivedDN := directory.FirstRDN(created.DN) + ",OU=Disabled,DC=lab,DC=local"
	archived, err := drv.GetUser(ctx, archivedDN)
	if err != nil || archived.Enabled {
		t.Fatalf("expected disabled user in Archive OU, got %+v (err=%v)", archived, err)
	}
	created.DN = archivedDN

	// 7. Guardrails: Administrator and Domain Admins cannot be deleted
	if err := drv.DeleteUser(ctx, "CN=Administrator,CN=Users,DC=lab,DC=local"); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject deleting Administrator, got %v", err)
	}
	if err := drv.DeleteGroup(ctx, "CN=Domain Admins,CN=Users,DC=lab,DC=local"); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject deleting Domain Admins, got %v", err)
	}

	// Verify ldap.default_cn=username creates CN=sAMAccountName while preserving displayName,
	// physicalDeliveryOfficeName, and standalone gecos without POSIX UID/GID allocation.
	drvUsernameCN := loadSambaDriver(t, url, false, config.DefaultCNUsername)
	cnAutoUser, err := drvUsernameCN.CreateUser(ctx, directory.CreateUserInput{
		Username:          "inttestcnuser",
		DisplayName:       "Integration CN User",
		Office:            "Room 402",
		TargetOU:          renamedDN,
		Password:          "Str0ng!IntTestPass",
		AutoAllocatePOSIX: false,
		POSIX:             &directory.POSIXUser{Gecos: "Integration CN Gecos"},
	})
	if err != nil {
		t.Fatalf("CreateUser with default_cn=username failed: %v", err)
	}
	if cnAutoUser.CN != "inttestcnuser" || !strings.EqualFold(cnAutoUser.DN, "CN=inttestcnuser,"+renamedDN) || cnAutoUser.DisplayName != "Integration CN User" || cnAutoUser.Office != "Room 402" {
		_ = drvUsernameCN.DeleteUser(ctx, cnAutoUser.DN)
		t.Fatalf("expected CN=inttestcnuser, DisplayName=Integration CN User, Office=Room 402, got %+v", cnAutoUser)
	}
	if cnAutoUser.POSIX == nil || cnAutoUser.POSIX.Gecos != "Integration CN Gecos" || cnAutoUser.POSIX.HasAccount() {
		_ = drvUsernameCN.DeleteUser(ctx, cnAutoUser.DN)
		t.Fatalf("expected standalone gecos without POSIX UID/GID, got %+v", cnAutoUser.POSIX)
	}
	if err := drvUsernameCN.DeleteUser(ctx, cnAutoUser.DN); err != nil {
		t.Fatalf("DeleteUser(inttestcnuser) cleanup failed: %v", err)
	}

	// Cleanup user so deferred DeleteOU(renamedDN) succeeds
	if err := drv.DeleteUser(ctx, created.DN); err != nil {
		t.Fatalf("DeleteUser cleanup failed: %v", err)
	}
}
