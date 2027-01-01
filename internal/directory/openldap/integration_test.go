//go:build integration

package openldap_test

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
	"github.com/tkushnir/ldapforge/internal/directory/openldap"
)

func loadOpenLDAPDriver(t *testing.T, url string, startTLS bool) directory.DirectoryDriver {
	t.Helper()
	caPath := os.Getenv("OPENLDAP_CA_CERT")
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
			Driver:             config.DriverOpenLDAP,
			URLs:               []string{url},
			StartTLS:           startTLS,
			LoadedCAPEM:        caPEM,
			BaseDN:             "dc=lab,dc=local",
			BindDN:             "cn=admin,dc=lab,dc=local",
			BindPassword:       "AdminPass123!",
			UserBaseDN:         "ou=employees,dc=lab,dc=local",
			GroupBaseDN:        "ou=groups,dc=lab,dc=local",
			OpenLDAPGroupClass: openldap.GroupKindGroupOfNames,
			Timeout:            10 * time.Second,
			PageSize:           500,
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
		},
		Guardrails: config.GuardrailsConfig{
			ArchiveOU: "ou=disabled,dc=lab,dc=local",
		},
	}
	drv, err := directory.NewDriver(cfg)
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	return drv
}

func TestOpenLDAPLiveIntegration(t *testing.T) {
	ctx := context.Background()

	// Test StartTLS over port 2389 AND LDAPS over port 2636
	startTLSURL := os.Getenv("OPENLDAP_STARTTLS_URL")
	if startTLSURL == "" {
		startTLSURL = "ldap://localhost:2389"
	}
	drv := loadOpenLDAPDriver(t, startTLSURL, true)

	if err := drv.Ping(ctx); err != nil {
		t.Fatalf("OpenLDAP StartTLS Ping failed: %v", err)
	}

	ldapsURL := os.Getenv("OPENLDAP_LDAPS_URL")
	if ldapsURL == "" {
		ldapsURL = "ldaps://localhost:2636"
	}
	if err := loadOpenLDAPDriver(t, ldapsURL, false).Ping(ctx); err != nil {
		t.Fatalf("OpenLDAP LDAPS Ping failed: %v", err)
	}

	// Authenticate seeded adminuser
	ident, err := drv.AuthenticateUser(ctx, "adminuser", "AdminPass123!")
	if err != nil {
		t.Fatalf("AuthenticateUser failed: %v", err)
	}
	if ident.Username != "adminuser" || len(ident.Groups) == 0 {
		t.Fatalf("unexpected identity: %+v", ident)
	}

	// OU CRUD + RenameOU + ListOUTree
	ou, err := drv.CreateOU(ctx, "ou=employees,dc=lab,dc=local", "inttestou", "Temp OU")
	if err != nil {
		t.Fatalf("CreateOU failed: %v", err)
	}
	renamedOU, err := drv.RenameOU(ctx, ou.DN, "inttestou2")
	if err != nil {
		t.Fatalf("RenameOU failed: %v", err)
	}
	defer func() { _ = drv.DeleteOU(ctx, renamedOU) }()

	tree, err := drv.ListOUTree(ctx, "")
	if err != nil || len(tree) == 0 {
		t.Fatalf("ListOUTree failed: tree=%+v err=%v", tree, err)
	}
	foundOU := false
	var walkOU func(nodes []directory.OUNode)
	walkOU = func(nodes []directory.OUNode) {
		for _, n := range nodes {
			if strings.EqualFold(n.DN, renamedOU) {
				foundOU = true
				return
			}
			walkOU(n.Children)
		}
	}
	walkOU(tree)
	if !foundOU {
		t.Fatalf("expected renamed OU %q in ListOUTree", renamedOU)
	}

	// User CRUD with RFC 3062 password modify over StartTLS + auto POSIX UID
	if drv.Capabilities().SupportsTelegram || drv.Capabilities().SupportsMiddleName || drv.Capabilities().SupportsOtherMailbox || !drv.Capabilities().SupportsRoomNumber {
		t.Fatalf("unexpected stock OpenLDAP schema capabilities: %+v", drv.Capabilities())
	}
	u, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "oltestuser",
		CN:                "OpenLDAP Tester CN",
		DisplayName:       "OpenLDAP Tester",
		GivenName:         "Open",
		Surname:           "Tester",
		Email:             "oltest@lab.local",
		Mobile:            "+49-170-1112233",
		Office:            "HQ-East",
		RoomNumber:        "204",
		Company:           "OpenLab GmbH",
		Locality:          "Berlin",
		TargetOU:          renamedOU,
		Password:          "OpenLdapPass123!",
		AutoAllocatePOSIX: true,
		POSIX:             &directory.POSIXUser{Gecos: "OpenLDAP Tester"},
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	defer func() { _ = drv.DeleteUser(ctx, u.DN) }()

	if u.CN != "OpenLDAP Tester CN" || u.Mobile != "+49-170-1112233" || u.Office != "HQ-East" || u.RoomNumber != "204" || u.Company != "OpenLab GmbH" || u.Locality != "Berlin" || u.POSIX == nil || u.POSIX.Gecos != "OpenLDAP Tester" {
		t.Fatalf("expected cn/mobile/office/roomNumber/company/l/gecos persisted on OpenLDAP user, got %+v", u)
	}
	updCN := "OpenLDAP Tester Updated"
	updMobile := "+49-170-4445566"
	updOffice := "HQ-West"
	updRoom := "305"
	updCompany := "OpenLab AG"
	updLocality := "Munich"
	if upd, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{
		CN:         &updCN,
		Mobile:     &updMobile,
		Office:     &updOffice,
		RoomNumber: &updRoom,
		Company:    &updCompany,
		Locality:   &updLocality,
		POSIX:      &directory.POSIXUser{ClearGecos: true},
	}); err != nil || upd.CN != updCN || upd.Mobile != updMobile || upd.Office != updOffice || upd.RoomNumber != updRoom || upd.Company != updCompany || upd.Locality != updLocality || upd.POSIX == nil || upd.POSIX.Gecos != "" {
		t.Fatalf("UpdateUser cn/mobile/office/roomNumber/company/l/clear_gecos failed: u=%+v err=%v", upd, err)
	}
	unsupportedTg := "@no_schema"
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{Telegram: &unsupportedTg}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported writing telegram on stock OpenLDAP schema, got %v", err)
	}
	unsupportedOM := "alt@example.com"
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{OtherMailbox: &unsupportedOM}); !errors.Is(err, directory.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported writing otherMailbox on stock OpenLDAP schema, got %v", err)
	}

	if u.POSIX == nil || u.POSIX.UIDNumber == nil {
		t.Fatalf("expected auto POSIX UID, got %+v", u)
	}
	if _, err := drv.AuthenticateUser(ctx, "oltestuser", "OpenLdapPass123!"); err != nil {
		t.Fatalf("new OpenLDAP user failed to bind: %v", err)
	}

	// Verify ListUsers filtering and SetPassword rotation over StartTLS.
	listedUsers, err := drv.ListUsers(ctx, directory.UserQuery{
		BaseOU: renamedOU,
		Search: "oltest",
		Status: "enabled",
		POSIX:  "with",
		All:    true,
	})
	if err != nil || listedUsers.Total != 1 || listedUsers.Items[0].Username != "oltestuser" {
		t.Fatalf("ListUsers filtered unexpected: %+v (err=%v)", listedUsers, err)
	}
	if err := drv.SetPassword(ctx, u.DN, "RotatedOpenLdap99!", false); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	if _, err := drv.AuthenticateUser(ctx, "oltestuser", "OpenLdapPass123!"); !errors.Is(err, directory.ErrInvalidCredentials) {
		t.Fatalf("expected old OpenLDAP password rejected, got %v", err)
	}
	if _, err := drv.AuthenticateUser(ctx, "oltestuser", "RotatedOpenLdap99!"); err != nil {
		t.Fatalf("expected new OpenLDAP password accepted, got %v", err)
	}

	// Verify non-empty OU deletion fails with ErrNotEmpty.
	if err := drv.DeleteOU(ctx, renamedOU); !errors.Is(err, directory.ErrNotEmpty) {
		t.Fatalf("expected ErrNotEmpty deleting non-empty OpenLDAP OU, got %v", err)
	}

	// Verify per-user UPG mode assigns gidNumber == uidNumber.
	upgTrue := true
	upgUser, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "olupguser",
		TargetOU:          renamedOU,
		Password:          "OpenLdapPass123!",
		AutoAllocatePOSIX: true,
		UserPrivateGroup:  &upgTrue,
	})
	if err != nil {
		t.Fatalf("CreateUser(UPG) failed: %v", err)
	}
	if upgUser.POSIX == nil || upgUser.POSIX.UIDNumber == nil || upgUser.POSIX.GIDNumber == nil ||
		*upgUser.POSIX.UIDNumber != *upgUser.POSIX.GIDNumber {
		_ = drv.DeleteUser(ctx, upgUser.DN)
		t.Fatalf("expected UPG gidNumber == uidNumber, got %+v", upgUser.POSIX)
	}
	if err := drv.DeleteUser(ctx, upgUser.DN); err != nil {
		t.Fatalf("DeleteUser(UPG) failed: %v", err)
	}

	// Duplicate UID check
	dup := *u.POSIX.UIDNumber
	if _, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username: "oldup",
		TargetOU: renamedOU,
		Password: "OpenLdapPass123!",
		POSIX:    &directory.POSIXUser{UIDNumber: &dup},
	}); !errors.Is(err, directory.ErrDuplicatePOSIXID) {
		t.Fatalf("expected ErrDuplicatePOSIXID, got %v", err)
	}

	// Verify MoveObject moves user out and back.
	movedDN, err := drv.MoveObject(ctx, u.DN, "ou=employees,dc=lab,dc=local")
	if err != nil {
		t.Fatalf("MoveObject out failed: %v", err)
	}
	if uMoved, err := drv.GetUser(ctx, movedDN); err != nil || uMoved.Username != "oltestuser" {
		t.Fatalf("GetUser after MoveObject failed: u=%+v err=%v", uMoved, err)
	}
	backDN, err := drv.MoveObject(ctx, movedDN, renamedOU)
	if err != nil {
		t.Fatalf("MoveObject back failed: %v", err)
	}
	u.DN = backDN

	// Verify user-only gidNumber does NOT falsely collide with posixGroup creation
	userOnlyGID := int64(25556)
	if _, err := drv.UpdateUser(ctx, u.DN, directory.UpdateUserInput{
		POSIX: &directory.POSIXUser{GIDNumber: &userOnlyGID},
	}); err != nil {
		t.Fatalf("UpdateUser(gidNumber=%d) failed: %v", userOnlyGID, err)
	}
	unique, err := drv.CheckPOSIXIDUnique(ctx, directory.POSIXIDGID, userOnlyGID, "")
	if err != nil || !unique {
		t.Fatalf("expected gidNumber %d used only by user to be unique for groups (unique=%v, err=%v)", userOnlyGID, unique, err)
	}
	sharedG, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:      "int-shared-gid",
		Kind:      openldap.GroupKindPosixGroup,
		TargetOU:  "ou=groups,dc=lab,dc=local",
		GIDNumber: &userOnlyGID,
	})
	if err != nil {
		t.Fatalf("CreateGroup(posixGroup) with user-shared gidNumber=%d failed: %v", userOnlyGID, err)
	}
	// Second posixGroup with same gidNumber must fail with ErrDuplicatePOSIXID
	if _, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:      "int-shared-gid-2",
		Kind:      openldap.GroupKindPosixGroup,
		TargetOU:  "ou=groups,dc=lab,dc=local",
		GIDNumber: &userOnlyGID,
	}); !errors.Is(err, directory.ErrDuplicatePOSIXID) {
		t.Fatalf("expected ErrDuplicatePOSIXID for duplicate group gidNumber, got %v", err)
	}
	// Duplicate group DN must wrap ErrAlreadyExists with target DN diagnostic
	if _, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
		Name:     "int-shared-gid",
		Kind:     openldap.GroupKindGroupOfNames,
		TargetOU: "ou=groups,dc=lab,dc=local",
	}); !errors.Is(err, directory.ErrAlreadyExists) || !strings.Contains(err.Error(), "int-shared-gid") {
		t.Fatalf("expected ErrAlreadyExists with DN detail, got %v", err)
	}
	if err := drv.DeleteGroup(ctx, sharedG.DN); err != nil {
		t.Fatalf("DeleteGroup(int-shared-gid) failed: %v", err)
	}

	// Both groupOfNames AND posixGroup CRUD + membership
	for _, kind := range []string{openldap.GroupKindGroupOfNames, openldap.GroupKindPosixGroup} {
		g, err := drv.CreateGroup(ctx, directory.CreateGroupInput{
			Name:              "int-" + kind,
			Kind:              kind,
			TargetOU:          "ou=groups,dc=lab,dc=local",
			AutoAllocatePOSIX: true,
		})
		if err != nil {
			t.Fatalf("CreateGroup(%s) failed: %v", kind, err)
		}
		if err := drv.AddGroupMember(ctx, g.DN, u.DN); err != nil {
			t.Fatalf("AddGroupMember(%s) failed: %v", kind, err)
		}
		fetched, err := drv.GetGroup(ctx, g.DN)
		if err != nil || fetched.MemberCount != 1 {
			t.Fatalf("expected 1 member in %s, got %+v (err=%v)", kind, fetched, err)
		}
		listed, err := drv.ListGroups(ctx, directory.GroupQuery{Kind: kind, Search: "int-" + kind, All: true})
		if err != nil || listed.Total != 1 {
			t.Fatalf("ListGroups(%s) unexpected: %+v (err=%v)", kind, listed, err)
		}
		newDesc := "Updated " + kind
		if updG, err := drv.UpdateGroup(ctx, g.DN, directory.UpdateGroupInput{Description: &newDesc}); err != nil || updG.Description != newDesc {
			t.Fatalf("UpdateGroup(%s) failed: g=%+v err=%v", kind, updG, err)
		}
		if err := drv.RemoveGroupMember(ctx, g.DN, u.DN); err != nil {
			t.Fatalf("RemoveGroupMember(%s) failed: %v", kind, err)
		}
		if err := drv.DeleteGroup(ctx, g.DN); err != nil {
			t.Fatalf("DeleteGroup(%s) failed: %v", kind, err)
		}
	}

	// Disable in-place + Unlock via ppolicy
	if err := drv.DisableUser(ctx, u.DN, ""); err != nil {
		t.Fatalf("DisableUser failed: %v", err)
	}
	uDis, err := drv.GetUser(ctx, u.DN)
	if err != nil {
		t.Fatalf("GetUser after disable failed: %v", err)
	}
	if uDis.Enabled {
		t.Fatalf("expected user disabled via pwdAccountLockedTime")
	}
	if err := drv.UnlockUser(ctx, u.DN); err != nil {
		t.Fatalf("UnlockUser failed: %v", err)
	}
	uEn, err := drv.GetUser(ctx, u.DN)
	if err != nil {
		t.Fatalf("GetUser after unlock failed: %v", err)
	}
	if !uEn.Enabled {
		t.Fatalf("expected user re-enabled after unlock")
	}

	// Guardrail: protected bindDN object cannot be moved or deleted.
	if _, err := drv.MoveObject(ctx, "cn=admin,dc=lab,dc=local", renamedOU); !errors.Is(err, directory.ErrProtectedObject) {
		t.Fatalf("expected ErrProtectedObject moving bindDN, got %v", err)
	}

	// Verify OpenLDAP jpegPhoto avatar set, GetUser/ListUsers presence, GetUserAvatar, and idempotent delete.
	avatarImg := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for y := range 64 {
		for x := range 64 {
			if x < 16 && y < 16 {
				avatarImg.SetNRGBA(x, y, color.NRGBA{A: 0})
			} else {
				avatarImg.SetNRGBA(x, y, color.NRGBA{R: 99, G: 102, B: 241, A: 255})
			}
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, avatarImg); err != nil {
		t.Fatalf("encode live openldap png: %v", err)
	}
	processed, err := directory.ProcessAvatar(pngBuf.Bytes(), 290, 102400)
	if err != nil {
		t.Fatalf("ProcessAvatar failed: %v", err)
	}
	if err := drv.SetUserAvatar(ctx, u.DN, processed.Data); err != nil {
		t.Fatalf("SetUserAvatar failed: %v", err)
	}
	uWithAv, err := drv.GetUser(ctx, u.DN)
	if err != nil || !uWithAv.HasAvatar || uWithAv.AvatarETag != processed.ETag {
		t.Fatalf("expected HasAvatar=true and matching ETag, got %+v (err=%v)", uWithAv, err)
	}
	listWithAv, err := drv.ListUsers(ctx, directory.UserQuery{BaseOU: renamedOU, Search: "oltestuser", All: true})
	if err != nil || listWithAv.Total != 1 || !listWithAv.Items[0].HasAvatar {
		t.Fatalf("expected ListUsers HasAvatar=true via jpegPhoto presence query, got %+v (err=%v)", listWithAv, err)
	}
	gotAv, gotCT, err := drv.GetUserAvatar(ctx, u.DN)
	if err != nil || gotCT != "image/png" || !bytes.Equal(gotAv, processed.Data) {
		t.Fatalf("GetUserAvatar mismatch: ct=%q len=%d wantLen=%d err=%v", gotCT, len(gotAv), len(processed.Data), err)
	}
	if err := drv.DeleteUserAvatar(ctx, u.DN); err != nil {
		t.Fatalf("DeleteUserAvatar failed: %v", err)
	}
	if err := drv.DeleteUserAvatar(ctx, u.DN); err != nil {
		t.Fatalf("second DeleteUserAvatar must be idempotent, got %v", err)
	}
	if _, _, err := drv.GetUserAvatar(ctx, u.DN); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteUserAvatar, got %v", err)
	}

	if err := drv.DeleteUser(ctx, u.DN); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
}
