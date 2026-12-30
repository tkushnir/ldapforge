//go:build integration

package openldap_test

import (
	"context"
	"errors"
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

	// OU CRUD
	ou, err := drv.CreateOU(ctx, "ou=employees,dc=lab,dc=local", "inttestou", "Temp OU")
	if err != nil {
		t.Fatalf("CreateOU failed: %v", err)
	}
	defer func() { _ = drv.DeleteOU(ctx, ou.DN) }()

	// User CRUD with RFC 3062 password modify over StartTLS + auto POSIX UID
	u, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username:          "oltestuser",
		DisplayName:       "OpenLDAP Tester",
		GivenName:         "Open",
		Surname:           "Tester",
		Email:             "oltest@lab.local",
		TargetOU:          ou.DN,
		Password:          "OpenLdapPass123!",
		AutoAllocatePOSIX: true,
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	defer func() { _ = drv.DeleteUser(ctx, u.DN) }()

	if u.POSIX == nil || u.POSIX.UIDNumber == nil {
		t.Fatalf("expected auto POSIX UID, got %+v", u)
	}
	if _, err := drv.AuthenticateUser(ctx, "oltestuser", "OpenLdapPass123!"); err != nil {
		t.Fatalf("new OpenLDAP user failed to bind: %v", err)
	}

	// Duplicate UID check
	dup := *u.POSIX.UIDNumber
	if _, err := drv.CreateUser(ctx, directory.CreateUserInput{
		Username: "oldup",
		TargetOU: ou.DN,
		Password: "OpenLdapPass123!",
		POSIX:    &directory.POSIXUser{UIDNumber: &dup},
	}); !errors.Is(err, directory.ErrDuplicatePOSIXID) {
		t.Fatalf("expected ErrDuplicatePOSIXID, got %v", err)
	}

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

	if err := drv.DeleteUser(ctx, u.DN); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
}
