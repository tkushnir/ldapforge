package rbac

import (
	"testing"

	"github.com/tkushnir/ldapforge/internal/config"
)

func testRoles() []config.RoleDefinition {
	roles := config.DefaultRoles(
		[]string{"CN=LDAPForge-Admins,OU=Groups,DC=lab,DC=local", "Domain Admins"},
		[]string{"Helpdesk"},
		[]string{"Auditors"},
		"OU=Users,DC=lab,DC=local",
		"OU=Groups,DC=lab,DC=local",
	)
	roles = append(roles, config.RoleDefinition{
		Name:        "hr-operator",
		DisplayName: "HR Operator",
		MatchGroups: []string{"HR-Operators"},
		UIMode:      config.UIModeOperator,
		Capabilities: config.ResourceCapabilities{
			Users:  []string{config.ActionRead, config.ActionCreate, config.ActionUpdate, config.ActionManageGroups},
			Groups: []string{config.ActionRead},
		},
		Scope: config.RoleScope{
			AllowedOUs:    []string{"OU=Employees,DC=lab,DC=local"},
			DefaultUserOU: "OU=Employees,DC=lab,DC=local",
			AllowedGroups: []string{"CN=All-Staff,OU=Groups,DC=lab,DC=local", "VPN-Users"},
			DeniedGroups:  []string{"Domain Admins"},
		},
		Fields: config.RoleFields{
			Users: config.FieldPolicy{
				Visible:  []string{"username", "displayName", "mail", "department"},
				Editable: []string{"displayName", "mail", "department"},
			},
		},
	})
	return roles
}

func TestOperatorPolicyRestrictions(t *testing.T) {
	eng := NewEngine(testRoles())
	p := eng.Resolve([]string{"CN=HR-Operators,OU=Groups,DC=lab,DC=local"})
	if p == nil {
		t.Fatal("expected matched policy")
	}
	if p.UIMode != config.UIModeOperator {
		t.Fatalf("expected operator ui_mode, got %q", p.UIMode)
	}
	empDN := "CN=Alice,OU=Employees,DC=lab,DC=local"
	itDN := "CN=Bob,OU=IT,DC=lab,DC=local"

	if !p.CanUser(config.ActionCreate, empDN) {
		t.Error("expected operator to create user in OU=Employees")
	}
	if p.CanUser(config.ActionCreate, itDN) {
		t.Error("expected operator NOT to create user in OU=IT")
	}
	if p.CanUser(config.ActionDelete, empDN) {
		t.Error("expected operator NOT to delete user")
	}
	if !p.CanManageGroupMembership(empDN, "CN=All-Staff,OU=Groups,DC=lab,DC=local", "All-Staff") {
		t.Error("expected operator to assign All-Staff")
	}
	if !p.CanManageGroupMembership(empDN, "CN=VPN-Users,OU=Groups,DC=lab,DC=local", "VPN-Users") {
		t.Error("expected operator to assign VPN-Users by CN")
	}
	if p.CanManageGroupMembership(empDN, "CN=Domain Admins,CN=Users,DC=lab,DC=local", "Domain Admins") {
		t.Error("expected operator NOT to assign Domain Admins")
	}
	if !p.CanEditUserField(empDN, "mail") {
		t.Error("expected operator to edit mail")
	}
	if p.CanEditUserField(empDN, "title") {
		t.Error("expected operator NOT to edit title")
	}
	if p.IsFieldVisible("title") {
		t.Error("expected title hidden for operator")
	}
}

func TestMultiRoleAdminNotBlockedByOperatorDeny(t *testing.T) {
	eng := NewEngine(testRoles())
	// User belongs to both HR-Operators (denies Domain Admins) AND LDAPForge-Admins (full access).
	p := eng.Resolve([]string{
		"CN=HR-Operators,OU=Groups,DC=lab,DC=local",
		"CN=LDAPForge-Admins,OU=Groups,DC=lab,DC=local",
	})
	if p == nil {
		t.Fatal("expected policy")
	}
	if p.UIMode != config.UIModeTree {
		t.Fatalf("expected tree ui_mode to win over operator, got %q", p.UIMode)
	}
	if !p.CanManageGroupMembership("CN=Alice,OU=IT,DC=lab,DC=local", "CN=Domain Admins,CN=Users,DC=lab,DC=local", "Domain Admins") {
		t.Error("admin role should still be permitted despite co-occurring operator denied_groups")
	}
}

func TestUnmatchedGroupsDenied(t *testing.T) {
	eng := NewEngine(testRoles())
	if p := eng.Resolve([]string{"CN=Domain Users,CN=Users,DC=lab,DC=local"}); p != nil {
		t.Fatalf("expected nil policy for unmatched groups, got %+v", p)
	}
}
