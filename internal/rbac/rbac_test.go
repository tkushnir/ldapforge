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

func TestAllRolesGroupOURBACAndNilPolicyChecks(t *testing.T) {
	eng := NewEngine(testRoles())
	all := eng.AllRoles()
	if len(all) != 4 {
		t.Fatalf("expected 4 configured roles, got %d", len(all))
	}
	// Mutating returned slice must not affect engine state.
	all[0].Name = "mutated"
	if eng.AllRoles()[0].Name == "mutated" {
		t.Fatal("AllRoles must return a defensive copy")
	}

	// Nil policy must deny everything safely.
	var nilPolicy *EffectivePolicy
	if nilPolicy.CanUser(config.ActionRead, "") ||
		nilPolicy.CanGroup(config.ActionRead, "") ||
		nilPolicy.CanOU(config.ActionRead, "") ||
		nilPolicy.CanRBAC(config.ActionRead) ||
		nilPolicy.CanManageGroupMembership("", "", "") ||
		nilPolicy.CanEditUserField("", "mail") ||
		nilPolicy.IsFieldVisible("mail") {
		t.Fatal("nil EffectivePolicy must deny every check")
	}

	// Admin matched by CN ("Domain Admins") with mixed whitespace/case.
	adm := eng.Resolve([]string{"  ", "cn = Domain Admins , cn = Users , dc = lab , dc = local"})
	if adm == nil {
		t.Fatal("expected admin policy matched via normalized DN/CN")
	}
	if !adm.CanGroup(config.ActionCreate, "OU=Groups,DC=lab,DC=local") || !adm.CanGroup(config.ActionDelete, "") {
		t.Error("expected admin CanGroup to allow create/delete")
	}
	if !adm.CanOU(config.ActionCreate, "OU=Sub,OU=Employees,DC=lab,DC=local") || !adm.CanOU(config.ActionDelete, "") {
		t.Error("expected admin CanOU to allow create/delete")
	}
	if !adm.CanRBAC(config.ActionRead) || !adm.CanRBAC(config.ActionExport) {
		t.Error("expected admin CanRBAC read & export")
	}
	if !adm.IsFieldVisible("anything") || !adm.CanEditUserField("CN=x,OU=Any,DC=lab,DC=local", "anything") {
		t.Error("expected wildcard field access for admin")
	}

	// Read-only auditor can read groups/OUs/RBAC but cannot write or export.
	ro := eng.Resolve([]string{"Auditors"})
	if ro == nil {
		t.Fatal("expected readonly policy")
	}
	if !ro.CanGroup(config.ActionRead, "OU=Groups,DC=lab,DC=local") || ro.CanGroup(config.ActionCreate, "OU=Groups,DC=lab,DC=local") {
		t.Error("unexpected readonly CanGroup permissions")
	}
	if !ro.CanOU(config.ActionRead, "OU=Employees,DC=lab,DC=local") || ro.CanOU(config.ActionRename, "OU=Employees,DC=lab,DC=local") {
		t.Error("unexpected readonly CanOU permissions")
	}
	if !ro.CanRBAC(config.ActionRead) || ro.CanRBAC(config.ActionExport) {
		t.Error("unexpected readonly CanRBAC permissions")
	}
	if ro.CanEditUserField("CN=Alice,OU=Employees,DC=lab,DC=local", "mail") {
		t.Error("readonly must not edit user fields")
	}

	// Operator OU-scoped checks on groups, OUs, fields, and membership.
	op := eng.Resolve([]string{"HR-Operators"})
	if op == nil {
		t.Fatal("expected operator policy")
	}
	if op.CanGroup(config.ActionRead, "OU=IT,DC=lab,DC=local") {
		t.Error("operator must not read groups outside AllowedOUs when targetDN is given")
	}
	if !op.CanGroup(config.ActionRead, "CN=Team,OU=Employees,DC=lab,DC=local") {
		t.Error("operator should read groups inside AllowedOUs")
	}
	if op.CanOU(config.ActionRead, "OU=Employees,DC=lab,DC=local") {
		t.Error("operator has no OU capabilities")
	}
	if op.CanManageGroupMembership("CN=Bob,OU=IT,DC=lab,DC=local", "CN=All-Staff,OU=Groups,DC=lab,DC=local", "") {
		t.Error("operator must not manage group membership for user outside AllowedOUs")
	}
	if op.CanEditUserField("CN=Bob,OU=IT,DC=lab,DC=local", "mail") {
		t.Error("operator must not edit user fields outside AllowedOUs")
	}
}
