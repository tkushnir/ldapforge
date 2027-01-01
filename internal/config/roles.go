package config

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	UIModeTree     = "tree"
	UIModeOperator = "operator"
)

// User actions.
const (
	ActionRead          = "read"
	ActionCreate        = "create"
	ActionUpdate        = "update"
	ActionResetPassword = "reset_password"
	ActionUnlock        = "unlock"
	ActionDisable       = "disable"
	ActionDelete        = "delete"
	ActionMove          = "move"
	ActionManageGroups  = "manage_groups"
	ActionManageMembers = "manage_members"
	ActionRename        = "rename"
	ActionExport        = "export"
)

var validUserActions = map[string]bool{
	ActionRead: true, ActionCreate: true, ActionUpdate: true,
	ActionResetPassword: true, ActionUnlock: true, ActionDisable: true,
	ActionDelete: true, ActionMove: true, ActionManageGroups: true,
}

var validGroupActions = map[string]bool{
	ActionRead: true, ActionCreate: true, ActionUpdate: true,
	ActionDelete: true, ActionMove: true, ActionManageMembers: true,
}

var validOUActions = map[string]bool{
	ActionRead: true, ActionCreate: true, ActionRename: true, ActionDelete: true,
}

var validRBACActions = map[string]bool{
	ActionRead: true, ActionExport: true,
}

// RolesConfig is the top-level YAML structure for roles.yaml.
type RolesConfig struct {
	Roles []RoleDefinition `json:"roles" yaml:"roles"`
}

// RoleDefinition declares permissions, scope, and UI preset for a role.
type RoleDefinition struct {
	Name         string               `json:"name"                  yaml:"name"`
	DisplayName  string               `json:"display_name"          yaml:"display_name"`
	Description  string               `json:"description,omitempty" yaml:"description,omitempty"`
	MatchGroups  []string             `json:"match_groups"          yaml:"match_groups"`
	UIMode       string               `json:"ui_mode"               yaml:"ui_mode"`
	Capabilities ResourceCapabilities `json:"capabilities"          yaml:"capabilities"`
	Scope        RoleScope            `json:"scope"                 yaml:"scope"`
	Fields       RoleFields           `json:"fields"                yaml:"fields"`
}

// ResourceCapabilities lists allowed actions per directory resource.
type ResourceCapabilities struct {
	Users  []string `json:"users"  yaml:"users"`
	Groups []string `json:"groups" yaml:"groups"`
	OUs    []string `json:"ous"    yaml:"ous"`
	RBAC   []string `json:"rbac"   yaml:"rbac"`
}

// RoleScope constrains OUs and target groups for a role.
type RoleScope struct {
	AllowedOUs     []string `json:"allowed_ous"                yaml:"allowed_ous"`
	DefaultUserOU  string   `json:"default_user_ou,omitempty"  yaml:"default_user_ou,omitempty"`
	DefaultGroupOU string   `json:"default_group_ou,omitempty" yaml:"default_group_ou,omitempty"`
	AllowedGroups  []string `json:"allowed_groups"             yaml:"allowed_groups"`
	DeniedGroups   []string `json:"denied_groups,omitempty"    yaml:"denied_groups,omitempty"`
}

// RoleFields constrains visible, editable, and required attributes on forms.
type RoleFields struct {
	Users FieldPolicy `json:"users" yaml:"users"`
}

// FieldPolicy lists attribute names (or "*") for visibility and mutability.
type FieldPolicy struct {
	Visible  []string `json:"visible"            yaml:"visible"`
	Editable []string `json:"editable"           yaml:"editable"`
	Required []string `json:"required,omitempty" yaml:"required,omitempty"`
}

// ParseRolesYAML decodes and validates a roles.yaml payload.
func ParseRolesYAML(data []byte) (*RolesConfig, error) {
	var rc RolesConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&rc); err != nil {
		return nil, fmt.Errorf("parse roles YAML: %w", err)
	}
	if err := rc.Validate(); err != nil {
		return nil, err
	}
	return &rc, nil
}

// MarshalYAMLBytes serializes RolesConfig into clean 2-space indented YAML.
func (rc *RolesConfig) MarshalYAMLBytes() ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(rc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Validate checks structural and semantic correctness of all role definitions.
func (rc *RolesConfig) Validate() error {
	if len(rc.Roles) == 0 {
		return errors.New("at least one role must be defined")
	}
	var errs []string
	seen := make(map[string]bool, len(rc.Roles))
	for i, r := range rc.Roles {
		prefix := fmt.Sprintf("roles[%d](%s)", i, r.Name)
		name := strings.TrimSpace(r.Name)
		if name == "" {
			errs = append(errs, fmt.Sprintf("roles[%d]: name is required", i))
			continue
		}
		lower := strings.ToLower(name)
		if seen[lower] {
			errs = append(errs, prefix+": duplicate role name")
		}
		seen[lower] = true

		if len(r.MatchGroups) == 0 {
			errs = append(errs, prefix+": match_groups must not be empty")
		}
		if r.UIMode != UIModeTree && r.UIMode != UIModeOperator {
			errs = append(errs, fmt.Sprintf("%s: ui_mode must be %q or %q, got %q", prefix, UIModeTree, UIModeOperator, r.UIMode))
		}
		for _, a := range r.Capabilities.Users {
			if !validUserActions[a] {
				errs = append(errs, fmt.Sprintf("%s: unknown users capability %q", prefix, a))
			}
		}
		for _, a := range r.Capabilities.Groups {
			if !validGroupActions[a] {
				errs = append(errs, fmt.Sprintf("%s: unknown groups capability %q", prefix, a))
			}
		}
		for _, a := range r.Capabilities.OUs {
			if !validOUActions[a] {
				errs = append(errs, fmt.Sprintf("%s: unknown ous capability %q", prefix, a))
			}
		}
		for _, a := range r.Capabilities.RBAC {
			if !validRBACActions[a] {
				errs = append(errs, fmt.Sprintf("%s: unknown rbac capability %q", prefix, a))
			}
		}
		if len(r.Scope.AllowedOUs) == 0 {
			errs = append(errs, prefix+": scope.allowed_ous must not be empty (use [\"*\"] for full directory)")
		}
		if len(r.Fields.Users.Visible) == 0 {
			errs = append(errs, prefix+": fields.users.visible must not be empty (use [\"*\"] for all fields)")
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid roles configuration:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

// DefaultRoles builds standard Admin, Helpdesk, and ReadOnly roles from group lists.
func DefaultRoles(adminGroups, helpdeskGroups, readonlyGroups []string, defaultUserOU, defaultGroupOU string) []RoleDefinition {
	var roles []RoleDefinition

	if len(adminGroups) > 0 {
		roles = append(roles, RoleDefinition{
			Name:        "admin",
			DisplayName: "Administrator",
			Description: "Full directory management including OU tree, users, groups, and RBAC matrix",
			MatchGroups: adminGroups,
			UIMode:      UIModeTree,
			Capabilities: ResourceCapabilities{
				Users: []string{
					ActionRead, ActionCreate, ActionUpdate, ActionResetPassword,
					ActionUnlock, ActionDisable, ActionDelete, ActionMove, ActionManageGroups,
				},
				Groups: []string{
					ActionRead, ActionCreate, ActionUpdate, ActionDelete, ActionMove, ActionManageMembers,
				},
				OUs:  []string{ActionRead, ActionCreate, ActionRename, ActionDelete},
				RBAC: []string{ActionRead, ActionExport},
			},
			Scope: RoleScope{
				AllowedOUs:     []string{"*"},
				DefaultUserOU:  defaultUserOU,
				DefaultGroupOU: defaultGroupOU,
				AllowedGroups:  []string{"*"},
			},
			Fields: RoleFields{
				Users: FieldPolicy{
					Visible:  []string{"*"},
					Editable: []string{"*"},
					Required: []string{"username", "displayName"},
				},
			},
		})
	}

	if len(helpdeskGroups) > 0 {
		roles = append(roles, RoleDefinition{
			Name:        "helpdesk",
			DisplayName: "Helpdesk",
			Description: "Password reset, account unlock/disable, and non-privileged group membership",
			MatchGroups: helpdeskGroups,
			UIMode:      UIModeTree,
			Capabilities: ResourceCapabilities{
				Users:  []string{ActionRead, ActionUpdate, ActionResetPassword, ActionUnlock, ActionDisable, ActionManageGroups},
				Groups: []string{ActionRead, ActionManageMembers},
				OUs:    []string{ActionRead},
				RBAC:   []string{},
			},
			Scope: RoleScope{
				AllowedOUs:     []string{"*"},
				DefaultUserOU:  defaultUserOU,
				DefaultGroupOU: defaultGroupOU,
				AllowedGroups:  []string{"*"},
				DeniedGroups: []string{
					"Domain Admins",
					"Enterprise Admins",
					"Schema Admins",
					"Administrators",
					"Account Operators",
					"Backup Operators",
				},
			},
			Fields: RoleFields{
				Users: FieldPolicy{
					Visible:  []string{"*"},
					Editable: []string{"cn", "name", "displayName", "givenName", "middleName", "sn", "mail", "otherMailbox", "telephoneNumber", "mobile", "title", "department", "physicalDeliveryOfficeName", "roomNumber", "company", "l", "telegram", "description"},
				},
			},
		})
	}

	if len(readonlyGroups) > 0 {
		roles = append(roles, RoleDefinition{
			Name:        "readonly",
			DisplayName: "Read-Only Auditor",
			Description: "Read-only directory visibility without write permissions",
			MatchGroups: readonlyGroups,
			UIMode:      UIModeTree,
			Capabilities: ResourceCapabilities{
				Users:  []string{ActionRead},
				Groups: []string{ActionRead},
				OUs:    []string{ActionRead},
				RBAC:   []string{ActionRead},
			},
			Scope: RoleScope{
				AllowedOUs:     []string{"*"},
				DefaultUserOU:  defaultUserOU,
				DefaultGroupOU: defaultGroupOU,
				AllowedGroups:  []string{},
			},
			Fields: RoleFields{
				Users: FieldPolicy{
					Visible:  []string{"*"},
					Editable: []string{},
				},
			},
		})
	}

	return roles
}
