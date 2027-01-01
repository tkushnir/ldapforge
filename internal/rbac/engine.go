package rbac

import (
	"strings"

	"github.com/tkushnir/ldapforge/internal/config"
)

// Engine evaluates RBAC policies against matched user groups.
type Engine struct {
	roles []config.RoleDefinition
}

// EffectivePolicy summarizes a logged-in actor's matched roles and permissions.
type EffectivePolicy struct {
	Roles          []config.RoleDefinition `json:"-"`
	MatchedRoles   []string                `json:"matched_roles"`
	UIMode         string                  `json:"ui_mode"`
	Capabilities   EffectiveCapabilities   `json:"capabilities"`
	AllowedOUs     []string                `json:"allowed_ous"`
	DefaultUserOU  string                  `json:"default_user_ou"`
	DefaultGroupOU string                  `json:"default_group_ou"`
	AllowedGroups  []string                `json:"allowed_groups"`
	DeniedGroups   []string                `json:"denied_groups"`
	VisibleFields  []string                `json:"visible_fields"`
	EditableFields []string                `json:"editable_fields"`
	RequiredFields []string                `json:"required_fields"`
}

type EffectiveCapabilities struct {
	Users  []string `json:"users"`
	Groups []string `json:"groups"`
	OUs    []string `json:"ous"`
	RBAC   []string `json:"rbac"`
}

// NewEngine creates an RBAC engine from configured role definitions.
func NewEngine(roles []config.RoleDefinition) *Engine {
	cp := make([]config.RoleDefinition, len(roles))
	copy(cp, roles)
	return &Engine{roles: cp}
}

// AllRoles returns a copy of all configured roles (for admin matrix view).
func (e *Engine) AllRoles() []config.RoleDefinition {
	cp := make([]config.RoleDefinition, len(e.roles))
	copy(cp, e.roles)
	return cp
}

// Resolve computes the EffectivePolicy for a user with the given group DNs/CNs.
// Returns nil if no role matches (access denied).
func (e *Engine) Resolve(userGroups []string) *EffectivePolicy {
	normalized := make(map[string]bool, len(userGroups)*2)
	for _, g := range userGroups {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		normalized[normalizeDN(g)] = true
		if cn := extractFirstRDNValue(g); cn != "" {
			normalized[strings.ToLower(cn)] = true
		}
	}

	var matched []config.RoleDefinition
	for _, role := range e.roles {
		if roleMatches(role.MatchGroups, normalized) {
			matched = append(matched, role)
		}
	}
	if len(matched) == 0 {
		return nil
	}

	p := &EffectivePolicy{
		Roles:  matched,
		UIMode: config.UIModeOperator,
	}

	userCaps := newSet()
	groupCaps := newSet()
	ouCaps := newSet()
	rbacCaps := newSet()
	allowedOUs := newSet()
	allowedGroups := newSet()
	deniedGroups := newSet()
	visibleFields := newSet()
	editableFields := newSet()
	requiredFields := newSet()

	for _, r := range matched {
		p.MatchedRoles = append(p.MatchedRoles, r.Name)
		if r.UIMode == config.UIModeTree {
			p.UIMode = config.UIModeTree
		}
		if p.DefaultUserOU == "" && r.Scope.DefaultUserOU != "" {
			p.DefaultUserOU = r.Scope.DefaultUserOU
		}
		if p.DefaultGroupOU == "" && r.Scope.DefaultGroupOU != "" {
			p.DefaultGroupOU = r.Scope.DefaultGroupOU
		}
		userCaps.addAll(r.Capabilities.Users)
		groupCaps.addAll(r.Capabilities.Groups)
		ouCaps.addAll(r.Capabilities.OUs)
		rbacCaps.addAll(r.Capabilities.RBAC)
		allowedOUs.addAll(r.Scope.AllowedOUs)
		allowedGroups.addAll(r.Scope.AllowedGroups)
		deniedGroups.addAll(r.Scope.DeniedGroups)
		visibleFields.addAll(r.Fields.Users.Visible)
		editableFields.addAll(r.Fields.Users.Editable)
		requiredFields.addAll(r.Fields.Users.Required)
	}

	p.Capabilities = EffectiveCapabilities{
		Users:  userCaps.slice(),
		Groups: groupCaps.slice(),
		OUs:    ouCaps.slice(),
		RBAC:   rbacCaps.slice(),
	}
	p.AllowedOUs = collapseWildcard(allowedOUs.slice())
	p.AllowedGroups = collapseWildcard(allowedGroups.slice())
	p.DeniedGroups = deniedGroups.slice()
	p.VisibleFields = collapseWildcard(visibleFields.slice())
	p.EditableFields = collapseWildcard(editableFields.slice())
	p.RequiredFields = requiredFields.slice()
	return p
}

// CanUser checks if at least one matched role grants the user action within targetDN's OU.
// If targetDN is empty (e.g. list endpoint), only the action capability is checked.
func (p *EffectivePolicy) CanUser(action, targetDN string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		if !containsStr(r.Capabilities.Users, action) {
			continue
		}
		if targetDN == "" || ouAllowed(r.Scope.AllowedOUs, targetDN) {
			return true
		}
	}
	return false
}

// CanGroup checks if at least one matched role grants the group action within targetDN's OU.
func (p *EffectivePolicy) CanGroup(action, targetDN string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		if !containsStr(r.Capabilities.Groups, action) {
			continue
		}
		if targetDN == "" || ouAllowed(r.Scope.AllowedOUs, targetDN) {
			return true
		}
	}
	return false
}

// CanOU checks if at least one matched role grants the OU action on targetOUDN.
func (p *EffectivePolicy) CanOU(action, targetOUDN string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		if !containsStr(r.Capabilities.OUs, action) {
			continue
		}
		if targetOUDN == "" || ouAllowed(r.Scope.AllowedOUs, targetOUDN) {
			return true
		}
	}
	return false
}

// CanRBAC checks RBAC inspection/export capabilities.
func (p *EffectivePolicy) CanRBAC(action string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		if containsStr(r.Capabilities.RBAC, action) {
			return true
		}
	}
	return false
}

// CanManageGroupMembership checks whether at least one matched role permits adding/removing
// a user (in userDN) to/from groupDN (with groupName CN).
// Evaluating per role ensures an operator role's denied_groups never blocks an admin role.
// Wildcard allowed_groups ("*") are additionally scoped to the role's allowed_ous when groupDN is provided,
// while explicit group names, DNs, or OU suffixes in allowed_groups work independently of allowed_ous.
func (p *EffectivePolicy) CanManageGroupMembership(userDN, groupDN, groupName string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		hasCap := containsStr(r.Capabilities.Users, config.ActionManageGroups) ||
			containsStr(r.Capabilities.Groups, config.ActionManageMembers)
		if !hasCap {
			continue
		}
		if userDN != "" && !ouAllowed(r.Scope.AllowedOUs, userDN) {
			continue
		}
		if groupPermitted(r.Scope.AllowedGroups, r.Scope.DeniedGroups, r.Scope.AllowedOUs, groupDN, groupName) {
			return true
		}
	}
	return false
}

// CanEditUserField checks if at least one matched role allows editing fieldName on targetDN.
func (p *EffectivePolicy) CanEditUserField(targetDN, fieldName string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		if !containsStr(r.Capabilities.Users, config.ActionUpdate) && !containsStr(r.Capabilities.Users, config.ActionCreate) {
			continue
		}
		if targetDN != "" && !ouAllowed(r.Scope.AllowedOUs, targetDN) {
			continue
		}
		if fieldMatched(r.Fields.Users.Editable, fieldName) {
			return true
		}
	}
	return false
}

// IsFieldVisible checks if fieldName is visible to the actor.
func (p *EffectivePolicy) IsFieldVisible(fieldName string) bool {
	if p == nil {
		return false
	}
	return fieldMatched(p.VisibleFields, fieldName)
}

func roleMatches(matchGroups []string, normalizedUserGroups map[string]bool) bool {
	for _, mg := range matchGroups {
		mg = strings.TrimSpace(mg)
		if mg == "" {
			continue
		}
		if normalizedUserGroups[normalizeDN(mg)] {
			return true
		}
		if cn := extractFirstRDNValue(mg); cn != "" && normalizedUserGroups[strings.ToLower(cn)] {
			return true
		}
	}
	return false
}
