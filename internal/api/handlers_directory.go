package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
)

type groupView struct {
	directory.Group
	CanManageMembers bool `json:"can_manage_members"`
	CanUpdate        bool `json:"can_update"`
	CanDelete        bool `json:"can_delete"`
	CanMove          bool `json:"can_move"`
}

type groupListResponse struct {
	directory.PageResult[groupView]
	HasAssignableSystemGroups *bool `json:"has_assignable_system_groups,omitempty"`
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanGroup(config.ActionRead, "") && !actor.Policy.CanUser(config.ActionManageGroups, "") {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to list groups")
		return
	}

	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	scopeFilter := directory.NormalizeObjectScope(q.Get("scope"))
	onlyAssignable := q.Get("assignable") == "true"
	driverScope := scopeFilter
	if onlyAssignable {
		driverScope = ""
	}

	start := time.Now()
	res, err := s.driver.ListGroups(r.Context(), directory.GroupQuery{
		Search:        q.Get("search"),
		BaseOU:        strings.TrimSpace(q.Get("ou")),
		Kind:          strings.TrimSpace(q.Get("kind")),
		Scope:         driverScope,
		GroupCategory: directory.NormalizeGroupCategory(q.Get("category")),
		GroupScope:    directory.NormalizeGroupScope(q.Get("group_scope")),
		All:           true,
	})
	s.metrics.ObserveLDAP(s.driver.Name(), "list_groups", err, time.Since(start))
	if err != nil {
		writeDirError(w, err)
		return
	}

	hasAssignableSystemGroups := false
	views := make([]groupView, 0, len(res.Items))
	for _, g := range res.Items {
		canManage := actor.Policy.CanManageGroupMembership("", g.DN, g.Name)
		if onlyAssignable && g.System && canManage {
			hasAssignableSystemGroups = true
		}
		if !directory.MatchesObjectScope(scopeFilter, g.System) {
			continue
		}
		if onlyAssignable && !canManage {
			continue
		}
		views = append(views, groupView{
			Group:            g,
			CanManageMembers: canManage,
			CanUpdate:        actor.Policy.CanGroup(config.ActionUpdate, g.DN) && !g.Protected,
			CanDelete:        actor.Policy.CanGroup(config.ActionDelete, g.DN) && !g.Protected,
			CanMove:          actor.Policy.CanGroup(config.ActionMove, g.DN) && !g.Protected,
		})
	}
	resp := groupListResponse{
		PageResult: *directory.Paginate(views, page, pageSize),
	}
	if onlyAssignable {
		resp.HasAssignableSystemGroups = new(hasAssignableSystemGroups)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanGroup(config.ActionRead, "") {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to view group details")
		return
	}
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	start := time.Now()
	g, err := s.driver.GetGroup(r.Context(), dn)
	s.metrics.ObserveLDAP(s.driver.Name(), "get_group", err, time.Since(start))
	if err != nil {
		writeDirError(w, err)
		return
	}
	if len(g.MemberOf) > 0 {
		parents := make([]directory.GroupRef, len(g.MemberOf))
		for i, pg := range g.MemberOf {
			pg.CanManageMembers = new(actor.Policy.CanManageGroupMembership(g.DN, pg.DN, pg.Name))
			parents[i] = pg
		}
		g.MemberOf = parents
	}
	writeJSON(w, http.StatusOK, groupView{
		Group:            *g,
		CanManageMembers: actor.Policy.CanManageGroupMembership("", g.DN, g.Name),
		CanUpdate:        actor.Policy.CanGroup(config.ActionUpdate, g.DN) && !g.Protected,
		CanDelete:        actor.Policy.CanGroup(config.ActionDelete, g.DN) && !g.Protected,
		CanMove:          actor.Policy.CanGroup(config.ActionMove, g.DN) && !g.Protected,
	})
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	var in directory.CreateGroupInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid group payload: "+err.Error())
		return
	}
	if strings.TrimSpace(in.Mail) != "" {
		if err := directory.ValidateEmail(in.Mail); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
			return
		}
	}
	if strings.TrimSpace(in.TargetOU) == "" {
		if actor.Policy.DefaultGroupOU != "" {
			in.TargetOU = actor.Policy.DefaultGroupOU
		} else {
			in.TargetOU = s.cfg.LDAP.GroupBaseDN
		}
	}
	if !actor.Policy.CanGroup(config.ActionCreate, in.TargetOU) {
		s.auditEvent(actor, "group.create", in.TargetOU, map[string]any{"name": in.Name}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to create groups in this OU")
		return
	}

	start := time.Now()
	g, err := s.driver.CreateGroup(r.Context(), in)
	s.metrics.ObserveLDAP(s.driver.Name(), "create_group", err, time.Since(start))
	s.auditEvent(actor, "group.create", in.TargetOU, map[string]any{
		"name":           in.Name,
		"kind":           in.Kind,
		"group_category": in.GroupCategory,
		"group_scope":    in.GroupScope,
		"mail":           in.Mail,
	}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, g)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanGroup(config.ActionUpdate, dn) {
		s.auditEvent(actor, "group.update", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to update this group")
		return
	}
	var in directory.UpdateGroupInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid update payload")
		return
	}
	if in.Mail != nil && strings.TrimSpace(*in.Mail) != "" {
		if err := directory.ValidateEmail(*in.Mail); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
			return
		}
	}
	start := time.Now()
	g, err := s.driver.UpdateGroup(r.Context(), dn, in)
	s.metrics.ObserveLDAP(s.driver.Name(), "update_group", err, time.Since(start))
	s.auditEvent(actor, "group.update", dn, map[string]any{
		"description":    in.Description,
		"mail":           in.Mail,
		"group_category": in.GroupCategory,
		"group_scope":    in.GroupScope,
		"gid_number":     in.GIDNumber,
	}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleMoveGroup(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var req struct {
		TargetOU string `json:"target_ou"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.TargetOU) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "target_ou is required")
		return
	}
	if !actor.Policy.CanGroup(config.ActionMove, dn) || !actor.Policy.CanGroup(config.ActionMove, req.TargetOU) {
		s.auditEvent(actor, "group.move", dn, map[string]any{"target_ou": req.TargetOU}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to move group")
		return
	}
	start := time.Now()
	newDN, err := s.driver.MoveObject(r.Context(), dn, req.TargetOU)
	s.metrics.ObserveLDAP(s.driver.Name(), "move_group", err, time.Since(start))
	s.auditEvent(actor, "group.move", dn, map[string]any{"target_ou": req.TargetOU, "new_dn": newDN}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"dn": newDN, "id": directory.EncodeDN(newDN)})
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanGroup(config.ActionDelete, dn) {
		s.auditEvent(actor, "group.delete", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to delete groups")
		return
	}
	var req struct {
		ConfirmName string `json:"confirm_name"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.ConfirmName) == "" {
		writeError(w, http.StatusBadRequest, "confirmation_required", "confirm_name matching the group name is required")
		return
	}
	g, err := s.driver.GetGroup(r.Context(), dn)
	if err != nil {
		writeDirError(w, err)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(req.ConfirmName), g.Name) {
		writeError(w, http.StatusBadRequest, "confirmation_mismatch", "Confirmation name does not match group name")
		return
	}

	start := time.Now()
	err = s.driver.DeleteGroup(r.Context(), dn)
	s.metrics.ObserveLDAP(s.driver.Name(), "delete_group", err, time.Since(start))
	s.auditEvent(actor, "group.delete", dn, map[string]any{"name": g.Name}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAddGroupMember(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	groupDN, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var req struct {
		MemberDN string `json:"member_dn"`
		MemberID string `json:"member_id"`
		UserDN   string `json:"user_dn"`
		UserID   string `json:"user_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid request body")
		return
	}
	memberDN := strings.TrimSpace(req.MemberDN)
	if memberDN == "" && req.MemberID != "" {
		memberDN, err = directory.DecodeDN(req.MemberID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_member_id", err.Error())
			return
		}
	}
	if memberDN == "" {
		memberDN = strings.TrimSpace(req.UserDN)
	}
	if memberDN == "" && req.UserID != "" {
		memberDN, err = directory.DecodeDN(req.UserID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_user_id", err.Error())
			return
		}
	}
	if memberDN == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "member_dn/member_id or user_dn/user_id is required")
		return
	}
	if !actor.Policy.CanManageGroupMembership(memberDN, groupDN, directory.FirstRDNValue(groupDN)) {
		s.auditEvent(actor, "group.add_member", groupDN, map[string]any{"member_dn": memberDN}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Your role cannot modify membership of this group")
		return
	}
	start := time.Now()
	err = s.driver.AddGroupMember(r.Context(), groupDN, memberDN)
	s.metrics.ObserveLDAP(s.driver.Name(), "add_group_member", err, time.Since(start))
	s.auditEvent(actor, "group.add_member", groupDN, map[string]any{"member_dn": memberDN}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "added"})
}

func (s *Server) handleRemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	groupDN, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	memberDN, err := directory.DecodeDN(chi.URLParam(r, "memberId"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_member_id", err.Error())
		return
	}
	if !actor.Policy.CanManageGroupMembership(memberDN, groupDN, directory.FirstRDNValue(groupDN)) {
		s.auditEvent(actor, "group.remove_member", groupDN, map[string]any{"member_dn": memberDN}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Your role cannot modify membership of this group")
		return
	}
	start := time.Now()
	err = s.driver.RemoveGroupMember(r.Context(), groupDN, memberDN)
	s.metrics.ObserveLDAP(s.driver.Name(), "remove_group_member", err, time.Since(start))
	s.auditEvent(actor, "group.remove_member", groupDN, map[string]any{"member_dn": memberDN}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *Server) handleListEffectiveGroupMembers(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanGroup(config.ActionRead, "") {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to view group members")
		return
	}
	groupDN, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	if pageSize <= 0 {
		pageSize = 50
	}

	start := time.Now()
	res, err := s.driver.ListEffectiveGroupMembers(r.Context(), groupDN, page, pageSize)
	s.metrics.ObserveLDAP(s.driver.Name(), "list_effective_group_members", err, time.Since(start))
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOUTree(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanOU(config.ActionRead, "") && !actor.Policy.CanUser(config.ActionRead, "") {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to view OU tree")
		return
	}
	start := time.Now()
	tree, err := s.driver.ListOUTree(r.Context(), s.cfg.LDAP.BaseDN)
	s.metrics.ObserveLDAP(s.driver.Name(), "list_ou_tree", err, time.Since(start))
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tree": tree})
}

func (s *Server) handleCreateOU(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	var req struct {
		ParentDN    string `json:"parent_dn"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	if strings.TrimSpace(req.ParentDN) == "" {
		req.ParentDN = s.cfg.LDAP.BaseDN
	}
	if !actor.Policy.CanOU(config.ActionCreate, req.ParentDN) {
		s.auditEvent(actor, "ou.create", req.ParentDN, map[string]any{"name": req.Name}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to create OUs here")
		return
	}
	start := time.Now()
	node, err := s.driver.CreateOU(r.Context(), req.ParentDN, req.Name, req.Description)
	s.metrics.ObserveLDAP(s.driver.Name(), "create_ou", err, time.Since(start))
	s.auditEvent(actor, "ou.create", req.ParentDN, map[string]any{"name": req.Name}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, node)
}

func (s *Server) handleRenameOU(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	if !actor.Policy.CanOU(config.ActionRename, dn) {
		s.auditEvent(actor, "ou.rename", dn, map[string]any{"name": req.Name}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to rename OU")
		return
	}
	start := time.Now()
	newDN, err := s.driver.RenameOU(r.Context(), dn, req.Name)
	s.metrics.ObserveLDAP(s.driver.Name(), "rename_ou", err, time.Since(start))
	s.auditEvent(actor, "ou.rename", dn, map[string]any{"new_name": req.Name, "new_dn": newDN}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"dn": newDN, "id": directory.EncodeDN(newDN)})
}

func (s *Server) handleDeleteOU(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanOU(config.ActionDelete, dn) {
		s.auditEvent(actor, "ou.delete", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to delete OU")
		return
	}
	start := time.Now()
	err = s.driver.DeleteOU(r.Context(), dn)
	s.metrics.ObserveLDAP(s.driver.Name(), "delete_ou", err, time.Since(start))
	s.auditEvent(actor, "ou.delete", dn, nil, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleNextPOSIXID(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanUser(config.ActionCreate, "") && !actor.Policy.CanGroup(config.ActionCreate, "") && !actor.Policy.CanUser(config.ActionUpdate, "") {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions")
		return
	}
	kind := directory.POSIXIDUID
	if strings.EqualFold(r.URL.Query().Get("type"), "gid") {
		kind = directory.POSIXIDGID
	}
	id, err := s.driver.NextFreePOSIXID(r.Context(), kind)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": kind, "id": id})
}

func (s *Server) handleCheckPOSIXID(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanUser(config.ActionRead, "") {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions")
		return
	}
	kind := directory.POSIXIDUID
	if strings.EqualFold(r.URL.Query().Get("type"), "gid") {
		kind = directory.POSIXIDGID
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "valid positive integer id is required")
		return
	}
	excludeDN := ""
	if exID := r.URL.Query().Get("exclude_id"); exID != "" {
		excludeDN, _ = directory.DecodeDN(exID)
	}
	unique, err := s.driver.CheckPOSIXIDUnique(r.Context(), kind, id, excludeDN)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": kind, "id": id, "unique": unique})
}

func (s *Server) handleRBACMatrix(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanRBAC(config.ActionRead) {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to view RBAC matrix")
		return
	}
	rc := &config.RolesConfig{Roles: s.rbac.AllRoles()}
	yamlBytes, err := rc.MarshalYAMLBytes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "marshal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"roles":            rc.Roles,
		"yaml":             string(yamlBytes),
		"helm_values_yaml": wrapRolesHelmValues(string(yamlBytes)),
		"configmap_yaml":   wrapRolesConfigMap(string(yamlBytes)),
	})
}

func (s *Server) handleRBACValidate(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanRBAC(config.ActionExport) && !actor.Policy.CanRBAC(config.ActionRead) {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to validate RBAC YAML")
		return
	}
	var req struct {
		YAML  string                  `json:"yaml"`
		Roles []config.RoleDefinition `json:"roles"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid request body")
		return
	}

	var rc *config.RolesConfig
	var err error
	if strings.TrimSpace(req.YAML) != "" {
		rc, err = config.ParseRolesYAML([]byte(req.YAML))
	} else {
		rc = &config.RolesConfig{Roles: req.Roles}
		err = rc.Validate()
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	out, err := rc.MarshalYAMLBytes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "marshal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":            true,
		"roles":            rc.Roles,
		"yaml":             string(out),
		"helm_values_yaml": wrapRolesHelmValues(string(out)),
		"configmap_yaml":   wrapRolesConfigMap(string(out)),
	})
}

func wrapRolesHelmValues(rolesYAML string) string {
	var b strings.Builder
	b.WriteString("rolesYAML: |\n")
	for line := range strings.SplitSeq(strings.TrimRight(rolesYAML, "\n"), "\n") {
		if line == "" {
			b.WriteByte('\n')
			continue
		}
		fmt.Fprintf(&b, "  %s\n", line)
	}
	return b.String()
}

func wrapRolesConfigMap(rolesYAML string) string {
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ldapforge-roles\ndata:\n  roles.yaml: |\n")
	for line := range strings.SplitSeq(strings.TrimRight(rolesYAML, "\n"), "\n") {
		if line == "" {
			b.WriteByte('\n')
			continue
		}
		fmt.Fprintf(&b, "    %s\n", line)
	}
	return b.String()
}
