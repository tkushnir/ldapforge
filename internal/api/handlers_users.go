package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
	"github.com/tkushnir/ldapforge/internal/rbac"
)

const maxAvatarUploadBytes = 8 << 20 // 8 MiB raw upload cap before server-side resize/re-encode.

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	if !actor.Policy.CanUser(config.ActionRead, "") {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to list users")
		return
	}

	q := r.URL.Query()
	baseOU := strings.TrimSpace(q.Get("ou"))
	if baseOU != "" && !actor.Policy.CanUser(config.ActionRead, baseOU) {
		writeError(w, http.StatusForbidden, "forbidden", "OU outside your allowed role scope")
		return
	}
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	posixFilter := strings.ToLower(strings.TrimSpace(q.Get("posix")))
	if posixFilter != "" && !actor.Policy.IsFieldVisible("posix") && !actor.Policy.IsFieldVisible("uidNumber") {
		posixFilter = ""
	}
	scopeFilter := directory.NormalizeObjectScope(q.Get("scope"))
	fieldFilters, err := parseUserListFilters(q, actor.Policy)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// Fetch all matching users across baseOU (or BaseDN) and filter by RBAC OU scope
	// before final pagination so directories with >200 users are never truncated.
	start := time.Now()
	allRes, err := s.driver.ListUsers(r.Context(), directory.UserQuery{
		Search:       q.Get("search"),
		BaseOU:       baseOU,
		Status:       q.Get("status"),
		POSIX:        posixFilter,
		Scope:        scopeFilter,
		FieldFilters: fieldFilters,
		All:          true,
	})
	s.metrics.ObserveLDAP(s.driver.Name(), "list_users", err, time.Since(start))
	if err != nil {
		writeDirError(w, err)
		return
	}

	visible := make([]directory.User, 0, len(allRes.Items))
	for _, u := range allRes.Items {
		if !actor.Policy.CanUser(config.ActionRead, u.DN) {
			continue
		}
		if !directory.MatchesObjectScope(scopeFilter, u.System) {
			continue
		}
		masked := maskUserFields(u, actor.Policy)
		switch posixFilter {
		case "with":
			if !masked.POSIX.HasAccount() {
				continue
			}
		case "without":
			if masked.POSIX.HasAccount() {
				continue
			}
		}
		if len(fieldFilters) > 0 && !directory.MatchesUserFieldFilters(masked, fieldFilters) {
			continue
		}
		visible = append(visible, masked)
	}

	writeJSON(w, http.StatusOK, directory.Paginate(visible, page, pageSize))
}

func parseUserListFilters(q url.Values, p *rbac.EffectivePolicy) ([]directory.UserFieldFilter, error) {
	var parsed []directory.UserFieldFilter

	if dept := strings.TrimSpace(q.Get("department")); dept != "" {
		parsed = append(parsed, directory.UserFieldFilter{
			Field: "department",
			Op:    directory.FilterOpContains,
			Value: dept,
		})
	}

	presenceParams := []struct {
		param string
		field string
	}{
		{"has_other_mailbox", "otherMailbox"},
		{"has_telephone", "telephoneNumber"},
		{"has_mobile", "mobile"},
		{"has_mail", "mail"},
		{"has_avatar", "avatar"},
		{"has_telegram", "telegram"},
	}
	for _, sp := range presenceParams {
		raw := strings.TrimSpace(q.Get(sp.param))
		if raw == "" {
			continue
		}
		op := directory.NormalizeUserFilterOp(raw)
		if op != directory.FilterOpPresent && op != directory.FilterOpEmpty {
			return nil, fmt.Errorf("invalid value %q for %s (expected with/present or without/empty)", raw, sp.param)
		}
		parsed = append(parsed, directory.UserFieldFilter{
			Field: sp.field,
			Op:    op,
		})
	}

	for _, expr := range q["filter"] {
		if strings.TrimSpace(expr) == "" {
			continue
		}
		f, err := directory.ParseUserFieldFilter(expr)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, f)
	}

	if len(parsed) == 0 {
		return nil, nil
	}

	// Enforce RBAC visible_fields strictly so hidden attributes cannot be probed via filter parameters.
	allowed := make([]directory.UserFieldFilter, 0, len(parsed))
	for _, f := range parsed {
		if isUserFilterFieldVisible(p, f.Field) {
			allowed = append(allowed, f)
		}
	}
	return allowed, nil
}

func isUserFilterFieldVisible(p *rbac.EffectivePolicy, field string) bool {
	if p == nil {
		return false
	}
	return slices.ContainsFunc(directory.UserFilterFieldRBACNames(field), p.IsFieldVisible)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionRead, dn) {
		writeError(w, http.StatusForbidden, "forbidden", "User is outside your role scope")
		return
	}

	start := time.Now()
	u, err := s.driver.GetUser(r.Context(), dn)
	s.metrics.ObserveLDAP(s.driver.Name(), "get_user", err, time.Since(start))
	if err != nil {
		writeDirError(w, err)
		return
	}
	masked := maskUserFields(*u, actor.Policy)
	writeJSON(w, http.StatusOK, masked)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	var in directory.CreateUserInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid user payload: "+err.Error())
		return
	}

	if strings.TrimSpace(in.CN) == "" && strings.TrimSpace(in.Name) != "" {
		in.CN = in.Name
	}
	if in.POSIX != nil && strings.TrimSpace(in.POSIX.Gecos) != "" {
		if err := directory.ValidateGecos(strings.TrimSpace(in.POSIX.Gecos)); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_gecos", err.Error())
			return
		}
	}
	if strings.TrimSpace(in.OtherMailbox) != "" {
		if err := directory.ValidateEmail(in.OtherMailbox); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
			return
		}
	}

	if strings.TrimSpace(in.TargetOU) == "" {
		if actor.Policy.DefaultUserOU != "" {
			in.TargetOU = actor.Policy.DefaultUserOU
		} else {
			in.TargetOU = s.cfg.LDAP.UserBaseDN
		}
	}

	if !actor.Policy.CanUser(config.ActionCreate, in.TargetOU) {
		s.auditEvent(actor, "user.create", in.TargetOU, map[string]any{"username": in.Username}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "You do not have permission to create users in this OU")
		return
	}

	// Verify requested initial groups against RBAC allowed/denied group rules.
	for _, gdn := range in.Groups {
		if !actor.Policy.CanManageGroupMembership(in.TargetOU, gdn, directory.FirstRDNValue(gdn)) {
			s.auditEvent(actor, "user.create", in.TargetOU, map[string]any{"username": in.Username, "group": gdn}, errDenied)
			writeError(w, http.StatusForbidden, "forbidden", fmt.Sprintf("You cannot assign group %q", directory.FirstRDNValue(gdn)))
			return
		}
	}

	start := time.Now()
	u, err := s.driver.CreateUser(r.Context(), in)
	s.metrics.ObserveLDAP(s.driver.Name(), "create_user", err, time.Since(start))
	auditAttrs := map[string]any{
		"username":  in.Username,
		"target_ou": in.TargetOU,
		"groups":    in.Groups,
		"password":  in.Password, // redacted automatically by audit logger
	}
	if err != nil {
		s.auditEvent(actor, "user.create", in.TargetOU, auditAttrs, err)
		writeDirError(w, err)
		return
	}
	s.auditEvent(actor, "user.create", u.DN, auditAttrs, nil)
	writeJSON(w, http.StatusCreated, maskUserFields(*u, actor.Policy))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionUpdate, dn) {
		s.auditEvent(actor, "user.update", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to update this user")
		return
	}

	var in directory.UpdateUserInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid update payload: "+err.Error())
		return
	}

	if in.CN == nil && in.Name != nil {
		in.CN = in.Name
	}
	if in.CN != nil && strings.TrimSpace(*in.CN) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "Attribute \"cn\" (name) cannot be empty")
		return
	}
	if in.POSIX != nil && strings.TrimSpace(in.POSIX.Gecos) != "" {
		if err := directory.ValidateGecos(strings.TrimSpace(in.POSIX.Gecos)); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_gecos", err.Error())
			return
		}
	}
	if in.OtherMailbox != nil && strings.TrimSpace(*in.OtherMailbox) != "" {
		if err := directory.ValidateEmail(*in.OtherMailbox); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
			return
		}
	}

	// Enforce per-field RBAC editing restrictions.
	changed := map[string]any{}
	checkField := func(name string, ptr *string, aliases ...string) bool {
		if ptr == nil {
			return true
		}
		allowed := actor.Policy.CanEditUserField(dn, name)
		for _, alias := range aliases {
			if allowed {
				break
			}
			allowed = actor.Policy.CanEditUserField(dn, alias)
		}
		if !allowed {
			s.auditEvent(actor, "user.update", dn, map[string]any{"blocked_field": name}, errDenied)
			writeError(w, http.StatusForbidden, "field_forbidden", fmt.Sprintf("Your role cannot edit attribute %q", name))
			return false
		}
		changed[name] = *ptr
		return true
	}

	if !checkField("cn", in.CN, "name") ||
		!checkField("displayName", in.DisplayName) ||
		!checkField("givenName", in.GivenName) ||
		!checkField("middleName", in.MiddleName) ||
		!checkField("sn", in.Surname) ||
		!checkField("mail", in.Email) ||
		!checkField("otherMailbox", in.OtherMailbox) ||
		!checkField("telephoneNumber", in.TelephoneNumber) ||
		!checkField("mobile", in.Mobile) ||
		!checkField("title", in.Title) ||
		!checkField("department", in.Department) ||
		!checkField("physicalDeliveryOfficeName", in.Office, "office") ||
		!checkField("roomNumber", in.RoomNumber) ||
		!checkField("company", in.Company) ||
		!checkField("l", in.Locality, "locality") ||
		!checkField("telegram", in.Telegram) ||
		!checkField("description", in.Description) {
		return
	}
	if in.POSIX != nil {
		onlyGecos := in.POSIX.UIDNumber == nil && in.POSIX.GIDNumber == nil &&
			in.POSIX.HomeDirectory == "" && in.POSIX.LoginShell == "" &&
			(in.POSIX.Gecos != "" || in.POSIX.ClearGecos)
		canPOSIX := actor.Policy.CanEditUserField(dn, "posix") || actor.Policy.CanEditUserField(dn, "uidNumber")
		if !canPOSIX && (!onlyGecos || !actor.Policy.CanEditUserField(dn, "gecos")) {
			s.auditEvent(actor, "user.update", dn, map[string]any{"blocked_field": "posix"}, errDenied)
			writeError(w, http.StatusForbidden, "field_forbidden", "Your role cannot edit POSIX attributes")
			return
		}
		changed["posix"] = in.POSIX
	}

	start := time.Now()
	u, err := s.driver.UpdateUser(r.Context(), dn, in)
	s.metrics.ObserveLDAP(s.driver.Name(), "update_user", err, time.Since(start))
	s.auditEvent(actor, "user.update", dn, changed, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, maskUserFields(*u, actor.Policy))
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionResetPassword, dn) {
		s.auditEvent(actor, "user.reset_password", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to reset password")
		return
	}

	var req struct {
		Password           string `json:"password"`
		MustChangePassword bool   `json:"must_change_password"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Password) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "New password is required")
		return
	}

	start := time.Now()
	err = s.driver.SetPassword(r.Context(), dn, req.Password, req.MustChangePassword)
	s.metrics.ObserveLDAP(s.driver.Name(), "set_password", err, time.Since(start))
	s.auditEvent(actor, "user.reset_password", dn, map[string]any{
		"password":             req.Password,
		"must_change_password": req.MustChangePassword,
	}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "password_updated"})
}

func (s *Server) handleUpdateUAC(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}

	var flags directory.UACUpdate
	if err := decodeJSON(r, &flags); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid UAC flags payload")
		return
	}

	allowed := actor.Policy.CanUser(config.ActionUpdate, dn) ||
		(flags.Enabled != nil && actor.Policy.CanUser(config.ActionDisable, dn))
	if !allowed {
		s.auditEvent(actor, "user.uac_update", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to update account flags")
		return
	}

	start := time.Now()
	err = s.driver.SetUserFlags(r.Context(), dn, flags)
	s.metrics.ObserveLDAP(s.driver.Name(), "set_uac", err, time.Since(start))
	s.auditEvent(actor, "user.uac_update", dn, map[string]any{"flags": flags}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	u, err := s.driver.GetUser(r.Context(), dn)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, maskUserFields(*u, actor.Policy))
}

func (s *Server) handleUnlockUser(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionUnlock, dn) {
		s.auditEvent(actor, "user.unlock", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to unlock accounts")
		return
	}

	start := time.Now()
	err = s.driver.UnlockUser(r.Context(), dn)
	s.metrics.ObserveLDAP(s.driver.Name(), "unlock_user", err, time.Since(start))
	s.auditEvent(actor, "user.unlock", dn, nil, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "unlocked"})
}

func (s *Server) handleDisableUser(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionDisable, dn) {
		s.auditEvent(actor, "user.disable", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to disable this account")
		return
	}

	var req struct {
		MoveToArchive bool `json:"move_to_archive"`
	}
	_ = decodeJSON(r, &req)
	archiveOU := ""
	if req.MoveToArchive {
		archiveOU = s.cfg.Guardrails.ArchiveOU
	}

	start := time.Now()
	err = s.driver.DisableUser(r.Context(), dn, archiveOU)
	s.metrics.ObserveLDAP(s.driver.Name(), "disable_user", err, time.Since(start))
	s.auditEvent(actor, "user.disable", dn, map[string]any{"archive_ou": archiveOU}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

func (s *Server) handleMoveUser(w http.ResponseWriter, r *http.Request) {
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
	if !actor.Policy.CanUser(config.ActionMove, dn) || !actor.Policy.CanUser(config.ActionMove, req.TargetOU) {
		s.auditEvent(actor, "user.move", dn, map[string]any{"target_ou": req.TargetOU}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to move user to target OU")
		return
	}

	start := time.Now()
	newDN, err := s.driver.MoveObject(r.Context(), dn, req.TargetOU)
	s.metrics.ObserveLDAP(s.driver.Name(), "move_user", err, time.Since(start))
	s.auditEvent(actor, "user.move", dn, map[string]any{"target_ou": req.TargetOU, "new_dn": newDN}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"dn": newDN, "id": directory.EncodeDN(newDN)})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionDelete, dn) {
		s.auditEvent(actor, "user.delete", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Hard delete is restricted to authorized administrators")
		return
	}

	var req struct {
		ConfirmName string `json:"confirm_name"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.ConfirmName) == "" {
		writeError(w, http.StatusBadRequest, "confirmation_required", "confirm_name matching the username is required for hard delete")
		return
	}

	u, err := s.driver.GetUser(r.Context(), dn)
	if err != nil {
		writeDirError(w, err)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(req.ConfirmName), u.Username) {
		writeError(w, http.StatusBadRequest, "confirmation_mismatch", "Confirmation name does not match target username")
		return
	}

	start := time.Now()
	err = s.driver.DeleteUser(r.Context(), dn)
	s.metrics.ObserveLDAP(s.driver.Name(), "delete_user", err, time.Since(start))
	s.auditEvent(actor, "user.delete", dn, map[string]any{"username": u.Username}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAddUserGroup(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	userDN, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var req struct {
		GroupDN string `json:"group_dn"`
		GroupID string `json:"group_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid request body")
		return
	}
	groupDN := strings.TrimSpace(req.GroupDN)
	if groupDN == "" && req.GroupID != "" {
		groupDN, err = directory.DecodeDN(req.GroupID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_group_id", err.Error())
			return
		}
	}
	if groupDN == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "group_dn or group_id is required")
		return
	}

	if !actor.Policy.CanManageGroupMembership(userDN, groupDN, directory.FirstRDNValue(groupDN)) {
		s.auditEvent(actor, "user.add_group", userDN, map[string]any{"group_dn": groupDN}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Your role cannot assign this group")
		return
	}

	start := time.Now()
	err = s.driver.AddGroupMember(r.Context(), groupDN, userDN)
	s.metrics.ObserveLDAP(s.driver.Name(), "add_group_member", err, time.Since(start))
	s.auditEvent(actor, "user.add_group", userDN, map[string]any{"group_dn": groupDN}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "added"})
}

func (s *Server) handleRemoveUserGroup(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	userDN, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	groupDN, err := directory.DecodeDN(chi.URLParam(r, "groupId"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_group_id", err.Error())
		return
	}
	if !actor.Policy.CanManageGroupMembership(userDN, groupDN, directory.FirstRDNValue(groupDN)) {
		s.auditEvent(actor, "user.remove_group", userDN, map[string]any{"group_dn": groupDN}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Your role cannot remove membership from this group")
		return
	}

	start := time.Now()
	err = s.driver.RemoveGroupMember(r.Context(), groupDN, userDN)
	s.metrics.ObserveLDAP(s.driver.Name(), "remove_group_member", err, time.Since(start))
	s.auditEvent(actor, "user.remove_group", userDN, map[string]any{"group_dn": groupDN}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *Server) handleSetUserPrimaryGroup(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	userDN, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	var req struct {
		GroupDN string `json:"group_dn"`
		GroupID string `json:"group_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid request body")
		return
	}
	groupDN := strings.TrimSpace(req.GroupDN)
	if groupDN == "" && req.GroupID != "" {
		groupDN, err = directory.DecodeDN(req.GroupID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_group_id", err.Error())
			return
		}
	}
	if groupDN == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "group_dn or group_id is required")
		return
	}

	if !actor.Policy.CanManageGroupMembership(userDN, groupDN, directory.FirstRDNValue(groupDN)) {
		s.auditEvent(actor, "user.set_primary_group", userDN, map[string]any{"group_dn": groupDN}, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Your role cannot assign this primary group")
		return
	}

	start := time.Now()
	err = s.driver.SetUserPrimaryGroup(r.Context(), userDN, groupDN)
	s.metrics.ObserveLDAP(s.driver.Name(), "set_user_primary_group", err, time.Since(start))
	s.auditEvent(actor, "user.set_primary_group", userDN, map[string]any{"group_dn": groupDN}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	u, err := s.driver.GetUser(r.Context(), userDN)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, maskUserFields(*u, actor.Policy))
}

func maskUserFields(u directory.User, p *rbac.EffectivePolicy) directory.User {
	if p == nil {
		return u
	}
	if !p.IsFieldVisible("cn") && !p.IsFieldVisible("name") {
		u.CN = ""
	}
	if !p.IsFieldVisible("displayName") {
		u.DisplayName = ""
	}
	if !p.IsFieldVisible("givenName") {
		u.GivenName = ""
	}
	if !p.IsFieldVisible("middleName") {
		u.MiddleName = ""
	}
	if !p.IsFieldVisible("sn") {
		u.Surname = ""
	}
	if !p.IsFieldVisible("mail") {
		u.Email = ""
	}
	if !p.IsFieldVisible("otherMailbox") {
		u.OtherMailbox = ""
	}
	if !p.IsFieldVisible("telephoneNumber") {
		u.TelephoneNumber = ""
	}
	if !p.IsFieldVisible("mobile") {
		u.Mobile = ""
	}
	if !p.IsFieldVisible("title") {
		u.Title = ""
	}
	if !p.IsFieldVisible("department") {
		u.Department = ""
	}
	if !p.IsFieldVisible("physicalDeliveryOfficeName") && !p.IsFieldVisible("office") {
		u.Office = ""
	}
	if !p.IsFieldVisible("roomNumber") {
		u.RoomNumber = ""
	}
	if !p.IsFieldVisible("company") {
		u.Company = ""
	}
	if !p.IsFieldVisible("l") && !p.IsFieldVisible("locality") {
		u.Locality = ""
	}
	if !p.IsFieldVisible("telegram") {
		u.Telegram = ""
	}
	if !p.IsFieldVisible("description") {
		u.Description = ""
	}
	if !isAvatarVisible(p) {
		u.HasAvatar = false
		u.AvatarETag = ""
	}
	if !p.IsFieldVisible("posix") && !p.IsFieldVisible("uidNumber") && !p.IsFieldVisible("gecos") {
		u.POSIX = nil
	}
	if u.PrimaryGroup != nil {
		pg := *u.PrimaryGroup
		pg.CanManageMembers = new(p.CanManageGroupMembership(u.DN, pg.DN, pg.Name))
		u.PrimaryGroup = &pg
	}
	if len(u.Groups) > 0 {
		groups := make([]directory.GroupRef, len(u.Groups))
		for i, g := range u.Groups {
			g.CanManageMembers = new(p.CanManageGroupMembership(u.DN, g.DN, g.Name))
			groups[i] = g
		}
		u.Groups = groups
	}
	return u
}

func isAvatarVisible(p *rbac.EffectivePolicy) bool {
	if p == nil {
		return false
	}
	return p.IsFieldVisible("avatar") || p.IsFieldVisible("thumbnailPhoto") || p.IsFieldVisible("jpegPhoto")
}

func isAvatarEditable(p *rbac.EffectivePolicy, dn string) bool {
	if p == nil {
		return false
	}
	return p.CanEditUserField(dn, "avatar") || p.CanEditUserField(dn, "thumbnailPhoto") || p.CanEditUserField(dn, "jpegPhoto")
}

func (s *Server) handleGetUserAvatar(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionRead, dn) || !isAvatarVisible(actor.Policy) {
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to view this user's avatar")
		return
	}
	s.serveUserAvatar(w, r, dn)
}

func (s *Server) serveUserAvatar(w http.ResponseWriter, r *http.Request, dn string) {
	start := time.Now()
	raw, contentType, err := s.driver.GetUserAvatar(r.Context(), dn)
	s.metrics.ObserveLDAP(s.driver.Name(), "get_user_avatar", err, time.Since(start))
	if err != nil {
		writeDirError(w, err)
		return
	}

	etag := `"` + directory.AvatarETag(raw) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, max-age=300")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw) //nolint:gosec // G705: raw image bytes served with sniffed image/* Content-Type and nosniff header
}

func (s *Server) handleSetUserAvatar(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionUpdate, dn) || !isAvatarEditable(actor.Policy, dn) {
		s.auditEvent(actor, "user.avatar.update", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to update this user's avatar")
		return
	}

	raw, err := readUploadedAvatarBytes(w, r)
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeError(w, http.StatusRequestEntityTooLarge, "avatar_too_large", "Uploaded image exceeds maximum raw upload size (8 MB)")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_avatar", err.Error())
		return
	}
	if len(raw) > maxAvatarUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "avatar_too_large", "Uploaded image exceeds maximum raw upload size (8 MB)")
		return
	}

	processed, err := directory.ProcessAvatar(raw, s.cfg.Avatar.MaxSizePx, s.cfg.Avatar.MaxBytes)
	if err != nil {
		s.auditEvent(actor, "user.avatar.update", dn, map[string]any{"raw_bytes": len(raw)}, err)
		writeDirError(w, err)
		return
	}

	start := time.Now()
	err = s.driver.SetUserAvatar(r.Context(), dn, processed.Data)
	s.metrics.ObserveLDAP(s.driver.Name(), "set_user_avatar", err, time.Since(start))
	s.auditEvent(actor, "user.avatar.update", dn, map[string]any{
		"content_type": processed.ContentType,
		"width":        processed.Width,
		"height":       processed.Height,
		"bytes":        len(processed.Data),
	}, err)
	if err != nil {
		writeDirError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"has_avatar":   true,
		"avatar_etag":  processed.ETag,
		"content_type": processed.ContentType,
		"width":        processed.Width,
		"height":       processed.Height,
		"bytes":        len(processed.Data),
	})
}

func (s *Server) handleDeleteUserAvatar(w http.ResponseWriter, r *http.Request) {
	actor := getActor(r)
	dn, err := directory.DecodeDN(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", err.Error())
		return
	}
	if !actor.Policy.CanUser(config.ActionUpdate, dn) || !isAvatarEditable(actor.Policy, dn) {
		s.auditEvent(actor, "user.avatar.delete", dn, nil, errDenied)
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions to delete this user's avatar")
		return
	}

	start := time.Now()
	err = s.driver.DeleteUserAvatar(r.Context(), dn)
	s.metrics.ObserveLDAP(s.driver.Name(), "delete_user_avatar", err, time.Since(start))
	s.auditEvent(actor, "user.avatar.delete", dn, nil, err)
	if err != nil {
		writeDirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"has_avatar": false})
}

func readUploadedAvatarBytes(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAvatarUploadBytes)
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxAvatarUploadBytes); err != nil { //nolint:gosec // G120: request body is bounded by http.MaxBytesReader above
			return nil, fmt.Errorf("parse multipart upload: %w", err)
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			file, _, err = r.FormFile("avatar")
			if err != nil {
				return nil, errors.New("missing multipart form field \"file\"")
			}
		}
		defer func() { _ = file.Close() }()
		return io.ReadAll(io.LimitReader(file, maxAvatarUploadBytes+1))
	}
	return io.ReadAll(io.LimitReader(r.Body, maxAvatarUploadBytes+1))
}
