package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tkushnir/ldapforge/internal/audit"
	"github.com/tkushnir/ldapforge/internal/auth"
	"github.com/tkushnir/ldapforge/internal/config"
	"github.com/tkushnir/ldapforge/internal/directory"
	"github.com/tkushnir/ldapforge/internal/metrics"
	"github.com/tkushnir/ldapforge/internal/rbac"
)

type mockDriver struct {
	users            map[string]directory.User
	groups           map[string]directory.Group
	effectiveMembers map[string][]directory.MemberRef
	avatars          map[string][]byte
	pingErr          error
	supportsTelegram bool
	schemaRefreshed  bool
	lastCreateUser   directory.CreateUserInput
	lastCreateGroup  directory.CreateGroupInput
	lastUpdateGroup  directory.UpdateGroupInput
	lastPrimaryGroup string
}

func (m *mockDriver) Name() string { return "samba-ad" }
func (m *mockDriver) RefreshSchema(context.Context) {
	m.schemaRefreshed = true
}
func (m *mockDriver) Capabilities() directory.Capabilities {
	return directory.Capabilities{
		DriverName:           "samba-ad",
		SupportsUAC:          true,
		SupportsLockout:      true,
		SupportsOUTree:       true,
		SupportsAvatar:       true,
		SupportsTelegram:     m.supportsTelegram,
		SupportsMiddleName:   true,
		SupportsOtherMailbox: true,
		SupportsRoomNumber:   true,
		SupportsADGroupTypes: true,
		SupportsNestedGroups: true,
		SupportsPrimaryGroup: true,
		SupportsGroupMail:    true,
		GroupKinds:           []string{"ad_group"},
	}
}
func (m *mockDriver) Ping(context.Context) error { return m.pingErr }
func (m *mockDriver) AuthenticateUser(_ context.Context, username, password string) (*directory.AuthIdentity, error) {
	if password != "goodpass" {
		return nil, directory.ErrInvalidCredentials
	}
	switch username {
	case "admin":
		return &directory.AuthIdentity{DN: "CN=Admin,CN=Users,DC=lab,DC=local", Username: "admin", DisplayName: "Admin", Groups: []string{"CN=LDAPForge-Admins,OU=Groups,DC=lab,DC=local"}}, nil
	case "hrop":
		return &directory.AuthIdentity{DN: "CN=HR Op,OU=Employees,DC=lab,DC=local", Username: "hrop", DisplayName: "HR Operator", Groups: []string{"CN=HR-Operators,OU=Groups,DC=lab,DC=local"}}, nil
	default:
		return &directory.AuthIdentity{DN: "CN=Nobody,CN=Users,DC=lab,DC=local", Username: username, Groups: []string{"Domain Users"}}, nil
	}
}
func (m *mockDriver) ListUsers(_ context.Context, q directory.UserQuery) (*directory.PageResult[directory.User], error) {
	out := make([]directory.User, 0, len(m.users))
	for _, u := range m.users {
		switch strings.ToLower(q.POSIX) {
		case "with":
			if u.POSIX == nil {
				continue
			}
		case "without":
			if u.POSIX != nil {
				continue
			}
		}
		if len(q.FieldFilters) > 0 && !directory.MatchesUserFieldFilters(u, q.FieldFilters) {
			continue
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Username) < strings.ToLower(out[j].Username)
	})
	if q.All {
		return &directory.PageResult[directory.User]{
			Items:      out,
			Total:      len(out),
			Page:       1,
			PageSize:   len(out),
			TotalPages: 1,
		}, nil
	}
	return directory.Paginate(out, q.Page, q.PageSize), nil
}
func (m *mockDriver) GetUser(_ context.Context, dn string) (*directory.User, error) {
	u, ok := m.users[dn]
	if !ok {
		return nil, directory.ErrNotFound
	}
	return &u, nil
}
func (m *mockDriver) CreateUser(_ context.Context, in directory.CreateUserInput) (*directory.User, error) {
	m.lastCreateUser = in
	cn := strings.TrimSpace(in.CN)
	if cn == "" {
		cn = in.Username
	}
	dn := "CN=" + cn + "," + in.TargetOU
	u := directory.User{
		DN:           dn,
		ID:           directory.EncodeDN(dn),
		CN:           cn,
		Username:     in.Username,
		DisplayName:  in.DisplayName,
		MiddleName:   in.MiddleName,
		Email:        in.Email,
		OtherMailbox: in.OtherMailbox,
		Mobile:       in.Mobile,
		Department:   in.Department,
		Office:       in.Office,
		RoomNumber:   in.RoomNumber,
		Company:      in.Company,
		Locality:     in.Locality,
		Telegram:     in.Telegram,
		POSIX:        in.POSIX,
		OU:           in.TargetOU,
		Enabled:      true,
	}
	m.users[dn] = u
	return &u, nil
}
func (m *mockDriver) UpdateUser(_ context.Context, dn string, in directory.UpdateUserInput) (*directory.User, error) {
	u, ok := m.users[dn]
	if !ok {
		return nil, directory.ErrNotFound
	}
	if in.Email != nil {
		u.Email = *in.Email
	}
	if in.OtherMailbox != nil {
		u.OtherMailbox = *in.OtherMailbox
	}
	if in.MiddleName != nil {
		u.MiddleName = *in.MiddleName
	}
	if in.Mobile != nil {
		u.Mobile = *in.Mobile
	}
	if in.Department != nil {
		u.Department = *in.Department
	}
	if in.Office != nil {
		u.Office = *in.Office
	}
	if in.RoomNumber != nil {
		u.RoomNumber = *in.RoomNumber
	}
	if in.Company != nil {
		u.Company = *in.Company
	}
	if in.Locality != nil {
		u.Locality = *in.Locality
	}
	if in.Telegram != nil {
		u.Telegram = *in.Telegram
	}
	if in.POSIX != nil {
		if u.POSIX == nil {
			u.POSIX = &directory.POSIXUser{}
		}
		if in.POSIX.Gecos != "" {
			u.POSIX.Gecos = in.POSIX.Gecos
		} else if in.POSIX.ClearGecos {
			u.POSIX.Gecos = ""
		}
	}
	if in.CN != nil && strings.TrimSpace(*in.CN) != "" && strings.TrimSpace(*in.CN) != u.CN {
		delete(m.users, dn)
		u.CN = strings.TrimSpace(*in.CN)
		u.DN = "CN=" + u.CN + "," + directory.ParentDN(dn)
		u.ID = directory.EncodeDN(u.DN)
		dn = u.DN
	}
	m.users[dn] = u
	return &u, nil
}
func (m *mockDriver) SetPassword(context.Context, string, string, bool) error         { return nil }
func (m *mockDriver) SetUserFlags(context.Context, string, directory.UACUpdate) error { return nil }
func (m *mockDriver) UnlockUser(context.Context, string) error                        { return nil }
func (m *mockDriver) DisableUser(context.Context, string, string) error               { return nil }
func (m *mockDriver) DeleteUser(_ context.Context, dn string) error {
	u, ok := m.users[dn]
	if !ok {
		return directory.ErrNotFound
	}
	if u.Protected {
		return directory.ErrProtectedObject
	}
	delete(m.users, dn)
	return nil
}
func (m *mockDriver) MoveObject(_ context.Context, dn, targetOU string) (string, error) {
	return directory.FirstRDN(dn) + "," + targetOU, nil
}
func (m *mockDriver) GetUserAvatar(_ context.Context, dn string) ([]byte, string, error) {
	raw, ok := m.avatars[dn]
	if !ok || len(raw) == 0 {
		return nil, "", directory.ErrNotFound
	}
	return raw, directory.DetectAvatarContentType(raw), nil
}
func (m *mockDriver) SetUserAvatar(_ context.Context, dn string, data []byte) error {
	u, ok := m.users[dn]
	if !ok {
		return directory.ErrNotFound
	}
	if u.Protected {
		return directory.ErrProtectedObject
	}
	if m.avatars == nil {
		m.avatars = make(map[string][]byte)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	m.avatars[dn] = cp
	u.HasAvatar = true
	u.AvatarETag = directory.AvatarETag(cp)
	m.users[dn] = u
	return nil
}
func (m *mockDriver) DeleteUserAvatar(_ context.Context, dn string) error {
	u, ok := m.users[dn]
	if !ok {
		return directory.ErrNotFound
	}
	if u.Protected {
		return directory.ErrProtectedObject
	}
	delete(m.avatars, dn)
	u.HasAvatar = false
	u.AvatarETag = ""
	m.users[dn] = u
	return nil
}
func (m *mockDriver) ListGroups(_ context.Context, q directory.GroupQuery) (*directory.PageResult[directory.Group], error) {
	wantCat := directory.NormalizeGroupCategory(q.GroupCategory)
	wantScope := directory.NormalizeGroupScope(q.GroupScope)
	out := make([]directory.Group, 0, len(m.groups))
	for _, g := range m.groups {
		if !directory.MatchesObjectScope(q.Scope, g.System) {
			continue
		}
		if wantCat != "" && g.GroupCategory != wantCat {
			continue
		}
		if wantScope != "" && g.GroupScope != wantScope {
			continue
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	if q.All {
		return &directory.PageResult[directory.Group]{
			Items:      out,
			Total:      len(out),
			Page:       1,
			PageSize:   len(out),
			TotalPages: 1,
		}, nil
	}
	return directory.Paginate(out, q.Page, q.PageSize), nil
}
func (m *mockDriver) GetGroup(_ context.Context, dn string) (*directory.Group, error) {
	g, ok := m.groups[dn]
	if !ok {
		return nil, directory.ErrNotFound
	}
	return &g, nil
}
func (m *mockDriver) CreateGroup(_ context.Context, in directory.CreateGroupInput) (*directory.Group, error) {
	m.lastCreateGroup = in
	dn := "CN=" + in.Name + "," + in.TargetOU
	cat := directory.NormalizeGroupCategory(in.GroupCategory)
	if cat == "" {
		cat = directory.GroupCategorySecurity
	}
	sc := directory.NormalizeGroupScope(in.GroupScope)
	if sc == "" {
		sc = directory.GroupScopeGlobal
	}
	g := directory.Group{
		DN:            dn,
		ID:            directory.EncodeDN(dn),
		Name:          in.Name,
		Kind:          "ad_group",
		Description:   in.Description,
		Mail:          in.Mail,
		GroupCategory: cat,
		GroupScope:    sc,
		OU:            in.TargetOU,
	}
	m.groups[dn] = g
	return &g, nil
}
func (m *mockDriver) UpdateGroup(_ context.Context, dn string, in directory.UpdateGroupInput) (*directory.Group, error) {
	m.lastUpdateGroup = in
	g, ok := m.groups[dn]
	if !ok {
		return nil, directory.ErrNotFound
	}
	if g.Protected {
		return nil, directory.ErrProtectedObject
	}
	if in.Description != nil {
		g.Description = *in.Description
	}
	if in.Mail != nil {
		g.Mail = *in.Mail
	}
	if in.GroupCategory != nil {
		g.GroupCategory = directory.NormalizeGroupCategory(*in.GroupCategory)
	}
	if in.GroupScope != nil {
		g.GroupScope = directory.NormalizeGroupScope(*in.GroupScope)
	}
	m.groups[dn] = g
	return &g, nil
}
func (m *mockDriver) DeleteGroup(_ context.Context, dn string) error {
	delete(m.groups, dn)
	return nil
}
func (m *mockDriver) AddGroupMember(context.Context, string, string) error    { return nil }
func (m *mockDriver) RemoveGroupMember(context.Context, string, string) error { return nil }
func (m *mockDriver) SetUserPrimaryGroup(_ context.Context, userDN, groupDN string) error {
	u, ok := m.users[userDN]
	if !ok {
		return directory.ErrNotFound
	}
	if u.Protected {
		return directory.ErrProtectedObject
	}
	g, ok := m.groups[groupDN]
	if !ok {
		return directory.ErrNotFound
	}
	if g.GroupCategory == directory.GroupCategoryDistribution || g.GroupScope == directory.GroupScopeDomainLocal {
		return fmt.Errorf("%w: primary group must be a Global or Universal Security group", directory.ErrConstraintViolation)
	}
	m.lastPrimaryGroup = groupDN
	u.PrimaryGroupID = 1105
	u.PrimaryGroup = &directory.GroupRef{
		DN:            g.DN,
		ID:            g.ID,
		Name:          g.Name,
		Kind:          g.Kind,
		GroupCategory: g.GroupCategory,
		GroupScope:    g.GroupScope,
		IsPrimary:     true,
	}
	m.users[userDN] = u
	return nil
}
func (m *mockDriver) ListEffectiveGroupMembers(_ context.Context, groupDN string, page, pageSize int) (*directory.PageResult[directory.MemberRef], error) {
	if _, ok := m.groups[groupDN]; !ok {
		return nil, directory.ErrNotFound
	}
	return directory.Paginate(m.effectiveMembers[groupDN], page, pageSize), nil
}
func (m *mockDriver) ListOUTree(context.Context, string) ([]directory.OUNode, error) {
	return []directory.OUNode{{DN: "DC=lab,DC=local", ID: directory.EncodeDN("DC=lab,DC=local"), Name: "DC=lab,DC=local", IsContainer: true, Protected: true}}, nil
}
func (m *mockDriver) CreateOU(_ context.Context, parent, name, desc string) (*directory.OUNode, error) {
	dn := "OU=" + name + "," + parent
	return &directory.OUNode{DN: dn, ID: directory.EncodeDN(dn), Name: name, ParentDN: parent, Description: desc}, nil
}
func (m *mockDriver) RenameOU(_ context.Context, dn, newName string) (string, error) {
	return "OU=" + newName + "," + directory.ParentDN(dn), nil
}
func (m *mockDriver) DeleteOU(context.Context, string) error { return nil }
func (m *mockDriver) NextFreePOSIXID(context.Context, directory.POSIXIDKind) (int64, error) {
	return 10001, nil
}
func (m *mockDriver) CheckPOSIXIDUnique(context.Context, directory.POSIXIDKind, int64, string) (bool, error) {
	return true, nil
}

func newTestServer(t *testing.T, auditBuf *bytes.Buffer) (*httptest.Server, *mockDriver) {
	t.Helper()
	roles := config.DefaultRoles([]string{"LDAPForge-Admins"}, nil, nil, "OU=Users,DC=lab,DC=local", "OU=Groups,DC=lab,DC=local")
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
			AllowedGroups: []string{"All-Staff"},
			DeniedGroups:  []string{"Domain Admins"},
		},
		Fields: config.RoleFields{
			Users: config.FieldPolicy{
				Visible:  []string{"username", "displayName", "mail"},
				Editable: []string{"displayName", "mail"},
			},
		},
	})

	cfg := &config.Config{
		LDAP: config.LDAPConfig{
			Driver:      config.DriverSambaAD,
			BaseDN:      "DC=lab,DC=local",
			UserBaseDN:  "OU=Users,DC=lab,DC=local",
			GroupBaseDN: "OU=Groups,DC=lab,DC=local",
		},
		POSIX: config.POSIXConfig{
			Mode:             config.POSIXModeRFC2307,
			AutoAllocate:     true,
			UserPrivateGroup: true,
			UIDMin:           20000,
			UIDMax:           49999,
			GIDMin:           10000,
			GIDMax:           19999,
			DefaultGID:       10000,
		},
		Guardrails: config.GuardrailsConfig{PasswordMinLength: 14},
		Auth: config.AuthConfig{
			SessionSecret: "0123456789abcdef0123456789abcdef",
			SessionTTL:    time.Hour,
			CookieSecure:  false,
			CookieName:    "ldapforge_session",
			LDAPEnabled:   true,
			RateLimit:     config.RateLimitConfig{RequestsPerMinute: 60, Burst: 10},
		},
		Roles: roles,
	}

	aliceDN := "CN=alice,OU=Employees,DC=lab,DC=local"
	adminDN := "CN=Administrator,CN=Users,DC=lab,DC=local"
	drv := &mockDriver{
		users: map[string]directory.User{
			aliceDN: {DN: aliceDN, ID: directory.EncodeDN(aliceDN), Username: "alice", DisplayName: "Alice", Email: "alice@lab.local", Title: "SecretTitle", OU: "OU=Employees,DC=lab,DC=local", Enabled: true},
			adminDN: {DN: adminDN, ID: directory.EncodeDN(adminDN), Username: "Administrator", DisplayName: "Administrator", OU: "CN=Users,DC=lab,DC=local", Enabled: true, Protected: true},
		},
		groups: map[string]directory.Group{},
	}

	sm, err := auth.NewSessionManager(cfg.Auth.SessionSecret, cfg.Auth.CookieName, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lim := auth.NewLoginLimiter(60, 10)
	t.Cleanup(lim.Close)

	slogger := slog.New(slog.NewJSONHandler(auditBuf, nil))
	srv := NewServer(Dependencies{
		Config:   cfg,
		Driver:   drv,
		RBAC:     rbac.NewEngine(roles),
		Sessions: sm,
		Limiter:  lim,
		Audit:    audit.NewLogger(slogger),
		Metrics:  metrics.New(),
		Logger:   slogger,
		WebFS:    fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}},
		Version:  "test",
	})

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, drv
}

func loginAs(t *testing.T, baseURL, username string) ([]*http.Cookie, string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"username": username, "password": "goodpass"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s failed: status %d", username, resp.StatusCode)
	}
	var csrf string
	for _, c := range resp.Cookies() {
		if c.Name == auth.CSRFCookieName {
			csrf = c.Value
		}
	}
	return resp.Cookies(), csrf
}

func doReq(t *testing.T, method, url string, cookies []*http.Cookie, csrf string, payload any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if payload != nil {
		if err := json.NewEncoder(&buf).Encode(payload); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set(auth.CSRFHeaderName, csrf)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAPIRBACGuardrailsAndAuditRedaction(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, _ := newTestServer(t, &auditBuf)

	// 1. Probes work unauthenticated
	resp, err := http.Get(ts.URL + "/readyz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz expected 200, got %v %v", resp, err)
	}
	resp.Body.Close()

	// 2. Operator login: field masking + blocked field + blocked group + CSRF check
	opCookies, opCSRF := loginAs(t, ts.URL, "hrop")
	aliceID := directory.EncodeDN("CN=alice,OU=Employees,DC=lab,DC=local")

	// Missing CSRF on mutation must fail with 403
	r := doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+aliceID, opCookies, "", map[string]string{"mail": "new@lab.local"})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Visible field masking: Title should be hidden for HR operator
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users/"+aliceID, opCookies, opCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 getting alice, got %d", r.StatusCode)
	}
	var fetched directory.User
	_ = json.NewDecoder(r.Body).Decode(&fetched)
	r.Body.Close()
	if fetched.Title != "" {
		t.Fatalf("expected Title hidden for HR operator, got %q", fetched.Title)
	}

	// Disallowed field edit ("title") must fail 403
	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+aliceID, opCookies, opCSRF, map[string]string{"title": "Hacked"})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 editing disallowed field, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Allowed field edit ("mail") must succeed 200
	r = doReq(t, http.MethodPatch, ts.URL+"/api/v1/users/"+aliceID, opCookies, opCSRF, map[string]string{"mail": "alice.new@lab.local"})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 editing allowed mail field, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Denied group ("Domain Admins") must fail 403
	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users/"+aliceID+"/groups", opCookies, opCSRF, map[string]string{
		"group_dn": "CN=Domain Admins,CN=Users,DC=lab,DC=local",
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 assigning Domain Admins as operator, got %d", r.StatusCode)
	}
	r.Body.Close()

	// 3. Admin login: password reset redacts secret in audit log; protected delete blocked; hard delete requires exact confirm_name
	admCookies, admCSRF := loginAs(t, ts.URL, "admin")

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users/"+aliceID+"/password", admCookies, admCSRF, map[string]any{
		"password":             "TopSecretNewPass99!",
		"must_change_password": true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 resetting password, got %d", r.StatusCode)
	}
	r.Body.Close()

	if strings.Contains(auditBuf.String(), "TopSecretNewPass99!") {
		t.Fatal("SECURITY FAILURE: plaintext password leaked into audit log!")
	}
	if !strings.Contains(auditBuf.String(), "[REDACTED]") {
		t.Fatal("expected [REDACTED] marker in audit log")
	}

	// Hard delete of Administrator must be rejected (403 protected_object)
	adminID := directory.EncodeDN("CN=Administrator,CN=Users,DC=lab,DC=local")
	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/users/"+adminID, admCookies, admCSRF, map[string]string{"confirm_name": "Administrator"})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 deleting protected Administrator, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Hard delete of alice with mismatched confirm_name must fail 400
	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/users/"+aliceID, admCookies, admCSRF, map[string]string{"confirm_name": "wrong"})
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on mismatched confirm_name, got %d", r.StatusCode)
	}
	r.Body.Close()

	// Hard delete of alice with exact confirm_name succeeds 200
	r = doReq(t, http.MethodDelete, ts.URL+"/api/v1/users/"+aliceID, admCookies, admCSRF, map[string]string{"confirm_name": "alice"})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting alice, got %d", r.StatusCode)
	}
	r.Body.Close()

	// RBAC YAML validate endpoint
	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/rbac/validate", admCookies, admCSRF, map[string]string{
		"yaml": "roles:\n  - name: ops\n    display_name: Ops\n    match_groups: [Ops]\n    ui_mode: operator\n    capabilities:\n      users: [read]\n    scope:\n      allowed_ous: [\"*\"]\n      allowed_groups: []\n    fields:\n      users:\n        visible: [\"*\"]\n        editable: []\n",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on rbac validate, got %d", r.StatusCode)
	}
	var valRes map[string]any
	_ = json.NewDecoder(r.Body).Decode(&valRes)
	r.Body.Close()
	if valid, _ := valRes["valid"].(bool); !valid {
		t.Fatalf("expected valid=true, got %+v", valRes)
	}
	if helmYAML, _ := valRes["helm_values_yaml"].(string); !strings.HasPrefix(helmYAML, "rolesYAML: |\n  roles:\n") {
		t.Fatalf("expected helm_values_yaml in validate response, got %q", helmYAML)
	}
}

func TestAPIListPaginationBeyond200AndPOSIXFilter(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, drv := newTestServer(t, &auditBuf)

	// Populate 260 users (130 with POSIX, 130 without) and 260 groups.
	drv.users = make(map[string]directory.User, 260)
	drv.groups = make(map[string]directory.Group, 260)
	for i := 1; i <= 260; i++ {
		uname := fmt.Sprintf("user%03d", i)
		udn := fmt.Sprintf("CN=%s,OU=Employees,DC=lab,DC=local", uname)
		u := directory.User{
			DN:          udn,
			ID:          directory.EncodeDN(udn),
			Username:    uname,
			DisplayName: uname,
			OU:          "OU=Employees,DC=lab,DC=local",
			Enabled:     true,
		}
		if i%2 == 0 {
			uid := int64(10000 + i)
			gid := int64(10000)
			u.POSIX = &directory.POSIXUser{UIDNumber: &uid, GIDNumber: &gid}
		}
		drv.users[udn] = u

		gname := fmt.Sprintf("group%03d", i)
		gdn := fmt.Sprintf("CN=%s,OU=Groups,DC=lab,DC=local", gname)
		drv.groups[gdn] = directory.Group{
			DN:   gdn,
			ID:   directory.EncodeDN(gdn),
			Name: gname,
			Kind: "ad_group",
			OU:   "OU=Groups,DC=lab,DC=local",
		}
	}

	admCookies, admCSRF := loginAs(t, ts.URL, "admin")

	// Users beyond 200 must be reachable via pagination.
	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/users?page=11&page_size=25", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing users page 11, got %d", r.StatusCode)
	}
	var usersPage directory.PageResult[directory.User]
	_ = json.NewDecoder(r.Body).Decode(&usersPage)
	r.Body.Close()
	if usersPage.Total != 260 || usersPage.TotalPages != 11 || len(usersPage.Items) != 10 {
		t.Fatalf("unexpected users page 11: total=%d total_pages=%d items=%d", usersPage.Total, usersPage.TotalPages, len(usersPage.Items))
	}

	// Groups beyond 200 must be reachable via pagination.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/groups?page=11&page_size=25", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing groups page 11, got %d", r.StatusCode)
	}
	var groupsPage directory.PageResult[directory.Group]
	_ = json.NewDecoder(r.Body).Decode(&groupsPage)
	r.Body.Close()
	if groupsPage.Total != 260 || groupsPage.TotalPages != 11 || len(groupsPage.Items) != 10 {
		t.Fatalf("unexpected groups page 11: total=%d total_pages=%d items=%d", groupsPage.Total, groupsPage.TotalPages, len(groupsPage.Items))
	}

	// POSIX filter for admin (has posix visibility): 130 with, 130 without.
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users?posix=with&page_size=25", admCookies, admCSRF, nil)
	var withPosix directory.PageResult[directory.User]
	_ = json.NewDecoder(r.Body).Decode(&withPosix)
	r.Body.Close()
	if withPosix.Total != 130 {
		t.Fatalf("expected 130 users with POSIX, got %d", withPosix.Total)
	}

	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users?posix=without&page_size=25", admCookies, admCSRF, nil)
	var withoutPosix directory.PageResult[directory.User]
	_ = json.NewDecoder(r.Body).Decode(&withoutPosix)
	r.Body.Close()
	if withoutPosix.Total != 130 {
		t.Fatalf("expected 130 users without POSIX, got %d", withoutPosix.Total)
	}

	// Operator without posix visibility must not be able to leak posix status via ?posix=with.
	opCookies, opCSRF := loginAs(t, ts.URL, "hrop")
	r = doReq(t, http.MethodGet, ts.URL+"/api/v1/users?posix=with&page_size=25", opCookies, opCSRF, nil)
	var opRes directory.PageResult[directory.User]
	_ = json.NewDecoder(r.Body).Decode(&opRes)
	r.Body.Close()
	if opRes.Total != 260 {
		t.Fatalf("expected posix filter ignored when posix field is hidden, got total=%d", opRes.Total)
	}
}

func TestAPIMeExposesUPGAndForwardsCreateUserUPG(t *testing.T) {
	var auditBuf bytes.Buffer
	ts, drv := newTestServer(t, &auditBuf)
	admCookies, admCSRF := loginAs(t, ts.URL, "admin")

	r := doReq(t, http.MethodGet, ts.URL+"/api/v1/me", admCookies, admCSRF, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/me, got %d", r.StatusCode)
	}
	var me struct {
		Directory struct {
			DefaultCN string `json:"default_cn"`
			POSIX     struct {
				UserPrivateGroup bool  `json:"user_private_group"`
				DefaultGID       int64 `json:"default_gid"`
			} `json:"posix"`
		} `json:"directory"`
	}
	_ = json.NewDecoder(r.Body).Decode(&me)
	r.Body.Close()
	if me.Directory.DefaultCN != config.DefaultCNDisplayName {
		t.Fatalf("expected /api/v1/me directory.default_cn=%q, got %q", config.DefaultCNDisplayName, me.Directory.DefaultCN)
	}
	if !me.Directory.POSIX.UserPrivateGroup || me.Directory.POSIX.DefaultGID != 10000 {
		t.Fatalf("expected /api/v1/me to expose user_private_group=true and default_gid=10000, got %+v", me.Directory.POSIX)
	}

	r = doReq(t, http.MethodPost, ts.URL+"/api/v1/users", admCookies, admCSRF, map[string]any{
		"username":            "upguser",
		"display_name":        "UPG User",
		"password":            "Str0ngPass1234!",
		"auto_allocate_posix": true,
		"user_private_group":  true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating UPG user, got %d", r.StatusCode)
	}
	r.Body.Close()
	if drv.lastCreateUser.UserPrivateGroup == nil || !*drv.lastCreateUser.UserPrivateGroup {
		t.Fatalf("expected CreateUserInput.UserPrivateGroup=true forwarded to driver, got %+v", drv.lastCreateUser.UserPrivateGroup)
	}
}
