package directory

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/tkushnir/ldapforge/internal/config"
)

var (
	ErrNotFound            = errors.New("directory object not found")
	ErrAlreadyExists       = errors.New("directory object already exists")
	ErrTLSRequired         = errors.New("TLS (LDAPS or StartTLS) is required for password operations")
	ErrProtectedObject     = errors.New("operation forbidden on protected system object")
	ErrDuplicatePOSIXID    = errors.New("POSIX uidNumber/gidNumber is already in use")
	ErrInvalidCredentials  = errors.New("invalid username or password")
	ErrPasswordPolicy      = errors.New("password rejected by directory policy")
	ErrUnsupported         = errors.New("operation unsupported by current directory driver")
	ErrNotEmpty            = errors.New("organizational unit is not empty")
	ErrInvalidAvatar       = errors.New("invalid avatar image")
	ErrAvatarTooLarge      = errors.New("avatar exceeds maximum allowed size")
	ErrInvalidEmail        = errors.New("invalid email address")
	ErrInvalidInput        = errors.New("invalid directory input")
	ErrConstraintViolation = errors.New("directory constraint violation")
)

type POSIXIDKind string

const (
	POSIXIDUID POSIXIDKind = "uid"
	POSIXIDGID POSIXIDKind = "gid"

	ObjectScopeAll          = "all"
	ObjectScopeOrganization = "organization"
	ObjectScopeSystem       = "system"

	GroupCategorySecurity     = "security"
	GroupCategoryDistribution = "distribution"

	GroupScopeGlobal       = "global"
	GroupScopeDomainLocal  = "domain_local"
	GroupScopeUniversal    = "universal"
	GroupScopeBuiltinLocal = "builtin_local"

	MemberTypeUser     = "user"
	MemberTypeGroup    = "group"
	MemberTypeComputer = "computer"
	MemberTypeOther    = "other"
)

// NormalizeGroupCategory normalizes AD group category values to "security", "distribution", or "".
func NormalizeGroupCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case GroupCategorySecurity:
		return GroupCategorySecurity
	case GroupCategoryDistribution:
		return GroupCategoryDistribution
	default:
		return ""
	}
}

// NormalizeGroupScope normalizes AD group scope values to "global", "domain_local", "universal", "builtin_local", or "".
func NormalizeGroupScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case GroupScopeGlobal:
		return GroupScopeGlobal
	case GroupScopeDomainLocal, "domainlocal", "domain-local":
		return GroupScopeDomainLocal
	case GroupScopeUniversal:
		return GroupScopeUniversal
	case GroupScopeBuiltinLocal, "builtin", "builtin-local":
		return GroupScopeBuiltinLocal
	default:
		return ""
	}
}

// NormalizeObjectScope normalizes user/group scope filter values to
// "organization", "system", or "" (all objects).
func NormalizeObjectScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ObjectScopeOrganization, "org":
		return ObjectScopeOrganization
	case ObjectScopeSystem, "builtin":
		return ObjectScopeSystem
	default:
		return ""
	}
}

// MatchesObjectScope reports whether an object with the given system flag
// matches the requested scope filter.
func MatchesObjectScope(scope string, isSystem bool) bool {
	switch NormalizeObjectScope(scope) {
	case ObjectScopeOrganization:
		return !isSystem
	case ObjectScopeSystem:
		return isSystem
	default:
		return true
	}
}

// Capabilities communicates backend-specific features to the API and UI.
type Capabilities struct {
	DriverName           string   `json:"driver_name"`
	SupportsUAC          bool     `json:"supports_uac"`
	SupportsLockout      bool     `json:"supports_lockout"`
	SupportsAccountExp   bool     `json:"supports_account_expires"`
	SupportsMustChangePw bool     `json:"supports_must_change_password"`
	SupportsPOSIX        bool     `json:"supports_posix"`
	POSIXEnabled         bool     `json:"posix_enabled"`
	POSIXAutoAllocate    bool     `json:"posix_auto_allocate"`
	GroupKinds           []string `json:"group_kinds"`
	SupportsOUTree       bool     `json:"supports_ou_tree"`
	SupportsArchiveOU    bool     `json:"supports_archive_ou"`
	SupportsAvatar       bool     `json:"supports_avatar"`
	SupportsTelegram     bool     `json:"supports_telegram"`
	SupportsMiddleName   bool     `json:"supports_middle_name"`
	SupportsOtherMailbox bool     `json:"supports_other_mailbox"`
	SupportsRoomNumber   bool     `json:"supports_room_number"`
	SupportsADGroupTypes bool     `json:"supports_ad_group_types"`
	SupportsNestedGroups bool     `json:"supports_nested_groups"`
	SupportsPrimaryGroup bool     `json:"supports_primary_group"`
	SupportsGroupMail    bool     `json:"supports_group_mail"`
}

// AuthIdentity represents the identity resolved during direct LDAP login.
type AuthIdentity struct {
	DN          string   `json:"dn"`
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name"`
	Email       string   `json:"email"`
	Groups      []string `json:"groups"`
}

type GroupRef struct {
	DN               string `json:"dn"`
	ID               string `json:"id"`
	Name             string `json:"name"`
	Kind             string `json:"kind,omitempty"`
	GroupCategory    string `json:"group_category,omitempty"`
	GroupScope       string `json:"group_scope,omitempty"`
	IsPrimary        bool   `json:"is_primary,omitempty"`
	CanManageMembers *bool  `json:"can_manage_members,omitempty"`
}

type MemberRef struct {
	DN            string `json:"dn"`
	ID            string `json:"id"`
	Username      string `json:"username"`
	DisplayName   string `json:"display_name"`
	Email         string `json:"email,omitempty"`
	ObjectType    string `json:"object_type,omitempty"`
	GroupCategory string `json:"group_category,omitempty"`
	GroupScope    string `json:"group_scope,omitempty"`
	IsPrimary     bool   `json:"is_primary,omitempty"`
	IsInherited   bool   `json:"is_inherited,omitempty"`
}

type POSIXUser struct {
	UIDNumber     *int64 `json:"uid_number,omitempty"`
	GIDNumber     *int64 `json:"gid_number,omitempty"`
	HomeDirectory string `json:"home_directory,omitempty"`
	LoginShell    string `json:"login_shell,omitempty"`
	Gecos         string `json:"gecos,omitempty"`
	ClearGecos    bool   `json:"clear_gecos,omitempty"`
	NISDomain     string `json:"nis_domain,omitempty"`
}

// HasAccount reports whether any POSIX account identity attribute (other than standalone gecos) is set.
func (p *POSIXUser) HasAccount() bool {
	if p == nil {
		return false
	}
	return p.UIDNumber != nil || p.GIDNumber != nil || strings.TrimSpace(p.HomeDirectory) != "" || strings.TrimSpace(p.LoginShell) != ""
}

type User struct {
	DN                 string     `json:"dn"`
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	UserPrincipalName  string     `json:"user_principal_name,omitempty"`
	CN                 string     `json:"cn"`
	DisplayName        string     `json:"display_name"`
	GivenName          string     `json:"given_name"`
	MiddleName         string     `json:"middle_name,omitempty"`
	Surname            string     `json:"sn"`
	Email              string     `json:"mail"`
	OtherMailbox       string     `json:"other_mailbox,omitempty"`
	TelephoneNumber    string     `json:"telephone_number"`
	Mobile             string     `json:"mobile"`
	Title              string     `json:"title"`
	Department         string     `json:"department"`
	Office             string     `json:"physical_delivery_office_name,omitempty"`
	RoomNumber         string     `json:"room_number,omitempty"`
	Company            string     `json:"company"`
	Locality           string     `json:"l"`
	Telegram           string     `json:"telegram,omitempty"`
	Description        string     `json:"description"`
	OU                 string     `json:"ou"`
	Enabled            bool       `json:"enabled"`
	Locked             bool       `json:"locked"`
	PasswordNeverExp   bool       `json:"password_never_expires"`
	MustChangePassword bool       `json:"must_change_password"`
	AccountExpires     *time.Time `json:"account_expires,omitempty"`
	ObjectSID          string     `json:"object_sid,omitempty"`
	Protected          bool       `json:"protected"`
	System             bool       `json:"system"`
	HasAvatar          bool       `json:"has_avatar"`
	AvatarETag         string     `json:"avatar_etag,omitempty"`
	PrimaryGroupID     int64      `json:"primary_group_id,omitempty"`
	PrimaryGroup       *GroupRef  `json:"primary_group,omitempty"`
	Groups             []GroupRef `json:"groups,omitempty"`
	POSIX              *POSIXUser `json:"posix,omitempty"`
}

type Group struct {
	DN                      string      `json:"dn"`
	ID                      string      `json:"id"`
	Name                    string      `json:"name"`
	SAMAccountName          string      `json:"sam_account_name,omitempty"`
	Kind                    string      `json:"kind"`
	Description             string      `json:"description"`
	Mail                    string      `json:"mail,omitempty"`
	GroupCategory           string      `json:"group_category,omitempty"`
	GroupScope              string      `json:"group_scope,omitempty"`
	GroupTypeRaw            int32       `json:"group_type_raw,omitempty"`
	OU                      string      `json:"ou"`
	GIDNumber               *int64      `json:"gid_number,omitempty"`
	NISDomain               string      `json:"nis_domain,omitempty"`
	ObjectSID               string      `json:"object_sid,omitempty"`
	Protected               bool        `json:"protected"`
	System                  bool        `json:"system"`
	MemberCount             int         `json:"member_count"`
	Members                 []MemberRef `json:"members,omitempty"`
	PrimaryMemberCount      int         `json:"primary_member_count,omitempty"`
	PrimaryMembers          []MemberRef `json:"primary_members,omitempty"`
	PrimaryMembersTruncated bool        `json:"primary_members_truncated,omitempty"`
	MemberOf                []GroupRef  `json:"member_of,omitempty"`
}

type OUNode struct {
	DN          string   `json:"dn"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	ParentDN    string   `json:"parent_dn"`
	Description string   `json:"description,omitempty"`
	IsContainer bool     `json:"is_container"`
	Protected   bool     `json:"protected"`
	Children    []OUNode `json:"children,omitempty"`
}

type PageResult[T any] struct {
	Items      []T `json:"items"`
	Total      int `json:"total"`
	Page       int `json:"page"`
	PageSize   int `json:"page_size"`
	TotalPages int `json:"total_pages"`
}

type UserQuery struct {
	Search       string
	BaseOU       string
	Status       string // "", "enabled", "disabled", "locked"
	POSIX        string // "", "with", "without"
	Scope        string // "", "all", "organization", "system"
	FieldFilters []UserFieldFilter
	Page         int
	PageSize     int
	All          bool // when true, return all matching items without slicing
}

type GroupQuery struct {
	Search        string
	BaseOU        string
	Kind          string // "", "ad_group", "groupOfNames", "posixGroup"
	Scope         string // "", "all", "organization", "system"
	GroupCategory string // "", "security", "distribution"
	GroupScope    string // "", "global", "domain_local", "universal", "builtin_local"
	Page          int
	PageSize      int
	All           bool // when true, return all matching items without slicing
}

type CreateUserInput struct {
	Username           string     `json:"username"`
	CN                 string     `json:"cn,omitempty"`
	Name               string     `json:"name,omitempty"`
	UserPrincipalName  string     `json:"user_principal_name,omitempty"`
	DisplayName        string     `json:"display_name"`
	GivenName          string     `json:"given_name"`
	MiddleName         string     `json:"middle_name,omitempty"`
	Surname            string     `json:"sn"`
	Email              string     `json:"mail"`
	OtherMailbox       string     `json:"other_mailbox,omitempty"`
	TelephoneNumber    string     `json:"telephone_number"`
	Mobile             string     `json:"mobile"`
	Title              string     `json:"title"`
	Department         string     `json:"department"`
	Office             string     `json:"physical_delivery_office_name,omitempty"`
	RoomNumber         string     `json:"room_number,omitempty"`
	Company            string     `json:"company"`
	Locality           string     `json:"l"`
	Telegram           string     `json:"telegram,omitempty"`
	Description        string     `json:"description"`
	TargetOU           string     `json:"target_ou"`
	Password           string     `json:"password"`
	Enabled            *bool      `json:"enabled,omitempty"`
	PasswordNeverExp   bool       `json:"password_never_expires"`
	MustChangePassword bool       `json:"must_change_password"`
	AccountExpires     *time.Time `json:"account_expires,omitempty"`
	Groups             []string   `json:"groups,omitempty"`
	POSIX              *POSIXUser `json:"posix,omitempty"`
	AutoAllocatePOSIX  bool       `json:"auto_allocate_posix"`
	UserPrivateGroup   *bool      `json:"user_private_group,omitempty"`
}

type UpdateUserInput struct {
	CN              *string    `json:"cn,omitempty"`
	Name            *string    `json:"name,omitempty"`
	DisplayName     *string    `json:"display_name,omitempty"`
	GivenName       *string    `json:"given_name,omitempty"`
	MiddleName      *string    `json:"middle_name,omitempty"`
	Surname         *string    `json:"sn,omitempty"`
	Email           *string    `json:"mail,omitempty"`
	OtherMailbox    *string    `json:"other_mailbox,omitempty"`
	TelephoneNumber *string    `json:"telephone_number,omitempty"`
	Mobile          *string    `json:"mobile,omitempty"`
	Title           *string    `json:"title,omitempty"`
	Department      *string    `json:"department,omitempty"`
	Office          *string    `json:"physical_delivery_office_name,omitempty"`
	RoomNumber      *string    `json:"room_number,omitempty"`
	Company         *string    `json:"company,omitempty"`
	Locality        *string    `json:"l,omitempty"`
	Telegram        *string    `json:"telegram,omitempty"`
	Description     *string    `json:"description,omitempty"`
	POSIX           *POSIXUser `json:"posix,omitempty"`
}

type UACUpdate struct {
	Enabled             *bool      `json:"enabled,omitempty"`
	PasswordNeverExp    *bool      `json:"password_never_expires,omitempty"`
	MustChangePassword  *bool      `json:"must_change_password,omitempty"`
	AccountExpires      *time.Time `json:"account_expires,omitempty"`
	ClearAccountExpires bool       `json:"clear_account_expires,omitempty"`
}

type CreateGroupInput struct {
	Name              string `json:"name"`
	Description       string `json:"description"`
	Mail              string `json:"mail,omitempty"`
	TargetOU          string `json:"target_ou"`
	Kind              string `json:"kind,omitempty"`           // OpenLDAP: "groupOfNames" | "posixGroup"; AD: "ad_group"
	GroupCategory     string `json:"group_category,omitempty"` // AD: "security" (default) | "distribution"
	GroupScope        string `json:"group_scope,omitempty"`    // AD: "global" (default) | "domain_local" | "universal"
	GIDNumber         *int64 `json:"gid_number,omitempty"`
	AutoAllocatePOSIX bool   `json:"auto_allocate_posix"`
}

type UpdateGroupInput struct {
	Description   *string `json:"description,omitempty"`
	Mail          *string `json:"mail,omitempty"`
	GroupCategory *string `json:"group_category,omitempty"`
	GroupScope    *string `json:"group_scope,omitempty"`
	GIDNumber     *int64  `json:"gid_number,omitempty"`
}

// DirectoryDriver abstracts Samba AD, OpenLDAP, and future directory backends (LLDAP, FreeIPA).
type DirectoryDriver interface {
	Name() string
	Capabilities() Capabilities
	Ping(ctx context.Context) error
	AuthenticateUser(ctx context.Context, username, password string) (*AuthIdentity, error)

	ListUsers(ctx context.Context, q UserQuery) (*PageResult[User], error)
	GetUser(ctx context.Context, dn string) (*User, error)
	CreateUser(ctx context.Context, in CreateUserInput) (*User, error)
	UpdateUser(ctx context.Context, dn string, in UpdateUserInput) (*User, error)
	SetPassword(ctx context.Context, dn, password string, mustChange bool) error
	SetUserFlags(ctx context.Context, dn string, flags UACUpdate) error
	UnlockUser(ctx context.Context, dn string) error
	DisableUser(ctx context.Context, dn, archiveOU string) error
	DeleteUser(ctx context.Context, dn string) error
	MoveObject(ctx context.Context, dn, targetOUDN string) (string, error)
	GetUserAvatar(ctx context.Context, dn string) ([]byte, string, error)
	SetUserAvatar(ctx context.Context, dn string, data []byte) error
	DeleteUserAvatar(ctx context.Context, dn string) error
	SetUserPrimaryGroup(ctx context.Context, userDN, groupDN string) error

	ListGroups(ctx context.Context, q GroupQuery) (*PageResult[Group], error)
	GetGroup(ctx context.Context, dn string) (*Group, error)
	CreateGroup(ctx context.Context, in CreateGroupInput) (*Group, error)
	UpdateGroup(ctx context.Context, dn string, in UpdateGroupInput) (*Group, error)
	DeleteGroup(ctx context.Context, dn string) error
	AddGroupMember(ctx context.Context, groupDN, userDN string) error
	RemoveGroupMember(ctx context.Context, groupDN, userDN string) error
	ListEffectiveGroupMembers(ctx context.Context, groupDN string, page, pageSize int) (*PageResult[MemberRef], error)

	ListOUTree(ctx context.Context, baseDN string) ([]OUNode, error)
	CreateOU(ctx context.Context, parentDN, name, description string) (*OUNode, error)
	RenameOU(ctx context.Context, dn, newName string) (string, error)
	DeleteOU(ctx context.Context, dn string) error

	NextFreePOSIXID(ctx context.Context, kind POSIXIDKind) (int64, error)
	CheckPOSIXIDUnique(ctx context.Context, kind POSIXIDKind, id int64, excludeDN string) (bool, error)
}

// EncodeDN converts a DN into a URL-safe identifier.
func EncodeDN(dn string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(dn))
}

// DecodeDN decodes a URL-safe identifier back to a DN.
func DecodeDN(id string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return "", fmt.Errorf("invalid object id: %w", err)
	}
	dn := strings.TrimSpace(string(b))
	if dn == "" {
		return "", errors.New("empty object DN")
	}
	return dn, nil
}

// ParentDN extracts the parent container/OU DN from a full DN.
func ParentDN(dn string) string {
	idx := findUnescapedComma(dn)
	if idx < 0 || idx+1 >= len(dn) {
		return ""
	}
	return strings.TrimSpace(dn[idx+1:])
}

// FirstRDN returns the first RDN component (e.g. "CN=Alice") of a DN.
func FirstRDN(dn string) string {
	idx := findUnescapedComma(dn)
	if idx < 0 {
		return strings.TrimSpace(dn)
	}
	return strings.TrimSpace(dn[:idx])
}

// FirstRDNValue extracts the value part of the first RDN (e.g. "Alice" from "CN=Alice,OU=Users,...").
func FirstRDNValue(dn string) string {
	rdn := FirstRDN(dn)
	_, after, ok := strings.Cut(rdn, "=")
	if !ok {
		return rdn
	}
	return strings.TrimSpace(after)
}

// UnescapeFirstRDNValue decodes the first RDN attribute value using RFC 4514 DN parsing.
func UnescapeFirstRDNValue(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err == nil && len(parsed.RDNs) > 0 && len(parsed.RDNs[0].Attributes) > 0 {
		return parsed.RDNs[0].Attributes[0].Value
	}
	return FirstRDNValue(dn)
}

// ValidateGecos checks that a POSIX gecos value uses only printable 7-bit ASCII
// characters as required by LDAP IA5String syntax (OID 1.3.6.1.4.1.1466.115.121.1.26).
func ValidateGecos(val string) error {
	for i := range len(val) {
		if val[i] < 0x20 || val[i] > 0x7e {
			return errors.New("gecos must contain only printable 7-bit ASCII characters (LDAP IA5String syntax)")
		}
	}
	return nil
}

// ValidateEmail performs strict email address validation for single-value
// address fields such as otherMailbox. An empty string is allowed (meaning unset/clear).
func ValidateEmail(val string) error {
	for i := range len(val) {
		if val[i] < 0x20 || val[i] >= 0x7f {
			return fmt.Errorf("%w: must contain only printable ASCII characters without control characters", ErrInvalidEmail)
		}
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return nil
	}
	if len(val) > 254 {
		return fmt.Errorf("%w: must be at most 254 characters", ErrInvalidEmail)
	}
	if strings.Contains(val, " ") {
		return fmt.Errorf("%w: must not contain spaces", ErrInvalidEmail)
	}
	addr, err := mail.ParseAddress(val)
	if err != nil || addr.Address != val || addr.Name != "" {
		return fmt.Errorf("%w: must be a plain email address (e.g. user@example.com)", ErrInvalidEmail)
	}
	local, domain, ok := strings.Cut(val, "@")
	if !ok || strings.Contains(domain, "@") || len(local) == 0 || len(local) > 64 || len(domain) < 3 || len(domain) > 253 {
		return fmt.Errorf("%w: must be a valid email address (e.g. user@example.com)", ErrInvalidEmail)
	}
	if !isValidEmailLocalPart(local) || !isValidEmailDomain(domain) {
		return fmt.Errorf("%w: must be a valid email address (e.g. user@example.com)", ErrInvalidEmail)
	}
	return nil
}

func isValidEmailLocalPart(local string) bool {
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return false
	}
	for i := range len(local) {
		ch := local[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if isAlphaNum || ch == '.' || strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", rune(ch)) {
			continue
		}
		return false
	}
	return true
}

func isValidEmailDomain(domain string) bool {
	if !strings.Contains(domain, ".") {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := range len(label) {
			ch := label[i]
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
			if (i == 0 || i == len(label)-1) && !isAlphaNum {
				return false
			}
			if !isAlphaNum && ch != '-' {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	if strings.HasPrefix(strings.ToLower(tld), "xn--") {
		return len(tld) >= 6
	}
	for i := range len(tld) {
		ch := tld[i]
		if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') {
			return false
		}
	}
	return true
}

func findUnescapedComma(s string) int {
	escaped := false
	for i := range len(s) {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == ',' {
			return i
		}
	}
	return -1
}

// Paginate slices a result slice into a 1-indexed PageResult.
func Paginate[T any](all []T, page, pageSize int) *PageResult[T] {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 25
	}
	if pageSize > 200 {
		pageSize = 200
	}
	total := len(all)
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	start := (page - 1) * pageSize
	if start >= total {
		return &PageResult[T]{
			Items:      []T{},
			Total:      total,
			Page:       page,
			PageSize:   pageSize,
			TotalPages: totalPages,
		}
	}
	end := min(start+pageSize, total)
	items := make([]T, end-start)
	copy(items, all[start:end])
	return &PageResult[T]{
		Items:      items,
		Total:      total,
		Page:       page,
		PageSize:   pageSize,
		TotalPages: totalPages,
	}
}

// ExtractLDAPDiagnostic returns a cleaned diagnostic message from an *ldap.Error, if available.
func ExtractLDAPDiagnostic(err error) string {
	var lerr *ldap.Error
	if !errors.As(err, &lerr) || lerr.Err == nil {
		return ""
	}
	msg := strings.TrimSpace(strings.TrimRight(lerr.Err.Error(), "\x00\r\n "))
	msg = strings.Join(strings.Fields(msg), " ")
	if msg == "" || strings.EqualFold(msg, ldap.LDAPResultCodeMap[lerr.ResultCode]) {
		return ""
	}
	return msg
}

// ResolveDefaultCN computes the effective CN for a newly created user.
// An explicitly provided CN (or alias Name) always takes precedence; otherwise
// it applies the configured ldap.default_cn strategy ("username" or "display_name"),
// falling back to username when displayName is empty.
func ResolveDefaultCN(defaultCN, cn, name, displayName, username string) string {
	if v := strings.TrimSpace(cn); v != "" {
		return v
	}
	if v := strings.TrimSpace(name); v != "" {
		return v
	}
	if strings.EqualFold(strings.TrimSpace(defaultCN), config.DefaultCNUsername) {
		return strings.TrimSpace(username)
	}
	if v := strings.TrimSpace(displayName); v != "" {
		return v
	}
	return strings.TrimSpace(username)
}

// FormatAlreadyExistsError wraps ErrAlreadyExists with target DN and clean LDAP server diagnostic context.
func FormatAlreadyExistsError(dn string, origErr error) error {
	detail := ExtractLDAPDiagnostic(origErr)
	switch {
	case dn != "" && detail != "":
		return fmt.Errorf("%w: %s (%s)", ErrAlreadyExists, dn, detail)
	case detail != "":
		return fmt.Errorf("%w: %s", ErrAlreadyExists, detail)
	case dn != "":
		return fmt.Errorf("%w: %s", ErrAlreadyExists, dn)
	default:
		return ErrAlreadyExists
	}
}
