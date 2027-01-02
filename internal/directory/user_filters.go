package directory

import (
	"fmt"
	"strings"
)

const (
	FilterOpPresent  = "present"
	FilterOpEmpty    = "empty"
	FilterOpContains = "contains"
	FilterOpEquals   = "equals"
)

// UserFieldFilter represents a single attribute filter predicate for ListUsers.
type UserFieldFilter struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value,omitempty"`
}

// NormalizeUserFilterField maps a user filter field name or alias to its canonical attribute key.
// Returns "" when the field is unknown.
func NormalizeUserFilterField(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "department", "departmentnumber":
		return "department"
	case "othermailbox", "other_mailbox":
		return "otherMailbox"
	case "telephonenumber", "telephone_number", "phone":
		return "telephoneNumber"
	case "mobile":
		return "mobile"
	case "mail", "email":
		return "mail"
	case "avatar", "thumbnailphoto", "jpegphoto":
		return "avatar"
	case "telegram":
		return "telegram"
	case "title":
		return "title"
	case "company", "o":
		return "company"
	case "l", "locality", "city":
		return "l"
	case "physicaldeliveryofficename", "office":
		return "physicalDeliveryOfficeName"
	case "roomnumber", "room_number":
		return "roomNumber"
	case "description":
		return "description"
	case "cn", "name":
		return "cn"
	case "displayname", "display_name":
		return "displayName"
	case "givenname", "given_name":
		return "givenName"
	case "middlename", "middle_name":
		return "middleName"
	case "sn", "surname":
		return "sn"
	case "gecos":
		return "gecos"
	default:
		return ""
	}
}

// NormalizeUserFilterOp maps filter operator aliases to canonical operator names.
func NormalizeUserFilterOp(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case FilterOpPresent, "with", "set", "nonempty", "not_empty":
		return FilterOpPresent
	case FilterOpEmpty, "without", "unset", "missing":
		return FilterOpEmpty
	case FilterOpContains, "like":
		return FilterOpContains
	case FilterOpEquals, "eq", "exact":
		return FilterOpEquals
	default:
		return ""
	}
}

// ParseUserFieldFilter parses a compact query expression of the form
// "<field>:<op>" (for present/empty) or "<field>:<op>:<value>" (for contains/equals).
func ParseUserFieldFilter(expr string) (UserFieldFilter, error) {
	expr = strings.TrimSpace(expr)
	fieldRaw, rest, ok := strings.Cut(expr, ":")
	if !ok {
		return UserFieldFilter{}, fmt.Errorf("%w: invalid filter %q (expected field:op or field:op:value)", ErrInvalidInput, expr)
	}
	field := NormalizeUserFilterField(fieldRaw)
	if field == "" {
		return UserFieldFilter{}, fmt.Errorf("%w: unsupported filter field %q", ErrInvalidInput, fieldRaw)
	}

	opRaw, val, hasVal := strings.Cut(rest, ":")
	op := NormalizeUserFilterOp(opRaw)
	if op == "" {
		return UserFieldFilter{}, fmt.Errorf("%w: unsupported filter operator %q", ErrInvalidInput, opRaw)
	}
	if field == "avatar" && op != FilterOpPresent && op != FilterOpEmpty {
		return UserFieldFilter{}, fmt.Errorf("%w: avatar filter only supports present or empty", ErrInvalidInput)
	}
	if op == FilterOpContains || op == FilterOpEquals {
		val = strings.TrimSpace(val)
		if !hasVal || val == "" {
			return UserFieldFilter{}, fmt.Errorf("%w: filter %q requires a non-empty value", ErrInvalidInput, expr)
		}
	} else {
		val = ""
	}

	return UserFieldFilter{
		Field: field,
		Op:    op,
		Value: val,
	}, nil
}

// UserFilterFieldRBACNames returns the RBAC visible_fields attribute names that grant visibility
// for a canonical user filter field.
func UserFilterFieldRBACNames(field string) []string {
	switch field {
	case "avatar":
		return []string{"avatar", "thumbnailPhoto", "jpegPhoto"}
	case "l":
		return []string{"l", "locality"}
	case "physicalDeliveryOfficeName":
		return []string{"physicalDeliveryOfficeName", "office"}
	case "cn":
		return []string{"cn", "name"}
	case "gecos":
		return []string{"gecos", "posix", "uidNumber"}
	default:
		return []string{field}
	}
}

// MatchesUserFieldFilters reports whether user u satisfies all predicates in filters.
func MatchesUserFieldFilters(u User, filters []UserFieldFilter) bool {
	for _, f := range filters {
		if !matchUserFieldFilter(u, f) {
			return false
		}
	}
	return true
}

func matchUserFieldFilter(u User, f UserFieldFilter) bool {
	field := NormalizeUserFilterField(f.Field)
	op := NormalizeUserFilterOp(f.Op)
	if field == "" || op == "" {
		return true
	}

	if field == "avatar" {
		switch op {
		case FilterOpPresent:
			return u.HasAvatar
		case FilterOpEmpty:
			return !u.HasAvatar
		default:
			return true
		}
	}

	val := strings.TrimSpace(userFieldStringValue(u, field))
	switch op {
	case FilterOpPresent:
		return val != ""
	case FilterOpEmpty:
		return val == ""
	case FilterOpContains:
		return strings.Contains(strings.ToLower(val), strings.ToLower(strings.TrimSpace(f.Value)))
	case FilterOpEquals:
		return strings.EqualFold(val, strings.TrimSpace(f.Value))
	default:
		return true
	}
}

func userFieldStringValue(u User, field string) string {
	switch field {
	case "department":
		return u.Department
	case "otherMailbox":
		return u.OtherMailbox
	case "telephoneNumber":
		return u.TelephoneNumber
	case "mobile":
		return u.Mobile
	case "mail":
		return u.Email
	case "telegram":
		return u.Telegram
	case "title":
		return u.Title
	case "company":
		return u.Company
	case "l":
		return u.Locality
	case "physicalDeliveryOfficeName":
		return u.Office
	case "roomNumber":
		return u.RoomNumber
	case "description":
		return u.Description
	case "cn":
		return u.CN
	case "displayName":
		return u.DisplayName
	case "givenName":
		return u.GivenName
	case "middleName":
		return u.MiddleName
	case "sn":
		return u.Surname
	case "gecos":
		if u.POSIX != nil {
			return u.POSIX.Gecos
		}
		return ""
	default:
		return ""
	}
}
