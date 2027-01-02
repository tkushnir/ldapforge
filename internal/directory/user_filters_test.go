package directory

import (
	"errors"
	"testing"
)

func TestParseAndNormalizeUserFieldFilters(t *testing.T) {
	cases := []struct {
		expr      string
		wantField string
		wantOp    string
		wantVal   string
	}{
		{"department:contains:IT", "department", FilterOpContains, "IT"},
		{"departmentNumber:equals:Engineering", "department", FilterOpEquals, "Engineering"},
		{"other_mailbox:with", "otherMailbox", FilterOpPresent, ""},
		{"otherMailbox:empty", "otherMailbox", FilterOpEmpty, ""},
		{"phone:present", "telephoneNumber", FilterOpPresent, ""},
		{"mobile:without", "mobile", FilterOpEmpty, ""},
		{"avatar:present", "avatar", FilterOpPresent, ""},
		{"thumbnailPhoto:empty", "avatar", FilterOpEmpty, ""},
		{"office:contains:Room: 402", "physicalDeliveryOfficeName", FilterOpContains, "Room: 402"},
		{"city:equals:Berlin", "l", FilterOpEquals, "Berlin"},
		{"gecos:present", "gecos", FilterOpPresent, ""},
	}
	for _, tc := range cases {
		f, err := ParseUserFieldFilter(tc.expr)
		if err != nil {
			t.Fatalf("ParseUserFieldFilter(%q) unexpected error: %v", tc.expr, err)
		}
		if f.Field != tc.wantField || f.Op != tc.wantOp || f.Value != tc.wantVal {
			t.Fatalf("ParseUserFieldFilter(%q) = %+v, want {%s %s %s}", tc.expr, f, tc.wantField, tc.wantOp, tc.wantVal)
		}
	}

	badExprs := []string{
		"no-colon",
		"unknownField:present",
		"department:invalidOp:IT",
		"department:contains:",
		"department:equals",
		"avatar:contains:jpg",
	}
	for _, expr := range badExprs {
		if _, err := ParseUserFieldFilter(expr); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %q, got %v", expr, err)
		}
	}
}

func TestMatchesUserFieldFilters(t *testing.T) {
	u1 := User{
		Username:        "alice",
		CN:              "Alice Smith",
		DisplayName:     "Alice Smith",
		Department:      "IT Security",
		Email:           "alice@lab.local",
		OtherMailbox:    "alice.backup@example.com",
		TelephoneNumber: "+7-495-111-2233",
		Mobile:          "+7-999-111-2233",
		Title:           "Lead Engineer",
		Company:         "Acme Corp",
		Locality:        "Moscow",
		Office:          "Room 402",
		Telegram:        "@alice",
		HasAvatar:       true,
		POSIX:           &POSIXUser{Gecos: "Alice Smith"},
	}
	u2 := User{
		Username:   "bob",
		Department: "HR",
		Email:      "bob@lab.local",
		HasAvatar:  false,
	}

	if !MatchesUserFieldFilters(u1, []UserFieldFilter{
		{Field: "department", Op: FilterOpContains, Value: "security"},
		{Field: "otherMailbox", Op: FilterOpPresent},
		{Field: "telephoneNumber", Op: FilterOpPresent},
		{Field: "mobile", Op: FilterOpPresent},
		{Field: "avatar", Op: FilterOpPresent},
		{Field: "company", Op: FilterOpEquals, Value: "acme corp"},
		{Field: "gecos", Op: FilterOpContains, Value: "alice"},
	}) {
		t.Fatal("expected u1 to match all predicates")
	}

	if MatchesUserFieldFilters(u1, []UserFieldFilter{{Field: "mobile", Op: FilterOpEmpty}}) {
		t.Fatal("expected u1 not to match mobile:empty")
	}

	if !MatchesUserFieldFilters(u2, []UserFieldFilter{
		{Field: "department", Op: FilterOpEquals, Value: "hr"},
		{Field: "otherMailbox", Op: FilterOpEmpty},
		{Field: "telephoneNumber", Op: FilterOpEmpty},
		{Field: "mobile", Op: FilterOpEmpty},
		{Field: "avatar", Op: FilterOpEmpty},
		{Field: "gecos", Op: FilterOpEmpty},
	}) {
		t.Fatal("expected u2 to match empty contact/avatar/gecos predicates")
	}
}
