package audit

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestAuditLoggerRedactsSecretsAndEmitsStructuredJSON(t *testing.T) {
	var buf bytes.Buffer
	base := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	l := NewLogger(base)

	origAttrs := map[string]any{
		"username":      "alice",
		"password":      "PlainPassword123!",
		"New_Password":  "AnotherSecret99!",
		"unicodePwd":    "Utf16Secret!",
		"client_secret": "OidcSecretVal",
		"session_token": "RawTokenVal",
		"mail":          "alice@lab.local",
	}

	l.Record(Event{
		RequestID:    "req-42",
		Actor:        "admin",
		AuthMethod:   "ldap",
		Roles:        []string{"admin"},
		Action:       "user.reset_password",
		TargetDN:     "CN=alice,OU=Users,DC=lab,DC=local",
		ChangedAttrs: origAttrs,
		Result:       "error",
		Error:        "policy rejected",
		ClientIP:     "10.1.2.3",
	})

	raw := buf.String()
	for _, secret := range []string{"PlainPassword123!", "AnotherSecret99!", "Utf16Secret!", "OidcSecretVal", "RawTokenVal"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("audit log leaked secret %q: %s", secret, raw)
		}
	}

	// Ensure caller map was NOT mutated in-place.
	if origAttrs["password"] != "PlainPassword123!" {
		t.Fatalf("sanitizeAttrs must not mutate input map")
	}

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("audit output is not valid JSON: %v\nraw=%s", err, raw)
	}
	if rec["log_type"] != "audit" || rec["actor"] != "admin" || rec["action"] != "user.reset_password" || rec["result"] != "error" {
		t.Fatalf("unexpected core audit fields: %+v", rec)
	}
	if rec["request_id"] != "req-42" || rec["auth_method"] != "ldap" || rec["client_ip"] != "10.1.2.3" || rec["error"] != "policy rejected" {
		t.Fatalf("unexpected optional audit fields: %+v", rec)
	}
	if rec["target_dn"] != "CN=alice,OU=Users,DC=lab,DC=local" {
		t.Fatalf("unexpected target_dn: %v", rec["target_dn"])
	}
	changed, ok := rec["changed_attrs"].(map[string]any)
	if !ok {
		t.Fatalf("expected changed_attrs map, got %T", rec["changed_attrs"])
	}
	for _, key := range []string{"password", "New_Password", "unicodePwd", "client_secret", "session_token"} {
		if changed[key] != "[REDACTED]" {
			t.Errorf("expected changed_attrs[%q]=[REDACTED], got %v", key, changed[key])
		}
	}
	if changed["username"] != "alice" || changed["mail"] != "alice@lab.local" {
		t.Errorf("non-secret attributes altered: %+v", changed)
	}
}

func TestAuditLoggerNilSafeAndDefaultLogger(t *testing.T) {
	var nilLogger *Logger
	nilLogger.Record(Event{Actor: "nobody", Action: "noop", Result: "success"})

	empty := &Logger{}
	empty.Record(Event{Actor: "nobody", Action: "noop", Result: "success"})

	if def := NewLogger(nil); def == nil || def.slog == nil {
		t.Fatal("expected NewLogger(nil) to initialize default stdout logger")
	}
}
