package audit

import (
	"log/slog"
	"os"
	"strings"
	"time"
)

// Event describes an auditable security or directory mutation event.
type Event struct {
	RequestID    string         `json:"request_id,omitempty"`
	Actor        string         `json:"actor"`
	AuthMethod   string         `json:"auth_method,omitempty"`
	Roles        []string       `json:"roles,omitempty"`
	Action       string         `json:"action"`
	TargetDN     string         `json:"target_dn,omitempty"`
	ChangedAttrs map[string]any `json:"changed_attrs,omitempty"`
	Result       string         `json:"result"` // "success" | "denied" | "error"
	Error        string         `json:"error,omitempty"`
	ClientIP     string         `json:"client_ip,omitempty"`
}

// Logger writes structured JSON audit records to stdout (Kubernetes-native logging).
type Logger struct {
	slog *slog.Logger
}

func NewLogger(base *slog.Logger) *Logger {
	if base == nil {
		base = slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	return &Logger{slog: base}
}

// Record emits an audit event after redacting any password or secret attribute values.
func (l *Logger) Record(ev Event) {
	if l == nil || l.slog == nil {
		return
	}
	attrs := []any{
		slog.String("log_type", "audit"),
		slog.String("timestamp", time.Now().UTC().Format(time.RFC3339Nano)),
		slog.String("actor", ev.Actor),
		slog.String("action", ev.Action),
		slog.String("result", ev.Result),
	}
	if ev.RequestID != "" {
		attrs = append(attrs, slog.String("request_id", ev.RequestID))
	}
	if ev.AuthMethod != "" {
		attrs = append(attrs, slog.String("auth_method", ev.AuthMethod))
	}
	if len(ev.Roles) > 0 {
		attrs = append(attrs, slog.Any("roles", ev.Roles))
	}
	if ev.TargetDN != "" {
		attrs = append(attrs, slog.String("target_dn", ev.TargetDN))
	}
	if len(ev.ChangedAttrs) > 0 {
		attrs = append(attrs, slog.Any("changed_attrs", sanitizeAttrs(ev.ChangedAttrs)))
	}
	if ev.Error != "" {
		attrs = append(attrs, slog.String("error", ev.Error))
	}
	if ev.ClientIP != "" {
		attrs = append(attrs, slog.String("client_ip", ev.ClientIP))
	}
	l.slog.Info("audit_event", attrs...)
}

func sanitizeAttrs(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "unicodepwd") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") {
			out[k] = "[REDACTED]"
		} else {
			out[k] = v
		}
	}
	return out
}
