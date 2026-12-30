package directory

import (
	"fmt"
	"strings"
	"sync"

	"github.com/tkushnir/ldapforge/internal/config"
)

// Factory constructs a DirectoryDriver for a given configuration.
type Factory func(cfg *config.Config, cm *ConnManager, guard *Guardrails) (DirectoryDriver, error)

var (
	regMu     sync.RWMutex
	factories = map[string]Factory{}
)

// Register registers a directory driver factory (e.g. "samba-ad", "openldap", future "lldap", "freeipa").
func Register(name string, f Factory) {
	regMu.Lock()
	defer regMu.Unlock()
	factories[strings.ToLower(strings.TrimSpace(name))] = f
}

// NewDriver creates the configured DirectoryDriver using the driver registry.
func NewDriver(cfg *config.Config) (DirectoryDriver, error) {
	regMu.RLock()
	f, ok := factories[strings.ToLower(strings.TrimSpace(cfg.LDAP.Driver))]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("directory driver %q is not registered", cfg.LDAP.Driver)
	}
	cm, err := NewConnManager(cfg.LDAP)
	if err != nil {
		return nil, err
	}
	guard := NewGuardrails(cfg.LDAP.BaseDN, cfg.LDAP.BindDN, cfg.Guardrails.ProtectedObjects)
	return f(cfg, cm, guard)
}
