package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/tkushnir/ldapforge/internal/config"
)

// Conn wraps an *ldap.Conn with TLS state metadata.
type Conn struct {
	*ldap.Conn
	URL   string
	IsTLS bool
}

// Close gracefully unbinds and closes the underlying LDAP connection,
// ignoring best-effort cleanup errors.
func (c *Conn) Close() {
	if c == nil || c.Conn == nil {
		return
	}
	if err := c.Unbind(); err != nil {
		_ = c.Conn.Close()
	}
}

// ConnManager handles dialing, failover, custom CA TLS, and paged search.
type ConnManager struct {
	cfg     config.LDAPConfig
	rootCAs *x509.CertPool
	rr      atomic.Uint64
	dialFn  func(ctx context.Context, rawURL string) (*Conn, error)
}

// NewConnManager initializes TLS trust roots and connection settings.
func NewConnManager(cfg config.LDAPConfig) (*ConnManager, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if len(cfg.LoadedCAPEM) > 0 {
		if !pool.AppendCertsFromPEM(cfg.LoadedCAPEM) {
			return nil, errors.New("failed to append custom LDAP CA certificate")
		}
	}
	return &ConnManager{
		cfg:     cfg,
		rootCAs: pool,
	}, nil
}

// Dial opens an unauthenticated LDAP connection with failover across configured URLs.
// By default (failover_mode="priority"), URLs are tried in configured order so requests
// consistently target the primary healthy controller (preserving read-your-own-writes
// across multi-master clusters). When failover_mode="round_robin", start index rotates.
func (m *ConnManager) Dial(ctx context.Context) (*Conn, error) {
	urls := m.cfg.URLs
	if len(urls) == 0 {
		return nil, errors.New("no LDAP URLs configured")
	}
	startIdx := 0
	if strings.EqualFold(strings.TrimSpace(m.cfg.FailoverMode), config.FailoverModeRoundRobin) {
		startIdx = int((m.rr.Add(1) - 1) % uint64(len(urls)))
	}
	dial := m.dialOne
	if m.dialFn != nil {
		dial = m.dialFn
	}
	var errs []string

	for i := range urls {
		rawURL := urls[(startIdx+i)%len(urls)]
		conn, err := dial(ctx, rawURL)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", rawURL, err))
	}
	return nil, fmt.Errorf("all LDAP endpoints failed: %s", strings.Join(errs, "; "))
}

func (m *ConnManager) dialPreferred(ctx context.Context, preferredURL string) (*Conn, error) {
	if preferredURL == "" {
		return m.Dial(ctx)
	}
	dial := m.dialOne
	if m.dialFn != nil {
		dial = m.dialFn
	}
	var errs []string
	conn, err := dial(ctx, preferredURL)
	if err == nil {
		return conn, nil
	}
	errs = append(errs, fmt.Sprintf("%s: %v", preferredURL, err))
	for _, rawURL := range m.cfg.URLs {
		if rawURL == preferredURL {
			continue
		}
		conn, err := dial(ctx, rawURL)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", rawURL, err))
	}
	return nil, fmt.Errorf("all LDAP endpoints failed: %s", strings.Join(errs, "; "))
}

// DialService dials an LDAP server and binds with the configured service account.
func (m *ConnManager) DialService(ctx context.Context) (*Conn, error) {
	c, err := m.Dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.Bind(m.cfg.BindDN, m.cfg.BindPassword); err != nil {
		c.Close()
		return nil, fmt.Errorf("service account bind failed: %w", err)
	}
	return c, nil
}

// DialServiceTLS dials an LDAP server, enforces active TLS BEFORE sending credentials, and binds.
func (m *ConnManager) DialServiceTLS(ctx context.Context) (*Conn, error) {
	c, err := m.Dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := RequireTLS(c); err != nil {
		c.Close()
		return nil, err
	}
	if err := c.Bind(m.cfg.BindDN, m.cfg.BindPassword); err != nil {
		c.Close()
		return nil, fmt.Errorf("service account bind failed: %w", err)
	}
	return c, nil
}

// VerifyUserBind verifies user credentials via a dedicated short-lived bind.
func (m *ConnManager) VerifyUserBind(ctx context.Context, userDN, password string) error {
	return m.VerifyUserBindOnURL(ctx, "", userDN, password)
}

// VerifyUserBindOnURL verifies user credentials via a dedicated short-lived bind,
// preferring preferredURL (if non-empty) so authentication hits the same controller
// that resolved the user entry.
func (m *ConnManager) VerifyUserBindOnURL(ctx context.Context, preferredURL, userDN, password string) error {
	if password == "" {
		return ErrInvalidCredentials
	}
	c, err := m.dialPreferred(ctx, preferredURL)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Bind(userDN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return ErrInvalidCredentials
		}
		return fmt.Errorf("user bind failed: %w", err)
	}
	return nil
}

// RequireTLS enforces transport encryption before sensitive operations like password changes.
func RequireTLS(c *Conn) error {
	if c == nil || !c.IsTLS {
		return ErrTLSRequired
	}
	return nil
}

// SearchPaged executes a search with RFC 2696 Simple Paged Results Control.
func (m *ConnManager) SearchPaged(c *Conn, req *ldap.SearchRequest) ([]*ldap.Entry, error) {
	pageSize := m.cfg.PageSize
	if pageSize == 0 {
		pageSize = 500
	}
	res, err := c.SearchWithPaging(req, pageSize)
	if err != nil {
		return nil, err
	}
	return res.Entries, nil
}

func (m *ConnManager) dialOne(ctx context.Context, rawURL string) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		RootCAs:            m.rootCAs,
		ServerName:         host,
		InsecureSkipVerify: m.cfg.InsecureSkipVerify, //nolint:gosec // explicitly opt-in via config, false by default
	}

	timeout := m.cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < timeout {
			timeout = rem
		}
	}
	dialer := &net.Dialer{Timeout: timeout}

	var lconn *ldap.Conn
	isTLS := false

	switch strings.ToLower(u.Scheme) {
	case "ldaps":
		lconn, err = ldap.DialURL(rawURL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsCfg))
		if err != nil {
			return nil, err
		}
		isTLS = true
	case "ldap":
		lconn, err = ldap.DialURL(rawURL, ldap.DialWithDialer(dialer))
		if err != nil {
			return nil, err
		}
		if m.cfg.StartTLS {
			if err := lconn.StartTLS(tlsCfg); err != nil {
				_ = lconn.Close()
				return nil, fmt.Errorf("StartTLS failed: %w", err)
			}
			isTLS = true
		} else if !m.cfg.AllowInsecure {
			_ = lconn.Close()
			return nil, ErrTLSRequired
		}
	default:
		return nil, fmt.Errorf("unsupported LDAP scheme %q", u.Scheme)
	}

	lconn.SetTimeout(timeout)
	return &Conn{Conn: lconn, URL: rawURL, IsTLS: isTLS}, nil
}
