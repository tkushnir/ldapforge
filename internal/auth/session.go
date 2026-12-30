package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

const (
	CSRFCookieName      = "ldapforge_csrf"
	OIDCStateCookieName = "ldapforge_oidc_state"
	CSRFHeaderName      = "X-Csrf-Token"
)

var (
	ErrNoSession      = errors.New("no active session")
	ErrInvalidSession = errors.New("invalid or expired session")
)

// Session is stored encrypted inside an HttpOnly cookie (100% stateless).
type Session struct {
	Username    string    `json:"u"`
	DisplayName string    `json:"d,omitempty"`
	Email       string    `json:"e,omitempty"`
	DN          string    `json:"dn,omitempty"`
	AuthMethod  string    `json:"m"` // "ldap" | "oidc"
	Groups      []string  `json:"g"`
	IssuedAt    time.Time `json:"iat"`
	ExpiresAt   time.Time `json:"exp"`
}

// OIDCState is stored in a short-lived encrypted cookie during the PKCE authorization flow.
type OIDCState struct {
	State        string    `json:"s"`
	Nonce        string    `json:"n"`
	CodeVerifier string    `json:"v"`
	ExpiresAt    time.Time `json:"exp"`
}

// SessionManager encrypts/decrypts stateless session and OIDC state cookies with AES-256-GCM.
type SessionManager struct {
	sessionAEAD cipher.AEAD
	oidcAEAD    cipher.AEAD
	cookieName  string
	secure      bool
	ttl         time.Duration
}

func NewSessionManager(secret, cookieName string, secure bool, ttl time.Duration) (*SessionManager, error) {
	if len(secret) < 32 {
		return nil, errors.New("session secret must be at least 32 bytes")
	}
	if cookieName == "" {
		cookieName = "ldapforge_session"
	}
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}

	sessAEAD, err := makeAEAD(secret, "ldapforge:session:v1")
	if err != nil {
		return nil, err
	}
	oidcAEAD, err := makeAEAD(secret, "ldapforge:oidc-state:v1")
	if err != nil {
		return nil, err
	}

	return &SessionManager{
		sessionAEAD: sessAEAD,
		oidcAEAD:    oidcAEAD,
		cookieName:  cookieName,
		secure:      secure,
		ttl:         ttl,
	}, nil
}

func makeAEAD(secret, purpose string) (cipher.AEAD, error) {
	h := sha256.New()
	h.Write([]byte(purpose))
	h.Write([]byte{0})
	h.Write([]byte(secret))
	key := h.Sum(nil)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (m *SessionManager) Encode(sess Session) (string, error) {
	now := time.Now().UTC()
	if sess.IssuedAt.IsZero() {
		sess.IssuedAt = now
	}
	if sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = now.Add(m.ttl)
	}
	return sealJSON(m.sessionAEAD, sess)
}

func (m *SessionManager) Decode(token string) (*Session, error) {
	var sess Session
	if err := openJSON(m.sessionAEAD, token, &sess); err != nil {
		return nil, ErrInvalidSession
	}
	if time.Now().UTC().After(sess.ExpiresAt) || sess.Username == "" {
		return nil, ErrInvalidSession
	}
	return &sess, nil
}

func (m *SessionManager) SetSessionCookies(w http.ResponseWriter, sess Session) (string, error) {
	token, err := m.Encode(sess)
	if err != nil {
		return "", err
	}
	csrfToken, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	maxAge := int(m.ttl.Seconds())
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable (default true; false only in local HTTP dev)
		Name:     m.cookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // double-submit CSRF cookie must be readable by SPA
		Name:     CSRFCookieName,
		Value:    csrfToken,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: false,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
	})
	return csrfToken, nil
}

func (m *SessionManager) ClearSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{m.cookieName, CSRFCookieName, OIDCStateCookieName} {
		http.SetCookie(w, &http.Cookie{ //nolint:gosec // clearing cookies with configured Secure flag
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: name != CSRFCookieName,
			Secure:   m.secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
}

func (m *SessionManager) ReadSession(r *http.Request) (*Session, error) {
	c, err := r.Cookie(m.cookieName)
	if err != nil || c.Value == "" {
		return nil, ErrNoSession
	}
	return m.Decode(c.Value)
}

func (m *SessionManager) SetOIDCStateCookie(w http.ResponseWriter, st OIDCState) error {
	if st.ExpiresAt.IsZero() {
		st.ExpiresAt = time.Now().UTC().Add(10 * time.Minute)
	}
	val, err := sealJSON(m.oidcAEAD, st)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable (default true)
		Name:     OIDCStateCookieName,
		Value:    val,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (m *SessionManager) ReadAndClearOIDCStateCookie(w http.ResponseWriter, r *http.Request) (*OIDCState, error) {
	c, err := r.Cookie(OIDCStateCookieName)
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // clearing cookie with configured Secure flag
		Name:     OIDCStateCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
	})
	if err != nil || c.Value == "" {
		return nil, errors.New("missing OIDC state cookie")
	}
	var st OIDCState
	if err := openJSON(m.oidcAEAD, c.Value, &st); err != nil {
		return nil, errors.New("invalid OIDC state cookie")
	}
	if time.Now().UTC().After(st.ExpiresAt) {
		return nil, errors.New("expired OIDC state")
	}
	return &st, nil
}

// VerifyCSRF checks the double-submit cookie against the X-CSRF-Token header.
func VerifyCSRF(r *http.Request) bool {
	c, err := r.Cookie(CSRFCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	hdr := r.Header.Get(CSRFHeaderName)
	if hdr == "" || len(hdr) != len(c.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hdr), []byte(c.Value)) == 1
}

// RandomToken generates a cryptographically secure base64url token of n random bytes.
func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func sealJSON(aead cipher.AEAD, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, plain, nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openJSON(aead cipher.AEAD, token string, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return err
	}
	ns := aead.NonceSize()
	if len(raw) <= ns {
		return errors.New("ciphertext too short")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}
