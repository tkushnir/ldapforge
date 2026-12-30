package auth

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type bucketEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// LoginLimiter applies in-memory token-bucket rate limiting by client IP and username.
type LoginLimiter struct {
	mu       sync.Mutex
	byIP     map[string]*bucketEntry
	byUser   map[string]*bucketEntry
	perSec   rate.Limit
	burst    int
	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewLoginLimiter(requestsPerMinute float64, burst int) *LoginLimiter {
	if requestsPerMinute <= 0 {
		requestsPerMinute = 10
	}
	if burst < 1 {
		burst = 5
	}
	l := &LoginLimiter{
		byIP:   make(map[string]*bucketEntry),
		byUser: make(map[string]*bucketEntry),
		perSec: rate.Limit(requestsPerMinute / 60.0),
		burst:  burst,
		stopCh: make(chan struct{}),
	}
	go l.cleanupLoop()
	return l
}

// Allow checks both IP and username buckets. Returns (false, "ip"|"username") when rejected.
func (l *LoginLimiter) Allow(ip, username string) (bool, string) {
	if l == nil {
		return true, ""
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if ip != "" {
		b := l.getOrCreate(l.byIP, ip, now)
		if !b.limiter.AllowN(now, 1) {
			return false, "ip"
		}
	}
	if normUser := strings.ToLower(strings.TrimSpace(username)); normUser != "" {
		b := l.getOrCreate(l.byUser, normUser, now)
		if !b.limiter.AllowN(now, 1) {
			return false, "username"
		}
	}
	return true, ""
}

func (l *LoginLimiter) Close() {
	l.stopOnce.Do(func() {
		close(l.stopCh)
	})
}

func (l *LoginLimiter) getOrCreate(m map[string]*bucketEntry, key string, now time.Time) *bucketEntry {
	e, ok := m[key]
	if !ok {
		e = &bucketEntry{limiter: rate.NewLimiter(l.perSec, l.burst)}
		m[key] = e
	}
	e.lastSeen = now
	return e
}

func (l *LoginLimiter) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			cutoff := time.Now().Add(-15 * time.Minute)
			l.mu.Lock()
			for k, v := range l.byIP {
				if v.lastSeen.Before(cutoff) {
					delete(l.byIP, k)
				}
			}
			for k, v := range l.byUser {
				if v.lastSeen.Before(cutoff) {
					delete(l.byUser, k)
				}
			}
			l.mu.Unlock()
		case <-l.stopCh:
			return
		}
	}
}

// ExtractClientIP extracts the caller IP, trusting X-Forwarded-For only when the direct
// peer belongs to trustedProxies (walking right-to-left to stop at the first untrusted hop).
func ExtractClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	peerHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peerHost = r.RemoteAddr
	}
	peerAddr, err := netip.ParseAddr(strings.TrimSpace(peerHost))
	if err != nil {
		return peerHost
	}

	if !isTrusted(peerAddr, trustedProxies) {
		return peerAddr.String()
	}

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if addr, err := netip.ParseAddr(xri); err == nil {
				return addr.String()
			}
		}
		return peerAddr.String()
	}

	parts := strings.Split(xff, ",")
	for _, part := range slices.Backward(parts) {
		cand := strings.TrimSpace(part)
		addr, err := netip.ParseAddr(cand)
		if err != nil {
			continue
		}
		if !isTrusted(addr, trustedProxies) {
			return addr.String()
		}
	}
	return peerAddr.String()
}

func isTrusted(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
