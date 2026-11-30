package auth

import (
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/httprate"
	"github.com/hashicorp/golang-lru/v2/expirable"

	"github.com/abraham/davd/internal/authz"
)

const (
	// Fixed auth-failure rate-limiting thresholds (§5, §8).
	// Never locks out a whole user account; limits only per client IP and per app-password key_id.
	DefaultMaxFailuresPerIP    = 20
	DefaultMaxFailuresPerKeyID = 10
	DefaultAuthFailureWindow   = time.Minute
	failureLimiterMaxEntries   = 16384

	// DefaultPrincipalRateLimit is the fixed per-authenticated-principal request rate limit.
	DefaultPrincipalRateLimit       = 600
	DefaultPrincipalRateLimitWindow = time.Minute
)

// PrincipalRateLimit returns a go-chi/httprate middleware limiting authenticated requests per principal UserID.
func PrincipalRateLimit(requestsPerWindow int, window time.Duration) func(http.Handler) http.Handler {
	return httprate.Limit(
		requestsPerWindow,
		window,
		httprate.WithKeyFuncs(func(r *http.Request) (string, error) {
			if p, ok := authz.PrincipalFromContext(r.Context()); ok && p.UserID != "" {
				return p.UserID, nil
			}
			return "anonymous", nil
		}),
	)
}

type failureBucket struct {
	mu         sync.Mutex
	timestamps []time.Time
}

func (b *failureBucket) pruneAndCount(now time.Time, window time.Duration) int {
	cutoff := now.Add(-window)
	keep := b.timestamps[:0]
	for _, ts := range b.timestamps {
		if ts.After(cutoff) {
			keep = append(keep, ts)
		}
	}
	b.timestamps = keep
	return len(keep)
}

func (b *failureBucket) record(now time.Time, window time.Duration) {
	b.mu.Lock()
	b.pruneAndCount(now, window)
	b.timestamps = append(b.timestamps, now)
	b.mu.Unlock()
}

func (b *failureBucket) count(now time.Time, window time.Duration) int {
	b.mu.Lock()
	n := b.pruneAndCount(now, window)
	b.mu.Unlock()
	return n
}

// AuthFailureLimiter enforces sliding-window rate limits on failed credentialed requests
// keyed independently by trusted client IP and by app-password key_id.
// Credential-less 401 probes are never recorded.
type AuthFailureLimiter struct {
	maxPerIP    int
	maxPerKeyID int
	window      time.Duration
	now         func() time.Time

	mu         sync.Mutex
	ipBuckets  *expirable.LRU[string, *failureBucket]
	keyBuckets *expirable.LRU[string, *failureBucket]
}

// NewAuthFailureLimiter creates an AuthFailureLimiter with fixed davd thresholds.
func NewAuthFailureLimiter() *AuthFailureLimiter {
	return NewAuthFailureLimiterWithLimits(DefaultMaxFailuresPerIP, DefaultMaxFailuresPerKeyID, DefaultAuthFailureWindow, time.Now)
}

// NewAuthFailureLimiterWithLimits creates an AuthFailureLimiter with custom limits/clock (for tests).
func NewAuthFailureLimiterWithLimits(maxPerIP, maxPerKeyID int, window time.Duration, nowFn func() time.Time) *AuthFailureLimiter {
	if nowFn == nil {
		nowFn = time.Now
	}
	ttl := max(window*2, time.Minute)
	return &AuthFailureLimiter{
		maxPerIP:    maxPerIP,
		maxPerKeyID: maxPerKeyID,
		window:      window,
		now:         nowFn,
		ipBuckets:   expirable.NewLRU[string, *failureBucket](failureLimiterMaxEntries, nil, ttl),
		keyBuckets:  expirable.NewLRU[string, *failureBucket](failureLimiterMaxEntries, nil, ttl),
	}
}

// Allow reports whether a credentialed request from clientIP (and optional keyID) is permitted.
func (l *AuthFailureLimiter) Allow(clientIP, keyID string) bool {
	now := l.now()
	if clientIP != "" {
		if b, ok := l.ipBuckets.Get(clientIP); ok && b.count(now, l.window) >= l.maxPerIP {
			return false
		}
	}
	if keyID != "" {
		if b, ok := l.keyBuckets.Get(keyID); ok && b.count(now, l.window) >= l.maxPerKeyID {
			return false
		}
	}
	return true
}

// RecordFailure records an authentication failure against clientIP and optional keyID.
func (l *AuthFailureLimiter) RecordFailure(clientIP, keyID string) {
	now := l.now()
	if clientIP != "" {
		b := l.getOrCreate(l.ipBuckets, clientIP)
		b.record(now, l.window)
	}
	if keyID != "" {
		b := l.getOrCreate(l.keyBuckets, keyID)
		b.record(now, l.window)
	}
}

func (l *AuthFailureLimiter) getOrCreate(cache *expirable.LRU[string, *failureBucket], key string) *failureBucket {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := cache.Get(key); ok {
		return b
	}
	b := &failureBucket{}
	cache.Add(key, b)
	return b
}
