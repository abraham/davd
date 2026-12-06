package auth

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/httprate"
	"github.com/hashicorp/golang-lru/v2/expirable"

	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/server"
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

	// DefaultPrincipalConcurrency caps simultaneous in-flight /dav requests per principal.
	DefaultPrincipalConcurrency = 32
	// DefaultPrincipalConcurrencyWait is how long a request over the cap waits for a slot
	// before 429, absorbing native-client PROPFIND bursts.
	DefaultPrincipalConcurrencyWait = 2 * time.Second
)

// PrincipalRateLimit returns a go-chi/httprate middleware limiting authenticated requests per principal UserID.
func PrincipalRateLimit(requestsPerWindow int, window time.Duration) func(http.Handler) http.Handler {
	return httprate.LimitBy(
		requestsPerWindow,
		window,
		func(r *http.Request) (string, error) {
			if p, ok := authz.PrincipalFromContext(r.Context()); ok && p.UserID != "" {
				return p.UserID, nil
			}
			return "anonymous", nil
		},
		httprate.WithLimitHandler(server.RateLimitHandler(server.LimiterPrincipal)),
	)
}

// PrincipalConcurrencyLimit caps in-flight requests per authenticated principal UserID.
// A request over the cap waits up to wait for a slot (abandoning the wait if the client
// goes away), then fails with 429 and Retry-After: 1 before any storage is opened.
// Requests without a principal pass through unchanged.
func PrincipalConcurrencyLimit(limit int, wait time.Duration) func(http.Handler) http.Handler {
	slots := &principalSlots{limit: limit, entries: make(map[string]*principalSlot)}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := authz.PrincipalFromContext(r.Context())
			if !ok || p.UserID == "" {
				next.ServeHTTP(w, r)
				return
			}
			slot := slots.ref(p.UserID)
			defer slots.unref(p.UserID, slot)

			if !slot.acquire(r.Context(), wait) {
				if r.Context().Err() != nil {
					return
				}
				server.SetRateLimited(r.Context(), server.LimiterConcurrency)
				w.Header().Set("Retry-After", "1")
				http.Error(w, "too many concurrent requests", http.StatusTooManyRequests)
				return
			}
			defer slot.release()
			next.ServeHTTP(w, r)
		})
	}
}

type principalSlot struct {
	sem  chan struct{}
	refs int // guarded by principalSlots.mu
}

func (s *principalSlot) acquire(ctx context.Context, wait time.Duration) bool {
	select {
	case s.sem <- struct{}{}:
		return true
	default:
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case s.sem <- struct{}{}:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func (s *principalSlot) release() { <-s.sem }

// principalSlots holds one semaphore per active principal, deleting it once no
// request references it so idle principals cost no memory.
type principalSlots struct {
	limit   int
	mu      sync.Mutex
	entries map[string]*principalSlot
}

func (p *principalSlots) ref(userID string) *principalSlot {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[userID]
	if !ok {
		e = &principalSlot{sem: make(chan struct{}, p.limit)}
		p.entries[userID] = e
	}
	e.refs++
	return e
}

func (p *principalSlots) unref(userID string, e *principalSlot) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e.refs--
	if e.refs == 0 {
		delete(p.entries, userID)
	}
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
	return l.Check(clientIP, keyID) == ""
}

// Check returns the limiter (server.LimiterAuthFailureIP or server.LimiterAuthFailureKey)
// that blocks a credentialed request from clientIP and optional keyID, or "" if allowed.
// A nil limiter allows everything.
func (l *AuthFailureLimiter) Check(clientIP, keyID string) string {
	if l == nil {
		return ""
	}
	now := l.now()
	if clientIP != "" {
		if b, ok := l.ipBuckets.Get(clientIP); ok && b.count(now, l.window) >= l.maxPerIP {
			return server.LimiterAuthFailureIP
		}
	}
	if keyID != "" {
		if b, ok := l.keyBuckets.Get(keyID); ok && b.count(now, l.window) >= l.maxPerKeyID {
			return server.LimiterAuthFailureKey
		}
	}
	return ""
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
