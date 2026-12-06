package dav

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/abraham/davd/internal/dav/webdav"
)

const (
	// MaxLocksPerPrincipal caps active locks held by a single principal across all roots.
	MaxLocksPerPrincipal = 256
	// MaxLockTTL is the maximum granted duration for any LOCK or refresh.
	MaxLockTTL = time.Hour
)

// ErrLockLimitExceeded is returned when a principal exceeds MaxLocksPerPrincipal.
var ErrLockLimitExceeded = fmt.Errorf("%w: lock limit exceeded", webdav.ErrTooManyLocks)

// LockMount maps a virtual mount prefix (e.g., "/home", "/shared/team") to a physical storage root key.
type LockMount struct {
	Prefix   string // clean leading-slash path, e.g. "/home" or "/shared/team"
	RootKey  string // unique physical root key, e.g. "user:<id>" or "share:team"
	ReadOnly bool
}

type tokenRecord struct {
	rootKey     string
	relRoot     string
	rawToken    string
	principalID string
	expiry      time.Time
	// temporary marks a request-scoped lock, which is exempt from MaxLocksPerPrincipal.
	temporary bool
}

// LockManager maintains one LockSystem per physical storage root (home or share)
// and enforces the fixed per-principal lock cap and 1-hour maximum TTL.
type LockManager struct {
	mu           sync.Mutex
	stores       map[string]webdav.LockSystem
	tokens       map[string]*tokenRecord
	principalCnt map[string]int
	maxPerUser   int
	maxTTL       time.Duration
}

// NewLockManager creates a LockManager with the fixed davd limits (256 locks/principal, 1 h max TTL).
func NewLockManager() *LockManager {
	return &LockManager{
		stores:       make(map[string]webdav.LockSystem),
		tokens:       make(map[string]*tokenRecord),
		principalCnt: make(map[string]int),
		maxPerUser:   MaxLocksPerPrincipal,
		maxTTL:       MaxLockTTL,
	}
}

// ForRequest returns a request-scoped composite LockSystem bound to principalID, its mounted roots,
// and optional segment-boundary pathPrefix scope.
func (m *LockManager) ForRequest(principalID string, mounts []LockMount, pathPrefix ...string) webdav.LockSystem {
	cloned := make([]LockMount, len(mounts))
	for i, mt := range mounts {
		cloned[i] = LockMount{
			Prefix:   cleanMountPath(mt.Prefix),
			RootKey:  mt.RootKey,
			ReadOnly: mt.ReadOnly,
		}
	}
	scope := ""
	if len(pathPrefix) > 0 && strings.TrimSpace(pathPrefix[0]) != "" {
		sc := cleanMountPath(pathPrefix[0])
		if sc != "/" {
			scope = sc
		}
	}
	return &compositeLockSystem{
		mgr:         m,
		principalID: principalID,
		mounts:      cloned,
		pathPrefix:  scope,
	}
}

// ActiveLocks returns the current number of active non-expired locks across all roots.
func (m *LockManager) ActiveLocks() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reapExpiredLocked(time.Now())
	return len(m.tokens)
}

func (m *LockManager) getStoreLocked(rootKey string) webdav.LockSystem {
	ls, ok := m.stores[rootKey]
	if !ok {
		ls = webdav.NewMemLS()
		m.stores[rootKey] = ls
	}
	return ls
}

func (m *LockManager) reapExpiredLocked(now time.Time) {
	for tok, rec := range m.tokens {
		if !rec.expiry.IsZero() && !now.Before(rec.expiry) {
			m.dropTokenLocked(tok, rec)
		}
	}
}

// dropTokenLocked forgets an external token and, for non-temporary locks,
// releases its slot in the principal's lock count. m.mu must be held.
func (m *LockManager) dropTokenLocked(token string, rec *tokenRecord) {
	delete(m.tokens, token)
	if rec.temporary {
		return
	}
	if m.principalCnt[rec.principalID] > 0 {
		m.principalCnt[rec.principalID]--
	}
	if m.principalCnt[rec.principalID] == 0 {
		delete(m.principalCnt, rec.principalID)
	}
}

func newLockToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	// Format as RFC 4122-style urn:uuid so clients and litmus see a valid absolute URI.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return "urn:uuid:" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

type compositeLockSystem struct {
	mgr         *LockManager
	principalID string
	mounts      []LockMount
	pathPrefix  string
}

func (c *compositeLockSystem) inScope(name string) bool {
	if c.pathPrefix == "" {
		return true
	}
	clean := cleanMountPath(name)
	return clean == c.pathPrefix || strings.HasPrefix(clean, c.pathPrefix+"/")
}

func (c *compositeLockSystem) resolve(name string) (mount LockMount, rel string, ok bool) {
	if name == "" {
		return LockMount{}, "", false
	}
	clean := cleanMountPath(name)
	for _, mt := range c.mounts {
		if clean == mt.Prefix {
			return mt, "/", true
		}
		if strings.HasPrefix(clean, mt.Prefix+"/") {
			return mt, strings.TrimPrefix(clean, mt.Prefix), true
		}
	}
	return LockMount{}, "", false
}

func (c *compositeLockSystem) mountPrefixForRoot(rootKey string) string {
	for _, mt := range c.mounts {
		if mt.RootKey == rootKey {
			return mt.Prefix
		}
	}
	return ""
}

func (c *compositeLockSystem) canWriteLock(rec *tokenRecord) bool {
	for _, mt := range c.mounts {
		if mt.RootKey == rec.rootKey {
			if mt.ReadOnly {
				return false
			}
			return c.inScope(path.Join(mt.Prefix, rec.relRoot))
		}
	}
	return false
}

func (c *compositeLockSystem) Create(now time.Time, details webdav.LockDetails) (string, error) {
	if !c.inScope(details.Root) {
		return "", webdav.ErrForbidden
	}
	mt, relRoot, ok := c.resolve(details.Root)
	if !ok || mt.ReadOnly {
		return "", webdav.ErrForbidden
	}

	d := details.Duration
	if d < 0 || d > c.mgr.maxTTL {
		d = c.mgr.maxTTL
	}

	// Request-scoped temporary locks are exempt from the cap, so a principal at
	// the cap can still write without If headers.
	capped := !details.Temporary

	c.mgr.mu.Lock()
	c.mgr.reapExpiredLocked(now)
	if capped && c.mgr.principalCnt[c.principalID] >= c.mgr.maxPerUser {
		c.mgr.mu.Unlock()
		return "", ErrLockLimitExceeded
	}
	store := c.mgr.getStoreLocked(mt.RootKey)
	c.mgr.mu.Unlock()

	rootDetails := details
	rootDetails.Root = relRoot
	rootDetails.Duration = d

	rawToken, err := store.Create(now, rootDetails)
	if err != nil {
		return "", err
	}

	extToken := newLockToken()

	c.mgr.mu.Lock()
	c.mgr.reapExpiredLocked(now)
	if capped && c.mgr.principalCnt[c.principalID] >= c.mgr.maxPerUser {
		c.mgr.mu.Unlock()
		_ = store.Unlock(now, rawToken)
		return "", ErrLockLimitExceeded
	}
	c.mgr.tokens[extToken] = &tokenRecord{
		rootKey:     mt.RootKey,
		relRoot:     relRoot,
		rawToken:    rawToken,
		principalID: c.principalID,
		expiry:      now.Add(d),
		temporary:   details.Temporary,
	}
	if capped {
		c.mgr.principalCnt[c.principalID]++
	}
	c.mgr.mu.Unlock()

	return extToken, nil
}

func (c *compositeLockSystem) Refresh(now time.Time, token string, duration time.Duration) (webdav.LockDetails, error) {
	if duration < 0 || duration > c.mgr.maxTTL {
		duration = c.mgr.maxTTL
	}

	c.mgr.mu.Lock()
	c.mgr.reapExpiredLocked(now)
	rec, ok := c.mgr.tokens[token]
	if !ok {
		c.mgr.mu.Unlock()
		return webdav.LockDetails{}, webdav.ErrNoSuchLock
	}
	if rec.principalID != c.principalID {
		c.mgr.mu.Unlock()
		return webdav.LockDetails{}, webdav.ErrNoSuchLock
	}
	if !c.canWriteLock(rec) {
		c.mgr.mu.Unlock()
		return webdav.LockDetails{}, webdav.ErrForbidden
	}
	store := c.mgr.getStoreLocked(rec.rootKey)
	rootKey := rec.rootKey
	rawToken := rec.rawToken
	c.mgr.mu.Unlock()

	ld, err := store.Refresh(now, rawToken, duration)
	if err != nil {
		if errors.Is(err, webdav.ErrNoSuchLock) {
			c.mgr.mu.Lock()
			if cur, exists := c.mgr.tokens[token]; exists {
				c.mgr.dropTokenLocked(token, cur)
			}
			c.mgr.mu.Unlock()
		}
		return webdav.LockDetails{}, err
	}

	c.mgr.mu.Lock()
	if cur, exists := c.mgr.tokens[token]; exists {
		cur.expiry = now.Add(ld.Duration)
	}
	c.mgr.mu.Unlock()

	if prefix := c.mountPrefixForRoot(rootKey); prefix != "" {
		ld.Root = path.Join(prefix, ld.Root)
	}
	return ld, nil
}

func (c *compositeLockSystem) Unlock(now time.Time, token string) error {
	c.mgr.mu.Lock()
	c.mgr.reapExpiredLocked(now)
	rec, ok := c.mgr.tokens[token]
	if !ok {
		c.mgr.mu.Unlock()
		return webdav.ErrNoSuchLock
	}
	if rec.principalID != c.principalID || !c.canWriteLock(rec) {
		c.mgr.mu.Unlock()
		return webdav.ErrForbidden
	}
	store := c.mgr.getStoreLocked(rec.rootKey)
	rawToken := rec.rawToken
	c.mgr.mu.Unlock()

	err := store.Unlock(now, rawToken)
	if err == nil || errors.Is(err, webdav.ErrNoSuchLock) {
		c.mgr.mu.Lock()
		if cur, exists := c.mgr.tokens[token]; exists {
			c.mgr.dropTokenLocked(token, cur)
		}
		c.mgr.mu.Unlock()
	}
	return err
}

func (c *compositeLockSystem) Confirm(now time.Time, name0, name1 string, conditions ...webdav.Condition) (func(), error) {
	type target struct {
		rootKey string
		rel     string
	}
	var targets []target
	if name0 != "" {
		mt, rel, ok := c.resolve(name0)
		if !ok {
			return nil, webdav.ErrConfirmationFailed
		}
		targets = append(targets, target{rootKey: mt.RootKey, rel: rel})
	}
	if name1 != "" {
		mt, rel, ok := c.resolve(name1)
		if !ok {
			return nil, webdav.ErrConfirmationFailed
		}
		targets = append(targets, target{rootKey: mt.RootKey, rel: rel})
	}
	if len(targets) == 0 {
		return func() {}, nil
	}

	c.mgr.mu.Lock()
	c.mgr.reapExpiredLocked(now)
	condsByRoot := make(map[string][]webdav.Condition, 2)
	for _, cond := range conditions {
		if cond.Token == "" {
			continue
		}
		rec, ok := c.mgr.tokens[cond.Token]
		if !ok {
			if !cond.Not {
				// Positive condition referencing an unknown token can never succeed.
				c.mgr.mu.Unlock()
				return nil, webdav.ErrConfirmationFailed
			}
			continue
		}
		if !cond.Not && rec.principalID != c.principalID {
			c.mgr.mu.Unlock()
			return nil, webdav.ErrConfirmationFailed
		}
		mapped := cond
		mapped.Token = rec.rawToken
		condsByRoot[rec.rootKey] = append(condsByRoot[rec.rootKey], mapped)
	}
	stores := make(map[string]webdav.LockSystem, 2)
	for _, tgt := range targets {
		stores[tgt.rootKey] = c.mgr.getStoreLocked(tgt.rootKey)
	}
	c.mgr.mu.Unlock()

	// Single root (including one empty name or two names in the same root).
	if len(targets) == 1 {
		t0 := targets[0]
		return stores[t0.rootKey].Confirm(now, t0.rel, "", condsByRoot[t0.rootKey]...)
	}
	if targets[0].rootKey == targets[1].rootKey {
		rk := targets[0].rootKey
		return stores[rk].Confirm(now, targets[0].rel, targets[1].rel, condsByRoot[rk]...)
	}

	// Cross-root Confirm: acquire in deterministic rootKey order and release on failure.
	first, second := targets[0], targets[1]
	if first.rootKey > second.rootKey {
		first, second = second, first
	}

	relFirst, err := stores[first.rootKey].Confirm(now, first.rel, "", condsByRoot[first.rootKey]...)
	if err != nil {
		return nil, err
	}
	relSecond, err := stores[second.rootKey].Confirm(now, second.rel, "", condsByRoot[second.rootKey]...)
	if err != nil {
		relFirst()
		return nil, err
	}

	return func() {
		relSecond()
		relFirst()
	}, nil
}

// CheckScope implements webdav.LockScopeChecker, exempting only tokens the
// request's principal owns in the target's storage root.
func (c *compositeLockSystem) CheckScope(now time.Time, name string, members, parent bool, submitted []string) error {
	mt, rel, ok := c.resolve(name)
	if !ok {
		// Virtual collections hold no locks and are not lockable.
		return nil
	}
	if rel == "/" {
		// A mount root's parent is a virtual collection, which cannot be locked.
		parent = false
	}

	c.mgr.mu.Lock()
	c.mgr.reapExpiredLocked(now)
	var raw []string
	for _, tok := range submitted {
		if rec, ok := c.mgr.tokens[tok]; ok && rec.principalID == c.principalID && rec.rootKey == mt.RootKey {
			raw = append(raw, rec.rawToken)
		}
	}
	store := c.mgr.getStoreLocked(mt.RootKey)
	c.mgr.mu.Unlock()

	checker, ok := store.(webdav.LockScopeChecker)
	if !ok {
		return nil
	}
	return checker.CheckScope(now, rel, members, parent, raw)
}

// LocksFor implements webdav.LockLister. Lock roots are returned as virtual
// paths, and tokens are disclosed only for the request principal's own locks.
func (c *compositeLockSystem) LocksFor(now time.Time, name string, members bool) []webdav.ActiveLock {
	mt, rel, ok := c.resolve(name)
	if !ok {
		return nil
	}
	c.mgr.mu.Lock()
	store := c.mgr.getStoreLocked(mt.RootKey)
	c.mgr.mu.Unlock()
	lister, ok := store.(webdav.LockLister)
	if !ok {
		return nil
	}
	locks := lister.LocksFor(now, rel, members)
	if len(locks) == 0 {
		return nil
	}

	c.mgr.mu.Lock()
	ownTokens := make(map[string]string, len(locks))
	for ext, rec := range c.mgr.tokens {
		if rec.rootKey == mt.RootKey && rec.principalID == c.principalID {
			ownTokens[rec.rawToken] = ext
		}
	}
	c.mgr.mu.Unlock()

	for i := range locks {
		locks[i].Token = ownTokens[locks[i].Token]
		locks[i].Details.Root = path.Join(mt.Prefix, locks[i].Details.Root)
	}
	return locks
}

// LockCovers implements webdav.LockLister for a token issued in name's storage root.
func (c *compositeLockSystem) LockCovers(now time.Time, token, name string) bool {
	mt, rel, ok := c.resolve(name)
	if !ok {
		return false
	}
	c.mgr.mu.Lock()
	c.mgr.reapExpiredLocked(now)
	rec, ok := c.mgr.tokens[token]
	if !ok || rec.rootKey != mt.RootKey {
		c.mgr.mu.Unlock()
		return false
	}
	raw := rec.rawToken
	store := c.mgr.getStoreLocked(mt.RootKey)
	c.mgr.mu.Unlock()
	lister, ok := store.(webdav.LockLister)
	return ok && lister.LockCovers(now, raw, rel)
}

// RemoveLocks implements webdav.LockRemover for every principal's locks in the
// storage root containing name, dropping their external token records.
func (c *compositeLockSystem) RemoveLocks(now time.Time, name string, includeRoot bool) []string {
	mt, rel, ok := c.resolve(name)
	if !ok {
		return nil
	}
	c.mgr.mu.Lock()
	store := c.mgr.getStoreLocked(mt.RootKey)
	c.mgr.mu.Unlock()
	remover, ok := store.(webdav.LockRemover)
	if !ok {
		return nil
	}
	raw := remover.RemoveLocks(now, rel, includeRoot)
	if len(raw) == 0 {
		return nil
	}

	c.mgr.mu.Lock()
	defer c.mgr.mu.Unlock()
	var removed []string
	for ext, rec := range c.mgr.tokens {
		if rec.rootKey != mt.RootKey || !slices.Contains(raw, rec.rawToken) {
			continue
		}
		c.mgr.dropTokenLocked(ext, rec)
		removed = append(removed, ext)
	}
	return removed
}

func cleanMountPath(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	return path.Clean(p)
}
