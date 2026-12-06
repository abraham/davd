// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package webdav

import (
	"container/heap"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrConfirmationFailed is returned by a LockSystem's Confirm method.
	ErrConfirmationFailed = errors.New("webdav: confirmation failed")
	// ErrForbidden is returned by a LockSystem's Unlock method.
	ErrForbidden = errors.New("webdav: forbidden")
	// ErrLocked is returned by a LockSystem's Create, Refresh and Unlock methods.
	ErrLocked = errors.New("webdav: locked")
	// ErrNoSuchLock is returned by a LockSystem's Refresh and Unlock methods.
	ErrNoSuchLock = errors.New("webdav: no such lock")
	// ErrTooManyLocks is returned by a LockSystem's Create method when the
	// caller may not hold more locks. The Handler responds 503 with Retry-After.
	ErrTooManyLocks = errors.New("webdav: too many locks")
)

// Condition can match a WebDAV resource, based on a token or ETag.
// Exactly one of Token and ETag should be non-empty.
type Condition struct {
	Not   bool
	Token string
	ETag  string
}

// LockSystem manages access to a collection of named resources. The elements
// in a lock name are separated by slash ('/', U+002F) characters, regardless
// of host operating system convention.
type LockSystem interface {
	// Confirm confirms that the caller can claim all of the locks specified by
	// the given conditions, and that holding the union of all of those locks
	// gives exclusive access to all of the named resources. Up to two resources
	// can be named. Empty names are ignored.
	//
	// Exactly one of release and err will be non-nil. If release is non-nil,
	// all of the requested locks are held until release is called. Calling
	// release does not unlock the lock, in the WebDAV UNLOCK sense, but once
	// Confirm has confirmed that a lock claim is valid, that lock cannot be
	// Confirmed again until it has been released.
	//
	// If Confirm returns ErrConfirmationFailed then the Handler will continue
	// to try any other set of locks presented (a WebDAV HTTP request can
	// present more than one set of locks). If it returns any other non-nil
	// error, the Handler will write a "500 Internal Server Error" HTTP status.
	Confirm(now time.Time, name0, name1 string, conditions ...Condition) (release func(), err error)

	// Create creates a lock with the given depth, duration, owner and root
	// (name). The depth will either be negative (meaning infinite) or zero.
	//
	// If Create returns ErrLocked then the Handler will write a "423 Locked"
	// HTTP status. If it returns any other non-nil error, the Handler will
	// write a "500 Internal Server Error" HTTP status.
	//
	// See http://www.webdav.org/specs/rfc4918.html#rfc.section.9.10.6 for
	// when to use each error.
	//
	// The token returned identifies the created lock. It should be an absolute
	// URI as defined by RFC 3986, Section 4.3. In particular, it should not
	// contain whitespace.
	Create(now time.Time, details LockDetails) (token string, err error)

	// Refresh refreshes the lock with the given token.
	//
	// If Refresh returns ErrLocked then the Handler will write a "423 Locked"
	// HTTP Status. If Refresh returns ErrNoSuchLock then the Handler will write
	// a "412 Precondition Failed" HTTP Status. If it returns any other non-nil
	// error, the Handler will write a "500 Internal Server Error" HTTP status.
	//
	// See http://www.webdav.org/specs/rfc4918.html#rfc.section.9.10.6 for
	// when to use each error.
	Refresh(now time.Time, token string, duration time.Duration) (LockDetails, error)

	// Unlock unlocks the lock with the given token.
	//
	// If Unlock returns ErrForbidden then the Handler will write a "403
	// Forbidden" HTTP Status. If Unlock returns ErrLocked then the Handler
	// will write a "423 Locked" HTTP status. If Unlock returns ErrNoSuchLock
	// then the Handler will write a "409 Conflict" HTTP Status. If it returns
	// any other non-nil error, the Handler will write a "500 Internal Server
	// Error" HTTP status.
	//
	// See http://www.webdav.org/specs/rfc4918.html#rfc.section.9.11.1 for
	// when to use each error.
	Unlock(now time.Time, token string) error
}

// LockDetails are a lock's metadata.
type LockDetails struct {
	// Root is the root resource name being locked. For a zero-depth lock, the
	// root is the only resource being locked.
	Root string
	// Duration is the lock timeout. A negative duration means infinite.
	Duration time.Duration
	// OwnerXML is the verbatim <owner> XML given in a LOCK HTTP request.
	//
	// TODO: does the "verbatim" nature play well with XML namespaces?
	// Does the OwnerXML field need to have more structure? See
	// https://codereview.appspot.com/175140043/#msg2
	OwnerXML string
	// ZeroDepth is whether the lock has zero depth. If it does not have zero
	// depth, it has infinite depth.
	ZeroDepth bool
	// Shared is whether this is a shared write lock (false = exclusive).
	Shared bool
	// Temporary marks a request-scoped lock taken by the Handler to exclude
	// conflicting operations for the duration of a single request.
	Temporary bool
}

// NewMemLS returns a new in-memory LockSystem.
func NewMemLS() LockSystem {
	return &memLS{
		byName:  make(map[string]*memLSNode),
		byToken: make(map[string]*memLSNode),
		gen:     uint64(time.Now().Unix()),
	}
}

type memLS struct {
	mu      sync.Mutex
	byName  map[string]*memLSNode
	byToken map[string]*memLSNode
	gen     uint64
	// byExpiry only contains those nodes whose LockDetails have a finite
	// Duration and are yet to expire.
	byExpiry byExpiry
}

func (m *memLS) nextToken() string {
	m.gen++
	return strconv.FormatUint(m.gen, 10)
}

func (m *memLS) collectExpiredNodes(now time.Time) {
	for len(m.byExpiry) > 0 {
		if now.Before(m.byExpiry[0].expiry) {
			break
		}
		m.remove(m.byExpiry[0])
	}
}

func (m *memLS) Confirm(now time.Time, name0, name1 string, conditions ...Condition) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectExpiredNodes(now)

	c0, c1 := "", ""
	if name0 != "" {
		c0 = slashClean(name0)
	}
	if name1 != "" {
		c1 = slashClean(name1)
	}

	// Evaluate every token condition as a conjunction (AND) per RFC 4918 §10.4.3.
	for _, c := range conditions {
		if c.Token == "" {
			continue
		}
		n := m.byToken[c.Token]
		covers := n != nil && ((c0 != "" && nodeCovers(n, c0)) || (c1 != "" && nodeCovers(n, c1)))
		if c.Not {
			if covers {
				return nil, ErrConfirmationFailed
			}
		} else {
			if !covers || n.held {
				return nil, ErrConfirmationFailed
			}
		}
	}

	var n0, n1 *memLSNode
	if c0 != "" {
		if n0 = m.lookup(c0, conditions...); n0 == nil {
			return nil, ErrConfirmationFailed
		}
	}
	if c1 != "" {
		if n1 = m.lookup(c1, conditions...); n1 == nil {
			return nil, ErrConfirmationFailed
		}
	}

	// Don't hold the same node twice.
	if n1 == n0 {
		n1 = nil
	}

	if n0 != nil {
		m.hold(n0)
	}
	if n1 != nil {
		m.hold(n1)
	}
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if n1 != nil {
			m.unhold(n1)
			if n1.doomed {
				m.remove(n1)
			}
		}
		if n0 != nil {
			m.unhold(n0)
			if n0.doomed {
				m.remove(n0)
			}
		}
	}, nil
}

func nodeCovers(n *memLSNode, name string) bool {
	if name == n.details.Root {
		return true
	}
	if n.details.ZeroDepth {
		return false
	}
	return n.details.Root == "/" || strings.HasPrefix(name, n.details.Root+"/")
}

// lookup returns the node n that locks the named resource, provided that n
// matches at least one positive token condition and that lock isn't held by
// another party. Otherwise, it returns nil.
//
// n may be a parent of the named resource, if n is an infinite depth lock.
func (m *memLS) lookup(name string, conditions ...Condition) (n *memLSNode) {
	for _, c := range conditions {
		if c.Not || c.Token == "" {
			continue
		}
		n = m.byToken[c.Token]
		if n == nil || n.held {
			continue
		}
		if nodeCovers(n, name) {
			return n
		}
	}
	return nil
}

func (m *memLS) hold(n *memLSNode) {
	if n.held {
		panic("webdav: memLS inconsistent held state")
	}
	n.held = true
	if n.details.Duration >= 0 && n.byExpiryIndex >= 0 {
		heap.Remove(&m.byExpiry, n.byExpiryIndex)
	}
}

func (m *memLS) unhold(n *memLSNode) {
	if !n.held {
		panic("webdav: memLS inconsistent held state")
	}
	n.held = false
	if n.details.Duration >= 0 {
		heap.Push(&m.byExpiry, n)
	}
}

func (m *memLS) Create(now time.Time, details LockDetails) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectExpiredNodes(now)
	details.Root = slashClean(details.Root)

	if !m.canCreateScope(details.Root, details.ZeroDepth, details.Shared) {
		return "", ErrLocked
	}
	var n *memLSNode
	if details.Shared {
		pathNode := m.createPath(details.Root, false)
		n = &memLSNode{
			details:       details,
			token:         m.nextToken(),
			byExpiryIndex: -1,
		}
		pathNode.shared = append(pathNode.shared, n)
	} else {
		n = m.createPath(details.Root, true)
		n.token = m.nextToken()
		n.details = details
	}
	m.byToken[n.token] = n
	if n.details.Duration >= 0 {
		n.expiry = now.Add(n.details.Duration)
		heap.Push(&m.byExpiry, n)
	}
	return n.token, nil
}

func (m *memLS) Refresh(now time.Time, token string, duration time.Duration) (LockDetails, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectExpiredNodes(now)

	n := m.byToken[token]
	if n == nil {
		return LockDetails{}, ErrNoSuchLock
	}
	if n.held {
		return LockDetails{}, ErrLocked
	}
	if n.byExpiryIndex >= 0 {
		heap.Remove(&m.byExpiry, n.byExpiryIndex)
	}
	n.details.Duration = duration
	if n.details.Duration >= 0 {
		n.expiry = now.Add(n.details.Duration)
		heap.Push(&m.byExpiry, n)
	}
	return n.details, nil
}

func (m *memLS) Unlock(now time.Time, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectExpiredNodes(now)

	n := m.byToken[token]
	if n == nil {
		return ErrNoSuchLock
	}
	if n.held {
		return ErrLocked
	}
	m.remove(n)
	return nil
}

// CheckScope implements LockScopeChecker.
func (m *memLS) CheckScope(now time.Time, name string, members, parent bool, submitted []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectExpiredNodes(now)

	name = slashClean(name)
	parentName := ""
	if parent && name != "/" {
		parentName = name[:strings.LastIndex(name, "/")]
		if parentName == "" {
			parentName = "/"
		}
	}
	memberPrefix := name + "/"
	if name == "/" {
		memberPrefix = "/"
	}
	for token, n := range m.byToken {
		if n.details.Temporary || slices.Contains(submitted, token) {
			continue
		}
		root := n.details.Root
		if members && root != name && strings.HasPrefix(root, memberPrefix) {
			return ErrLocked
		}
		if root == parentName {
			return ErrLocked
		}
	}
	return nil
}

// LockCovers implements LockLister.
func (m *memLS) LockCovers(now time.Time, token, name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectExpiredNodes(now)
	n := m.byToken[token]
	return n != nil && !n.details.Temporary && nodeCovers(n, slashClean(name))
}

// LocksFor implements LockLister.
func (m *memLS) LocksFor(now time.Time, name string, members bool) []ActiveLock {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectExpiredNodes(now)

	var out []ActiveLock
	add := func(n *memLSNode, onTarget bool) {
		if n.details.Temporary || (!onTarget && n.details.ZeroDepth) {
			return
		}
		d := n.details
		if d.Duration >= 0 {
			d.Duration = max(n.expiry.Sub(now), 0)
		}
		out = append(out, ActiveLock{Token: n.token, Details: d})
	}
	name = slashClean(name)
	walkToRoot(name, func(name0 string, first bool) bool {
		n := m.byName[name0]
		if n == nil {
			return true
		}
		if n.token != "" {
			add(n, first)
		}
		for _, s := range n.shared {
			add(s, first)
		}
		return true
	})
	if members {
		memberPrefix := name + "/"
		if name == "/" {
			memberPrefix = "/"
		}
		for _, n := range m.byToken {
			if root := n.details.Root; root != name && strings.HasPrefix(root, memberPrefix) {
				add(n, true)
			}
		}
	}
	return out
}

// RemoveLocks implements LockRemover.
func (m *memLS) RemoveLocks(now time.Time, name string, includeRoot bool) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectExpiredNodes(now)

	name = slashClean(name)
	memberPrefix := name + "/"
	if name == "/" {
		memberPrefix = "/"
	}
	var removed []string
	for token, n := range m.byToken {
		if n.details.Temporary {
			continue
		}
		root := n.details.Root
		if root == name {
			if !includeRoot {
				continue
			}
		} else if !strings.HasPrefix(root, memberPrefix) {
			continue
		}
		removed = append(removed, token)
		if n.held {
			n.doomed = true
			continue
		}
		m.remove(n)
	}
	return removed
}

func (m *memLS) canCreate(name string, zeroDepth bool) bool {
	return m.canCreateScope(name, zeroDepth, false)
}

func (m *memLS) canCreateScope(name string, zeroDepth, shared bool) bool {
	return walkToRoot(name, func(name0 string, first bool) bool {
		n := m.byName[name0]
		if n == nil {
			return true
		}
		if first {
			if n.token != "" {
				// An exclusive lock exists on the target node.
				return false
			}
			if !shared && len(n.shared) > 0 {
				// Exclusive lock conflicts with existing shared lock(s).
				return false
			}
			if !zeroDepth {
				if !shared && n.refCount > 0 {
					// Infinite-depth exclusive lock conflicts with any descendant lock.
					return false
				}
				if shared && n.exclCount > 0 {
					// Infinite-depth shared lock conflicts with any descendant exclusive lock.
					return false
				}
			}
		} else {
			if n.token != "" && !n.details.ZeroDepth {
				// An ancestor has an infinite-depth exclusive lock.
				return false
			}
			if !shared {
				for _, s := range n.shared {
					if !s.details.ZeroDepth {
						// An ancestor has an infinite-depth shared lock.
						return false
					}
				}
			}
		}
		return true
	})
}

func (m *memLS) createPath(name string, exclusive bool) (ret *memLSNode) {
	walkToRoot(name, func(name0 string, first bool) bool {
		n := m.byName[name0]
		if n == nil {
			n = &memLSNode{
				details: LockDetails{
					Root: name0,
				},
				byExpiryIndex: -1,
			}
			m.byName[name0] = n
		}
		n.refCount++
		if exclusive {
			n.exclCount++
		}
		if first {
			ret = n
		}
		return true
	})
	return ret
}

func (m *memLS) remove(n *memLSNode) {
	delete(m.byToken, n.token)
	wasShared := n.details.Shared
	if wasShared {
		if pathNode := m.byName[n.details.Root]; pathNode != nil {
			for i, s := range pathNode.shared {
				if s == n {
					pathNode.shared = append(pathNode.shared[:i], pathNode.shared[i+1:]...)
					break
				}
			}
		}
	}
	n.token = ""
	n.doomed = false
	walkToRoot(n.details.Root, func(name0 string, first bool) bool {
		x := m.byName[name0]
		x.refCount--
		if !wasShared {
			x.exclCount--
		}
		if x.refCount == 0 {
			delete(m.byName, name0)
		}
		return true
	})
	if n.byExpiryIndex >= 0 {
		heap.Remove(&m.byExpiry, n.byExpiryIndex)
	}
}

func walkToRoot(name string, f func(name0 string, first bool) bool) bool {
	for first := true; ; first = false {
		if !f(name, first) {
			return false
		}
		if name == "/" {
			break
		}
		name = name[:strings.LastIndex(name, "/")]
		if name == "" {
			name = "/"
		}
	}
	return true
}

type memLSNode struct {
	// details are the lock metadata. Even if this node's name is not explicitly locked,
	// details.Root will still equal the node's name.
	details LockDetails
	// token is the unique identifier for this node's exclusive lock (or shared lock
	// when this node lives in a parent path node's shared slice).
	token string
	// shared holds active shared locks rooted at this path node.
	shared []*memLSNode
	// refCount is the number of self-or-descendent locks (exclusive + shared).
	refCount int
	// exclCount is the number of self-or-descendent exclusive locks.
	exclCount int
	// expiry is when this node's lock expires.
	expiry time.Time
	// byExpiryIndex is the index of this node in memLS.byExpiry. It is -1
	// if this node does not expire, or has expired.
	byExpiryIndex int
	// held is whether this node's lock is actively held by a Confirm call.
	held bool
	// doomed marks a held lock whose resource was removed; it is destroyed
	// when the Confirm holding it is released.
	doomed bool
}

type byExpiry []*memLSNode

func (b *byExpiry) Len() int {
	return len(*b)
}

func (b *byExpiry) Less(i, j int) bool {
	return (*b)[i].expiry.Before((*b)[j].expiry)
}

func (b *byExpiry) Swap(i, j int) {
	(*b)[i], (*b)[j] = (*b)[j], (*b)[i]
	(*b)[i].byExpiryIndex = i
	(*b)[j].byExpiryIndex = j
}

func (b *byExpiry) Push(x interface{}) {
	n := x.(*memLSNode)
	n.byExpiryIndex = len(*b)
	*b = append(*b, n)
}

func (b *byExpiry) Pop() interface{} {
	i := len(*b) - 1
	n := (*b)[i]
	(*b)[i] = nil
	n.byExpiryIndex = -1
	*b = (*b)[:i]
	return n
}

const infiniteTimeout = -1

// parseTimeout parses the Timeout HTTP header, as per section 10.7. If s is
// empty, an infiniteTimeout is returned.
func parseTimeout(s string) (time.Duration, error) {
	if s == "" {
		return infiniteTimeout, nil
	}
	if i := strings.IndexByte(s, ','); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "Infinite" {
		return infiniteTimeout, nil
	}
	const pre = "Second-"
	if !strings.HasPrefix(s, pre) {
		return 0, errInvalidTimeout
	}
	s = s[len(pre):]
	if s == "" || s[0] < '0' || '9' < s[0] {
		return 0, errInvalidTimeout
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || 1<<32-1 < n {
		return 0, errInvalidTimeout
	}
	return time.Duration(n) * time.Second, nil
}
