package storage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

const (
	// MinFreeSpacePercent is the fixed filesystem free-space floor (1%) below which
	// all writes are rejected with 507 Insufficient Storage so SQLite cannot be starved (STORAGE.md §7.3).
	MinFreeSpacePercent = 1
	// MinFreeInodePercent is the fixed free-inode floor (1%) below which entry creation is rejected.
	MinFreeInodePercent = 1
	// QuotaGrowStep is the minimum mid-stream reservation growth, bounding lock and statfs
	// traffic for chunked uploads to roughly one per step (STORAGE.md §7.2).
	QuotaGrowStep = 8 << 20
)

var (
	// ErrQuotaExceeded is returned when a write would exceed the account quota or a disk floor.
	ErrQuotaExceeded = errors.New("storage: quota or disk space exceeded")
	// ErrAccountQuota is the ErrQuotaExceeded variant for an exhausted user or share quota.
	ErrAccountQuota = fmt.Errorf("%w: account quota", ErrQuotaExceeded)
	// ErrDiskFloor is the ErrQuotaExceeded variant for the 1% free-space or free-inode floor.
	ErrDiskFloor = fmt.Errorf("%w: disk floor", ErrQuotaExceeded)
)

// UsageRecorder persists coalesced used_bytes updates for users and shares.
type UsageRecorder interface {
	RecordUserUsedBytes(userID string, usedBytes int64)
	RecordShareUsedBytes(shareName string, usedBytes int64)
}

// usageForgetter is optionally implemented by a UsageRecorder that can drop a pending
// coalesced update for a purged user.
type usageForgetter interface {
	ForgetUserUsedBytes(userID string)
}

// DiskSpaceFunc returns (availableBytes, totalBytes) for the storage filesystem.
type DiskSpaceFunc func(path string) (availBytes, totalBytes uint64, err error)

// InodeFunc returns (freeInodes, totalInodes) for the storage filesystem.
type InodeFunc func(path string) (freeInodes, totalInodes uint64, err error)

func statfsDiskSpace(p string) (availBytes, totalBytes uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		return 0, 0, err
	}
	if st.Bsize <= 0 {
		return 0, 0, nil
	}
	bsize := uint64(st.Bsize)
	return st.Bavail * bsize, st.Blocks * bsize, nil
}

func statfsInodes(p string) (freeInodes, totalInodes uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		return 0, 0, err
	}
	return st.Ffree, st.Files, nil
}

type quotaAccount struct {
	mu       sync.Mutex // guards used/reserved/limit transitions
	commitMu sync.Mutex // serializes same-account rename/delete accounting for exact overwrite settlement
	// seq is a seqlock for reconciliation: odd while a commit section is in progress, and
	// advanced by every committed usage change, so a scan can detect racing writes.
	seq      atomic.Uint64
	used     atomic.Int64
	reserved atomic.Int64
	limit    atomic.Int64 // 0 means unlimited
}

func (a *quotaAccount) lockCommit() {
	a.commitMu.Lock()
	a.seq.Add(1)
}

func (a *quotaAccount) unlockCommit() {
	a.seq.Add(1)
	a.commitMu.Unlock()
}

// QuotaManager tracks per-account (user home and shared space) disk usage with
// atomic in-memory counters, in-flight reservations, and the 1% filesystem free-space floor (STORAGE.md §7.2–§7.3).
type QuotaManager struct {
	dataDir   string
	recorder  UsageRecorder
	diskSpace DiskSpaceFunc
	inodes    InodeFunc

	// floorMu makes the free-space floor check and the pending-bytes update one atomic step,
	// so concurrent reservations cannot each pass the check against the same pending value.
	floorMu sync.Mutex
	// pending is the global sum of reserved-but-not-yet-written bytes across all reservations.
	pending          atomic.Int64
	defaultUserLimit atomic.Int64

	mu       sync.RWMutex
	accounts map[string]*quotaAccount
}

// QuotaOption configures a QuotaManager (primarily for tests).
type QuotaOption func(*QuotaManager)

// WithDiskSpaceFunc overrides statfs disk-space probing (for deterministic 1% floor tests).
func WithDiskSpaceFunc(fn DiskSpaceFunc) QuotaOption {
	return func(m *QuotaManager) {
		m.diskSpace = fn
	}
}

// WithInodeFunc overrides statfs inode probing (for deterministic inode floor tests).
func WithInodeFunc(fn InodeFunc) QuotaOption {
	return func(m *QuotaManager) {
		m.inodes = fn
	}
}

// NewQuotaManager creates a QuotaManager rooted at dataDir.
func NewQuotaManager(dataDir string, recorder UsageRecorder, opts ...QuotaOption) *QuotaManager {
	m := &QuotaManager{
		dataDir:   dataDir,
		recorder:  recorder,
		diskSpace: statfsDiskSpace,
		inodes:    statfsInodes,
		accounts:  make(map[string]*quotaAccount),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

func (m *QuotaManager) account(key string) *quotaAccount {
	m.mu.RLock()
	a, ok := m.accounts[key]
	m.mu.RUnlock()
	if ok {
		return a
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok = m.accounts[key]; ok {
		return a
	}
	a = &quotaAccount{}
	if strings.HasPrefix(key, "user:") {
		a.limit.Store(m.defaultUserLimit.Load())
	}
	m.accounts[key] = a
	return a
}

// SetDefaultUserLimit sets the limit (0 = unlimited) given to user accounts created afterward,
// i.e. users without a per-user override that were not preloaded.
func (m *QuotaManager) SetDefaultUserLimit(limitBytes int64) {
	m.defaultUserLimit.Store(max(0, limitBytes))
}

// ConfigureAccount initializes or updates an account's quota limit (0 = unlimited) and optional initial used bytes.
func (m *QuotaManager) ConfigureAccount(key string, limitBytes int64, usedBytes *int64) {
	a := m.account(key)
	a.mu.Lock()
	a.limit.Store(max(0, limitBytes))
	if usedBytes != nil {
		a.used.Store(max(0, *usedBytes))
	}
	a.mu.Unlock()
}

// SetLimit updates an account's quota limit in bytes (0 = unlimited).
func (m *QuotaManager) SetLimit(key string, limitBytes int64) {
	a := m.account(key)
	a.limit.Store(max(0, limitBytes))
}

// SetUsed sets an account's authoritative used bytes and records it for persistence.
func (m *QuotaManager) SetUsed(key string, usedBytes int64) {
	if usedBytes < 0 {
		usedBytes = 0
	}
	a := m.account(key)
	a.mu.Lock()
	a.used.Store(usedBytes)
	a.seq.Add(2)
	a.mu.Unlock()
	m.persistUsed(key, usedBytes)
}

// Remove drops an account (e.g. a purged user) and any pending coalesced usage write for it.
func (m *QuotaManager) Remove(key string) {
	m.mu.Lock()
	delete(m.accounts, key)
	m.mu.Unlock()
	if userID, ok := strings.CutPrefix(key, "user:"); ok {
		if f, ok := m.recorder.(usageForgetter); ok {
			f.ForgetUserUsedBytes(userID)
		}
	}
}

// Keys returns the keys of all known accounts.
func (m *QuotaManager) Keys() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys := make([]string, 0, len(m.accounts))
	for k := range m.accounts {
		keys = append(keys, k)
	}
	return keys
}

// Used returns the current committed bytes for account key.
func (m *QuotaManager) Used(key string) int64 {
	return m.account(key).used.Load()
}

// Reserved returns the current in-flight reserved bytes for account key.
func (m *QuotaManager) Reserved(key string) int64 {
	return m.account(key).reserved.Load()
}

// Limit returns the current quota limit in bytes for account key (0 = unlimited).
func (m *QuotaManager) Limit(key string) int64 {
	return m.account(key).limit.Load()
}

// Pending returns the global reserved-but-not-yet-written bytes across all accounts.
func (m *QuotaManager) Pending() int64 {
	return max(m.pending.Load(), 0)
}

// Available returns how many more bytes account key can write: the smaller of its
// remaining quota (when limited) and the free space above the 1% disk floor net of other
// in-flight reservations (when measurable). It returns -1 when neither bound is known.
func (m *QuotaManager) Available(key string) int64 {
	a := m.account(key)
	avail := int64(-1)
	if limit := a.limit.Load(); limit > 0 {
		avail = max(limit-a.used.Load()-a.reserved.Load(), 0)
	}
	if m.diskSpace != nil {
		if free, total, err := m.diskSpace(m.dataDir); err == nil && total > 0 {
			reserve := total/(100/MinFreeSpacePercent) + nonNegative(m.pending.Load())
			var disk int64
			if free > reserve {
				disk = int64(min(free-reserve, uint64(math.MaxInt64)))
			}
			if avail < 0 || disk < avail {
				avail = disk
			}
		}
	}
	return avail
}

// AccountUsage represents a single account's usage for bounded top-N metrics reporting.
type AccountUsage struct {
	Kind      string // "user" or "share"
	UsedBytes int64
}

// QuotaSnapshot holds aggregate quota metrics plus top-N accounts (avoiding label cardinality explosion, STORAGE.md §7.4).
type QuotaSnapshot struct {
	TotalUsed     int64
	TotalReserved int64
	AccountCount  int
	TopAccounts   []AccountUsage
}

// Snapshot returns aggregate quota usage and up to topN highest-usage accounts.
func (m *QuotaManager) Snapshot(topN int) QuotaSnapshot {
	m.mu.RLock()
	all := make([]AccountUsage, 0, len(m.accounts))
	var totalUsed, totalReserved int64
	for key, acct := range m.accounts {
		used := acct.used.Load()
		res := acct.reserved.Load()
		totalUsed += used
		totalReserved += res
		kind := "user"
		if strings.HasPrefix(key, "share:") {
			kind = "share"
		}
		all = append(all, AccountUsage{Kind: kind, UsedBytes: used})
	}
	count := len(m.accounts)
	m.mu.RUnlock()

	slices.SortFunc(all, func(a, b AccountUsage) int {
		return cmp.Or(
			cmp.Compare(b.UsedBytes, a.UsedBytes),
			cmp.Compare(a.Kind, b.Kind),
		)
	})
	if topN > 0 && len(all) > topN {
		all = all[:topN]
	}
	return QuotaSnapshot{
		TotalUsed:     totalUsed,
		TotalReserved: totalReserved,
		AccountCount:  count,
		TopAccounts:   all,
	}
}

// checkDiskFloor ensures writing extraBytes, on top of every other in-flight reservation's
// unwritten bytes, will not leave less than 1% free space on dataDir's filesystem.
func (m *QuotaManager) checkDiskFloor(extraBytes int64) error {
	if m.diskSpace == nil {
		return nil
	}
	// Read pending before statfs: a write landing in between lowers both, so this order can
	// only overstate the bytes still needed, never understate them.
	pending := m.pending.Load()
	avail, total, err := m.diskSpace(m.dataDir)
	if err != nil || total == 0 {
		//nolint:nilerr // fail open if statfs is unsupported on the underlying filesystem
		return nil
	}
	floor := total / (100 / MinFreeSpacePercent)
	need := nonNegative(extraBytes) + nonNegative(pending)
	if avail <= floor || avail-floor < need {
		return fmt.Errorf("%w: filesystem free space below %d%% floor", ErrDiskFloor, MinFreeSpacePercent)
	}
	return nil
}

// checkInodeFloor ensures creating a directory entry will not leave less than 1% free inodes.
// Filesystems with dynamic inode allocation (reporting zero total inodes) skip the check.
func (m *QuotaManager) checkInodeFloor() error {
	if m.inodes == nil {
		return nil
	}
	free, total, err := m.inodes(m.dataDir)
	if err != nil || total == 0 {
		//nolint:nilerr // fail open if statfs is unsupported on the underlying filesystem
		return nil
	}
	if free <= total/(100/MinFreeInodePercent) {
		return fmt.Errorf("%w: filesystem free inodes below %d%% floor", ErrDiskFloor, MinFreeInodePercent)
	}
	return nil
}

func nonNegative(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// QuotaReservation tracks bytes reserved in-flight for a single upload or copy.
type QuotaReservation struct {
	mgr        *QuotaManager
	accountKey string
	acct       *quotaAccount

	mu       sync.Mutex
	reserved int64
	written  int64
	done     bool
}

// pendingLocked returns the reservation's contribution to the global pending bytes.
func (r *QuotaReservation) pendingLocked() int64 {
	return max(r.reserved-r.written, 0)
}

// Reserve reserves expectedBytes in accountKey after enforcing both the account quota and 1% free-space floor.
func (m *QuotaManager) Reserve(accountKey string, expectedBytes int64) (*QuotaReservation, error) {
	if expectedBytes < 0 {
		expectedBytes = 0
	}
	m.floorMu.Lock()
	defer m.floorMu.Unlock()
	if err := m.checkDiskFloor(expectedBytes); err != nil {
		return nil, err
	}

	a := m.account(accountKey)
	a.mu.Lock()
	limit := a.limit.Load()
	if limit > 0 && a.used.Load()+a.reserved.Load()+expectedBytes > limit {
		a.mu.Unlock()
		return nil, fmt.Errorf("%w: account %s quota limit (%d bytes) exceeded", ErrAccountQuota, accountKey, limit)
	}
	a.reserved.Add(expectedBytes)
	a.mu.Unlock()
	m.pending.Add(expectedBytes)

	return &QuotaReservation{
		mgr:        m,
		accountKey: accountKey,
		acct:       a,
		reserved:   expectedBytes,
	}, nil
}

// Grow extends an existing reservation mid-stream (e.g., chunked uploads exceeding expected size).
func (r *QuotaReservation) Grow(extraBytes int64) error {
	if extraBytes <= 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return os.ErrClosed
	}
	r.mgr.floorMu.Lock()
	defer r.mgr.floorMu.Unlock()
	if err := r.mgr.checkDiskFloor(extraBytes); err != nil {
		return err
	}

	r.acct.mu.Lock()
	limit := r.acct.limit.Load()
	if limit > 0 && r.acct.used.Load()+r.acct.reserved.Load()+extraBytes > limit {
		r.acct.mu.Unlock()
		return fmt.Errorf("%w: account %s quota limit (%d bytes) exceeded mid-stream", ErrAccountQuota, r.accountKey, limit)
	}
	r.acct.reserved.Add(extraBytes)
	r.acct.mu.Unlock()
	before := r.pendingLocked()
	r.reserved += extraBytes
	r.mgr.pending.Add(r.pendingLocked() - before)
	return nil
}

// Reserved returns the number of bytes currently held by this reservation.
func (r *QuotaReservation) Reserved() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reserved
}

// noteWritten records n bytes written to staging so they stop counting as pending.
func (r *QuotaReservation) noteWritten(n int) {
	if n <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return
	}
	before := r.pendingLocked()
	r.written += int64(n)
	r.mgr.pending.Add(r.pendingLocked() - before)
}

// finishLocked marks the reservation done and returns the account bytes it still held.
func (r *QuotaReservation) finishLocked() int64 {
	r.done = true
	r.mgr.pending.Add(-r.pendingLocked())
	held := r.reserved
	r.reserved = 0
	return held
}

// Settle commits netDelta = (newSize - oldSize) to account used bytes and releases all reserved bytes.
// Safe to call once; subsequent Settle/Release calls are no-ops.
func (r *QuotaReservation) Settle(netDelta int64) {
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return
	}
	held := r.finishLocked()
	r.mu.Unlock()

	r.acct.mu.Lock()
	r.acct.reserved.Add(-held)
	newUsed := r.acct.used.Add(netDelta)
	if newUsed < 0 {
		r.acct.used.Store(0)
		newUsed = 0
	}
	r.acct.seq.Add(2)
	r.acct.mu.Unlock()

	r.mgr.persistUsed(r.accountKey, newUsed)
}

// Release releases all held reserved bytes without changing committed used bytes.
// Safe to call multiple times (e.g., via defer).
func (r *QuotaReservation) Release() {
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return
	}
	held := r.finishLocked()
	r.mu.Unlock()

	if held > 0 {
		r.acct.mu.Lock()
		r.acct.reserved.Add(-held)
		r.acct.mu.Unlock()
	}
}

// AddUsed adjusts committed bytes directly (used on DELETE / RemoveAll).
func (m *QuotaManager) AddUsed(accountKey string, delta int64) {
	if delta == 0 {
		return
	}
	a := m.account(accountKey)
	a.mu.Lock()
	newUsed := a.used.Add(delta)
	if newUsed < 0 {
		a.used.Store(0)
		newUsed = 0
	}
	a.seq.Add(2)
	a.mu.Unlock()
	m.persistUsed(accountKey, newUsed)
}

// reconcileAccountAttempts is the number of optimistic scans before reconciliation holds the
// account's commit lock for a final, exact scan.
const reconcileAccountAttempts = 3

// reconcileAccount sets key's used bytes to the total returned by scan. Optimistic scans are
// accepted only when no commit section overlapped them (seqlock); after reconcileAccountAttempts
// raced scans, a final scan runs while holding the account's commit lock so busy accounts converge.
func (m *QuotaManager) reconcileAccount(key string, scan func() (int64, error)) (int64, error) {
	a := m.account(key)
	for range reconcileAccountAttempts {
		before := a.seq.Load()
		total, err := scan()
		if err != nil {
			return 0, err
		}
		a.mu.Lock()
		if before%2 == 0 && a.seq.Load() == before {
			a.used.Store(total)
			a.seq.Add(2)
			a.mu.Unlock()
			m.persistUsed(key, total)
			return total, nil
		}
		a.mu.Unlock()
	}

	a.lockCommit()
	defer a.unlockCommit()
	total, err := scan()
	if err != nil {
		return 0, err
	}
	a.mu.Lock()
	a.used.Store(total)
	a.mu.Unlock()
	m.persistUsed(key, total)
	return total, nil
}

func (m *QuotaManager) persistUsed(accountKey string, usedBytes int64) {
	if m.recorder == nil {
		return
	}
	if userID, ok := strings.CutPrefix(accountKey, "user:"); ok {
		m.recorder.RecordUserUsedBytes(userID, usedBytes)
	} else if shareName, ok := strings.CutPrefix(accountKey, "share:"); ok {
		m.recorder.RecordShareUsedBytes(shareName, usedBytes)
	}
}

type preReservationKey struct{}

// WithPreReservation attaches an already-acquired QuotaReservation to ctx so QuotaFS.StageWrite
// adopts it instead of double-reserving.
func WithPreReservation(ctx context.Context, res *QuotaReservation) context.Context {
	return context.WithValue(ctx, preReservationKey{}, res)
}

func preReservationFromContext(ctx context.Context) *QuotaReservation {
	res, _ := ctx.Value(preReservationKey{}).(*QuotaReservation)
	return res
}

// QuotaFS wraps a UserFS to enforce mid-stream quota reservations, exact overwrite settlement
// under concurrent writes, and DELETE byte accounting while preserving bare *os.File reads.
type QuotaFS struct {
	UserFS
	mgr        *QuotaManager
	accountKey string
}

// NewQuotaFS wraps inner with per-account quota enforcement and accounting.
func NewQuotaFS(inner UserFS, mgr *QuotaManager, accountKey string) *QuotaFS {
	return &QuotaFS{
		UserFS:     inner,
		mgr:        mgr,
		accountKey: accountKey,
	}
}

func (q *QuotaFS) StageWrite(ctx context.Context, name string) (StagedUpload, error) {
	// Staging always creates a new inode, even when overwriting.
	if err := q.mgr.checkInodeFloor(); err != nil {
		return nil, err
	}
	res := preReservationFromContext(ctx)
	if res == nil || res.accountKey != q.accountKey {
		var err error
		res, err = q.mgr.Reserve(q.accountKey, 0)
		if err != nil {
			return nil, err
		}
	}

	inner, err := q.UserFS.StageWrite(ctx, name)
	if err != nil {
		res.Release()
		return nil, err
	}
	return &quotaStagedUpload{
		StagedUpload: inner,
		fs:           q.UserFS,
		targetName:   name,
		acct:         q.mgr.account(q.accountKey),
		res:          res,
	}, nil
}

// Mkdir enforces the byte and inode floors before creating a directory.
func (q *QuotaFS) Mkdir(ctx context.Context, name string) error {
	if err := q.mgr.checkInodeFloor(); err != nil {
		return err
	}
	if err := q.mgr.checkDiskFloor(0); err != nil {
		return err
	}
	return q.UserFS.Mkdir(ctx, name)
}

// PatchDeadProps enforces the byte floor before storing properties; pure removals always proceed.
func (q *QuotaFS) PatchDeadProps(ctx context.Context, name string, patches []DeadPropPatch) error {
	for _, p := range patches {
		if !p.Remove {
			if err := q.mgr.checkDiskFloor(0); err != nil {
				return err
			}
			break
		}
	}
	return q.UserFS.PatchDeadProps(ctx, name, patches)
}

// RemoveAll credits each file's bytes as it is unlinked, holding the account commit lock only
// around each individual unlink so large deletes never stall the account's commits and partial
// failures still credit exactly what was removed.
func (q *QuotaFS) RemoveAll(ctx context.Context, name string) error {
	acct := q.mgr.account(q.accountKey)
	if ar, ok := q.UserFS.(AccountedRemover); ok {
		return ar.RemoveAllAccounted(ctx, name, func(unlink func() (int64, error)) error {
			acct.lockCommit()
			defer acct.unlockCommit()
			size, err := unlink()
			if err == nil && size > 0 {
				q.mgr.AddUsed(q.accountKey, -size)
			}
			return err
		})
	}

	acct.lockCommit()
	defer acct.unlockCommit()
	freed := computeTreeBytes(ctx, q.UserFS, name)
	if err := q.UserFS.RemoveAll(ctx, name); err != nil {
		return err
	}
	if freed > 0 {
		q.mgr.AddUsed(q.accountKey, -freed)
	}
	return nil
}

// Rename settles the bytes of a regular file replaced at newName, which the
// rename frees without going through RemoveAll.
func (q *QuotaFS) Rename(ctx context.Context, oldName, newName string) error {
	acct := q.mgr.account(q.accountKey)
	acct.lockCommit()
	defer acct.unlockCommit()

	var replaced int64
	if fi, err := q.Stat(ctx, newName); err == nil && !fi.IsDir() {
		replaced = fi.Size()
	}
	// A not-durable error means the rename (and the replacement) took effect.
	err := q.UserFS.Rename(ctx, oldName, newName)
	if err != nil && !errors.Is(err, ErrNotDurable) {
		return err
	}
	if replaced > 0 {
		q.mgr.AddUsed(q.accountKey, -replaced)
	}
	return err
}

type quotaStagedUpload struct {
	StagedUpload
	fs         UserFS
	targetName string
	acct       *quotaAccount
	res        *QuotaReservation
	written    int64
}

func (u *quotaStagedUpload) Write(p []byte) (int, error) {
	need := u.written + int64(len(p))
	if held := u.res.Reserved(); need > held {
		deficit := need - held
		step := max(deficit, QuotaGrowStep)
		err := u.res.Grow(step)
		if err != nil && step > deficit && errors.Is(err, ErrQuotaExceeded) {
			// The step must never cause a spurious 507 when the exact deficit still fits.
			err = u.res.Grow(deficit)
		}
		if err != nil {
			return 0, err
		}
	}
	n, err := u.StagedUpload.Write(p)
	u.written += int64(n)
	u.res.noteWritten(n)
	return n, err
}

func (u *quotaStagedUpload) Commit(ctx context.Context) (*FileInfo, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	// The expensive file fsync runs before taking the account lock.
	if err := u.Sync(ctx); err != nil {
		return nil, false, err
	}

	// Serialize overwrite stat + atomic rename + settle per account so concurrent
	// overwrites of the same file always settle exact net bytes.
	u.acct.lockCommit()
	defer u.acct.unlockCommit()

	var oldSize int64
	if oldFI, err := u.fs.Stat(ctx, u.targetName); err == nil && !oldFI.IsDir() {
		oldSize = oldFI.Size()
	}

	fi, existed, err := u.StagedUpload.Commit(ctx)
	if fi != nil {
		// The rename took effect (even if the parent fsync failed): account for visible bytes.
		u.res.Settle(fi.Size() - oldSize)
	}
	return fi, existed, err
}

func (u *quotaStagedUpload) Close() error {
	u.res.Release()
	return u.StagedUpload.Close()
}

// TreeBytes computes the total regular-file byte size of name (or recursively if name is a directory)
// within ufs, skipping symlinks and staging directories filtered by ufs.
func TreeBytes(ctx context.Context, ufs UserFS, name string) int64 {
	return computeTreeBytes(ctx, ufs, name)
}

func computeTreeBytes(ctx context.Context, ufs UserFS, name string) int64 {
	if ctx.Err() != nil {
		return 0
	}
	fi, err := ufs.Stat(ctx, name)
	if err != nil {
		return 0
	}
	if !fi.IsDir() {
		return fi.Size()
	}
	dir, err := ufs.OpenRead(ctx, name)
	if err != nil {
		return 0
	}
	var childNames []string
	var total int64
	for {
		if ctx.Err() != nil {
			_ = dir.Close()
			return total
		}
		entries, err := dir.ReadDir(256)
		for _, e := range entries {
			if e.IsDir() {
				childNames = append(childNames, e.Name())
			} else if info, infoErr := e.Info(); infoErr == nil {
				total += info.Size()
			}
		}
		if errors.Is(err, io.EOF) || err != nil {
			break
		}
	}
	_ = dir.Close()
	for _, child := range childNames {
		total += computeTreeBytes(ctx, ufs, path.Join(name, child))
	}
	return total
}
