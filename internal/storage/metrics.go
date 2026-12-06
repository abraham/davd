package storage

import (
	"errors"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Storage rejection reasons used as the reason label of davd_storage_rejections_total.
const (
	RejectQuota      = "quota"
	RejectDiskFloor  = "disk_floor"
	RejectXattrLimit = "xattr_limit"
)

var (
	rejectQuota      atomic.Int64
	rejectDiskFloor  atomic.Int64
	rejectXattrLimit atomic.Int64
)

// RejectionReason classifies a write error that is answered with 507 Insufficient Storage,
// or returns "" if err is not a storage-capacity rejection.
func RejectionReason(err error) string {
	switch {
	case errors.Is(err, ErrDeadPropsTooLarge):
		return RejectXattrLimit
	case errors.Is(err, ErrAccountQuota):
		return RejectQuota
	case errors.Is(err, ErrQuotaExceeded), errors.Is(err, unix.ENOSPC), errors.Is(err, unix.EDQUOT):
		return RejectDiskFloor
	default:
		return ""
	}
}

// RecordRejection counts err in the process-wide 507 rejection counters when it is a
// storage-capacity rejection.
func RecordRejection(err error) {
	switch RejectionReason(err) {
	case RejectQuota:
		rejectQuota.Add(1)
	case RejectDiskFloor:
		rejectDiskFloor.Add(1)
	case RejectXattrLimit:
		rejectXattrLimit.Add(1)
	}
}

// RejectionCounts returns 507 rejections by reason since process start.
func RejectionCounts() map[string]int64 {
	return map[string]int64{
		RejectQuota:      rejectQuota.Load(),
		RejectDiskFloor:  rejectDiskFloor.Load(),
		RejectXattrLimit: rejectXattrLimit.Load(),
	}
}

// ReconcileStatus describes the most recent successful reconciliation in this process.
type ReconcileStatus struct {
	At          time.Time
	NonNFCCount int
}

var lastReconcile atomic.Pointer[ReconcileStatus]

// LastReconcile returns the most recent successful reconciliation, if any.
func LastReconcile() (ReconcileStatus, bool) {
	if st := lastReconcile.Load(); st != nil {
		return *st, true
	}
	return ReconcileStatus{}, false
}

// FreeRatio returns the available fraction (0-1) of the filesystem containing dir.
func FreeRatio(dir string) (float64, error) {
	avail, total, err := statfsDiskSpace(dir)
	if err != nil {
		return 0, err
	}
	if total == 0 {
		return 0, errors.New("statfs reported zero total blocks")
	}
	return float64(avail) / float64(total), nil
}
