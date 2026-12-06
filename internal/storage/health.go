package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

type healthFailure struct {
	err error
}

// unhealthy records the first storage failure after which on-disk state is uncertain.
var unhealthy atomic.Pointer[healthFailure]

// MarkUnhealthy records a storage failure (such as a failed fsync) after which the page-cache
// state is undefined. HealthCheck fails from then on until the process restarts.
func MarkUnhealthy(event string, err error) {
	if err == nil {
		return
	}
	if unhealthy.CompareAndSwap(nil, &healthFailure{err: err}) {
		slog.Error(event, "error", err)
	}
}

// ObserveError marks storage unhealthy when err indicates a failing or read-only filesystem.
func ObserveError(err error) {
	if errors.Is(err, unix.EIO) || errors.Is(err, unix.EROFS) {
		MarkUnhealthy("storage_io_failed", err)
	}
}

// HealthCheck reports whether storage has seen an unrecoverable failure since startup.
func HealthCheck(context.Context) error {
	if f := unhealthy.Load(); f != nil {
		return fmt.Errorf("storage failed since startup (restart required): %w", f.err)
	}
	return nil
}
