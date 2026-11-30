//go:build darwin

package storage

import (
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

func isNoAttrErr(err error) bool {
	return errors.Is(err, unix.ENOATTR) || errors.Is(err, unix.ENODATA)
}

func statMtime(st *unix.Stat_t) time.Time {
	return time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
}
