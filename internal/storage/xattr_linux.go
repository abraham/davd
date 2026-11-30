//go:build linux

package storage

import (
	"errors"

	"golang.org/x/sys/unix"
)

func isNoAttrErr(err error) bool {
	return errors.Is(err, unix.ENODATA)
}
