//go:build darwin

package storage

import (
	"errors"

	"golang.org/x/sys/unix"
)

func isNoAttrErr(err error) bool {
	return errors.Is(err, unix.ENOATTR) || errors.Is(err, unix.ENODATA)
}
