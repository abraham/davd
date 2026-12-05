package auth

import (
	"errors"
	"strings"
	"time"
)

const (
	// ClockSkew is the fixed clock-skew allowance for ID token and auth_time checks.
	ClockSkew = 30 * time.Second

	maxUserInfoBytes = 256 << 10 // 256 KiB
)

var (
	// ErrInvalidToken indicates a malformed or untrusted IdP-signed JWT (ID token).
	ErrInvalidToken = errors.New("auth: invalid token")
	// ErrForbidden indicates a valid credential whose user is disabled or lacks required_group.
	ErrForbidden = errors.New("auth: forbidden")
)

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
