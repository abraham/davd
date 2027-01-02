package authz

import (
	"context"
	"errors"
	"slices"

	"github.com/abraham/davd/internal/store"
)

var (
	// ErrUnauthenticated is returned when no Principal is present on the request context.
	ErrUnauthenticated = errors.New("authz: unauthenticated")
	// ErrForbidden is returned when the user lacks required group membership or permissions.
	ErrForbidden = errors.New("authz: forbidden")
	// ErrUserDisabled is returned when a provisioned account is disabled.
	ErrUserDisabled = errors.New("authz: user account is disabled")
)

// Principal represents the authenticated identity and token scope for a request.
type Principal struct {
	UserID      string // immutable store.CanonicalUserID(Issuer, Subject)
	Issuer      string
	Subject     string
	DisplayName string
	Email       string
	Groups      []string
	AuthMethod  string
	ReadOnly    bool
	PathPrefix  string
	// AllowedOrigins are the browser origins the credential may be used from (CORS).
	AllowedOrigins []string
}

type principalKey struct{}

// WithPrincipal attaches p to ctx.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(*Principal)
	return p, ok && p != nil
}

// ProvisionPrincipal enforces optional required_group membership, JIT-provisions the user
// keyed by immutable (issuer, subject), and rejects disabled accounts.
func ProvisionPrincipal(ctx context.Context, st store.Store, ident store.UserIdentity, groups []string, requiredGroup, authMethod string) (*Principal, error) {
	if requiredGroup != "" && !slices.Contains(groups, requiredGroup) {
		return nil, ErrForbidden
	}

	u, err := st.EnsureUser(ctx, ident)
	if err != nil {
		return nil, err
	}
	if u.Disabled {
		return nil, ErrUserDisabled
	}

	return &Principal{
		UserID:      u.ID,
		Issuer:      u.Issuer,
		Subject:     u.Subject,
		DisplayName: u.DisplayName,
		Email:       u.Email,
		Groups:      slices.Clone(groups),
		AuthMethod:  authMethod,
	}, nil
}
