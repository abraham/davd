package authz

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

// NewHomeMountResolver returns a dav.MountResolver mounting only the user's isolated home root.
func NewHomeMountResolver(localStore *storage.LocalStore, st store.Store) dav.MountResolver {
	return NewMountResolver(localStore, st, nil)
}

// NewMountResolver returns a dav.MountResolver that mounts the authenticated principal's
// isolated home root at /dav/home/ plus /dav/shared/<name>/ for every configured share
// authorized by the principal's OIDC groups intersected with token scope (§4.1).
func NewMountResolver(localStore *storage.LocalStore, st store.Store, shares []config.ShareConfig) dav.MountResolver {
	clonedShares := make([]config.ShareConfig, len(shares))
	copy(clonedShares, shares)

	return func(r *http.Request) (*dav.RequestMounts, error) {
		p, ok := PrincipalFromContext(r.Context())
		if !ok || p.UserID == "" {
			return nil, ErrUnauthenticated
		}

		var (
			mounts  []dav.Mount
			closers []io.Closer
		)
		closeAll := func() error {
			var errs []error
			for _, c := range closers {
				if err := c.Close(); err != nil {
					errs = append(errs, err)
				}
			}
			return errors.Join(errs...)
		}

		homeFS, err := localStore.OpenUser(p.UserID)
		if err != nil {
			return nil, err
		}
		closers = append(closers, homeFS)
		mounts = append(mounts, dav.Mount{
			Prefix:   "/home",
			RootKey:  "user:" + p.UserID,
			FS:       homeFS,
			ReadOnly: p.ReadOnly,
		})

		for _, authShare := range AuthorizedShares(p, clonedShares) {
			shFS, err := localStore.OpenShare(authShare.Config.Name)
			if err != nil {
				_ = closeAll()
				return nil, err
			}
			closers = append(closers, shFS)
			mounts = append(mounts, dav.Mount{
				Prefix:   "/shared/" + authShare.Config.Name,
				RootKey:  "share:" + authShare.Config.Name,
				FS:       shFS,
				ReadOnly: authShare.Permission != ShareAccessWrite,
			})
		}

		if st != nil {
			st.RecordUserSeen(p.UserID, time.Now())
		}

		return &dav.RequestMounts{
			PrincipalID: p.UserID,
			Mounts:      mounts,
			PathPrefix:  p.PathPrefix,
			Close:       closeAll,
		}, nil
	}
}
