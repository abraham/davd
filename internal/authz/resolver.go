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

// NewMountResolver returns a dav.MountResolver without quota enforcement (primarily for tests).
func NewMountResolver(localStore *storage.LocalStore, st store.Store, shares []config.ShareConfig) dav.MountResolver {
	return NewMountResolverWithQuota(localStore, st, shares, nil, 0)
}

// NewMountResolverWithQuota returns a dav.MountResolver that mounts the authenticated principal's
// isolated home root at /dav/home/ plus /dav/shared/<name>/ for every authorized share, wrapping
// each root with per-account quota enforcement when quotaMgr is non-nil. Roots are opened lazily
// on first use, and quota limits are read from quotaMgr's in-memory state (STORAGE.md §1, §7.1):
// defaultQuota applies to users without a loaded override.
func NewMountResolverWithQuota(localStore *storage.LocalStore, st store.Store, shares []config.ShareConfig, quotaMgr *storage.QuotaManager, defaultQuota int64) dav.MountResolver {
	clonedShares := make([]config.ShareConfig, len(shares))
	copy(clonedShares, shares)
	if quotaMgr != nil {
		quotaMgr.SetDefaultUserLimit(defaultQuota)
		for _, sh := range clonedShares {
			quotaMgr.SetLimit("share:"+sh.Name, sh.Quota)
		}
	}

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

		homeFS, err := localStore.LazyUser(p.UserID)
		if err != nil {
			return nil, err
		}
		closers = append(closers, homeFS)

		homeKey := "user:" + p.UserID
		homeUserFS := homeFS
		if quotaMgr != nil {
			homeUserFS = storage.NewQuotaFS(homeFS, quotaMgr, homeKey)
		}

		mounts = append(mounts, dav.Mount{
			Prefix:   "/home",
			RootKey:  homeKey,
			FS:       homeUserFS,
			ReadOnly: p.ReadOnly,
		})

		for _, authShare := range AuthorizedShares(p, clonedShares) {
			shFS, err := localStore.LazyShare(authShare.Config.Name)
			if err != nil {
				_ = closeAll()
				return nil, err
			}
			closers = append(closers, shFS)

			shareKey := "share:" + authShare.Config.Name
			shareUserFS := shFS
			if quotaMgr != nil {
				shareUserFS = storage.NewQuotaFS(shFS, quotaMgr, shareKey)
			}

			mounts = append(mounts, dav.Mount{
				Prefix:   "/shared/" + authShare.Config.Name,
				RootKey:  shareKey,
				FS:       shareUserFS,
				ReadOnly: authShare.Permission != ShareAccessWrite,
			})
		}

		if st != nil {
			st.RecordUserSeen(p.UserID, time.Now())
		}

		return &dav.RequestMounts{
			PrincipalID:  p.UserID,
			Mounts:       mounts,
			PathPrefix:   p.PathPrefix,
			QuotaManager: quotaMgr,
			Close:        closeAll,
		}, nil
	}
}
