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
// each root with per-account quota enforcement when quotaMgr is non-nil (§4.1, §4.2).
func NewMountResolverWithQuota(localStore *storage.LocalStore, st store.Store, shares []config.ShareConfig, quotaMgr *storage.QuotaManager, defaultQuota int64) dav.MountResolver {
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

		homeKey := "user:" + p.UserID
		var homeUserFS storage.UserFS = homeFS
		if quotaMgr != nil {
			limit := defaultQuota
			if st != nil {
				if u, uErr := st.GetUser(r.Context(), p.UserID); uErr == nil {
					if u.QuotaBytes != nil {
						limit = *u.QuotaBytes
					}
				}
			}
			quotaMgr.SetLimit(homeKey, limit)
			homeUserFS = storage.NewQuotaFS(homeFS, quotaMgr, homeKey)
		}

		mounts = append(mounts, dav.Mount{
			Prefix:   "/home",
			RootKey:  homeKey,
			FS:       homeUserFS,
			ReadOnly: p.ReadOnly,
		})

		for _, authShare := range AuthorizedShares(p, clonedShares) {
			shFS, err := localStore.OpenShare(authShare.Config.Name)
			if err != nil {
				_ = closeAll()
				return nil, err
			}
			closers = append(closers, shFS)

			shareKey := "share:" + authShare.Config.Name
			var shareUserFS storage.UserFS = shFS
			if quotaMgr != nil {
				quotaMgr.SetLimit(shareKey, authShare.Config.Quota)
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
