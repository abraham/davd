package authz

import (
	"net/http"
	"time"

	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

// NewHomeMountResolver returns a dav.MountResolver that mounts the authenticated
// principal's isolated home root at /dav/home/ (backed by users/<canonical-user-id>/)
// and records coalesced last_seen_at updates.
func NewHomeMountResolver(localStore *storage.LocalStore, st store.Store) dav.MountResolver {
	return func(r *http.Request) (*dav.RequestMounts, error) {
		p, ok := PrincipalFromContext(r.Context())
		if !ok || p.UserID == "" {
			return nil, ErrUnauthenticated
		}

		homeFS, err := localStore.OpenUser(p.UserID)
		if err != nil {
			return nil, err
		}

		if st != nil {
			st.RecordUserSeen(p.UserID, time.Now())
		}

		return &dav.RequestMounts{
			PrincipalID: p.UserID,
			Mounts: []dav.Mount{{
				Prefix:   "/home",
				RootKey:  "user:" + p.UserID,
				FS:       homeFS,
				ReadOnly: p.ReadOnly,
			}},
			PathPrefix: p.PathPrefix,
			Close:      homeFS.Close,
		}, nil
	}
}
