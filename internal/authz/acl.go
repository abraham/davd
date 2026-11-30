package authz

import (
	"slices"

	"github.com/abraham/davd/internal/config"
)

// SharePermission describes a principal's effective access to a configured shared space.
type SharePermission int

const (
	ShareAccessNone SharePermission = iota
	ShareAccessRead
	ShareAccessWrite
)

// EvaluateShareAccess computes a principal's effective permission on share as:
//
//	ACL(principal.Groups, share.Access) ∩ TokenScope(principal.ReadOnly)
//
// Groups not listed in share.Access grant no access. If multiple groups match,
// "write" takes precedence over "read", and a read-only token downgrades "write" to "read".
func EvaluateShareAccess(p *Principal, share config.ShareConfig) SharePermission {
	if p == nil || len(p.Groups) == 0 || len(share.Access) == 0 {
		return ShareAccessNone
	}

	perm := ShareAccessNone
	for _, g := range p.Groups {
		level, ok := share.Access[g]
		if !ok {
			continue
		}
		switch level {
		case config.AccessWrite:
			perm = ShareAccessWrite
		case config.AccessRead:
			if perm == ShareAccessNone {
				perm = ShareAccessRead
			}
		}
	}

	if perm == ShareAccessWrite && p.ReadOnly {
		return ShareAccessRead
	}
	return perm
}

// AuthorizedShares returns all configured shares the principal has at least read access to,
// sorted by share name along with their effective permission.
func AuthorizedShares(p *Principal, shares []config.ShareConfig) []AuthorizedShare {
	if p == nil || len(shares) == 0 {
		return nil
	}
	var out []AuthorizedShare
	for _, sh := range shares {
		perm := EvaluateShareAccess(p, sh)
		if perm == ShareAccessNone {
			continue
		}
		out = append(out, AuthorizedShare{
			Config:     sh,
			Permission: perm,
		})
	}
	slices.SortFunc(out, func(a, b AuthorizedShare) int {
		if a.Config.Name < b.Config.Name {
			return -1
		}
		if a.Config.Name > b.Config.Name {
			return 1
		}
		return 0
	})
	return out
}

// AuthorizedShare pairs a ShareConfig with the principal's effective permission.
type AuthorizedShare struct {
	Config     config.ShareConfig
	Permission SharePermission
}
