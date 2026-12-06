package storage

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"sync"
)

// lazyFS defers opening a storage root until a request first touches it, so requests open
// only the roots they address (§1 invariant 2).
type lazyFS struct {
	open func() (*LocalFS, error)
	once sync.Once
	fs   *LocalFS
	err  error
}

var (
	_ UserFS           = (*lazyFS)(nil)
	_ AccountedRemover = (*lazyFS)(nil)
)

// LazyUser returns a UserFS for userID's home that is opened (and created if absent) on first use.
func (s *LocalStore) LazyUser(userID string) (UserFS, error) {
	if err := validateRootID("user", userID); err != nil {
		return nil, err
	}
	dir := filepath.Join(s.dataDir, UsersDirName, userID)
	return &lazyFS{open: func() (*LocalFS, error) { return openOrCreateRoot(dir) }}, nil
}

// LazyShare returns a UserFS for shareName that is opened (and created if absent) on first use.
func (s *LocalStore) LazyShare(shareName string) (UserFS, error) {
	if err := validateRootID("share", shareName); err != nil {
		return nil, err
	}
	dir := filepath.Join(s.dataDir, SharesDirName, shareName)
	return &lazyFS{open: func() (*LocalFS, error) { return openOrCreateRoot(dir) }}, nil
}

func (z *lazyFS) get() (*LocalFS, error) {
	z.once.Do(func() { z.fs, z.err = z.open() })
	return z.fs, z.err
}

// Close closes the root if it was opened and prevents any later open.
func (z *lazyFS) Close() error {
	z.once.Do(func() { z.err = os.ErrClosed })
	if z.fs != nil {
		return z.fs.Close()
	}
	return nil
}

func (z *lazyFS) WrapFileInfo(fi os.FileInfo) *FileInfo {
	return WrapFileInfo(fi)
}

func (z *lazyFS) OpenRead(ctx context.Context, name string) (ReadFile, error) {
	l, err := z.get()
	if err != nil {
		return nil, err
	}
	return l.OpenRead(ctx, name)
}

func (z *lazyFS) Stat(ctx context.Context, name string) (*FileInfo, error) {
	l, err := z.get()
	if err != nil {
		return nil, err
	}
	return l.Stat(ctx, name)
}

func (z *lazyFS) StageWrite(ctx context.Context, name string) (StagedUpload, error) {
	l, err := z.get()
	if err != nil {
		return nil, err
	}
	return l.StageWrite(ctx, name)
}

func (z *lazyFS) Mkdir(ctx context.Context, name string) error {
	l, err := z.get()
	if err != nil {
		return err
	}
	return l.Mkdir(ctx, name)
}

func (z *lazyFS) RemoveAll(ctx context.Context, name string) error {
	l, err := z.get()
	if err != nil {
		return err
	}
	return l.RemoveAll(ctx, name)
}

func (z *lazyFS) RemoveAllAccounted(ctx context.Context, name string, perFile FileUnlinker) error {
	l, err := z.get()
	if err != nil {
		return err
	}
	return l.RemoveAllAccounted(ctx, name, perFile)
}

func (z *lazyFS) Rename(ctx context.Context, oldName, newName string) error {
	l, err := z.get()
	if err != nil {
		return err
	}
	return l.Rename(ctx, oldName, newName)
}

func (z *lazyFS) DeadProps(ctx context.Context, name string) (map[xml.Name]DeadProp, error) {
	l, err := z.get()
	if err != nil {
		return nil, err
	}
	return l.DeadProps(ctx, name)
}

func (z *lazyFS) PatchDeadProps(ctx context.Context, name string, patches []DeadPropPatch) error {
	l, err := z.get()
	if err != nil {
		return err
	}
	return l.PatchDeadProps(ctx, name, patches)
}
