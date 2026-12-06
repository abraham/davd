package storage_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
	"golang.org/x/text/unicode/norm"

	"github.com/abraham/davd/internal/storage"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func openTestFS(t *testing.T) (*storage.LocalFS, string) {
	t.Helper()
	rootDir := t.TempDir()
	lfs, err := storage.OpenLocalFS(rootDir)
	if err != nil {
		t.Fatalf("OpenLocalFS: %v", err)
	}
	t.Cleanup(func() { _ = lfs.Close() })
	return lfs, rootDir
}

func commitFile(t *testing.T, lfs *storage.LocalFS, name string, data []byte) (*storage.FileInfo, bool) {
	t.Helper()
	u, err := lfs.StageWrite(t.Context(), name)
	if err != nil {
		t.Fatalf("StageWrite(%q): %v", name, err)
	}
	defer u.Close()
	if _, err := u.Write(data); err != nil {
		t.Fatalf("Write(%q): %v", name, err)
	}
	if u.Size() != int64(len(data)) {
		t.Fatalf("Size() = %d, want %d", u.Size(), len(data))
	}
	fi, existed, err := u.Commit(t.Context())
	if err != nil {
		t.Fatalf("Commit(%q): %v", name, err)
	}
	return fi, existed
}

func readAllFile(t *testing.T, lfs *storage.LocalFS, name string) []byte {
	t.Helper()
	rf, err := lfs.OpenRead(t.Context(), name)
	if err != nil {
		t.Fatalf("OpenRead(%q): %v", name, err)
	}
	defer rf.Close()
	data, err := io.ReadAll(rf)
	if err != nil {
		t.Fatalf("ReadAll(%q): %v", name, err)
	}
	return data
}

func TestReadHandleIsBareOSFileForSendfile(t *testing.T) {
	t.Parallel()
	lfs, _ := openTestFS(t)
	commitFile(t, lfs, "/hello.txt", []byte("zero-copy"))

	rf, err := lfs.OpenRead(t.Context(), "/hello.txt")
	if err != nil {
		t.Fatalf("OpenRead file: %v", err)
	}
	defer rf.Close()

	if _, ok := rf.(*os.File); !ok {
		t.Fatalf("regular file OpenRead returned %T, want bare *os.File for sendfile", rf)
	}

	dir, err := lfs.OpenRead(t.Context(), "/")
	if err != nil {
		t.Fatalf("OpenRead dir: %v", err)
	}
	defer dir.Close()

	if _, ok := dir.(*os.File); ok {
		t.Fatalf("directory OpenRead returned bare *os.File, want filtered directory wrapper")
	}
}

func TestAbortedPutNeverReplacesOriginal(t *testing.T) {
	t.Parallel()
	lfs, rootDir := openTestFS(t)
	ctx := t.Context()

	orig := []byte("original-intact-content")
	fi1, existed1 := commitFile(t, lfs, "/report.txt", orig)
	if existed1 {
		t.Fatalf("expected existed=false on first write")
	}
	if fi1.Name() != "report.txt" {
		t.Errorf("committed FileInfo.Name() = %q, want report.txt", fi1.Name())
	}

	// Start an overwrite and abort (Close without Commit).
	u, err := lfs.StageWrite(ctx, "/report.txt")
	if err != nil {
		t.Fatalf("StageWrite overwrite: %v", err)
	}
	if _, err := u.Write([]byte("partial-corrupted-upload")); err != nil {
		t.Fatalf("Write partial: %v", err)
	}
	if err := u.Close(); err != nil {
		t.Fatalf("Close abort: %v", err)
	}
	// Second Close must be a safe no-op.
	if err := u.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// Commit after Close must fail.
	if _, _, err := u.Commit(t.Context()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Commit after Close = %v, want os.ErrClosed", err)
	}

	// Original file must be byte-for-byte untouched.
	got := readAllFile(t, lfs, "/report.txt")
	if !bytes.Equal(got, orig) {
		t.Fatalf("original file was modified: got %q, want %q", got, orig)
	}

	// Staging directory must have zero leftover temp files.
	tmpEntries, err := os.ReadDir(filepath.Join(rootDir, storage.StagingDirName))
	if err != nil {
		t.Fatalf("ReadDir .davd-tmp: %v", err)
	}
	if len(tmpEntries) != 0 {
		t.Errorf("expected empty .davd-tmp after abort, found %d entries", len(tmpEntries))
	}

	// Committed overwrite replaces atomically and changes ETag even with same size.
	replacement := []byte("REPLACED-INTACT-CONTENT") // same length as orig
	fi2, existed2 := commitFile(t, lfs, "/report.txt", replacement)
	if !existed2 {
		t.Fatalf("expected existed=true on overwrite")
	}
	etag1, _ := fi1.ETag(ctx)
	etag2, _ := fi2.ETag(ctx)
	if etag1 == etag2 {
		t.Errorf("expected distinct ETags after atomic overwrite, both were %q", etag1)
	}
	if got := readAllFile(t, lfs, "/report.txt"); !bytes.Equal(got, replacement) {
		t.Errorf("after commit got %q, want %q", got, replacement)
	}
}

func TestStageWritePreconditions(t *testing.T) {
	t.Parallel()
	lfs, _ := openTestFS(t)
	ctx := t.Context()

	// Missing parent directory must fail with os.ErrNotExist.
	if _, err := lfs.StageWrite(ctx, "/missing-parent/file.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("StageWrite missing parent = %v, want os.ErrNotExist", err)
	}

	// Writing onto an existing directory must fail with ErrIsDir.
	if err := lfs.Mkdir(ctx, "/folder"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := lfs.StageWrite(ctx, "/folder"); !errors.Is(err, storage.ErrIsDir) {
		t.Errorf("StageWrite over dir = %v, want ErrIsDir", err)
	}
	if _, err := lfs.StageWrite(ctx, "/"); !errors.Is(err, storage.ErrIsDir) {
		t.Errorf("StageWrite over root = %v, want ErrIsDir", err)
	}
}

func TestPathTraversalAndInvalidPathsBlocked(t *testing.T) {
	t.Parallel()
	parentDir := t.TempDir()
	outsideFile := filepath.Join(parentDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	rootDir := filepath.Join(parentDir, "root")
	if err := os.Mkdir(rootDir, 0o700); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}

	lfs, err := storage.OpenLocalFS(rootDir)
	if err != nil {
		t.Fatalf("OpenLocalFS: %v", err)
	}
	defer lfs.Close()

	ctx := t.Context()
	badPaths := []struct {
		path    string
		wantErr error
	}{
		{"../secret.txt", storage.ErrPathTraversal},
		{"/../secret.txt", storage.ErrPathTraversal},
		{"/sub/../../secret.txt", storage.ErrPathTraversal},
		{"a/../b", storage.ErrPathTraversal},
		{"file\x00.txt", storage.ErrInvalidPath},
		{"/.davd-tmp", storage.ErrForbiddenPath},
		{"/.davd-tmp/abc.tmp", storage.ErrForbiddenPath},
		{"/sub/.davd-tmp/abc.tmp", storage.ErrForbiddenPath},
		{"/.DAVD-TMP/abc.tmp", storage.ErrForbiddenPath},
		{"/sub/.Davd-Tmp", storage.ErrForbiddenPath},
	}

	for _, tc := range badPaths {
		if _, err := lfs.OpenRead(ctx, tc.path); !errors.Is(err, tc.wantErr) {
			t.Errorf("OpenRead(%q) = %v, want %v", tc.path, err, tc.wantErr)
		}
		if _, err := lfs.Stat(ctx, tc.path); !errors.Is(err, tc.wantErr) {
			t.Errorf("Stat(%q) = %v, want %v", tc.path, err, tc.wantErr)
		}
		if _, err := lfs.StageWrite(ctx, tc.path); !errors.Is(err, tc.wantErr) {
			t.Errorf("StageWrite(%q) = %v, want %v", tc.path, err, tc.wantErr)
		}
		if err := lfs.Mkdir(ctx, tc.path); !errors.Is(err, tc.wantErr) {
			t.Errorf("Mkdir(%q) = %v, want %v", tc.path, err, tc.wantErr)
		}
		if err := lfs.RemoveAll(ctx, tc.path); !errors.Is(err, tc.wantErr) {
			t.Errorf("RemoveAll(%q) = %v, want %v", tc.path, err, tc.wantErr)
		}
		if _, err := lfs.DeadProps(ctx, tc.path); !errors.Is(err, tc.wantErr) {
			t.Errorf("DeadProps(%q) = %v, want %v", tc.path, err, tc.wantErr)
		}
	}

	// Root itself cannot be removed or renamed.
	if err := lfs.RemoveAll(ctx, "/"); !errors.Is(err, storage.ErrForbiddenPath) {
		t.Errorf("RemoveAll(/) = %v, want ErrForbiddenPath", err)
	}
	if err := lfs.Rename(ctx, "/", "/other"); !errors.Is(err, storage.ErrForbiddenPath) {
		t.Errorf("Rename(/, /other) = %v, want ErrForbiddenPath", err)
	}
}

func TestSymlinksRefusedAndHidden(t *testing.T) {
	t.Parallel()
	parentDir := t.TempDir()
	outsideDir := filepath.Join(parentDir, "outside")
	if err := os.Mkdir(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("outside-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	rootDir := filepath.Join(parentDir, "root")
	if err := os.Mkdir(rootDir, 0o700); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}

	lfs, err := storage.OpenLocalFS(rootDir)
	if err != nil {
		t.Fatalf("OpenLocalFS: %v", err)
	}
	defer lfs.Close()

	ctx := t.Context()
	commitFile(t, lfs, "/real.txt", []byte("real"))

	// Create out-of-band symlinks: one escaping root (file), one escaping root (dir), one internal.
	if err := os.Symlink(outsideFile, filepath.Join(rootDir, "escape-file")); err != nil {
		t.Fatalf("symlink escape-file: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(rootDir, "escape-dir")); err != nil {
		t.Fatalf("symlink escape-dir: %v", err)
	}
	if err := os.Symlink("real.txt", filepath.Join(rootDir, "internal-link")); err != nil {
		t.Fatalf("symlink internal-link: %v", err)
	}

	// All symlinks must be refused on OpenRead, Stat, StageWrite, RemoveAll, Rename, and DeadProps.
	for _, link := range []string{"/escape-file", "/escape-dir", "/internal-link"} {
		if _, err := lfs.OpenRead(ctx, link); !errors.Is(err, storage.ErrSymlink) {
			t.Errorf("OpenRead(%q) = %v, want ErrSymlink", link, err)
		}
		if _, err := lfs.Stat(ctx, link); !errors.Is(err, storage.ErrSymlink) {
			t.Errorf("Stat(%q) = %v, want ErrSymlink", link, err)
		}
		if _, err := lfs.StageWrite(ctx, link); !errors.Is(err, storage.ErrSymlink) {
			t.Errorf("StageWrite(%q) = %v, want ErrSymlink", link, err)
		}
		if err := lfs.RemoveAll(ctx, link); !errors.Is(err, storage.ErrSymlink) {
			t.Errorf("RemoveAll(%q) = %v, want ErrSymlink", link, err)
		}
		if err := lfs.Rename(ctx, link, "/renamed"); !errors.Is(err, storage.ErrSymlink) {
			t.Errorf("Rename(%q) = %v, want ErrSymlink", link, err)
		}
		if _, err := lfs.DeadProps(ctx, link); !errors.Is(err, storage.ErrSymlink) {
			t.Errorf("DeadProps(%q) = %v, want ErrSymlink", link, err)
		}
	}

	// Traversing through an escaping directory symlink must fail.
	if _, err := lfs.OpenRead(ctx, "/escape-dir/secret.txt"); !errors.Is(err, storage.ErrSymlink) {
		t.Fatalf("OpenRead(/escape-dir/secret.txt) = %v, want ErrSymlink", err)
	}
	if _, err := lfs.StageWrite(ctx, "/escape-dir/pwn.txt"); err == nil {
		t.Fatalf("expected error staging write through symlink outside root")
	}

	// Traversing through an in-root directory symlink must also fail on OpenRead.
	if err := lfs.Mkdir(ctx, "/realdir"); err != nil {
		t.Fatalf("Mkdir realdir: %v", err)
	}
	commitFile(t, lfs, "/realdir/inner.txt", []byte("inner"))
	if err := os.Symlink("realdir", filepath.Join(rootDir, "internal-dir-link")); err != nil {
		t.Fatalf("symlink internal-dir-link: %v", err)
	}
	if _, err := lfs.OpenRead(ctx, "/internal-dir-link/inner.txt"); !errors.Is(err, storage.ErrSymlink) {
		t.Fatalf("OpenRead(/internal-dir-link/inner.txt) = %v, want ErrSymlink", err)
	}
	// Remove realdir before listing check below so expected listing remains [real.txt].
	if err := lfs.RemoveAll(ctx, "/realdir"); err != nil {
		t.Fatalf("RemoveAll realdir: %v", err)
	}

	// Directory listings (ReadDir(-1), batched ReadDir(1), and Readdir(-1)) must hide
	// both .davd-tmp and all symlinks, returning only real.txt.
	checkListing := func(label string, names []string) {
		t.Helper()
		if !slices.Equal(names, []string{"real.txt"}) {
			t.Errorf("%s listed %v, want [real.txt]", label, names)
		}
	}

	dir, err := lfs.OpenRead(ctx, "/")
	if err != nil {
		t.Fatalf("OpenRead(/): %v", err)
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		t.Fatalf("ReadDir(-1): %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	checkListing("ReadDir(-1)", names)

	// Batched ReadDir(1) must not stop early when skipping hidden entries.
	dir, err = lfs.OpenRead(ctx, "/")
	if err != nil {
		t.Fatalf("OpenRead(/) batched: %v", err)
	}
	var batchNames []string
	for {
		batch, err := dir.ReadDir(1)
		for _, e := range batch {
			batchNames = append(batchNames, e.Name())
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("ReadDir(1): %v", err)
		}
	}
	_ = dir.Close()
	checkListing("ReadDir(1)", batchNames)

	dir, err = lfs.OpenRead(ctx, "/")
	if err != nil {
		t.Fatalf("OpenRead(/) Readdir: %v", err)
	}
	infos, err := dir.Readdir(-1)
	_ = dir.Close()
	if err != nil {
		t.Fatalf("Readdir(-1): %v", err)
	}
	var infoNames []string
	for _, fi := range infos {
		infoNames = append(infoNames, fi.Name())
	}
	checkListing("Readdir(-1)", infoNames)
}

func TestNFCPathNormalization(t *testing.T) {
	t.Parallel()
	lfs, rootDir := openTestFS(t)
	ctx := t.Context()

	nfdDir := norm.NFD.String("/re\u0301sume\u0301")
	nfcDir := norm.NFC.String("/re\u0301sume\u0301")
	nfdFile := nfdDir + "/" + norm.NFD.String("cafe\u0301.txt")
	nfcFile := nfcDir + "/" + norm.NFC.String("cafe\u0301.txt")

	if nfdFile == nfcFile {
		t.Fatal("sanity check failed: NFD and NFC strings should differ")
	}

	if err := lfs.Mkdir(ctx, nfdDir); err != nil {
		t.Fatalf("Mkdir NFD: %v", err)
	}
	commitFile(t, lfs, nfdFile, []byte("espresso"))

	// Must be readable and stattable via both NFD and NFC.
	if got := readAllFile(t, lfs, nfcFile); string(got) != "espresso" {
		t.Errorf("read NFC = %q, want espresso", got)
	}
	if got := readAllFile(t, lfs, nfdFile); string(got) != "espresso" {
		t.Errorf("read NFD = %q, want espresso", got)
	}
	if _, err := lfs.Stat(ctx, nfcFile); err != nil {
		t.Errorf("Stat NFC: %v", err)
	}

	// Verify on-disk directory entry name is NFC.
	entries, err := os.ReadDir(filepath.Join(rootDir, strings.TrimPrefix(nfcDir, "/")))
	if err != nil {
		t.Fatalf("os.ReadDir: %v", err)
	}
	if len(entries) != 1 || !norm.NFC.IsNormalString(entries[0].Name()) {
		t.Errorf("expected single NFC entry on disk, got %v", entries)
	}
}

func TestETagAndContentTypeNoSniffing(t *testing.T) {
	t.Parallel()
	lfs, rootDir := openTestFS(t)
	ctx := t.Context()

	// Upload HTML content with a .bin extension — ContentType must NOT sniff HTML!
	fiBin, _ := commitFile(t, lfs, "/not-html.bin", []byte("<html><script>alert(1)</script></html>"))
	ct, err := fiBin.ContentType(ctx)
	if err != nil {
		t.Fatalf("ContentType(.bin): %v", err)
	}
	if ct != "application/octet-stream" {
		t.Errorf("ContentType(.bin) = %q, want application/octet-stream", ct)
	}

	fiTxt, _ := commitFile(t, lfs, "/readme.txt", []byte("hello"))
	if ct, err := fiTxt.ContentType(ctx); err != nil || !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("ContentType(.txt) = (%q, %v), want text/plain*", ct, err)
	}

	// Directory ContentType returns ErrNotImplemented.
	if err := lfs.Mkdir(ctx, "/docs"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	dirInfo, err := lfs.Stat(ctx, "/docs")
	if err != nil {
		t.Fatalf("Stat(/docs): %v", err)
	}
	if _, err := dirInfo.ContentType(ctx); !errors.Is(err, storage.ErrNotImplemented) {
		t.Errorf("dir ContentType = %v, want ErrNotImplemented", err)
	}

	// Identical size + identical mtime still yields distinct ETags because atomic PUT changes inode.
	fixedTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	commitFile(t, lfs, "/same.txt", []byte("12345678"))
	if err := os.Chtimes(filepath.Join(rootDir, "same.txt"), fixedTime, fixedTime); err != nil {
		t.Fatalf("Chtimes 1: %v", err)
	}
	s1, err := lfs.Stat(ctx, "/same.txt")
	if err != nil {
		t.Fatalf("Stat 1: %v", err)
	}
	e1, err := s1.ETag(ctx)
	if err != nil {
		t.Fatalf("ETag 1: %v", err)
	}

	commitFile(t, lfs, "/same.txt", []byte("abcdefgh"))
	if err := os.Chtimes(filepath.Join(rootDir, "same.txt"), fixedTime, fixedTime); err != nil {
		t.Fatalf("Chtimes 2: %v", err)
	}
	s2, err := lfs.Stat(ctx, "/same.txt")
	if err != nil {
		t.Fatalf("Stat 2: %v", err)
	}
	e2, err := s2.ETag(ctx)
	if err != nil {
		t.Fatalf("ETag 2: %v", err)
	}
	if e1 == e2 {
		t.Errorf("expected distinct ETags for different inodes with same size/mtime, got %q", e1)
	}
	if !strings.HasPrefix(e1, `"`) || !strings.HasSuffix(e1, `"`) {
		t.Errorf("expected strong quoted ETag, got %q", e1)
	}
}

func TestDeadPropsRoundTripRenameAndSizeCap(t *testing.T) {
	t.Parallel()
	lfs, _ := openTestFS(t)
	ctx := t.Context()

	commitFile(t, lfs, "/doc.txt", []byte("body"))
	if err := lfs.Mkdir(ctx, "/folder"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	winTimeKey := xml.Name{Space: "urn:schemas-microsoft-com:", Local: "Win32LastModifiedTime"}
	authorKey := xml.Name{Space: "http://example.com/ns/", Local: "author"}

	// Initially empty.
	props, err := lfs.DeadProps(ctx, "/doc.txt")
	if err != nil {
		t.Fatalf("DeadProps initial: %v", err)
	}
	if len(props) != 0 {
		t.Fatalf("expected 0 initial props, got %d", len(props))
	}

	// Set two dead properties on a file.
	err = lfs.PatchDeadProps(ctx, "/doc.txt", []storage.DeadPropPatch{
		{Prop: storage.DeadProp{XMLName: winTimeKey, InnerXML: []byte("Mon, 01 Jun 2026 12:00:00 GMT")}},
		{Prop: storage.DeadProp{XMLName: authorKey, Lang: "en", InnerXML: []byte("Alice")}},
	})
	if err != nil {
		t.Fatalf("PatchDeadProps set: %v", err)
	}

	props, err = lfs.DeadProps(ctx, "/doc.txt")
	if err != nil {
		t.Fatalf("DeadProps read: %v", err)
	}
	if string(props[winTimeKey].InnerXML) != "Mon, 01 Jun 2026 12:00:00 GMT" {
		t.Errorf("winTime prop = %+v", props[winTimeKey])
	}
	if props[authorKey].Lang != "en" || string(props[authorKey].InnerXML) != "Alice" {
		t.Errorf("author prop = %+v", props[authorKey])
	}

	// Dead properties survive atomic Rename!
	if err := lfs.Rename(ctx, "/doc.txt", "/folder/moved.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	props, err = lfs.DeadProps(ctx, "/folder/moved.txt")
	if err != nil {
		t.Fatalf("DeadProps after rename: %v", err)
	}
	if len(props) != 2 || string(props[authorKey].InnerXML) != "Alice" {
		t.Fatalf("dead props lost across rename: %+v", props)
	}

	// Exceeding the 3 KiB cap must fail with ErrDeadPropsTooLarge and leave existing props intact.
	hugeKey := xml.Name{Space: "http://example.com/ns/", Local: "huge"}
	err = lfs.PatchDeadProps(ctx, "/folder/moved.txt", []storage.DeadPropPatch{
		{Prop: storage.DeadProp{XMLName: hugeKey, InnerXML: bytes.Repeat([]byte("x"), storage.MaxDeadPropsSize+100)}},
	})
	if !errors.Is(err, storage.ErrDeadPropsTooLarge) {
		t.Fatalf("oversized PatchDeadProps = %v, want ErrDeadPropsTooLarge", err)
	}
	props, err = lfs.DeadProps(ctx, "/folder/moved.txt")
	if err != nil || len(props) != 2 {
		t.Fatalf("existing props corrupted after overflow rejection: err=%v props=%+v", err, props)
	}

	// Removing all dead properties cleans up the xattr.
	err = lfs.PatchDeadProps(ctx, "/folder/moved.txt", []storage.DeadPropPatch{
		{Remove: true, Prop: storage.DeadProp{XMLName: winTimeKey}},
		{Remove: true, Prop: storage.DeadProp{XMLName: authorKey}},
	})
	if err != nil {
		t.Fatalf("PatchDeadProps remove: %v", err)
	}
	props, err = lfs.DeadProps(ctx, "/folder/moved.txt")
	if err != nil || len(props) != 0 {
		t.Fatalf("expected 0 props after removal, err=%v props=%+v", err, props)
	}

	// Directories also support dead properties.
	dirPropKey := xml.Name{Space: "http://example.com/ns/", Local: "color"}
	err = lfs.PatchDeadProps(ctx, "/folder", []storage.DeadPropPatch{
		{Prop: storage.DeadProp{XMLName: dirPropKey, InnerXML: []byte("blue")}},
	})
	if err != nil {
		t.Fatalf("PatchDeadProps dir: %v", err)
	}
	dirProps, err := lfs.DeadProps(ctx, "/folder")
	if err != nil || string(dirProps[dirPropKey].InnerXML) != "blue" {
		t.Fatalf("dir DeadProps = (%+v, %v)", dirProps, err)
	}
}

func TestLocalStoreInitProbeAndOrphanCleanup(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	store := storage.NewLocalStore(dataDir)

	// Pre-populate orphaned staging files in both users/ and shares/.
	userTmp := filepath.Join(dataDir, "users", "user123", storage.StagingDirName)
	shareTmp := filepath.Join(dataDir, "shares", "team", storage.StagingDirName)
	for _, d := range []string{userTmp, shareTmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("MkdirAll %q: %v", d, err)
		}
		if err := os.WriteFile(filepath.Join(d, "orphan.tmp"), []byte("stale"), 0o600); err != nil {
			t.Fatalf("write orphan: %v", err)
		}
	}

	removed, err := store.Init()
	if err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	if removed != 2 {
		t.Errorf("orphans removed = %d, want 2", removed)
	}

	// OpenUser and OpenShare isolate roots and reject bad identifiers.
	u1, err := store.OpenUser("user123")
	if err != nil {
		t.Fatalf("OpenUser: %v", err)
	}
	defer u1.Close()

	sh, err := store.OpenShare("team")
	if err != nil {
		t.Fatalf("OpenShare: %v", err)
	}
	defer sh.Close()

	commitFile(t, u1, "/private.txt", []byte("mine"))
	if _, err := sh.Stat(t.Context(), "/private.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("share unexpectedly saw user file: %v", err)
	}

	for _, badID := range []string{"", "../escape", ".davd-tmp", "a/b"} {
		if _, err := store.OpenUser(badID); !errors.Is(err, storage.ErrInvalidPath) {
			t.Errorf("OpenUser(%q) = %v, want ErrInvalidPath", badID, err)
		}
		if _, err := store.OpenShare(badID); !errors.Is(err, storage.ErrInvalidPath) {
			t.Errorf("OpenShare(%q) = %v, want ErrInvalidPath", badID, err)
		}
	}

	// ProbeXattrSupport fails cleanly on nonexistent directory.
	if err := storage.ProbeXattrSupport(filepath.Join(t.TempDir(), "nonexistent")); err == nil {
		t.Errorf("expected ProbeXattrSupport to fail on missing dir")
	}
}

func TestConcurrentAtomicWritesReadsAndSymlinkRace(t *testing.T) {
	t.Parallel()
	lfs, rootDir := openTestFS(t)
	ctx := t.Context()

	// Seed with valid payload of known marker format.
	makePayload := func(gen int) []byte {
		line := fmt.Sprintf("GEN-%04d-", gen)
		return bytes.Repeat([]byte(line), 256)
	}
	commitFile(t, lfs, "/shared.dat", makePayload(0))

	var wg sync.WaitGroup

	// Writers performing committed overwrites.
	for w := range 4 {
		wg.Go(func() {
			for i := range 25 {
				payload := makePayload(w*100 + i)
				u, err := lfs.StageWrite(ctx, "/shared.dat")
				if err != nil {
					t.Errorf("StageWrite: %v", err)
					return
				}
				if _, err := u.Write(payload); err != nil {
					_ = u.Close()
					t.Errorf("Write: %v", err)
					return
				}
				if _, _, err := u.Commit(ctx); err != nil {
					_ = u.Close()
					t.Errorf("Commit: %v", err)
					return
				}
			}
		})
	}

	// Aborting writers that never commit.
	for range 2 {
		wg.Go(func() {
			for range 25 {
				u, err := lfs.StageWrite(ctx, "/shared.dat")
				if err != nil {
					t.Errorf("abort StageWrite: %v", err)
					return
				}
				_, _ = u.Write([]byte("CORRUPT-ABORTED-DATA"))
				_ = u.Close()
			}
		})
	}

	// Concurrent readers must ONLY ever see complete, uncorrupted generations.
	for range 4 {
		wg.Go(func() {
			for range 50 {
				rf, err := lfs.OpenRead(ctx, "/shared.dat")
				if err != nil {
					t.Errorf("OpenRead: %v", err)
					return
				}
				data, err := io.ReadAll(rf)
				_ = rf.Close()
				if err != nil {
					t.Errorf("ReadAll: %v", err)
					return
				}
				if bytes.Contains(data, []byte("CORRUPT-ABORTED-DATA")) {
					t.Errorf("reader observed aborted upload data")
					return
				}
				if len(data) != len(makePayload(0)) || !bytes.HasPrefix(data, []byte("GEN-")) {
					t.Errorf("reader observed torn/partial file of len %d", len(data))
					return
				}
			}
		})
	}

	wg.Wait()

	// Ensure no staging files leaked.
	entries, err := os.ReadDir(filepath.Join(rootDir, storage.StagingDirName))
	if err != nil {
		t.Fatalf("ReadDir .davd-tmp: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("leaked %d staging files after concurrent test", len(entries))
	}
}

func TestStagedCommitRespectsCanceledContext(t *testing.T) {
	t.Parallel()
	lfs, _ := openTestFS(t)

	u, err := lfs.StageWrite(t.Context(), "/canceled.txt")
	if err != nil {
		t.Fatalf("StageWrite: %v", err)
	}
	defer u.Close()

	if _, err := u.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	if _, _, err := u.Commit(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Commit with canceled ctx = %v, want context.Canceled", err)
	}
	if _, err := lfs.Stat(t.Context(), "/canceled.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected target file not to exist after canceled Commit, got err=%v", err)
	}
}

func TestIntermediateSymlinksRefusedForEveryOperation(t *testing.T) {
	t.Parallel()
	lfs, rootDir := openTestFS(t)
	ctx := t.Context()
	if err := lfs.Mkdir(ctx, "/real"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	commitFile(t, lfs, "/real/f.txt", []byte("keep"))
	if err := os.Symlink("real", filepath.Join(rootDir, "link")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	ops := map[string]func() error{
		"Stat":     func() error { _, err := lfs.Stat(ctx, "/link/f.txt"); return err },
		"OpenRead": func() error { _, err := lfs.OpenRead(ctx, "/link/f.txt"); return err },
		"StageWrite": func() error {
			u, err := lfs.StageWrite(ctx, "/link/new.txt")
			if u != nil {
				_ = u.Close()
			}
			return err
		},
		"Mkdir":        func() error { return lfs.Mkdir(ctx, "/link/sub") },
		"RemoveAll":    func() error { return lfs.RemoveAll(ctx, "/link/f.txt") },
		"RenameSource": func() error { return lfs.Rename(ctx, "/link/f.txt", "/moved.txt") },
		"RenameTarget": func() error { return lfs.Rename(ctx, "/real/f.txt", "/link/moved.txt") },
		"DeadProps":    func() error { _, err := lfs.DeadProps(ctx, "/link/f.txt"); return err },
		"PatchDeadProps": func() error {
			return lfs.PatchDeadProps(ctx, "/link/f.txt", []storage.DeadPropPatch{{Prop: storage.DeadProp{XMLName: xml.Name{Space: "urn:x", Local: "p"}}}})
		},
	}
	for name, op := range ops {
		if err := op(); !errors.Is(err, storage.ErrSymlink) {
			t.Errorf("%s through intermediate symlink = %v, want ErrSymlink", name, err)
		}
	}
	if got := readAllFile(t, lfs, "/real/f.txt"); string(got) != "keep" {
		t.Errorf("target modified through symlink: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(rootDir, "real", "sub")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Mkdir through symlink created real/sub: %v", err)
	}
}

func TestSpecialFilesRefusedWithoutBlockingAndHidden(t *testing.T) {
	t.Parallel()
	lfs, rootDir := openTestFS(t)
	ctx := t.Context()
	commitFile(t, lfs, "/visible.txt", []byte("x"))
	if err := unix.Mkfifo(filepath.Join(rootDir, "pipe"), 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	// Opening a FIFO without O_NONBLOCK blocks until a writer appears, so bound the wait.
	done := make(chan error, 1)
	go func() {
		rf, err := lfs.OpenRead(ctx, "/pipe")
		if rf != nil {
			_ = rf.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrPermission) {
			t.Errorf("OpenRead(fifo) = %v, want os.ErrPermission", err)
		}
	case <-time.After(5 * time.Second):
		// Unblock the stuck open so the goroutine can exit before goleak runs.
		if w, err := os.OpenFile(filepath.Join(rootDir, "pipe"), os.O_WRONLY, 0); err == nil {
			_ = w.Close()
		}
		<-done
		t.Fatal("OpenRead(fifo) blocked")
	}

	if _, err := lfs.Stat(ctx, "/pipe"); !errors.Is(err, os.ErrPermission) {
		t.Errorf("Stat(fifo) = %v, want os.ErrPermission", err)
	}
	if u, err := lfs.StageWrite(ctx, "/pipe"); !errors.Is(err, os.ErrPermission) {
		if u != nil {
			_ = u.Close()
		}
		t.Errorf("StageWrite(fifo) = %v, want os.ErrPermission", err)
	}

	dir, err := lfs.OpenRead(ctx, "/")
	if err != nil {
		t.Fatalf("OpenRead root: %v", err)
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{"visible.txt"}) {
		t.Errorf("listing = %v, want only visible.txt (FIFO hidden)", names)
	}
}

func TestOverwriteDeadPropsPreservedOrReplaced(t *testing.T) {
	t.Parallel()
	lfs, _ := openTestFS(t)
	ctx := t.Context()
	prop := storage.DeadProp{XMLName: xml.Name{Space: "urn:x", Local: "color"}, InnerXML: []byte("blue")}

	commitFile(t, lfs, "/doc.txt", []byte("v1"))
	if err := lfs.PatchDeadProps(ctx, "/doc.txt", []storage.DeadPropPatch{{Prop: prop}}); err != nil {
		t.Fatalf("PatchDeadProps: %v", err)
	}

	// RFC 4918 §9.7.1: a PUT over an existing resource leaves its dead properties unaffected.
	commitFile(t, lfs, "/doc.txt", []byte("v2"))
	props, err := lfs.DeadProps(ctx, "/doc.txt")
	if err != nil {
		t.Fatalf("DeadProps: %v", err)
	}
	if got := props[prop.XMLName]; string(got.InnerXML) != "blue" {
		t.Errorf("dead property after overwrite = %q, want preserved \"blue\"", got.InnerXML)
	}

	// An explicit property set (COPY) replaces the destination's properties.
	u, err := lfs.StageWrite(ctx, "/doc.txt")
	if err != nil {
		t.Fatalf("StageWrite: %v", err)
	}
	defer u.Close()
	if err := u.SetDeadProps(nil); err != nil {
		t.Fatalf("SetDeadProps: %v", err)
	}
	if _, _, err := u.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	props, err = lfs.DeadProps(ctx, "/doc.txt")
	if err != nil {
		t.Fatalf("DeadProps: %v", err)
	}
	if len(props) != 0 {
		t.Errorf("dead properties after explicit empty set = %v, want none", props)
	}
}

func TestCorruptDeadPropsTreatedAsEmptyAndReplaced(t *testing.T) {
	t.Parallel()
	lfs, rootDir := openTestFS(t)
	ctx := t.Context()
	commitFile(t, lfs, "/doc.txt", []byte("x"))
	if err := unix.Setxattr(filepath.Join(rootDir, "doc.txt"), storage.DeadPropXattrName, []byte("{not json"), 0); err != nil {
		t.Fatalf("Setxattr: %v", err)
	}

	props, err := lfs.DeadProps(ctx, "/doc.txt")
	if err != nil || len(props) != 0 {
		t.Fatalf("DeadProps on corrupt xattr = (%v, %v), want (empty, nil)", props, err)
	}
	prop := storage.DeadProp{XMLName: xml.Name{Space: "urn:x", Local: "p"}, InnerXML: []byte("v")}
	if err := lfs.PatchDeadProps(ctx, "/doc.txt", []storage.DeadPropPatch{{Prop: prop}}); err != nil {
		t.Fatalf("PatchDeadProps over corrupt xattr: %v", err)
	}
	props, err = lfs.DeadProps(ctx, "/doc.txt")
	if err != nil || string(props[prop.XMLName].InnerXML) != "v" {
		t.Errorf("DeadProps after replacing corrupt xattr = (%v, %v)", props, err)
	}
}

func TestInitRemovesStaleXattrProbes(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	stale := filepath.Join(dataDir, ".davd-xattr-probe-123")
	if err := os.WriteFile(stale, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := storage.NewLocalStore(dataDir).Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale xattr probe survived Init: %v", err)
	}
}

func TestStorageIOErrorsFailHealthCheck(t *testing.T) {
	if err := storage.HealthCheck(t.Context()); err != nil {
		t.Fatalf("HealthCheck before failure = %v, want nil", err)
	}
	storage.ObserveError(&os.PathError{Op: "write", Path: "x", Err: unix.ENOENT})
	if err := storage.HealthCheck(t.Context()); err != nil {
		t.Fatalf("HealthCheck after benign error = %v, want nil", err)
	}
	storage.ObserveError(&os.PathError{Op: "write", Path: "x", Err: unix.EIO})
	if err := storage.HealthCheck(t.Context()); err == nil {
		t.Fatal("HealthCheck after EIO = nil, want failure")
	}
}
