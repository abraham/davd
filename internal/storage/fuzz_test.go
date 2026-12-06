package storage

import (
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
)

func FuzzPathNormalization(f *testing.F) {
	f.Add("/")
	f.Add("/docs/cafe\u0301.txt")
	f.Add("../etc/passwd")
	f.Add("/a/../../b")
	f.Add("/.davd-tmp/file")
	f.Add("/sub/.davd-tmp/x")
	f.Add("file\x00.txt")

	f.Fuzz(func(t *testing.T, raw string) {
		rel, err := cleanRelPath(raw)
		if err != nil {
			return
		}
		if strings.ContainsRune(rel, 0) {
			t.Fatalf("cleanRelPath(%q) returned NUL byte in %q", raw, rel)
		}
		if !norm.NFC.IsNormalString(rel) {
			t.Fatalf("cleanRelPath(%q) = %q is not NFC", raw, rel)
		}
		if strings.HasPrefix(rel, "/") {
			t.Fatalf("cleanRelPath(%q) = %q must be relative", raw, rel)
		}
		for seg := range strings.SplitSeq(rel, "/") {
			if seg == ".." || IsStagingDirName(seg) {
				t.Fatalf("cleanRelPath(%q) = %q contains forbidden segment %q", raw, rel, seg)
			}
		}
	})
}
