package storage

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var rootIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// NormalizePath normalizes a WebDAV path to Unicode NFC.
func NormalizePath(p string) string {
	if norm.NFC.IsNormalString(p) {
		return p
	}
	return norm.NFC.String(p)
}

// IsStagingDirName reports whether a path segment names the staging directory.
// The match is case-insensitive so the directory stays unreachable on
// case-insensitive filesystems.
func IsStagingDirName(seg string) bool {
	return strings.EqualFold(seg, StagingDirName)
}

// cleanRelPath validates and NFC-normalizes a slash-separated path into a
// relative path suitable for os.Root. The root directory itself returns ".".
func cleanRelPath(name string) (string, error) {
	if strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("%w: NUL byte in path", ErrInvalidPath)
	}
	if hasTraversalSegment(name) {
		return "", ErrPathTraversal
	}

	nfc := NormalizePath(name)
	if strings.ContainsRune(nfc, 0) {
		return "", fmt.Errorf("%w: NUL byte in path", ErrInvalidPath)
	}

	parts := strings.Split(nfc, "/")
	cleaned := make([]string, 0, len(parts))
	for _, seg := range parts {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", ErrPathTraversal
		default:
			if IsStagingDirName(seg) {
				return "", ErrForbiddenPath
			}
			cleaned = append(cleaned, seg)
		}
	}

	if len(cleaned) == 0 {
		return ".", nil
	}
	return strings.Join(cleaned, "/"), nil
}

func hasTraversalSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// parentRel returns the os.Root-relative parent directory for a cleaned relative path.
func parentRel(rel string) string {
	dir := path.Dir(rel)
	if dir == "" || dir == "/" {
		return "."
	}
	return dir
}

func validateRootID(kind, id string) error {
	if id == "" || len(id) > 128 || !rootIDRe.MatchString(id) {
		return fmt.Errorf("%w: invalid %s identifier %q", ErrInvalidPath, kind, id)
	}
	return nil
}
