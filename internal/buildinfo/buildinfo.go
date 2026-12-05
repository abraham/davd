package buildinfo

import (
	"fmt"
	"runtime"
)

// Build metadata injected at link time via -ldflags.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// Format returns the multi-line output printed by `davd version`.
func Format(schemaVersion int64, storageFormat int) string {
	return fmt.Sprintf(
		"davd %s (commit %s, built %s, %s)\nschema_version: %d\nstorage_format: %d\n",
		Version, Commit, BuildDate, runtime.Version(), schemaVersion, storageFormat,
	)
}
