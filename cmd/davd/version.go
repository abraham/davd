package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/abraham/davd/internal/buildinfo"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\nusage: davd version\n", strings.Join(fs.Args(), " "))
		return 2
	}

	schemaVersion, err := store.TargetSchemaVersion()
	if err != nil {
		fmt.Fprintf(stderr, "version: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, buildinfo.Format(schemaVersion, storage.CurrentFormatVersion))
	return 0
}
