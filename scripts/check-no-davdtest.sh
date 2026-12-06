#!/usr/bin/env bash
# Fails if any given davd binary was built with the davdtest tag or contains
# the test-only Basic Auth stub (TESTING.md §2.2, §3). Requires Go for
# `go version -m`, which reads build settings from any GOOS/GOARCH binary.
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 BINARY..." >&2
  exit 2
fi

status=0
for bin in "$@"; do
  if ! info=$(go version -m "${bin}"); then
    echo "::error::${bin}: cannot read Go build info" >&2
    status=1
    continue
  fi
  bad=0
  if grep -Eq -- '-tags=.*\bdavdtest\b' <<<"${info}"; then
    echo "::error::${bin}: built with -tags davdtest" >&2
    bad=1
  fi
  if grep -aFq 'davdtest_basic' "${bin}"; then
    echo "::error::${bin}: contains the davdtest auth stub marker" >&2
    bad=1
  fi
  if [ "${bad}" -eq 0 ]; then
    echo "${bin}: no davdtest stub"
  else
    status=1
  fi
done
exit "${status}"
