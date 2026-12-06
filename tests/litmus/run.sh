#!/usr/bin/env bash
set -euo pipefail

# litmus creates and deletes its own collection under DAVD_URL. Top-level folders in a
# home are vaults, which cannot be deleted over WebDAV, so run inside a vault.
DAVD_URL="${DAVD_URL:-https://caddy:8443/dav/home/litmus-vault/}"
DAVD_USER="${DAVD_USER:-litmus}"
DAVD_PASS="${DAVD_PASS:-litmus}"
export TESTS="${TESTS:-basic copymove props locks http largefile}"

# Wait for Caddy TLS proxy to be reachable and forwarding to davd.
for i in $(seq 1 30); do
  code=$(curl -sk -o /dev/null -w '%{http_code}' -u "${DAVD_USER}:${DAVD_PASS}" -X OPTIONS "${DAVD_URL}" || true)
  if [ "${code}" = "200" ]; then
    break
  fi
  if [ "${i}" = "30" ]; then
    echo "Timed out waiting for ${DAVD_URL} (last HTTP status: ${code})" >&2
    exit 1
  fi
  sleep 1
done

# Create the vault (201) or accept that it already exists (405).
code=$(curl -sk -o /dev/null -w '%{http_code}' -u "${DAVD_USER}:${DAVD_PASS}" -X MKCOL "${DAVD_URL}" || true)
if [ "${code}" != "201" ] && [ "${code}" != "405" ]; then
  echo "Failed to create litmus vault ${DAVD_URL} (HTTP ${code})" >&2
  exit 1
fi

output_file=$(mktemp)
trap 'rm -f "${output_file}"' EXIT

set +e
# --keep-going must be the first argument to the litmus wrapper.
litmus --keep-going --insecure "${DAVD_URL}" "${DAVD_USER}" "${DAVD_PASS}" | tee "${output_file}"
rc=${PIPESTATUS[0]}
set -e

if [ "${rc}" -ne 0 ]; then
  exit "${rc}"
fi
if grep -Eq 'FAIL|[1-9][0-9]* failed' "${output_file}"; then
  echo "litmus reported failures" >&2
  exit 1
fi
