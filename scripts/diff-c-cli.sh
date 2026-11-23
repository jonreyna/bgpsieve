#!/usr/bin/env bash
set -euo pipefail

# Differential CLI helper comparing reference C bgpq3 against Go cmd/bgpsieve.
# Usage: ./scripts/diff-c-cli.sh [bgpq3 flags and objects...]
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
C_BIN="${BGPQ3_BIN:-${ROOT_DIR}/.cache/bin/bgpq3}"

if [[ ! -x "${C_BIN}" ]]; then
  "${ROOT_DIR}/scripts/build-c-bgpq3.sh" "${C_BIN}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

GO_BIN="${TMP_DIR}/bgpsieve"
(cd "${ROOT_DIR}" && go build -o "${GO_BIN}" ./cmd/bgpsieve)

C_OUT="${TMP_DIR}/c.out"
GO_OUT="${TMP_DIR}/go.out"

set +e
"${C_BIN}" "$@" >"${C_OUT}" 2>"${TMP_DIR}/c.err"
C_CODE=$?
"${GO_BIN}" "$@" >"${GO_OUT}" 2>"${TMP_DIR}/go.err"
GO_CODE=$?
diff -u "${C_OUT}" "${GO_OUT}"
DIFF_CODE=$?
set -e

echo "Exit codes: C=${C_CODE} Go=${GO_CODE}"
if [[ "${C_CODE}" -ne "${GO_CODE}" ]]; then
  echo "ERROR: exit code mismatch (C=${C_CODE}, Go=${GO_CODE})" >&2
  exit 1
fi

exit "${DIFF_CODE}"
