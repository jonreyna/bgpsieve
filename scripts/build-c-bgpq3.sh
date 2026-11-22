#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds the reference C bgpq3 binary (v0.1.38, commit 798970e) out-of-tree for
# differential C-oracle testing without modifying the source checkout.
#
# Usage:
#   scripts/build-c-bgpq3.sh [output-path]
#
# Environment variables:
#   BGPQ3_SRC      Optional path to a local bgpq3 C source checkout.
#                  Defaults to ../bgpq3 if present, otherwise clones upstream
#                  https://github.com/snar/bgpq3.git pinned to BGPQ3_COMMIT.
#   BGPQ3_REPO     Git URL for upstream bgpq3 (default: https://github.com/snar/bgpq3.git).
#   BGPQ3_COMMIT   Pinned upstream commit SHA.
#   FORCE_REBUILD  Set to 1 to force rebuilding even if output-path exists.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_BIN="${1:-${REPO_ROOT}/.cache/bin/bgpq3}"
BGPQ3_REPO="${BGPQ3_REPO:-https://github.com/snar/bgpq3.git}"
BGPQ3_COMMIT="${BGPQ3_COMMIT:-798970e174fdeb551396efd2d0d37f282e81d404}"
FORCE_REBUILD="${FORCE_REBUILD:-0}"

if [[ "${FORCE_REBUILD}" != "1" && -x "${OUT_BIN}" ]]; then
    printf 'reference C bgpq3 already built at %s\n' "${OUT_BIN}"
    exit 0
fi

resolve_source_dir() {
    if [[ -n "${BGPQ3_SRC:-}" ]]; then
        if [[ ! -f "${BGPQ3_SRC}/configure" ]]; then
            printf 'error: BGPQ3_SRC=%s does not contain configure\n' "${BGPQ3_SRC}" >&2
            exit 1
        fi
        printf '%s' "${BGPQ3_SRC}"
        return
    fi

    local sibling="${REPO_ROOT}/../bgpq3"
    if [[ -f "${sibling}/configure" ]]; then
        printf '%s' "${sibling}"
        return
    fi

    local cached_src="${REPO_ROOT}/.cache/bgpq3-src"
    if [[ ! -d "${cached_src}/.git" ]]; then
        mkdir -p "$(dirname "${cached_src}")"
        git clone --quiet "${BGPQ3_REPO}" "${cached_src}" >&2
    fi
    git -C "${cached_src}" fetch --quiet origin "${BGPQ3_COMMIT}" >&2 || true
    git -C "${cached_src}" checkout --quiet --detach "${BGPQ3_COMMIT}" >&2
    printf '%s' "${cached_src}"
}

SRC_DIR="$(resolve_source_dir)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bgpq3-build.XXXXXX")"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

cp -R "${SRC_DIR}/." "${WORK_DIR}/"
rm -rf "${WORK_DIR}/.git"

(
    cd "${WORK_DIR}"
    ./configure >/dev/null
    make >/dev/null
)

mkdir -p "$(dirname "${OUT_BIN}")"
cp "${WORK_DIR}/bgpq3" "${OUT_BIN}"
chmod 0755 "${OUT_BIN}"

# Verify the compiled binary executes and prints the expected version banner.
# bgpq3 exits with status 1 when invoked without arguments and prints usage + version.
USAGE_OUT="$("${OUT_BIN}" 2>&1 || true)"
if [[ "${USAGE_OUT}" != *"bgpq3 version:"* ]]; then
    printf 'error: built binary %s did not print expected bgpq3 version banner\n' "${OUT_BIN}" >&2
    exit 1
fi

printf 'built reference C bgpq3 at %s\n' "${OUT_BIN}"
