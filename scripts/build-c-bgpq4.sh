#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Builds a reference C bgpq4 binary out-of-tree for differential oracle testing
# without modifying the source checkout.
#
# Usage:
#   scripts/build-c-bgpq4.sh [output-path]
#
# Environment variables:
#   BGPQ4_SRC      Optional path to a local bgpq4 C source checkout.
#                  Defaults to .cache/bgpq4-src, cloning upstream
#                  https://github.com/bgp/bgpq4.git pinned to BGPQ4_COMMIT.
#   BGPQ4_REPO     Git URL for upstream bgpq4 (default: https://github.com/bgp/bgpq4.git).
#   BGPQ4_COMMIT   Pinned upstream commit SHA (default: 1.17).
#   FORCE_REBUILD  Set to 1 to force rebuilding even if output-path exists.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_BIN="${1:-${REPO_ROOT}/.cache/bin/bgpq4}"
BGPQ4_REPO="${BGPQ4_REPO:-https://github.com/bgp/bgpq4.git}"
BGPQ4_COMMIT="${BGPQ4_COMMIT:-4eba2c33be1a3a4e8ab2c889c1d1f73a5a0616f0}"
FORCE_REBUILD="${FORCE_REBUILD:-0}"

if [[ "${FORCE_REBUILD}" != "1" && -x "${OUT_BIN}" ]]; then
    printf 'reference C bgpq4 already built at %s\n' "${OUT_BIN}"
    exit 0
fi

resolve_source_dir() {
    if [[ -n "${BGPQ4_SRC:-}" ]]; then
        if [[ ! -f "${BGPQ4_SRC}/configure.ac" ]]; then
            printf 'error: BGPQ4_SRC=%s does not contain configure.ac\n' "${BGPQ4_SRC}" >&2
            exit 1
        fi
        printf '%s' "${BGPQ4_SRC}"
        return
    fi

    local cached_src="${REPO_ROOT}/.cache/bgpq4-src"
    if [[ ! -d "${cached_src}/.git" ]]; then
        mkdir -p "$(dirname "${cached_src}")"
        git clone --quiet "${BGPQ4_REPO}" "${cached_src}" >&2
    fi
    git -C "${cached_src}" fetch --quiet --tags origin >&2 || true
    git -C "${cached_src}" fetch --quiet origin "${BGPQ4_COMMIT}" >&2 || true
    git -C "${cached_src}" checkout --quiet --detach "${BGPQ4_COMMIT}" >&2
    printf '%s' "${cached_src}"
}

SRC_DIR="$(resolve_source_dir)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bgpq4-build.XXXXXX")"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

cp -R "${SRC_DIR}/." "${WORK_DIR}/"
rm -rf "${WORK_DIR}/.git"

(
    cd "${WORK_DIR}"
    if [[ ! -f ./configure ]]; then
        ./bootstrap >/dev/null
    fi
    ./configure >/dev/null
    make >/dev/null
)

mkdir -p "$(dirname "${OUT_BIN}")"
cp "${WORK_DIR}/bgpq4" "${OUT_BIN}"
chmod 0755 "${OUT_BIN}"

VERSION_OUT="$("${OUT_BIN}" -v 2>&1 || true)"
if [[ "${VERSION_OUT}" != *"bgpq4"* || "${VERSION_OUT}" != *"version:"* ]]; then
    printf 'error: built binary %s did not print expected bgpq4 version banner\n' "${OUT_BIN}" >&2
    exit 1
fi

printf 'built reference C bgpq4 at %s\n%s\n' "${OUT_BIN}" "${VERSION_OUT}"
