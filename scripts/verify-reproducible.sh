#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Verifies that bgpsieve and bgpsieved produce bit-for-bit identical binaries
# across two independent clean builds with fixed ldflags and -trimpath.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bgpsieve-repro.XXXXXX")"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

build_pair() {
    local pkg="$1"
    local name="$2"
    local out_a="${WORK_DIR}/a/${name}"
    local out_b="${WORK_DIR}/b/${name}"

    mkdir -p "${WORK_DIR}/a" "${WORK_DIR}/b"
    (
        cd "${REPO_ROOT}"
        CGO_ENABLED=0 go build -trimpath -buildvcs=false \
            -ldflags="-s -w -X main.version=reproducible" \
            -o "${out_a}" "${pkg}"
        CGO_ENABLED=0 go build -trimpath -buildvcs=false \
            -ldflags="-s -w -X main.version=reproducible" \
            -o "${out_b}" "${pkg}"
    )

    local hash_a hash_b
    hash_a="$(sha256sum "${out_a}" | awk '{print $1}')"
    hash_b="$(sha256sum "${out_b}" | awk '{print $1}')"

    if [[ "${hash_a}" != "${hash_b}" ]]; then
        printf 'error: non-reproducible build for %s (%s != %s)\n' "${name}" "${hash_a}" "${hash_b}" >&2
        exit 1
    fi

    printf 'reproducible %s sha256=%s\n' "${name}" "${hash_a}"
}

build_pair "./cmd/bgpsieve" "bgpsieve"
build_pair "./cmd/bgpsieved" "bgpsieved"
