#!/usr/bin/env bash
# Verify the signer before trusting the downloaded checksums or file names.
set -euo pipefail
tag=${1:?supply the release tag, or --snapshot for local rehearsal only}
cd "${2:-dist}"
if [[ "$tag" != --snapshot ]]; then
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
  cosign verify-blob --bundle checksums.txt.sigstore.json \
    --certificate-identity "https://github.com/jonreyna/bgpsieve/.github/workflows/release.yml@refs/tags/$tag" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
  version=${tag#v}
else
  version=$(jq -er .version metadata.json)
  [[ "$version" == *SNAPSHOT* ]]
fi
sha256sum --check --strict checksums.txt
require_checksum() {
  test -s "$1"
  awk -v name="$1" '$2 == name {seen++} END {exit (seen != 1)}' checksums.txt
}
for arch in amd64 arm64; do
  for os in linux freebsd darwin; do
    archive="bgpsieve_${version}_${os}_${arch}.tar.gz"
    require_checksum "$archive"
    require_checksum "$archive.spdx.json"
    jq -e '.spdxVersion and any(.packages[]; .name == "github.com/jonreyna/bgpsieve")' "$archive.spdx.json" >/dev/null
  done
  for package in bgpsieve bgpsieved; do
    for format in deb rpm apk; do
      require_checksum "${package}_${version}_linux_${arch}.${format}"
    done
  done
done
