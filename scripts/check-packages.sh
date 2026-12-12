#!/usr/bin/env bash
# Test the actual installation layout in fresh, offline containers.
set -euo pipefail
dir=$(realpath "${1:-dist}")
version=$(jq -er .version "$dir/metadata.json")
(cd "$dir" && sha256sum --check checksums.txt)
shift || true
if (( ! $# )); then set -- amd64 arm64; fi
for arch in "$@"; do
  for image in debian:13 fedora:44 alpine:3.23; do
    echo "Checking $image on $arch"
    docker run --platform "linux/$arch" --rm --network none -i \
      -v "$dir:/packages:ro" "$image" sh -es -- "$arch" "$version" <<'CHECK'
arch=$1
version=$2
if command -v dpkg >/dev/null; then
  dpkg -i /packages/*_linux_"$arch".deb
elif command -v rpm >/dev/null; then
  rpm -i /packages/*_linux_"$arch".rpm
else
  apk add --no-network --allow-untrusted /packages/*_linux_"$arch".apk
fi
for command in bgpsieve bgpsieved; do
  "$command" --version | grep -Fx "$command version $version"
  test -f "/usr/share/man/man1/$command.1"
done
for name in bgpq3 bgpq4; do
  link=/usr/lib/bgpsieve/compat/$name
  test "$(readlink "$link")" = /usr/bin/bgpsieve
  test "$(command -v "$name" || true)" != "$link"
  test "$("$link" -F '%n/%l\n' 192.0.2.0/24)" = 192.0.2.0/24
done
bgpsieve -l FIXTURE -A 192.0.2.0/25 192.0.2.128/25 |
  grep -Fx 'ip prefix-list FIXTURE permit 192.0.2.0/24 ge 25 le 25'
bgpsieved --config /etc/bgpsieved/bgpsieved.example.yaml --validate-config
CHECK
  done
done
