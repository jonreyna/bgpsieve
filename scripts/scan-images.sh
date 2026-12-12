#!/usr/bin/env bash
# Resolve the commit tag once. Inspect and scan the immutable platform digests.
set -euo pipefail
commit=$(git rev-parse --verify "${1:-HEAD}^{commit}")
tmp=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then docker rm "$container" >/dev/null; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
for binary in bgpsieve bgpsieved; do
  image="ghcr.io/jonreyna/$binary"
  manifest=$(docker buildx imagetools inspect "$image:sha-${commit:0:7}" --format '{{json .Manifest}}')
  digest=$(jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$"))' <<<"$manifest")
  echo "$commit $image@$digest"
  for arch in amd64 arm64; do
    platform=$(jq -er --arg arch "$arch" '
      [.manifests[] | select(.platform.os=="linux" and .platform.architecture==$arch)]
      | select(length==1) | .[0].digest | select(test("^sha256:[0-9a-f]{64}$"))
    ' <<<"$manifest")
    ref="$image@$platform"
    echo "linux/$arch $ref"
    docker pull --quiet --platform "linux/$arch" "$ref"
    container=$(docker create --platform "linux/$arch" "$ref")
    revision=$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$container")
    if [[ "$revision" != "$commit" ]]; then
      echo "Image revision $revision differs from $commit" >&2
      exit 1
    fi
    file="$tmp/$binary-$arch"
    docker cp "$container:/usr/local/bin/$binary" "$file"
    docker rm "$container" >/dev/null
    container=
    go version -m "$file" | grep -F "GOARCH=$arch"
    .githooks/pre-commit --vuln-binary "$file"
  done
done
