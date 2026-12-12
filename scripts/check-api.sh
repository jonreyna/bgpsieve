#!/usr/bin/env bash
set -euo pipefail
export GOWORK=off
root=$PWD
consumer=$(mktemp -d)
trap 'rm -rf "$consumer"' EXIT
# shellcheck disable=SC2016  # Literal Markdown fences.
sed -n '/^```go$/,/^```$/p' README.md | sed '/^```/d' > "$consumer/main.go"
(
  cd "$consumer"
  go mod init example.org/consumer
  go mod edit -replace "github.com/jonreyna/bgpsieve=$root"
  GOFLAGS="" go mod tidy
  go run . | grep -q 'term specifics'
)
baseline=$(git ls-remote --tags --refs origin 'v1.*' | awk -F/ '$3 ~ /^v1\.[0-9]+\.[0-9]+$/ {print $3}' | sort -V | tail -1)
if [[ -z "$baseline" ]]; then
  echo 'No stable v1 tag yet. Checked the external consumer without a compatibility baseline.'
  exit 0
fi
go run golang.org/x/exp/cmd/gorelease@v0.0.0-20261211212107-2c960c75c82f -base="$baseline"
