#!/usr/bin/env bash
# Render directly from literal routes. Run parsers offline, without starting a daemon.
set -euo pipefail
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
go build -o "$dir/bgpsieve" ./cmd/bgpsieve
{
  echo 'router id 192.0.2.1;'
  echo "protocol device {}"
  echo 'define'
  "$dir/bgpsieve" -b -l ROUTES4 -A -r 25 -R 26 192.0.2.0/24 198.51.100.0/25
  echo 'define'
  "$dir/bgpsieve" -b -6 -l ROUTES6 -A 2001:db8::/49 2001:db8:0:8000::/49 2001:db8:1::/48
  echo 'filter test4 { if net ~ ROUTES4 then accept; reject; }'
  echo 'filter test6 { if net ~ ROUTES6 then accept; reject; }'
} >"$dir/bird.conf"
{
  echo 'AS 64512'
  echo 'router-id 192.0.2.1'
  "$dir/bgpsieve" -B -l ROUTES4 -A -r 25 -R 26 192.0.2.0/24 198.51.100.0/25
  "$dir/bgpsieve" -B -6 -l ROUTES6 -A 2001:db8::/49 2001:db8:0:8000::/49 2001:db8:1::/48
  echo "allow from any \$ROUTES4"
  echo "allow from any \$ROUTES6"
} >"$dir/bgpd.conf"
cat "$dir"/*.conf
for version in bird2 bird3; do
  docker build --build-arg BIRD="$version" -t "bgpsieve-test:$version" - <scripts/routers.Dockerfile
  docker run --network none --rm -v "$dir:/fixtures:ro" "bgpsieve-test:$version" sh -ec '
    bird --version
    bird -p -c /fixtures/bird.conf
    bgpd -V
    bgpd -n -f /fixtures/bgpd.conf
  '
done
