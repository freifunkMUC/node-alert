#!/usr/bin/env bash
# Vendors the Bootstrap CSS into internal/web/static after verifying the npm tarball.
set -euo pipefail

# renovate: datasource=npm depName=bootstrap
BOOTSTRAP_VERSION=5.3.9

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

meta="$(curl -fsSL "https://registry.npmjs.org/bootstrap/${BOOTSTRAP_VERSION}")"
tarball="$(jq -er .dist.tarball <<<"$meta")"
integrity="$(jq -er .dist.integrity <<<"$meta")"
curl -fsSL -o "$tmp/bootstrap.tgz" "$tarball"

sum="sha512-$(openssl dgst -sha512 -binary "$tmp/bootstrap.tgz" | base64 -w0)"
if [ "$sum" != "$integrity" ]; then
  echo "integrity mismatch for bootstrap ${BOOTSTRAP_VERSION}" >&2
  exit 1
fi

tar -xzf "$tmp/bootstrap.tgz" -C "$tmp" package/dist/css/bootstrap.min.css
sed '/^\/\*# sourceMappingURL=/d' "$tmp/package/dist/css/bootstrap.min.css" >"$root/internal/web/static/bootstrap.min.css"
