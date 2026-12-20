#!/usr/bin/env bash
set -euo pipefail
base=https://raw.githubusercontent.com/chester-hill-solutions/cf-opencode/19c771df42931d98123c3f1208cce9ac9448c690/tools/vendor
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

bun run build
compare() {
  local name=$1 file="chester-hill-solutions-$1-$2.tgz"
  curl -fsSL "$base/$file" -o "$tmp/$file"
  (cd "$tmp" && printf '%s  %s\n' "$3" "$file" | shasum -a 256 -c -)
  mkdir "$tmp/$name"
  tar -xzf "$tmp/$file" -C "$tmp/$name" package/dist
  diff -qr "$tmp/$name/package/dist" "packages/$name/dist"
  echo "$name $2: identical dist"
}

compare vault 0.11.0 964ac1e9925d27451d075e9929a9b0d72d85e42194d1864d2c35745930a20090
compare credential-catalog 0.5.2 6444d8253522c894bcb0f2f931631a4b362cff8c324730504bb58c51e210810c
compare credential-broker 0.1.2 db70e2e3c5f9a61790f5c88f27c705da415aa4d71976e3ebb5d2de3c6bbd2665
