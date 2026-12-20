#!/usr/bin/env bash
set -euo pipefail
base=https://raw.githubusercontent.com/chester-hill-solutions/cf-opencode/295424a95529676e3f0b54922541d5687dea7331/tools/vendor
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

compare credential-catalog 0.5.1 f57889e29e79106dcb22970453e70e04c5751dd343fa3e3a61a07b2b401e2b10
compare vault 0.10.1 9be8583f81e13f0eb4836bc432f10d2c9a8469213527e981f6698c389d178438
