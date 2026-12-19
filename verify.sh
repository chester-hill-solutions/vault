#!/usr/bin/env bash
set -euo pipefail
base=https://raw.githubusercontent.com/chester-hill-solutions/cf-opencode/75d2f81e8458db0871c42ee4554e26510b5d8294/tools/vendor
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

compare credential-catalog 0.4.0 4d5be97909c7f9a876da12e0aaddb7ee2f2fa7878564e3bf5220df8db14a7962
compare vault 0.9.0 17c45e1e27990a3086299e040b48075296400cc2f8a97b444ed638419842e928
