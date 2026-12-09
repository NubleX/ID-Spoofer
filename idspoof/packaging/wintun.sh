#!/bin/sh
# Fetches WireGuard's signed wintun.dll, which full mode on Windows needs next
# to idspoof.exe. Its licence allows shipping it with a program that uses it.
#
#   packaging/wintun.sh [folder]      default: packaging/wintun
set -eu
out="${1:-$(dirname "$0")/wintun}"
sum=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -sSfLo "$tmp/wintun.zip" https://www.wintun.net/builds/wintun-0.14.1.zip
echo "$sum  $tmp/wintun.zip" | sha256sum -c - >/dev/null
unzip -qo "$tmp/wintun.zip" -d "$tmp"
for arch in amd64 arm64; do
	mkdir -p "$out/$arch"
	cp "$tmp/wintun/bin/$arch/wintun.dll" "$out/$arch/"
done
cp "$tmp/wintun/LICENSE.txt" "$out/wintun-LICENSE.txt"
