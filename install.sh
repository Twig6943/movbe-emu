#!/usr/bin/env bash
set -euo pipefail

REPO="${MOVBE_REPO:-bachnxuan/movbe-emu}"
REF="${MOVBE_REF:-main}"
PKG="movbe-emu"
VER="0.2.0"
SRC="/usr/src/${PKG}-${VER}"

if [[ $EUID -ne 0 ]]; then
	echo "Run as root (for example: curl -fsSL ... | sudo bash)." >&2
	exit 1
fi

for cmd in curl tar dkms clang modprobe; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "Missing required command: $cmd" >&2
		exit 1
	fi
done

if [[ ! -d "/lib/modules/$(uname -r)/build" ]]; then
	echo "Missing kernel headers for $(uname -r)." >&2
	exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL "https://github.com/${REPO}/archive/${REF}.tar.gz" | tar -xz -C "$tmp" --strip-components=1

if dkms status -m "$PKG" -v "$VER" | grep -q "$PKG"; then
	dkms remove -m "$PKG" -v "$VER" --all
fi

rm -rf "$SRC"
mv "$tmp" "$SRC"
trap - EXIT

dkms add -m "$PKG" -v "$VER"
dkms install -m "$PKG" -v "$VER" -k "$(uname -r)"
printf '%s\n' "movbe_emu" > /etc/modules-load.d/movbe-emu.conf
modprobe movbe_emu

echo "Installed and loaded movbe_emu for $(uname -r)."
