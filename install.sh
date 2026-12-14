#!/bin/sh
# Installs the newest witness release for this computer (macOS or Linux).
# Usage: curl -fsSL https://raw.githubusercontent.com/dx-corp/witness/main/install.sh | sh
# Set WITNESS_INSTALL_DIR to choose where the program goes (default: ~/.local/bin).
set -eu

repo="${WITNESS_RELEASE_URL:-https://github.com/dx-corp/witness/releases/latest/download}"
dir="${WITNESS_INSTALL_DIR:-$HOME/.local/bin}"

case "$(uname -s)/$(uname -m)" in
  Darwin/arm64) target=aarch64-apple-darwin ;;
  Darwin/x86_64) target=x86_64-apple-darwin ;;
  Linux/x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-gnu ;;
  *) echo "witness: no release for $(uname -s) $(uname -m). Build from source: cargo install --locked --git https://github.com/dx-corp/witness" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive="witness-$target.tar.gz"
echo "Downloading witness for $target..."
curl -fsSL -o "$work/$archive" "$repo/$archive"
curl -fsSL -o "$work/SHA256SUMS" "$repo/SHA256SUMS"

expected=$(awk -v f="$archive" '$2 == f || $2 == "*"f { print $1 }' "$work/SHA256SUMS")
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$work/$archive" | awk '{ print $1 }')
else
  actual=$(shasum -a 256 "$work/$archive" | awk '{ print $1 }')
fi
if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
  echo "witness: the download does not match its published checksum. Nothing was installed." >&2
  exit 1
fi

mkdir "$work/unpacked"
tar -xzf "$work/$archive" -C "$work/unpacked"
bin=$(find "$work/unpacked" -type f -name witness | head -n 1)
if [ -z "$bin" ]; then
  echo "witness: the download holds no witness program. Nothing was installed." >&2
  exit 1
fi
mkdir -p "$dir"
install -m 0755 "$bin" "$dir/witness"
echo "Installed $("$dir/witness" --version) to $dir/witness"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "Add it to your PATH to run it from anywhere: export PATH=\"$dir:\$PATH\"" ;;
esac
