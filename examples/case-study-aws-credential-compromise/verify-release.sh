#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

directory=${1:?Usage: sh verify-release.sh RELEASE_DIRECTORY [BINARY_NAME]}
binary=${2:-irmind-linux-x86_64}
case "$binary" in
    irmind-linux-x86_64|irmind-linux-aarch64|irmind-macos-x86_64|irmind-macos-aarch64) ;;
    *) echo "Unsupported release asset: $binary" >&2; exit 1 ;;
esac
cd "$directory"

identity=https://github.com/ns2switch/irmind/.github/workflows/ci.yml@refs/tags/v0.7.5
issuer=https://token.actions.githubusercontent.com
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
    --certificate-identity "$identity" --certificate-oidc-issuer "$issuer"

line=$(awk -v name="$binary" '$2 == name { print }' SHA256SUMS)
test -n "$line" && test "$(printf '%s\n' "$line" | wc -l)" -eq 1 || exit 1
if command -v sha256sum >/dev/null 2>&1; then
    printf '%s\n' "$line" | sha256sum -c -
else
    printf '%s\n' "$line" | shasum -a 256 -c -
fi

cosign verify-blob "$binary" --bundle "$binary.sigstore.json" \
    --certificate-identity "$identity" --certificate-oidc-issuer "$issuer"
