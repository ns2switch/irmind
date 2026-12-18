#!/usr/bin/env bash
# Authenticate to the project's GHCR and verify the pinned OCI index.
set -euo pipefail

printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
image=$(jq -er .image .github/release-environment/linux-image.json)
[[ "$image" =~ ^ghcr\.io/ns2switch/irmind-release-toolchain@sha256:[0-9a-f]{64}$ ]]
gh attestation verify "oci://$image" --repo "$GITHUB_REPOSITORY" \
  --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release-build-image.yml"
