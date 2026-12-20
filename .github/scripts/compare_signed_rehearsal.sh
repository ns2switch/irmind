#!/usr/bin/env bash
# Compare the tag build with a signed rehearsal of this exact commit.
set -euo pipefail

paths="repos/$GITHUB_REPOSITORY/actions"
candidates=$(gh api "$paths/workflows/ci.yml/runs?event=workflow_dispatch&status=success&head_sha=$GITHUB_SHA&per_page=30")
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
selected=false
while IFS=$'\t' read -r run branch; do
  [[ "$run" =~ ^[0-9]+$ && -n "$branch" ]] || continue
  git check-ref-format "refs/heads/$branch"
  artifacts=$(gh api "$paths/runs/$run/artifacts?per_page=100")
  if ! jq -e 'any(.artifacts[]; .name=="signed-release-dry-run" and .expired==false)' <<< "$artifacts" >/dev/null; then
    continue
  fi
  gh run download "$run" --repo "$GITHUB_REPOSITORY" --name signed-release-dry-run --dir "$scratch"
  cosign verify-blob "$scratch/BUILD-ENVIRONMENT.json" --bundle "$scratch/BUILD-ENVIRONMENT.json.sigstore.json" \
    --certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/ci.yml@refs/heads/$branch" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  cosign verify-blob "$scratch/SHA256SUMS" --bundle "$scratch/SHA256SUMS.sigstore.json" \
    --certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/ci.yml@refs/heads/$branch" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  (cd "$scratch" && sha256sum --strict -c SHA256SUMS)
  python3 .github/scripts/release_build_environment.py compare "$scratch/BUILD-ENVIRONMENT.json" "$1/BUILD-ENVIRONMENT.json" --strict-native
  for platform in linux-x86_64 linux-aarch64 macos-aarch64 macos-x86_64 windows-x86_64; do
    extension=
    if [[ "$platform" == windows-* ]]; then extension=.exe; fi
    for component in irmind irmind-evtx; do
      cmp -- "$scratch/$component-$platform$extension" "$1/$component-$platform$extension"
    done
  done
  printf 'Compared all five release targets with signed rehearsal %s\n' "$run"
  selected=true
  break
done < <(jq -r --arg sha "$GITHUB_SHA" '
  .workflow_runs[] | select(.head_sha==$sha and .event=="workflow_dispatch" and .conclusion=="success")
  | [.id,.head_branch] | @tsv
' <<< "$candidates")
if [[ "$selected" != true ]]; then
  printf 'No signed rehearsal is available for this exact release commit.\n' >&2
  exit 1
fi
