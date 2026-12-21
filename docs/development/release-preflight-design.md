# Release preflight and pinned build environment

Status: proposed workflow changes, pending review.

## Qualify the exact range before cutting a tag

1. Open a release qualification PR against current protected `main`. Keep the candidate branch up to date using a fresh push or PR event. Rerunning the workflow preserves the event's old base and merge ref.
2. Run `.github/scripts/release_preflight.py` from the exact clean candidate. Pass the full base and head commits, PR number and intended release tag. Run the early check shown below before dispatch to validate the shipping manifests and lockfiles against the tag. Run again after the rehearsal with the rehearsal and intended build environment records for that head. Use a GitHub credential with read access to Checks, Actions, pull requests, and Code Scanning alerts. If the Code Scanning API is unavailable, the preflight cannot establish that the range is clear.
3. Require the current PR's successful `ci-matrix-gate`, CodeQL check and alert list, author DCO (including remediations from the base), RustSec checks, and matching build environments. The signed rehearsal uses the same script. Integrate qualified work into protected `main` through the PR before tagging. Reconcile the exact candidate SHA after integration.
4. Invoke the signed rehearsal with the original qualified PR range retained as explicit evidence. If mechanically integrating the PR changes the SHA to tag, qualify that new SHA before the tag.

## Pin the release build inputs

For Linux, run the native mapping observation and the reproducible build in the same architecture-specific OCI image per target, referenced by its platform manifest SHA-256 digest. The image contains the exact system packages, native compiler and linker, and Rust toolchain. Build and verify it from a reviewed recipe with fixed inputs. Record the platform image digest and the selected toolchain digests in the build environment record.

For Windows and macOS, qualify a fixed VM image or a verified, content-addressed compiler, linker and SDK bundle on the needed native runner. A hosted runner label or an OS version alone does not pin these inputs. Where a host-supplied component is still used, measure its version and digest in the environment record and block the preflight on mismatch. The same qualification must cover Intel and Apple Silicon.

Use the same reviewed build environment definition for the rehearsal and tag. Capture the effective build record for each destination. Compare expected tag inputs with the signed rehearsal before creating the tag. Capture and compare the actual tag-build inputs before signing or producing a release so that unexpected drift also fails closed at build time.

Changing the reusable build workflow is required to consume the image or toolchain digests and to retain the observed environment. Keep packaging, attestation and signing in `.github/workflows/ci.yml` at the tag ref. Do not change the pinned issuer or the expected certificate SAN. In the first signed rehearsal, compare issued claims and verify the resulting artefacts with the currently published verifiers.

## Avoid CI from unrelated PRs after a merge

Before expensive jobs, distinguish a new candidate head or a deliberately requested validation from an unchanged PR head evaluated against a later base. For a strict branch that has not incorporated the new base, report that the result cannot qualify the range. Preserve the required check failure or pending state. Qualify again when that branch incorporates the new base. Test the classification against push, label and PR events before changing the workflow. Preserve independent runs for intentionally changed heads and labels.

## Verify release binary versions

Before dispatch, run the early preflight from the exact clean candidate.
Use the intended tag and the current base and head of the qualification PR.

```sh
python3 -B .github/scripts/release_preflight.py --repo ns2switch/irmind --pr "$PR" --base "$BASE" --head "$HEAD" --tag "$TAG" --before-rehearsal
```

Dispatch a signing rehearsal with `release_tag` set to the intended tag.
On each release target, the build runs `irmind --version` and captures
Cargo's JSON messages from building `irmind-evtx`. The build takes the
helper version and executable path from its `compiler-artifact` record.
The native job checks that the packaged helper matches that executable's
SHA-256. Packaging checks both binary hashes against the release checksum
list before signing and requires version evidence from all five targets.

The workflow retains `EVTX-CARGO-BUILD.jsonl` and `BINARY-VERSIONS.json`
in each native build artifact. Verify the signed rehearsal checksum list
with the rehearsal workflow identity, then unpack those five platform
artifacts by destination. Pass the artifact directory and the verified
signed payload to the full preflight.

```sh
python3 -B .github/scripts/release_preflight.py --repo ns2switch/irmind --pr "$PR" --base "$BASE" --head "$HEAD" --tag "$TAG" --rehearsal-environment "$REHEARSAL_ENV" --intended-environment "$INTENDED_ENV" --platform-artifacts "$ARTIFACTS" --verified-release "$VERIFIED_RELEASE"
```

The preflight prints the SHA-256 of each Cargo log. Keep the two Linux
container inventories and replace the rehearsal reference if a native
macOS or Windows environment changes. The tag job checks the actual
environment and compares all ten executables before publishing.
