# Linux release toolchain

`linux.json` fixes the Ubuntu base images, package snapshot, and hashes of the downloaded toolchain inputs for both Linux targets. The image build installs those inputs and signs the two per-platform manifests and the combined OCI index. Each platform has an SPDX SBOM attestation.

To change the toolchain, run `ci.yml` manually with `build_release_toolchain=true` on the commit containing the reviewed recipe. Commit the `linux-image.json` artifact from that run and validate the resulting commit in CI and a signing rehearsal. The release build verifies provenance and uses that digest for observation and compilation. It fetches the committed Cargo lockfiles before offline compilation inside the image. System packages are installed during the image build.

The artifact and installer signing path stays in `ci.yml`. Release metadata records the OCI index digest and the native runner and tool versions used by all five targets.
