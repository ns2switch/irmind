#!/usr/bin/env bash
# Release jobs consume the prebuilt toolchain by OCI digest.
set -euo pipefail
export LC_ALL=C.UTF-8 TZ=UTC
export HOME=/tmp/irmind-build-home PATH="/opt/irmind-rust/bin:/usr/local/bin:/usr/bin:/bin"
export CARGO_HOME="$HOME/.cargo"
install -d -o "$HOST_UID" -g "$HOST_GID" "$HOME"
run_build=(setpriv --reuid "$HOST_UID" --regid "$HOST_GID" --clear-groups)
case "${1:?expected mode}" in
  observe)
    "${run_build[@]}" "$BUILD_PYTHON" .github/scripts/build_release_binaries.py "$DESTINATION" mapping-input --observe-only
    ;;
  build)
    "${run_build[@]}" "$BUILD_PYTHON" .github/scripts/build_release_binaries.py "$DESTINATION" dist --verify \
      --mapping-inputs mapping-inputs/NATIVE-MAPPING-INPUTS.json
    "${run_build[@]}" "$BUILD_PYTHON" .github/scripts/release_build_environment.py record \
      "$DESTINATION" "$RUNNER_LABEL" dist/BUILD-ENVIRONMENT.json
    if [[ -n "$BASELINE" ]]; then
      "${run_build[@]}" "$BUILD_PYTHON" .github/scripts/compare_native_mapping_vectors.py \
        "$BASELINE" "$DESTINATION" mapping-vector-replay.json
    fi
    ;;
  toolchain)
    "${run_build[@]}" "$BUILD_PYTHON" --version
    "${run_build[@]}" rustc -vV
    "${run_build[@]}" cargo -vV
    ;;
  *) exit 2 ;;
esac
