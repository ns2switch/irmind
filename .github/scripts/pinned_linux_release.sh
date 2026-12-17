#!/usr/bin/env bash
# Executed only inside the pinned Ubuntu build container.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 TZ=UTC
install -D -m 0644 /runner-ca.pem /etc/ssl/certs/ca-certificates.crt
sources=/tmp/irmind-snapshot.list
for pocket in "$UBUNTU_SUITE" "$UBUNTU_SUITE-updates" "$UBUNTU_SUITE-security"; do
  printf 'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://snapshot.ubuntu.com/ubuntu/%s/ %s main universe\n' "$UBUNTU_SNAPSHOT" "$pocket"
done > "$sources"
apt_options=(-o "Dir::Etc::sourcelist=$sources" -o Dir::Etc::sourceparts=- -o Acquire::Retries=3)
apt-get "${apt_options[@]}" update --error-on=any
build_packages=(build-essential ca-certificates curl git pkg-config util-linux xz-utils)
if [[ -n "$MOLD_SHA256" ]]; then
  # The release rustflags use -fuse-ld=mold, supported starting with GCC 12.1.
  build_packages+=(gcc-12 g++-12)
fi
if [[ -n "$BUILD_PYTHON_VERSION" ]]; then
  build_packages+=(libssl-dev zlib1g-dev)
else
  build_packages+=("$BUILD_PYTHON")
fi
apt-get "${apt_options[@]}" install -y --no-install-recommends "${build_packages[@]}"

download() {
  local url=$1 file=$2 digest=$3
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --output "$file" "$url"
  printf '%s  %s\n' "$digest" "$file" | sha256sum --strict -c
}

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
if [[ -n "$MOLD_SHA256" ]]; then
  name="mold-$MOLD_VERSION-x86_64-linux"
  download "https://github.com/rui314/mold/releases/download/v$MOLD_VERSION/$name.tar.gz" "$scratch/$name.tar.gz" "$MOLD_SHA256"
  tar -xzf "$scratch/$name.tar.gz" -C "$scratch" "$name/bin/mold"
  install -m 0755 "$scratch/$name/bin/mold" /usr/local/bin/mold
  ln -s mold /usr/local/bin/ld.mold
  ln -s /usr/bin/gcc-12 /usr/local/bin/cc
  ln -s /usr/bin/gcc-12 /usr/local/bin/gcc
  ln -s /usr/bin/g++-12 /usr/local/bin/c++
  ln -s /usr/bin/g++-12 /usr/local/bin/g++
  printf 'int main(void) { return 0; }\n' > "$scratch/linker-test.c"
  cc -fuse-ld=mold "$scratch/linker-test.c" -o "$scratch/linker-test"
  readelf --string-dump=.comment "$scratch/linker-test" | grep -F 'mold'
  cc --version | sed -n '1p'
  mold --version
fi

# Exercise the exact linker selection without compiling IRMind or bootstrapping Python/Rust.
if [[ "${1:?expected mode}" == linker ]]; then
  exit 0
fi
if [[ -n "$BUILD_PYTHON_VERSION" ]]; then
  name="Python-$BUILD_PYTHON_VERSION"
  archive="$scratch/$name.tar.xz"
  download "https://www.python.org/ftp/python/$BUILD_PYTHON_VERSION/$name.tar.xz" "$archive" "$BUILD_PYTHON_SHA256"
  tar -xJf "$archive" -C "$scratch"
  (
    cd "$scratch/$name"
    ./configure --prefix=/usr/local --without-ensurepip
    make -j"$(nproc)"
    make altinstall
  ) > "$scratch/build-python.log" 2>&1 || { tail -100 "$scratch/build-python.log"; exit 1; }
  "$BUILD_PYTHON" --version
fi
install -d /opt/irmind-rust
for component in rustc cargo rust-std; do
  case "$component" in
    rustc) digest=$RUSTC_SHA256 ;;
    cargo) digest=$CARGO_SHA256 ;;
    rust-std) digest=$RUST_STD_SHA256 ;;
  esac
  name="$component-$RUST_VERSION-$RUST_TRIPLET"
  archive="$scratch/$name.tar.xz"
  download "https://static.rust-lang.org/dist/$RUST_ARCHIVE_DATE/$name.tar.xz" "$archive" "$digest"
  tar -xJf "$archive" -C "$scratch"
  bash "$scratch/$name/install.sh" --prefix=/opt/irmind-rust --disable-ldconfig
  rm -- "$archive"
done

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
