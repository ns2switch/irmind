#!/usr/bin/env bash
# Install build tools only while producing the OCI image.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 TZ=UTC
install -D -m 0644 /run/secrets/runner_ca /etc/ssl/certs/ca-certificates.crt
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

apt-get clean
find /var/lib/apt/lists -maxdepth 1 -type f -delete
