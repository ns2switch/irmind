ARG BASE
FROM ${BASE}

ARG UBUNTU_SNAPSHOT
ARG UBUNTU_SUITE
ARG BUILD_PYTHON
ARG BUILD_PYTHON_VERSION
ARG BUILD_PYTHON_SHA256
ARG RUST_VERSION
ARG RUST_ARCHIVE_DATE
ARG RUST_TRIPLET
ARG RUSTC_SHA256
ARG CARGO_SHA256
ARG RUST_STD_SHA256
ARG MOLD_VERSION
ARG MOLD_SHA256
LABEL org.opencontainers.image.source="https://github.com/ns2switch/irmind"
COPY install-linux-toolchain.sh /opt/install-linux-toolchain.sh
RUN --mount=type=secret,id=runner_ca,required=true \
    bash /opt/install-linux-toolchain.sh
ENV PATH="/opt/irmind-rust/bin:/usr/local/bin:/usr/bin:/bin"
