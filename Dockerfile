# syntax=docker/dockerfile:1.6
#
# MPRD root image (mprd-cli).
# - Default: fast dev build with placeholder Risc0 methods (RISC0_SKIP_BUILD=1).
# - Optional: proof build embeds real Risc0 methods (RISC0_BUILD=1).
#
# NOTE: Embedding Risc0 methods requires additional toolchain install steps; see `methods/README.md`.

ARG RUST_VERSION=1.100.1

FROM rust:${RUST_VERSION}-slim-bookworm AS builder

ARG RISC0_BUILD=0

ENV CARGO_TERM_COLOR=always
ENV CARGO_INCREMENTAL=0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    build-essential \
    pkg-config \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Copy source (kept simple; adjust to your preferred build-cache strategy).
COPY . .

# Optional: install Risc0 toolchain + enable fail-closed method embedding.
RUN mkdir -p /opt/runtime && \
    if [ "${RISC0_BUILD}" = "1" ]; then \
      tools/install-risc0.sh /opt/risc0 && \
      export RISC0_HOME=/opt/risc0 RISC0_FORCE_BUILD=1 RISC0_BUILD_LOCKED=1 && \
      cargo test --locked -p mprd-risc0-methods --lib && \
      cargo build --locked -p mprd-cli --release && \
      cp /opt/risc0/bin/r0vm /opt/runtime/ ; \
    else \
      RISC0_SKIP_BUILD=1 cargo build --locked -p mprd-cli --release ; \
    fi

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libstdc++6 \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin mprd \
 && mkdir -p /data \
 && chown -R mprd:mprd /data

COPY --from=builder /opt/runtime/ /usr/local/bin/
ENV RISC0_SERVER_PATH=/usr/local/bin/r0vm RISC0_PROVER=ipc
COPY --from=builder /src/target/release/mprd /usr/local/bin/mprd

USER mprd
WORKDIR /data
VOLUME ["/data"]

EXPOSE 8080
ENTRYPOINT ["mprd"]
