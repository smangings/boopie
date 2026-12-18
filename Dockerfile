# aac-broker and boopie. No hostnames, tokens or keys are baked into this image.
# rust-version in Cargo.toml is 1.94.1; the pin here is the toolchain this
# repo is built and tested with.
#
# BINARIES=source (the default) builds both binaries here. BINARIES=prebuilt
# copies dist/<arch>/aac-broker and dist/<arch>/boopie instead: the release
# workflow uses it so the image runs the same signed files as the release.
ARG BINARIES=source

# rust:1.100.1-bookworm
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build-source

WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY release ./release
COPY src ./src
RUN cargo build --release --locked \
    && mkdir /out \
    && strip --strip-unneeded -o /out/aac-broker target/release/aac-broker \
    && strip --strip-unneeded -o /out/boopie target/release/boopie

FROM scratch AS build-prebuilt
ARG TARGETARCH
COPY dist/${TARGETARCH}/aac-broker dist/${TARGETARCH}/boopie /out/

FROM build-${BINARIES} AS binaries

# debian:bookworm-slim
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && printf '%s\n' 'aac-broker:x:65532:65532:aac-broker:/nonexistent:/usr/bin/false' >> /etc/passwd \
    && printf '%s\n' 'aac-broker:x:65532:' >> /etc/group \
    && mkdir -p /var/lib/aac-broker /run/aac-broker /credentials \
    && chown 65532:65532 /var/lib/aac-broker /run/aac-broker \
    && chmod 0700 /var/lib/aac-broker \
    && chmod 0750 /run/aac-broker

COPY --from=binaries /out/aac-broker /usr/local/bin/aac-broker
COPY --from=binaries /out/boopie /usr/local/bin/boopie
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY docker/reader-credentials.sh /usr/local/bin/reader-credentials.sh
COPY docker/healthcheck.sh /usr/local/bin/healthcheck.sh
RUN chmod 0755 /usr/local/bin/aac-broker /usr/local/bin/boopie /usr/local/bin/entrypoint.sh /usr/local/bin/healthcheck.sh

# Paths inside the image, not a deployment. Origin, ntfy and the relay have
# no default; the process refuses to start without them. The entrypoint runs
# the broker; the console is /usr/local/bin/boopie (see the Helm chart).
ENV CREDENTIALS_DIRECTORY=/credentials \
    STATE_DIRECTORY=/var/lib/aac-broker \
    AAC_BROKER_SOCKET=/run/aac-broker/web.sock

VOLUME ["/var/lib/aac-broker", "/run/aac-broker"]

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

# Require HTTP 200 and a writable audit log. Relay downtime alone is OK.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/healthcheck.sh"]

LABEL org.opencontainers.image.source="https://github.com/smangings/boopie" \
      org.opencontainers.image.title="aac-broker" \
      org.opencontainers.image.description="Approval broker for Bitwarden Agent Access" \
      org.opencontainers.image.licenses="MIT"
