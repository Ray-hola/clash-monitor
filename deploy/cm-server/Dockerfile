# Multi-stage zero-GPL build for cm-server (CM-Tunnel v1)
FROM rust:1.85-slim-bookworm AS builder
WORKDIR /src
COPY cm-proto ./cm-proto
COPY server-rs ./server-rs
RUN cargo build --release --locked --manifest-path server-rs/Cargo.toml

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -s /usr/sbin/nologin cmserver \
    && mkdir -p /etc/cm-server /var/www/decoy \
    && chown -R cmserver:cmserver /etc/cm-server /var/www/decoy
COPY --from=builder /src/server-rs/target/release/cm-server /usr/local/bin/cm-server
USER cmserver
EXPOSE 8443/tcp
ENTRYPOINT ["/usr/local/bin/cm-server"]
CMD ["serve", "--config", "/etc/cm-server/server-config.json"]
