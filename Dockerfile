# syntax=docker/dockerfile:1
FROM rust:1.94.1-slim-bookworm AS builder
WORKDIR /src

# These assets are embedded into the binary at compile time.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY vendor ./vendor
COPY dashboard ./dashboard
COPY frontend/src/assets/agata-proxima-orbit.svg ./frontend/src/assets/agata-proxima-orbit.svg

RUN cargo build --release -p proxima-engine --bin proxima-engine --bin proxima-mysql-gateway --bin proxima-mongodb-gateway --bin proxima-redis-gateway --bin proxima-sqlserver-tds-gateway --bin proxima-kubernetes-controller

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 proxima \
    && useradd --system --uid 10001 --gid proxima --home-dir /var/lib/proxima --create-home proxima \
    && mkdir -p /var/lib/proxima \
    && chown -R proxima:proxima /var/lib/proxima

COPY --from=builder /src/target/release/proxima-engine /usr/local/bin/proxima-engine
COPY --from=builder /src/target/release/proxima-mysql-gateway /usr/local/bin/proxima-mysql-gateway
COPY --from=builder /src/target/release/proxima-mongodb-gateway /usr/local/bin/proxima-mongodb-gateway
COPY --from=builder /src/target/release/proxima-redis-gateway /usr/local/bin/proxima-redis-gateway
COPY --from=builder /src/target/release/proxima-sqlserver-tds-gateway /usr/local/bin/proxima-sqlserver-tds-gateway
COPY --from=builder /src/target/release/proxima-kubernetes-controller /usr/local/bin/proxima-kubernetes-controller

ENV PROXIMA_LISTEN_ADDR=0.0.0.0:6432 \
    PROXIMA_UPSTREAM_ADDR=127.0.0.1:5432 \
    PROXIMA_DASHBOARD_ENABLED=false \
    PROXIMA_DASHBOARD_LISTEN_ADDR=127.0.0.1:9080 \
    PROXIMA_METRICS_LISTEN_ADDR=127.0.0.1:9090 \
    PROXIMA_NODE_IDENTITY_PATH=/var/lib/proxima/node-identity.json \
    PROXIMA_ATTESTATION_LEDGER_PATH=/var/lib/proxima/attestations.jsonl \
    PROXIMA_BREAK_GLASS_OUTBOX_DIR=/var/lib/proxima/break-glass-outbox \
    PROXIMA_BREAK_GLASS_REPLAY_DIR=/var/lib/proxima/replays

USER proxima:proxima
EXPOSE 6432 3307 27018 6380 14330
VOLUME ["/var/lib/proxima"]
ENTRYPOINT ["/usr/local/bin/proxima-engine"]
