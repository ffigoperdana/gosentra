# The load generator, and what scripts/load.ps1 needs next to the servers.

# Same tag as the other Dockerfiles and rust-toolchain.toml.
FROM rust:1.101.0-bookworm AS build

WORKDIR /src
COPY . .
RUN cargo build --release --locked -p loadgen

FROM debian:12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl jq \
    && rm -rf /var/lib/apt/lists/*

# To create many tokens at once: the image of the server has no shell.
COPY --from=gosentra:dev /gosentra /usr/local/bin/gosentra
COPY --from=build /src/target/release/loadgen /usr/local/bin/loadgen
