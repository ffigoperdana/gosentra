# Static runtime image of the gosentra manager.

# Same tag as deploy/dev/Dockerfile and rust-toolchain.toml.
FROM rust:1.101.0-bookworm AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY . .
RUN cargo build --release --locked --target x86_64-unknown-linux-musl -p gosentra-server

FROM scratch
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/gosentra /gosentra
ENTRYPOINT ["/gosentra"]
