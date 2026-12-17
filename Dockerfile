# Stage 1: build the server with Rust
FROM rust:1-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

# Stage 2: a small image that just runs the server
FROM debian:bookworm-slim
WORKDIR /app
COPY --from=build /app/target/release/server-tls ./server-tls
EXPOSE 3500

# The certs folder (cert.pem and key.pem) is mounted when the container runs,
# so the private key is never built into the image.
CMD ["./server-tls"]
 