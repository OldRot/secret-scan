FROM rust:1.82-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/secret-scan /usr/local/bin/secret-scan
ENTRYPOINT ["secret-scan"]