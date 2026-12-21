FROM rust:1.83-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --no-default-features

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/ddpi /usr/local/bin/ddpi
EXPOSE 8888 1080
ENV DDPI_PROXY_AUTH="ddpi:changeme"
ENTRYPOINT ["ddpi", "--no-launch", "--no-tray", "--host", "0.0.0.0"]
