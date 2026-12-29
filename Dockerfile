# syntax=docker/dockerfile:1

FROM rust:1.100.1-trixie AS build
WORKDIR /src
ENV SQLX_OFFLINE=true
COPY . .
# The cache mounts keep compiled dependencies between builds, so only changed crates rebuild.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/app /app

FROM debian:trixie-slim
# CA certificates are needed for TLS connections to PostgreSQL.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /app /usr/local/bin/app
ENV APP_ENV=production HTTP_ADDR=0.0.0.0:3000
# Numeric, so Kubernetes can verify runAsNonRoot.
USER 10001:10001
EXPOSE 3000
ENTRYPOINT ["app"]
CMD ["serve"]
