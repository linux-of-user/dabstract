# Multi-stage Dockerfile for Universal Database Abstraction Layer
# Optimized for security, performance, and minimal image size

# ============================================================================
# Builder Stage - Compile Rust workspace
# ============================================================================
FROM rust:latest as builder

# Install build dependencies
RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    libpq-dev \
    libmysqlclient-dev \
    libsqlite3-dev \
    cmake \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

# Create app directory
WORKDIR /usr/src/app

# Copy manifests first for better layer caching
COPY Cargo.toml Cargo.lock ./
COPY rustfmt.toml ./

# Copy workspace member manifests
COPY core/Cargo.toml ./core/
COPY security/Cargo.toml ./security/
COPY cache/Cargo.toml ./cache/
COPY sharding/Cargo.toml ./sharding/
COPY sql-engine/Cargo.toml ./sql-engine/
COPY nosql-adapters/Cargo.toml ./nosql-adapters/
COPY ffi-bindings/Cargo.toml ./ffi-bindings/
COPY benchmarks/Cargo.toml ./benchmarks/
COPY cli/Cargo.toml ./cli/
COPY web-api/Cargo.toml ./web-api/

# Create dummy source files to cache dependencies
RUN mkdir -p core/src security/src cache/src sharding/src sql-engine/src \
    nosql-adapters/src ffi-bindings/src benchmarks/src cli/src web-api/src && \
    echo "fn main() {}" > cli/src/main.rs && \
    echo "fn main() {}" > web-api/src/main.rs && \
    echo "fn main() {}" > benchmarks/src/main.rs && \
    echo "pub fn dummy() {}" > core/src/lib.rs && \
    echo "pub fn dummy() {}" > security/src/lib.rs && \
    echo "pub fn dummy() {}" > cache/src/lib.rs && \
    echo "pub fn dummy() {}" > sharding/src/lib.rs && \
    echo "pub fn dummy() {}" > sql-engine/src/lib.rs && \
    echo "pub fn dummy() {}" > nosql-adapters/src/lib.rs && \
    echo "pub fn dummy() {}" > ffi-bindings/src/lib.rs

# Build dependencies only (this layer will be cached)
RUN cargo build --release --workspace && \
    rm -rf target/release/.fingerprint/universal-db-* && \
    rm -rf target/release/deps/universal_db* && \
    rm -rf target/release/universal-db-*

# Copy actual source code
COPY core ./core
COPY security ./security
COPY cache ./cache
COPY sharding ./sharding
COPY sql-engine ./sql-engine
COPY nosql-adapters ./nosql-adapters
COPY ffi-bindings ./ffi-bindings
COPY benchmarks ./benchmarks
COPY cli ./cli
COPY web-api ./web-api

# Build the actual application with all optimizations
RUN cargo build --release --workspace && \
    strip target/release/universal-db-cli 2>/dev/null || true && \
    strip target/release/universal-db-web-api 2>/dev/null || true && \
    strip target/release/libuniversal_db_ffi.so 2>/dev/null || true

# ============================================================================
# Runtime Stage - Minimal production image
# ============================================================================
FROM debian:bookworm-slim

# Add metadata labels for security scanning and documentation
LABEL org.opencontainers.image.title="Universal Database Abstraction Layer" \
      org.opencontainers.image.description="High-performance, security-first database abstraction layer" \
      org.opencontainers.image.vendor="Universal DB Project" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.source="https://github.com/yourusername/universal-db-abstraction-layer" \
      org.opencontainers.image.documentation="https://github.com/yourusername/universal-db-abstraction-layer/blob/main/README.md" \
      maintainer="Universal DB Team"

# Install only runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    libssl3 \
    libpq5 \
    libmariadb3 \
    libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# Create non-root user for security
RUN groupadd -r universaldb --gid=1000 && \
    useradd -r -g universaldb --uid=1000 --home-dir=/app --shell=/sbin/nologin universaldb && \
    mkdir -p /app /app/data /app/logs /app/config && \
    chown -R universaldb:universaldb /app

# Set working directory
WORKDIR /app

# Copy compiled binaries from builder
COPY --from=builder --chown=universaldb:universaldb \
    /usr/src/app/target/release/universal-db-cli \
    /usr/src/app/target/release/universal-db-web-api \
    /usr/local/bin/

# Copy FFI library if it exists
COPY --from=builder --chown=universaldb:universaldb \
    /usr/src/app/target/release/libuniversal_db_ffi.so \
    /usr/local/lib/ 2>/dev/null || true

# Update library cache
RUN ldconfig 2>/dev/null || true

# Switch to non-root user
USER universaldb

# Environment variables with sensible defaults
ENV RUST_LOG=info \
    RUST_BACKTRACE=1 \
    DATABASE_URL="" \
    CACHE_ENABLED=true \
    CACHE_TYPE=redis \
    REDIS_URL=redis://localhost:6379 \
    SECURITY_ENCRYPTION_ENABLED=true \
    SECURITY_RBAC_ENABLED=true \
    SECURITY_AUDIT_ENABLED=true \
    SHARDING_ENABLED=false \
    WEB_API_HOST=0.0.0.0 \
    WEB_API_PORT=8080 \
    WEB_API_WORKERS=4 \
    METRICS_ENABLED=true \
    METRICS_PORT=9090

# Expose ports
# 8080: Web API
# 9090: Metrics/Prometheus
EXPOSE 8080 9090

# Health check configuration
# Uses CLI tool to verify application health
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD /usr/local/bin/universal-db-cli monitor --health-check || exit 1

# Volume for persistent data
VOLUME ["/app/data", "/app/logs", "/app/config"]

# Default entrypoint - run web API server
ENTRYPOINT ["/usr/local/bin/universal-db-web-api"]

# Default command arguments (can be overridden)
CMD ["--host", "0.0.0.0", "--port", "8080"]
