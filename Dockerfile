# ---- build ----
FROM rust:1-slim-bookworm AS build
WORKDIR /app

# Cache dependencies separately from source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && mkdir static && touch static/index.html \
    && cargo build --release --locked \
    && rm -rf src static

COPY src ./src
COPY static ./static
# Force rebuild of our crate (mtime of the dummy build may be newer).
RUN touch src/main.rs && cargo build --release --locked

# ---- runtime ----
FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home app
COPY --from=build /app/target/release/private-chat /usr/local/bin/private-chat
USER app
ENV PORT=10000
EXPOSE 10000
CMD ["private-chat"]
