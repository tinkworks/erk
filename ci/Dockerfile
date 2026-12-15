# syntax=docker/dockerfile:1.7
# Multi-stage build with BuildKit cache mounts: the cargo registry, git checkouts and target dir
# persist between builds, so a source-only change recompiles just the workspace crates.

FROM rust:1.100.1-slim-bookworm AS build
# `dist` (thin LTO, 1 CGU) for shipping; `--build-arg PROFILE=release` for quick local images.
ARG PROFILE=dist
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --locked --profile "$PROFILE" -p erk && cp "target/$PROFILE/erk" /erk

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /erk /erk
ENTRYPOINT ["/erk"]
