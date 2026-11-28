# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: Apache-2.0
# Everything to build Tiffin apps: rustc 1.98.1, the Xous std library and cargo-tiffin.
#
#   docker build -t tiffin-sdk -f docker/Dockerfile .
#   docker run --rm -v "$PWD:/app" -v ~/.config/tiffin:/keys:ro \
#       -e TIFFIN_DEVELOPER_KEY_FILE=/keys/developer.key tiffin-sdk cargo tiffin build
FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7

RUN apt-get update && apt-get install -y --no-install-recommends curl git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY . /sdk
RUN cargo install --locked --path /sdk/cargo-tiffin --root /usr/local \
 && cd /sdk && cargo tiffin setup \
 && rm -rf /sdk/target /usr/local/cargo/registry

WORKDIR /app
