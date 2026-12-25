# debian:bookworm-slim, pinned by digest
FROM debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends squid postfix ca-certificates netcat-openbsd && rm -rf /var/lib/apt/lists/*
