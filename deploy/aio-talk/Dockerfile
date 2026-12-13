# Nextcloud AIO Talk (eturnal + Janus + NATS) with this signaling server fork.
#
# Build from the repository root:
#   sudo docker build -f deploy/aio-talk/Dockerfile -t local/aio-talk-patched:hardening-v2 .
ARG AIO_TALK_TAG=latest

FROM golang:1.27-alpine AS builder
RUN apk add --no-cache bash git make
WORKDIR /src
COPY . .
RUN make server && ./bin/signaling -version

FROM ghcr.io/nextcloud-releases/aio-talk:${AIO_TALK_TAG}
USER root
COPY --from=builder --chown=1000:1000 --chmod=755 /src/bin/signaling /usr/local/bin/nextcloud-spreed-signaling
COPY --chmod=755 deploy/aio-talk/start.sh /start.sh
RUN /usr/local/bin/nextcloud-spreed-signaling -version
USER eturnal:eturnal
