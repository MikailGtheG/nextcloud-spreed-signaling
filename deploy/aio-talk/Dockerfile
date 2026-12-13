# Nextcloud AIO Talk (eturnal + Janus + NATS) with this signaling server fork.
#
# The original AIO start script stays untouched (it is renamed to
# /start-aio.sh); /post-config.sh only extends the configuration it generated.
# ENTRYPOINT and CMD of the base image are kept as they are.
#
# Build from the repository root:
#   sudo docker build --pull -f deploy/aio-talk/Dockerfile -t local/aio-talk-patched:hardening-v2 .
ARG AIO_TALK_TAG=latest

FROM golang:1.27-alpine AS builder
RUN apk add --no-cache bash git make
WORKDIR /src
COPY . .
RUN make server && ./bin/signaling -version

FROM ghcr.io/nextcloud-releases/aio-talk:${AIO_TALK_TAG}
USER root
COPY --from=builder --chown=1000:1000 --chmod=755 /src/bin/signaling /usr/local/bin/nextcloud-spreed-signaling
COPY --chmod=755 deploy/aio-talk/post-config.sh /post-config.sh
RUN set -e; \
    test -x /start.sh; \
    grep -q 'exec "\$@"' /start.sh; \
    mv /start.sh /start-aio.sh; \
    printf '#!/bin/sh\nexec /start-aio.sh /post-config.sh "$@"\n' > /start.sh; \
    chmod 755 /start.sh; \
    /usr/local/bin/nextcloud-spreed-signaling -version
USER eturnal:eturnal
