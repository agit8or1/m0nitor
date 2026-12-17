# Caddy v2.11.9 rebuilt from source with a patched Go toolchain and dependency versions, plus Alpine package updates,
# until upstream publishes a rebuilt image: the official caddy:2.11.9-alpine binary is built with go1.27.3 and
# carries fixed vulnerabilities in the Go standard library, golang.org/x/net, klauspost/compress and OpenTelemetry.
# Same module set as the official image (no plugins). The replaces pin the lowest fixed version (or the version
# another dependency already requires, when that is higher); remove each once Caddy's own go.mod reaches it.
# Refresh: docker compose build --pull caddy && docker compose up -d caddy
# When upstream releases a fixed image, switch docker-compose.yml back to it and delete this directory.
FROM golang:1.26.12-alpine@sha256:d34389256c71ba781b9caf896befc399bc5327885fe91de8d3edf449a6c04b2c AS build
RUN apk add --no-cache git && go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7
RUN xcaddy build v2.11.9 --output /caddy \
      --replace golang.org/x/net=golang.org/x/net@v0.65.0 \
      --replace golang.org/x/crypto=golang.org/x/crypto@v0.62.0 \
      --replace github.com/klauspost/compress=github.com/klauspost/compress@v1.20.2 \
      --replace go.opentelemetry.io/otel=go.opentelemetry.io/otel@v1.47.0 \
      --replace go.opentelemetry.io/otel/sdk=go.opentelemetry.io/otel/sdk@v1.47.0 \
      --replace go.opentelemetry.io/otel/trace=go.opentelemetry.io/otel/trace@v1.47.0 \
      --replace go.opentelemetry.io/otel/metric=go.opentelemetry.io/otel/metric@v1.47.0 \
      --replace go.opentelemetry.io/otel/sdk/metric=go.opentelemetry.io/otel/sdk/metric@v1.47.0 \
      --replace go.opentelemetry.io/otel/log=go.opentelemetry.io/otel/log@v1.47.0 \
      --replace go.opentelemetry.io/otel/sdk/log=go.opentelemetry.io/otel/sdk/log@v1.47.0

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
RUN apk upgrade --no-cache
COPY --from=build /caddy /usr/bin/caddy
