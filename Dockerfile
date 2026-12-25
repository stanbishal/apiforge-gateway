FROM golang:1.27-alpine AS build
# Build with the toolchain go.mod pins (security patch releases can be newer than the image).
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY go.mod ./
COPY go.sum ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gateway ./cmd/gateway
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usage-worker ./cmd/usage-worker

FROM alpine:3.23
RUN apk upgrade --no-cache \
    # Fixed IDs: package updates can create system accounts and shift auto-assigned
    # ones, which would lock the gateway out of the snapshot in its state volume.
    && addgroup -S -g 10001 apiforge && adduser -S -u 10001 -G apiforge apiforge \
    && mkdir -p /var/lib/apiforge && chown apiforge:apiforge /var/lib/apiforge
COPY --from=build /gateway /usr/local/bin/apiforge-gateway
COPY --from=build /usage-worker /usr/local/bin/apiforge-usage-worker
USER apiforge
EXPOSE 8080
ENTRYPOINT ["apiforge-gateway"]
