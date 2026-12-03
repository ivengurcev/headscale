FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod tls-reload.go ./
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /tls-reload .

FROM alpine:3.23 AS inotify
RUN apk add --no-cache inotify-tools

FROM headscale/headscale:0.29.8@sha256:f549a444481d7ab0ad8b506a7ee43cadb00001a20fbaec34b56f8ccb136735e0
LABEL org.opencontainers.image.source="https://github.com/ivengurcev/headscale"
# Headscale's distroless base has no package manager. Copy the Alpine
# inotifywait executable along with its musl loader and libinotifytools.
COPY --from=inotify /usr/bin/inotifywait /usr/bin/
COPY --from=inotify /lib/ld-musl-*.so.1 /lib/
COPY --from=inotify /usr/lib/libinotifytools.so.* /usr/lib/
COPY --from=build /tls-reload /usr/local/bin/tls-reload
EXPOSE 8443/tcp 3478/udp
ENTRYPOINT ["/usr/local/bin/tls-reload"]
CMD ["serve"]
