# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/davidocoutoinacio-hash/LBaas/internal/cli.Version=$VERSION" \
      -o /out/ ./cmd/...

# Node image: the agent supervising Envoy.
FROM envoyproxy/envoy:v1.39-latest AS node
COPY --from=build /out/octohorse /usr/local/bin/octohorse
RUN install -d -o envoy -g envoy -m 0700 /var/lib/octohorse /run/octohorse
USER envoy
ENV OCTOHORSE_METRICS=0.0.0.0:9902
EXPOSE 8080 8443 9902
HEALTHCHECK --interval=10s --timeout=3s CMD ["/usr/local/bin/octohorse", "status"]
ENTRYPOINT ["/usr/local/bin/octohorse"]
CMD ["agent"]

# Control plane and DNS: only the Go binary.
FROM alpine:3.22 AS control
RUN adduser -D -u 10001 octohorse && install -d -o octohorse -m 0700 /var/lib/octohorse
COPY --from=build /out/octohorse /usr/local/bin/octohorse
USER octohorse
ENTRYPOINT ["/usr/local/bin/octohorse"]
CMD ["control"]

FROM alpine:3.22 AS tool
COPY --from=build /out/ohtool /usr/local/bin/ohtool
USER 65534
ENTRYPOINT ["/usr/local/bin/ohtool"]
