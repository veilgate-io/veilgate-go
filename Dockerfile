# syntax=docker/dockerfile:1

# Build on the builder's own architecture and cross-compile: no emulation needed for
# multi-arch images (docker buildx build --platform linux/amd64,linux/arm64 .).
ARG GO_VERSION=1.27
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/veilgate-proxy ./cmd/veilgate-proxy

# Static binary on distroless: no shell, no package manager, unprivileged user (uid 65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/veilgate-proxy /veilgate-proxy
COPY LICENSE /LICENSE
ENV VEILGATE_LISTEN=0.0.0.0:8787
EXPOSE 8787
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/veilgate-proxy", "-healthcheck"]
ENTRYPOINT ["/veilgate-proxy"]
