# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27 AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
ARG BUILD_TAGS=""
ARG VERSION="dev"
ARG COMMIT="unknown"
ARG BUILD_DATE="unknown"

RUN mkdir -p /out/data && \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" go build \
    -trimpath \
    -tags="${BUILD_TAGS}" \
    -ldflags="-s -w -X github.com/abraham/davd/internal/buildinfo.Version=${VERSION} -X github.com/abraham/davd/internal/buildinfo.Commit=${COMMIT} -X github.com/abraham/davd/internal/buildinfo.BuildDate=${BUILD_DATE}" \
    -o /out/davd \
    ./cmd/davd

FROM gcr.io/distroless/static-debian13:nonroot

LABEL org.opencontainers.image.title="davd" \
      org.opencontainers.image.description="Multi-user Go WebDAV server with OIDC-native identity and strict tenant isolation" \
      org.opencontainers.image.source="https://github.com/abraham/davd"

COPY --from=builder /out/davd /davd
COPY --from=builder --chown=65532:65532 /out/data /data

USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/davd", "healthcheck"]

ENTRYPOINT ["/davd"]
