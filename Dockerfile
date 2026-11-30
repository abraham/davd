# syntax=docker/dockerfile:1

FROM golang:1.27 AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG BUILD_TAGS=""
RUN mkdir -p /out/data && \
    CGO_ENABLED=0 go build \
    -trimpath \
    -tags="${BUILD_TAGS}" \
    -ldflags="-s -w" \
    -o /out/davd \
    ./cmd/davd

FROM gcr.io/distroless/static-debian13:nonroot

COPY --from=builder /out/davd /davd
COPY --from=builder --chown=65532:65532 /out/data /data

USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/davd", "healthcheck"]

ENTRYPOINT ["/davd"]
