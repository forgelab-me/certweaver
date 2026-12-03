# syntax=docker/dockerfile:1

# Cross-compiled on the build platform: a multi-arch image needs no QEMU emulation.
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/certweaver ./cmd/certweaver \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/certweaver /certweaver
# /data must belong to the nonroot user (65532) for a named volume to be writable.
COPY --from=build --chown=65532:65532 /out/data /data
ENV STATE_PATH=/data/state.json
VOLUME ["/data"]
ENTRYPOINT ["/certweaver"]
