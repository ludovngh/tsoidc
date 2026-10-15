# Cross-compile on the build machine's architecture rather than emulating the target's.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /tsoidc ./cmd/tsoidc

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /tsoidc /tsoidc
# tsnet state. Disposable — the nodes are ephemeral — so an emptyDir is fine.
VOLUME /var/lib/tsoidc
USER nonroot:nonroot
EXPOSE 8080
# Container defaults; pass the rest as arguments, e.g. `--config /etc/tsoidc/tsoidc.yaml`.
ENTRYPOINT ["/tsoidc", "--listen", ":8080", "--state-dir", "/var/lib/tsoidc"]
