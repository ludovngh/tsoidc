FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tsoidc .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /tsoidc /tsoidc
# tsnet state. Disposable — the nodes are ephemeral — so an emptyDir is fine.
VOLUME /var/lib/tsoidc
USER nonroot:nonroot
EXPOSE 8080
# Container defaults; pass the rest as arguments, e.g. `--config /etc/tsoidc/tsoidc.yaml`.
ENTRYPOINT ["/tsoidc", "--listen", ":8080", "--state-dir", "/var/lib/tsoidc"]
