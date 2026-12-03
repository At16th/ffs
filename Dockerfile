# base images are pinned by digest; Dependabot (.github/dependabot.yml) proposes updates
FROM golang:1.27@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ffs ./cmd/ffs

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/ffs /ffs
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/ffs"]
CMD ["serve", "--config", "/etc/ffs/ffs.yaml", "--signing-key", "/run/secrets/ffs.pem"]
