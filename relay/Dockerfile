FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY protocol/ protocol/
COPY internal/ internal/
COPY relay/ relay/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/agent-access-relay ./relay/cmd/agent-access-relay

FROM --platform=linux/arm64 gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/agent-access-relay /usr/local/bin/agent-access-relay

EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/agent-access-relay"]
CMD ["-addr", ":8080"]
