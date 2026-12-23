FROM golang:1.27-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/yamlchain ./cmd/yamlchain && \
    CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/keyturn-server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/yamlchain /yamlchain
COPY --from=builder /out/keyturn-server /keyturn-server

ENV PORT=8080
ENV CHAIN_PATH=/tmp/chain.yaml
EXPOSE 8080

ENTRYPOINT ["/keyturn-server"]
