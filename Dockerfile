FROM golang:1.27.3-alpine AS builder

WORKDIR /app

COPY go.mod .
COPY go.sum .

RUN go mod download

COPY . .

RUN go build -o masqray -ldflags="-s -w" .

# scratch won't be enough, because we need a cert store
FROM alpine:latest

WORKDIR /app

COPY --from=builder /app/masqray /bin/masqray

ENTRYPOINT ["/bin/masqray"]